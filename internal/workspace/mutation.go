package workspace

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Mutation is also the payload of a completed upload. The operation name,
// grant and location always come from the enclosing, authenticated request.
type Mutation struct {
	Path     string            `json:"path,omitempty"`
	Content  *string           `json:"content,omitempty"`
	BaseHash BaseHash          `json:"base_hash,omitempty"`
	Edits    []Replacement     `json:"edits,omitempty"`
	Patch    string            `json:"patch,omitempty"`
	Hashes   map[string]string `json:"hashes,omitempty"`
}

// Omission selects creation. A supplied precondition, including one in an
// uploaded JSON payload, must never silently fall back to creation.
type BaseHash string

func (h *BaseHash) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || !IsHash(value) {
		return ErrEdit
	}
	*h = BaseHash(value)
	return nil
}

type Replacement struct {
	Old string  `json:"old_text"`
	New *string `json:"new_text"`
}
type Change struct {
	Path  string `json:"path"`
	To    string `json:"move_to,omitempty"`
	State string `json:"state"`
	Hash  string `json:"sha256,omitempty"`
}
type MutationResult struct {
	Files   []Change `json:"files"`
	Failure string   `json:"failure,omitempty"`
}

const MaxEdit = 16 << 20
const MaxActions = 128

var (
	ErrConflict  = errors.New("file changed, destination exists or edit context is missing or ambiguous")
	ErrEdit      = errors.New("invalid edit, text file or patch")
	ErrLargeEdit = errors.New("edit exceeds file, action or result limit")
)

func Hash(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func IsHash(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func textOK(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

type action struct {
	name, to, kind string
	content        string
	hunks          []hunk
	base           string
	before         *unix.Stat_t
	target         destination
}

// For a planned path, name is relative to the workspace. For a new file
// on disk, it is the suffix below the nearest existing directory.
type destination struct {
	dev, ino uint64
	name     string
}

func (m Mutation) parse(op string) ([]action, error) {
	switch op {
	case "write_file":
		if m.Content == nil || m.Patch != "" || len(m.Edits)+len(m.Hashes) != 0 || !textOK(*m.Content) {
			return nil, ErrEdit
		}
		kind := "add"
		if m.BaseHash != "" {
			kind = "overwrite"
		}
		return []action{{name: m.Path, kind: kind, content: *m.Content, base: string(m.BaseHash)}}, nil
	case "edit_file":
		if m.Content != nil || m.Patch != "" || m.BaseHash != "" || len(m.Hashes) > 0 || len(m.Edits) == 0 || len(m.Edits) > MaxActions {
			return nil, ErrEdit
		}
		return []action{{name: m.Path, kind: "edit"}}, nil
	case "apply_patch":
		if m.Content != nil || m.BaseHash != "" || m.Path != "" || len(m.Edits) > 0 {
			return nil, ErrEdit
		}
		return parsePatch(m.Patch, m.Hashes)
	}
	return nil, ErrEdit
}

func replaceText(ctx context.Context, original string, edits []Replacement) (string, error) {
	type span struct {
		start, end int
		value      string
	}
	spans := make([]span, 0, len(edits))
	for _, edit := range edits {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if edit.Old == "" || !textOK(edit.Old) || edit.New == nil || !textOK(*edit.New) {
			return "", ErrEdit
		}
		i := strings.Index(original, edit.Old)
		if i < 0 || strings.Contains(original[i+1:], edit.Old) {
			return "", ErrConflict
		}
		spans = append(spans, span{i, i + len(edit.Old), *edit.New})
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	var out strings.Builder
	at := 0
	for _, s := range spans {
		if s.start < at {
			return "", ErrConflict
		}
		out.WriteString(original[at:s.start])
		out.WriteString(s.value)
		at = s.end
	}
	out.WriteString(original[at:])
	return out.String(), nil
}

// Keep a directory descriptor throughout the final check and publication.
// No component in a mutation is allowed to redirect the write through a link.
func parentFD(ctx context.Context, root *os.Root, name string, create bool) (int, error) {
	fd, _, err := walkParent(ctx, root, name, create, false)
	return fd, err
}

// With nearest set, stop at the first missing directory and return the
// entire unresolved suffix, including the file name. Paths are normalized.
func walkParent(ctx context.Context, root *os.Root, name string, create, nearest bool) (int, string, error) {
	if err := ctx.Err(); err != nil {
		return -1, "", err
	}
	f, err := root.OpenFile(".", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, "", err
	}
	defer f.Close()
	fd, err := unix.Openat(int(f.Fd()), ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	for {
		part, rest, more := strings.Cut(name, "/")
		if !more {
			return fd, name, nil
		}
		if err := ctx.Err(); err != nil {
			unix.Close(fd)
			return -1, "", err
		}
		const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
		next, e := unix.Openat(fd, part, flags, 0)
		if !create && e == unix.ENOENT {
			if nearest {
				return fd, name, nil
			}
			if err := writableParent(fd); err != nil {
				unix.Close(fd)
				return -1, "", err
			}
		}
		if create && e == unix.ENOENT {
			if err := writableParent(fd); err != nil {
				unix.Close(fd)
				return -1, "", err
			}
			if err := ctx.Err(); err != nil {
				unix.Close(fd)
				return -1, "", err
			}
			if e = createParent(ctx, fd, part); e == nil || e == unix.EEXIST {
				if err := ctx.Err(); err != nil {
					unix.Close(fd)
					return -1, "", err
				}
				next, e = unix.Openat(fd, part, flags, 0)
			}
		}
		unix.Close(fd)
		if e != nil {
			return -1, "", e
		}
		fd, name = next, rest
	}
}

// A restrictive umask can prevent the owner from reading or editing here.
// Adjust only our own temporary directory, never a pre-existing project
// directory or one created concurrently at the requested path.
func createParent(ctx context.Context, parent int, name string) error {
	tmp := ".remote-dev-" + rand.Text()
	if err := unix.Mkdirat(parent, tmp, 0755); err != nil {
		return err
	}
	defer func() {
		if tmp != "" {
			unix.Unlinkat(parent, tmp, unix.AT_REMOVEDIR)
		}
	}()
	fd, err := unix.Openat(parent, tmp, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&0700 != 0700 {
		// O_PATH works even when the directory isn't readable.
		if err := unix.Chmod("/proc/self/fd/"+strconv.Itoa(fd), st.Mode&07777|0700); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Renameat2(parent, tmp, parent, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	tmp = ""
	return nil
}

func sameParent(ctx context.Context, root *os.Root, name string, pinned int) bool {
	now, err := parentFD(ctx, root, name, false)
	if err != nil {
		return false
	}
	defer unix.Close(now)
	var a, b unix.Stat_t
	return unix.Fstat(pinned, &a) == nil && unix.Fstat(now, &b) == nil &&
		a.Dev == b.Dev && a.Ino == b.Ino
}

// renameat2 cannot cross mount points. Mount IDs also distinguish bind
// mounts of one device. Check the device as well: a single mount can
// contain subvolumes between which the filesystem rejects renames.
func checkRenameMount(ctx context.Context, root *os.Root, src int, to string) error {
	dst, _, err := walkParent(ctx, root, to, false, true)
	if err != nil {
		return err
	}
	defer unix.Close(dst)
	var a, b unix.Statx_t
	const mask = unix.STATX_MNT_ID
	if unix.Statx(src, ".", 0, mask, &a) == nil && a.Mask&mask != 0 &&
		unix.Statx(dst, ".", 0, mask, &b) == nil && b.Mask&mask != 0 {
		if a.Mnt_id != b.Mnt_id {
			return ErrConflict
		}
	}
	var from, target unix.Stat_t
	if unix.Fstat(src, &from) != nil || unix.Fstat(dst, &target) != nil || from.Dev != target.Dev {
		return ErrConflict
	}
	return nil
}

// A writable parent need not imply permission to restore another user's
// ownership. Ask the kernel on an empty, unlinked file before publishing a
// multi-file patch. Do not guess the Worker's groups or capabilities.
func (a action) preflightOwner(ctx context.Context, root *os.Root) error {
	st := a.before
	if st == nil || a.kind == "delete" || a.to != "" && len(a.hunks) == 0 ||
		int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid() {
		return nil
	}
	name := a.name
	if a.to != "" {
		name = a.to
	}
	fd, _, err := walkParent(ctx, root, name, false, true)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	f, err := createStagingFile(ctx, fd)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := unix.Unlinkat(fd, f.Name(), 0); err != nil {
		return err
	}
	return a.restorePermissions(ctx, f)
}

func createStagingFile(ctx context.Context, fd int) (*os.File, error) {
	if err := writableParent(fd); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tmp := ".remote-dev-" + rand.Text()
	raw, err := unix.Openat(fd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(raw), tmp), nil
}

// A restrictive umask or inherited ACL can remove owner permissions.
func setNewFileMode(f *os.File) error {
	if err := f.Chmod(0600); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Mode().Perm() != 0600 {
		return ErrAccess
	}
	return nil
}

func (a action) restorePermissions(ctx context.Context, f *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Chown(int(a.before.Uid), int(a.before.Gid)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// After the ownership transfer, chmod may require CAP_FOWNER.
	return f.Chmod(os.FileMode(a.before.Mode & 0777))
}

// Use only attributes reported as supported by this kernel and filesystem.
// Older filesystems still enforce their own rules at publication.
func removableAttributes(fd int, name string, forbidden uint64) error {
	var st unix.Statx_t
	err := unix.Statx(fd, name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &st)
	if err == unix.ENOSYS || err == unix.EOPNOTSUPP {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Attributes&st.Attributes_mask&forbidden != 0 {
		return ErrAccess
	}
	return nil
}

func writableParent(fd int) error {
	// Check the nearest existing parent before beginning a multi-file commit.
	// The kernel rechecks access when each operation actually runs.
	if err := removableAttributes(fd, ".", unix.STATX_ATTR_APPEND|unix.STATX_ATTR_IMMUTABLE); err != nil {
		return err
	}
	return directoryAccess(fd, unix.W_OK|unix.X_OK)
}

// Removing or replacing a name in a sticky directory additionally requires
// ownership of the file or directory, or the effective FOWNER capability.
func canRemove(fd int, file *unix.Stat_t) error {
	var dir unix.Stat_t
	if err := unix.Fstat(fd, &dir); err != nil {
		return err
	}
	uid := os.Geteuid()
	if dir.Mode&unix.S_ISVTX == 0 || uid == int(file.Uid) || uid == int(dir.Uid) {
		return nil
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if unix.Capget(&hdr, &caps[0]) == nil && caps[0].Effective&(1<<unix.CAP_FOWNER) != 0 {
		return nil
	}
	return ErrAccess
}

// CheckStagingParent verifies that a candidate can be created and removed.
// An append-only directory may allow the creation but forbid cleanup.
func CheckStagingParent(ctx context.Context, root *os.Root, name string) error {
	if err := projectPath(name); err != nil {
		return err
	}
	fd, _, err := walkParent(ctx, root, name, false, true)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return writableParent(fd)
}

// PublishNew renames a staged sibling without replacing an entry that
// appeared after preflight. Resolve the shared parent only once.
func PublishNew(ctx context.Context, root *os.Root, staged, target string) error {
	if projectPath(staged) != nil || projectPath(target) != nil || path.Dir(staged) != path.Dir(target) || staged == "." || target == "." {
		return errPath
	}
	fd, err := parentFD(ctx, root, target, false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Renameat2(fd, path.Base(staged), fd, path.Base(target), unix.RENAME_NOREPLACE)
}

// CheckRemoval preflights deleting or replacing an existing relative path
// without opening its contents. The actual unlink or rename rechecks access.
func CheckRemoval(ctx context.Context, root *os.Root, name string) error {
	if err := projectPath(name); err != nil {
		return err
	}
	fd, err := parentFD(ctx, root, name, false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = writableParent(fd); err != nil {
		return err
	}
	var st unix.Stat_t
	if err = unix.Fstatat(fd, path.Base(name), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	return checkRemovable(fd, path.Base(name), &st)
}

func checkRemovable(fd int, name string, file *unix.Stat_t) error {
	if err := removableAttributes(fd, name, unix.STATX_ATTR_APPEND|unix.STATX_ATTR_IMMUTABLE|unix.STATX_ATTR_MOUNT_ROOT); err != nil {
		return err
	}
	return canRemove(fd, file)
}

func (a *action) absent(ctx context.Context, root *os.Root, name string) error {
	fd, suffix, err := walkParent(ctx, root, name, false, true)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if !strings.Contains(suffix, "/") {
		err = unix.Fstatat(fd, suffix, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return ErrConflict
		}
		if err != unix.ENOENT {
			return err
		}
	}
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	a.target = destination{st.Dev, st.Ino, suffix}
	return writableParent(fd)
}

func sameFile(st, old *unix.Stat_t) bool {
	return st.Dev == old.Dev && st.Ino == old.Ino && st.Ctim == old.Ctim && st.Mtim == old.Mtim && st.Size == old.Size
}
func readOriginal(ctx context.Context, fd int, name string, remaining int) (string, *unix.Stat_t, error) {
	var st, opened unix.Stat_t
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", nil, errType
	}
	if st.Size > int64(remaining) {
		return "", nil, ErrLargeEdit
	}
	n, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
	if err != nil {
		return "", nil, err
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	if unix.Fstat(n, &opened) != nil || !sameFile(&st, &opened) {
		return "", nil, ErrConflict
	}
	b, err := readSnapshot(ctx, f, st.Size+1)
	if err != nil {
		return "", nil, err
	}
	if int64(len(b)) != st.Size || unix.Fstat(n, &opened) != nil || !sameFile(&st, &opened) {
		return "", nil, ErrConflict
	}
	v := string(b)
	if !textOK(v) {
		return "", nil, ErrEdit
	}
	return v, &st, nil
}
func (a *action) prepare(ctx context.Context, root *os.Root, m Mutation, remaining int) (int, error) {
	if a.kind == "add" {
		return 0, a.absent(ctx, root, a.name)
	}
	fd, err := parentFD(ctx, root, a.name, false)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if e := writableParent(fd); e != nil {
		return 0, e
	}
	v, st, err := readOriginal(ctx, fd, path.Base(a.name), remaining)
	if err != nil {
		return 0, err
	}
	a.before = st
	if err := checkRemovable(fd, path.Base(a.name), st); err != nil {
		return 0, err
	}
	digest := Hash([]byte(v))
	if a.kind == "overwrite" || a.kind == "delete" || a.to != "" || a.base != "" {
		if !IsHash(a.base) || digest != a.base {
			return 0, ErrConflict
		}
	}
	a.base = digest
	if a.to != "" {
		if err = a.absent(ctx, root, a.to); err != nil {
			return 0, err
		}
		if len(a.hunks) == 0 {
			if err := checkRenameMount(ctx, root, fd, a.to); err != nil {
				return 0, err
			}
		}
	}
	switch a.kind {
	case "edit":
		a.content, err = replaceText(ctx, v, m.Edits)
	case "update":
		a.content, err = applyHunks(ctx, v, a.hunks)
	}
	return len(v), err
}

func (a action) checkPaths(ctx context.Context, root *os.Root, src, dst int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.before != nil {
		if err := checkOriginal(ctx, src, a); err != nil {
			return err
		}
	}
	if !sameParent(ctx, root, a.name, src) || a.to != "" && !sameParent(ctx, root, a.to, dst) {
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrConflict
	}
	return ctx.Err()
}

func checkOriginal(ctx context.Context, fd int, a action) error {
	// A dirty shared mapping can change bytes without a new timestamp.
	name := path.Base(a.name)
	v, st, err := readOriginal(ctx, fd, name, int(a.before.Size))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !sameFile(st, a.before) || Hash([]byte(v)) != a.base {
		return ErrConflict
	}
	var now unix.Stat_t
	if unix.Fstatat(fd, name, &now, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameFile(&now, a.before) {
		return ErrConflict
	}
	return nil
}

func (a action) install(ctx context.Context, root *os.Root) (bool, error) {
	src, err := parentFD(ctx, root, a.name, a.kind == "add")
	if err != nil {
		return false, err
	}
	defer unix.Close(src)
	if a.kind == "delete" {
		if err = a.checkPaths(ctx, root, src, src); err != nil {
			return false, err
		}
		return false, unix.Unlinkat(src, path.Base(a.name), 0)
	}
	dst, name := src, path.Base(a.name)
	if a.to != "" {
		dst, err = parentFD(ctx, root, a.to, true)
		if err != nil {
			return false, err
		}
		defer unix.Close(dst)
		name = path.Base(a.to)
		if len(a.hunks) == 0 {
			if err = a.checkPaths(ctx, root, src, dst); err != nil {
				return false, err
			}
			return false, unix.Renameat2(src, path.Base(a.name), dst, name, unix.RENAME_NOREPLACE)
		}
		// A move with edits stages in the destination. Its sticky bit can
		// prevent cleanup after the file is handed to the original owner.
		if err = canRemove(dst, a.before); err != nil {
			return false, err
		}
	}
	f, err := createStagingFile(ctx, dst)
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			unix.Unlinkat(dst, tmp, 0)
		}
	}()
	if a.before == nil {
		err = setNewFileMode(f)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		_, err = f.WriteString(a.content)
	}
	if err == nil && a.before != nil {
		err = a.restorePermissions(ctx, f)
	}
	if err == nil && ctx.Err() == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return false, err
	}
	if err = a.checkPaths(ctx, root, src, dst); err != nil {
		return false, err
	}
	if a.before == nil || a.to != "" {
		err = unix.Renameat2(dst, tmp, dst, name, unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat(dst, tmp, dst, name)
	}
	if err != nil {
		return false, err
	}
	tmp = ""
	if a.to != "" {
		if err = a.checkPaths(ctx, root, src, dst); err == nil {
			err = unix.Unlinkat(src, path.Base(a.name), 0)
		}
		if err != nil {
			return true, err
		}
	}
	return false, nil
}

func editError(err error) error {
	if errors.Is(err, unix.EEXIST) {
		return ErrConflict
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return errPath
	}
	return SafeError(err)
}

func (m Mutation) plan(op string) ([]action, error) {
	actions, err := m.parse(op)
	if err != nil {
		return nil, err
	}
	paths := map[destination]bool{}
	for i := range actions {
		a := &actions[i]
		for _, ref := range []*string{&a.name, &a.to} {
			if ref == &a.to && *ref == "" {
				continue
			}
			name, err := relativePath(*ref, false)
			if err != nil || name == "." || paths[destination{name: name}] {
				return nil, ErrEdit
			}
			for component := range strings.SplitSeq(name, "/") {
				if len(component) > 255 {
					return nil, errPath
				}
			}
			paths[destination{name: name}] = true
			*ref = name
		}
	}
	if hasAncestor(paths) {
		return nil, ErrConflict
	}
	return actions, nil
}

func hasAncestor(paths map[destination]bool) bool {
	for key := range paths {
		for key.name = path.Dir(key.name); key.name != "."; key.name = path.Dir(key.name) {
			if paths[key] {
				return true
			}
		}
	}
	return false
}

// The caller serializes native mutations across aliases of the same Worker.
func Apply(ctx context.Context, root *os.Root, op string, m Mutation) (MutationResult, error) {
	var result MutationResult
	actions, err := m.plan(op)
	if err != nil {
		return result, err
	}
	input, output := 0, 0
	sources := make(map[[2]uint64]bool)
	targets := make(map[destination]bool)
	for i := range actions {
		if err := ctx.Err(); err != nil {
			return MutationResult{}, err
		}
		a := &actions[i]
		size, err := a.prepare(ctx, root, m, MaxEdit-input)
		if err != nil {
			return MutationResult{}, editError(err)
		}
		if len(actions) > 1 {
			if err := a.preflightOwner(ctx, root); err != nil {
				return MutationResult{}, editError(err)
			}
		}
		// Replacing one link changes ctime on every other link to its inode.
		// Refuse that predictable conflict before committing any action.
		if st := a.before; st != nil {
			key := [2]uint64{st.Dev, st.Ino}
			if sources[key] {
				return MutationResult{}, ErrConflict
			}
			sources[key] = true
		}
		// Bind mounts can expose the same destination under different names.
		if a.target.name != "" {
			if targets[a.target] {
				return MutationResult{}, ErrConflict
			}
			targets[a.target] = true
		}
		input += size
		output += len(a.content)
		if output > MaxEdit {
			return MutationResult{}, ErrLargeEdit
		}
		// Receipts outlive the request. A short path may slice a large patch.
		c := Change{Path: strings.Clone(a.name), To: strings.Clone(a.to), State: "not_executed"}
		if a.kind != "delete" {
			c.Hash = Hash([]byte(a.content))
		}
		result.Files = append(result.Files, c)
	}
	if hasAncestor(targets) {
		return MutationResult{}, ErrConflict
	}
	if EncodedSize(result) > pageBudget {
		return MutationResult{}, ErrLargeEdit
	}
	return commit(ctx, root, actions, result), nil
}

func commit(ctx context.Context, root *os.Root, actions []action, result MutationResult) MutationResult {
	for i, a := range actions {
		var err error
		partial := false
		if err = ctx.Err(); err == nil {
			partial, err = a.install(ctx, root)
		}
		if err != nil {
			result.Files[i].State = "failed"
			if partial {
				result.Files[i].State = "copied_source_retained"
			}
			result.Failure = editError(err).Error()
			for j := i; j < len(actions); j++ {
				if j > i || !partial {
					result.Files[j].Hash = ""
				}
			}
			break
		}
		result.Files[i].State = "applied"
	}
	return result
}
