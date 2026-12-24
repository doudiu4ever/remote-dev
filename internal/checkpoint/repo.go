// Package checkpoint inspects an exec-authorized working tree on the Worker.
// Git plumbing uses a scratch index and private objects. Never run git add,
// reset, stash or checkout against the user's working tree.
package checkpoint

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	pinnedGitDir = "/proc/self/fd/4"
	maxOutput    = 64 << 20
	maxBlob      = 256 << 20
	maxStore     = 2 << 30
	maxPoints    = 64
	maxAge       = 30 * 24 * time.Hour
)

var (
	errChanged     = errors.New("repository changed; inspect again")
	errUnavailable = errors.New("Git working tree required")
	errLimit       = errors.New("Git data exceeds capture limit; no complete result")
	errUnsupported = errors.New("unsupported Git entry or unresolved index; inspect repository")
	errInvalid     = errors.New("invalid Git request")
	errMissing     = errors.New("checkpoint unavailable for this project")
	errNested      = errors.New("nested repository or submodule boundary; inspect the child separately")
)

type entry struct {
	Mode string
	OID  string
}
type files map[string]entry
type snapshot struct {
	Branch  string
	Head    string
	Index   files
	Work    files
	Modules map[string]string
}
type repo struct {
	grantRoot                                              *os.Root // borrowed for the lifetime of the request
	selection                                              string
	createdDirs                                            map[string]string
	directoryPins                                          map[string]directoryPin
	scratchBase, grant, storageRoot                        string
	ctx                                                    context.Context
	root, meta                                             *os.Root
	dir                                                    *os.File
	workPath, gitDir, commonDir, objects, storage, scratch string
	width                                                  int
	pointer                                                os.FileInfo
	metadata                                               *os.File
	scope                                                  workScope
	scanBuffer                                             []byte
}

func (r *repo) close() {
	for _, pin := range r.directoryPins {
		pin.file.Close()
	}
	if r.scratch != "" {
		os.RemoveAll(r.scratch)
	}
	if r.metadata != nil {
		r.metadata.Close()
	}
	if r.meta != nil {
		r.meta.Close()
	}
	if r.dir != nil {
		r.dir.Close()
	}
	if r.root != nil {
		r.root.Close()
	}
}

// A directory descriptor pins the Git cwd across renames, like other tools.
func open(ctx context.Context, root *os.Root, sub string) (*repo, error) {
	return openRepository(ctx, root, sub, nil)
}

// Discovery checks every repository's storage against the selected worktree.
func openRepository(ctx context.Context, root *os.Root, sub string, owner *repo) (*repo, error) {
	if sub == "" {
		sub = "."
	}
	if !validPath(sub) && sub != "." {
		return nil, errInvalid
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, errUnavailable
	}
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fd, err := unix.Openat(int(f.Fd()), ".", unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_PATH, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(sub, "/") {
		next, e := unix.Openat(fd, part, unix.O_PATH|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e == unix.ENOENT || e == unix.ENOTDIR {
			return nil, errUnavailable
		}
		if e != nil {
			return nil, e
		}
		fd = next
	}
	r := &repo{ctx: ctx, dir: os.NewFile(uintptr(fd), "repository"), grantRoot: root, selection: sub}
	ok := false
	defer func() {
		if !ok {
			r.close()
		}
	}()
	pin := "/proc/self/fd/" + strconv.Itoa(fd)
	r.root, err = os.OpenRoot(pin)
	if err != nil {
		return nil, err
	}
	dot, err := r.root.Lstat(".git")
	if errors.Is(err, os.ErrNotExist) {
		return nil, errUnavailable
	}
	if err != nil || (!dot.IsDir() && !dot.Mode().IsRegular()) {
		return nil, errUnsupported
	}
	path, err := os.Readlink(pin)
	if err != nil {
		return nil, err
	}
	info, err := r.git("rev-parse", "--show-toplevel", "--absolute-git-dir", "--git-path", "objects", "--show-object-format", "--git-common-dir")
	if err != nil {
		return nil, err
	}
	a := strings.Split(strings.TrimSuffix(string(info), "\n"), "\n")
	if len(a) != 5 || a[0] != path || !filepath.IsAbs(a[1]) {
		return nil, errUnsupported
	}
	r.workPath = path
	r.gitDir, r.objects, r.commonDir = a[1], a[2], a[4]
	if owner == nil {
		owner = r
	}
	// Keep the original names so a link retargeted after discovery can
	// be checked again before publication.
	for _, dir := range []*string{&r.gitDir, &r.objects, &r.commonDir} {
		if !filepath.IsAbs(*dir) {
			*dir = path + "/" + *dir
		}
		if _, err := owner.metadataPath(*dir); err != nil {
			return nil, err
		}
	}
	if a[3] == "sha256" {
		r.width = 64
	} else if a[3] == "sha1" {
		r.width = 40
	} else {
		return nil, errUnsupported
	}
	st, err := r.dir.Stat()
	if err != nil {
		return nil, err
	}
	if dot.IsDir() {
		r.meta, err = r.root.OpenRoot(".git")
	} else {
		r.pointer = dot
		r.meta, err = os.OpenRoot(r.gitDir)
	}
	if err != nil {
		return nil, err
	}
	if err = r.checkLocation(); err != nil {
		return nil, err
	}
	r.metadata, err = r.meta.Open(".")
	if err != nil {
		return nil, err
	}
	gs, err := r.metadata.Stat()
	if err != nil {
		return nil, err
	}
	work, git := st.Sys().(*syscall.Stat_t), gs.Sys().(*syscall.Stat_t)
	key := fmt.Sprintf("%s\x00%s\x00%d:%d:%d:%d", path, r.gitDir, work.Dev, work.Ino, git.Dev, git.Ino)
	base, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	// Resolve existing ancestors before creating anything. Use the same
	// physical paths afterwards, even if HOME or TMPDIR was a symlink.
	r.grant, err = os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return nil, err
	}
	base, err = r.physicalDir(base)
	if err != nil {
		return nil, err
	}
	r.storageRoot = base
	for _, part := range []string{".local", "state", "remote-dev", "checkpoints"} {
		next := filepath.Join(base, part)
		base, err = r.physicalDir(next)
		if err != nil {
			return nil, err
		}
		if next != base {
			// A provisioned symlink target, like HOME, is the existing
			// parent of our storage hierarchy.
			r.storageRoot = base
		}
	}
	r.storage = filepath.Join(base, fmt.Sprintf("%x", sha256.Sum256([]byte(key))))
	r.scratchBase, err = r.physicalDir(os.TempDir())
	if err != nil {
		return nil, err
	}
	if err := r.checkStorage(); err != nil {
		return nil, err
	}
	ok = true
	return r, nil
}

// Recheck the names Git uses for working tree and metadata. All index
// publication is relative to meta even if either directory moves later.
func (r *repo) checkLocation() error {
	if r.pointer != nil && !unchangedPath(r.root, ".git", r.pointer) {
		return errChanged
	}
	for root, path := range map[*os.Root]string{r.root: r.workPath, r.meta: r.gitDir} {
		pinned, err := root.Stat(".")
		if err != nil {
			return err
		}
		named, err := os.Stat(path)
		if err != nil || !os.SameFile(pinned, named) {
			return errChanged
		}
	}
	return nil
}
func (r *repo) physicalDir(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		dir = wd + "/" + dir
	}
	tail := ""
	for {
		if _, err := os.Lstat(dir); err == nil {
			resolved, err := resolveLinks(dir, false, func(_ string, st os.FileInfo) error {
				if r.scope.storageLinks == nil {
					r.scope.storageLinks = make(map[directoryID]bool)
				}
				r.scope.storageLinks[directoryIdentity(st)] = true
				return nil
			})
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, tail), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent, leaf := filepath.Split(dir)
		if parent == dir || leaf == "" || leaf == ".." || leaf == "." {
			return "", errUnsupported
		}
		tail = filepath.Join(leaf, tail)
		dir = strings.TrimSuffix(parent, "/")
		if dir == "" {
			dir = "/"
		}
	}
}

// An external store can still depend on a link inside the worktree.
// Resolve the original paths again even when their destinations have
// not changed. The link identities belong only to this capture.
func (r *repo) checkStorageLinks() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	base, err := r.physicalDir(home + "/.local/state/remote-dev/checkpoints")
	if err != nil {
		return err
	}
	scratch, err := r.physicalDir(os.TempDir())
	if err != nil {
		return err
	}
	if base != filepath.Dir(r.storage) || scratch != r.scratchBase {
		return errChanged
	}
	return nil
}

func within(root, path string) bool {
	return root == path || strings.HasPrefix(path, strings.TrimSuffix(root, "/")+"/")
}
func validPath(s string) bool {
	if !fs.ValidPath(s) || s == "." || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return false
	}
	return !slices.Contains(strings.Split(s, "/"), ".git")
}
func (r *repo) temp() error {
	var err error
	r.scratch, err = os.MkdirTemp(r.scratchBase, "remote-dev-git-")
	if err != nil {
		return err
	}
	return os.Mkdir(filepath.Join(r.scratch, "objects"), 0700)
}

type limited struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *limited) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		b.exceeded = true
		return 0, errLimit
	}
	return b.buf.Write(p)
}
func (r *repo) gitProcess(env []string, in io.Reader, enumerating bool, args ...string) (*exec.Cmd, error) {
	options := []string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.splitIndex=false", "-c", "gc.auto=0", "-c", "submodule.recurse=false"}
	// check-ignore rejects pathspec magic, including --literal-pathspecs.
	// Its only operand is prefixed with "./" and follows "--".
	if args[0] != "check-ignore" {
		options = append(options, "--literal-pathspecs")
	}
	if enumerating {
		// untracked validated this setting for the current capture. Keep
		// the visible, ignored and check-ignore queries on that same value.
		options = append(options, "-c", "core.ignoreCase=false")
	}
	if args[0] == "hash-object" && len(env) != 0 {
		// Private object databases require loose blobs for per-object sync
		// and damage checks. Never change the user's object storage policy.
		options = append(options, "-c", "core.bigFileThreshold="+strconv.Itoa(maxBlob+1))
	}
	cmd := exec.CommandContext(r.ctx, "git", append(options, args...)...)
	cmd.ExtraFiles = []*os.File{r.dir}
	cmd.Dir = "/proc/self/fd/" + strconv.Itoa(int(r.dir.Fd()))
	cmd.Stdin = in
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1"}
	// Discovery must honor administrator and account safe.directory entries.
	// Enumeration must use the same core.excludesFile as ordinary Git.
	if enumerating || args[0] == "config" || r.metadata == nil {
		for _, key := range []string{"XDG_CONFIG_HOME", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL"} {
			if v, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+v)
			}
		}
	} else {
		cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	}
	// The discovery command is the only command allowed to resolve .git.
	// ExtraFiles occupy descriptors 3 (worktree) and 4 (metadata).
	if r.metadata != nil {
		if err := r.checkLocation(); err != nil {
			return nil, err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, r.metadata)
		cmd.Env = append(cmd.Env, "GIT_DIR="+pinnedGitDir, "GIT_WORK_TREE=.")
	}
	cmd.Env = append(cmd.Env, env...)
	cmd.WaitDelay = 250 * time.Millisecond
	return cmd, nil
}

func (r *repo) command(env []string, in io.Reader, limit int, args ...string) ([]byte, error) {
	enumerating := args[0] == "check-ignore" || args[0] == "ls-files" && slices.Contains(args, "--others")
	cmd, err := r.gitProcess(env, in, enumerating, args...)
	if err != nil {
		return nil, err
	}
	out := &limited{limit: limit}
	cmd.Stdout = out
	var diagnostic limited
	if enumerating {
		// Git warns but may return zero after skipping unreadable directories.
		diagnostic.limit = 4096
		cmd.Stderr = &diagnostic
	}
	if err := cmd.Run(); err != nil {
		if r.ctx.Err() != nil {
			return nil, r.ctx.Err()
		}
		if out.exceeded || errors.Is(err, errLimit) {
			return nil, errLimit
		}
		var status *exec.ExitError
		if args[0] == "check-ignore" && errors.As(err, &status) && status.ExitCode() == 1 && diagnostic.buf.Len() == 0 {
			return nil, errNotIgnored
		}
		if errors.As(err, &status) && status.ExitCode() == 1 && (args[0] == "symbolic-ref" || args[0] == "rev-parse") {
			return nil, errNoRef
		}
		return nil, fmt.Errorf("git %s failed; check repository, permissions or Git version", args[0])
	}
	if diagnostic.buf.Len() != 0 {
		return nil, errors.New("Git reported incomplete enumeration; check repository permissions and configuration")
	}
	return out.buf.Bytes(), nil
}
func (r *repo) git(args ...string) ([]byte, error) { return r.command(nil, nil, maxOutput, args...) }

var errNoRef = errors.New("Git reference unavailable")

func (r *repo) head() (string, string, error) {
	b, err := r.git("rev-parse", "--verify", "--quiet", "HEAD")
	if err != nil && !errors.Is(err, errNoRef) {
		return "", "", err
	}
	head := strings.TrimSpace(string(b))
	if err == nil && (len(head) != r.width || !validHash.MatchString(head)) {
		return "", "", errUnsupported
	}
	branch, e := r.git("symbolic-ref", "-q", "HEAD")
	if errors.Is(e, errNoRef) && err == nil {
		return head, "", nil
	}
	if e != nil {
		return "", "", e
	}
	ref := strings.TrimSuffix(string(branch), "\n")
	if ref == "" || !utf8.ValidString(ref) {
		return "", "", errUnsupported
	}
	if err != nil {
		// Never interpret an unreadable existing ref as a new repository.
		refs, e := r.git("for-each-ref", "--format=%(refname)", ref)
		if e != nil || len(refs) != 0 {
			return "", "", err
		}
	}
	return head, ref, nil
}

func (r *repo) objectHash() hash.Hash {
	var h hash.Hash = sha1.New()
	if r.width == 64 {
		h = sha256.New()
	}
	return h
}

func (r *repo) oid(n int64) hash.Hash {
	h := r.objectHash()
	fmt.Fprintf(h, "blob %d\x00", n)
	return h
}
func (r *repo) bytesID(b []byte) string {
	h := r.oid(int64(len(b)))
	h.Write(b)
	return fmt.Sprintf("%x", h.Sum(nil))
}
func (r *repo) index(env ...string) (files, error) {
	raw, err := r.command(env, nil, maxOutput, "ls-files", "-v", "--stage", "-z")
	if err != nil {
		return nil, err
	}
	result := files{}
	empty := r.bytesID(nil)
	hasEmpty := false
	for item := range bytes.SplitSeq(raw, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		meta, p, ok := strings.Cut(string(item), "\t")
		a := strings.Fields(meta)
		// Skip-worktree, assume-unchanged and unresolved stages cannot
		// be reconstructed by --index-info.
		if !ok || !validPath(p) || len(a) != 4 || a[0] != "H" || len(a[2]) != r.width || a[3] != "0" {
			return nil, errUnsupported
		}
		result[p] = entry{a[1], a[2]}
		hasEmpty = hasEmpty || a[2] == empty
	}
	// git add -N uses the empty blob but is not a staged empty file.
	if hasEmpty {
		names := func(flag string) ([]byte, error) {
			return r.command(env, nil, maxOutput, "diff", "--cached", "--raw", "--no-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", "-z", flag)
		}
		visible, err := names("--ita-visible-in-index")
		if err != nil {
			return nil, err
		}
		invisible, err := names("--ita-invisible-in-index")
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(visible, invisible) {
			return nil, errUnsupported
		}
	}
	return result, nil
}

type cancellableReader struct {
	ctx context.Context
	src io.Reader
}

func (c cancellableReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.src.Read(p[:min(len(p), 128<<10)])
}
func unchangedPath(root *os.Root, path string, before os.FileInfo) bool {
	after, err := root.Lstat(path)
	return err == nil && os.SameFile(before, after) && before.Mode() == after.Mode() && before.Size() == after.Size() &&
		before.ModTime() == after.ModTime() && before.Sys().(*syscall.Stat_t).Ctim == after.Sys().(*syscall.Stat_t).Ctim
}

func (r *repo) file(name string, keep bool) (entry, []byte, error) {
	node, err := r.resolvePath(name, capturePath)
	if err != nil || node.info == nil || node.info.IsDir() {
		return entry{}, nil, err
	}
	return r.readEntry(name, node.info, keep)
}
func (r *repo) readEntry(name string, st os.FileInfo, keep bool) (entry, []byte, error) {
	var zero entry
	if st.Mode()&os.ModeSymlink != 0 {
		link, err := r.root.Readlink(name)
		if !unchangedPath(r.root, name, st) {
			return zero, nil, errChanged
		}
		return entry{"120000", r.bytesID([]byte(link))}, []byte(link), err
	}
	if !st.Mode().IsRegular() {
		return zero, nil, errUnsupported
	}
	f, err := r.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return zero, nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !os.SameFile(st, before) || !before.Mode().IsRegular() {
		return zero, nil, errChanged
	}
	mode := "100644"
	if st.Mode()&0100 != 0 {
		mode = "100755"
	}
	h := r.oid(st.Size())
	var w io.Writer = h
	var buf bytes.Buffer
	if keep {
		if st.Size() > maxBlob {
			return zero, nil, errLimit
		}
		w = io.MultiWriter(h, &buf)
	}
	if r.scanBuffer == nil {
		r.scanBuffer = make([]byte, 32<<10)
	}
	n, err := io.CopyBuffer(w, cancellableReader{r.ctx, io.LimitReader(f, st.Size()+1)}, r.scanBuffer)
	if err != nil {
		return zero, nil, err
	}
	if n != st.Size() || !unchangedPath(r.root, name, st) {
		return zero, nil, errChanged
	}
	return entry{mode, fmt.Sprintf("%x", h.Sum(nil))}, buf.Bytes(), nil
}
func (s snapshot) state() string { b, _ := json.Marshal(s); return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (r *repo) capture() (snapshot, error) {
	return r.captureTree(nil, nil)
}

func (r *repo) captureTree(staged map[string]bool, scan *metadataScan) (snapshot, error) {
	var s snapshot
	if err := r.checkStorage(); err != nil {
		return s, err
	}
	if scan == nil {
		scan = &metadataScan{owner: r, seen: make(map[string]bool)}
		if err := scan.repository(r); err != nil {
			return s, err
		}
	} else {
		// A gitlink is a descendant of the selected worktree. Its entire
		// visible tree was included in the same metadata overlap checks.
		// Reopening must still yield the repository we discovered.
		if scan.trees[r.workPath] != r.storage {
			return s, errChanged
		}
		r.scope.metadataDirs = scan.owner.scope.metadataDirs
	}
	head, branch, err := r.head()
	if err != nil {
		return s, err
	}
	// Git publishes an index by rename. Detect a stage operation between
	// querying tracked and untracked paths, including an unborn index.
	indexFile, err := r.meta.Lstat("index")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	if indexFile != nil && !indexFile.Mode().IsRegular() {
		return s, errUnsupported
	}
	idx, err := r.index()
	if err != nil {
		return s, err
	}
	s = snapshot{branch, head, idx, files{}, map[string]string{}}
	other, err := scan.embedded(r, s.Modules)
	if err != nil {
		return s, err
	}
	for p, v := range idx {
		if v.Mode == "160000" {
			// Don't traverse child changes in a parent restore. Open the child separately.
			present, err := r.gitlinkDirectory(p)
			if err != nil {
				return s, err
			}
			if !present {
				s.Modules[p] = "missing"
				continue
			}
			s.Work[p] = v
			state := "uninitialized"
			if _, err := r.root.Lstat(p + "/.git"); err == nil {
				child, err := open(r.ctx, r.root, p)
				if err != nil {
					return s, err
				}
				oid, summary, err := child.moduleSummary(scan)
				child.close()
				if err != nil {
					return s, err
				}
				s.Work[p] = entry{"160000", oid}
				state = summary
			} else if !errors.Is(err, os.ErrNotExist) {
				return s, err
			}
			s.Modules[p] = state
		} else if scan.trees[filepath.Join(r.workPath, p)] != "" {
			// A tracked file replaced by a worktree still looks deleted
			// to the parent. Keep the boundary even if its .git is later
			// removed and the child files become visible to the parent.
			s.Modules[p] = "embedded"
		}
	}
	// Resolve child metadata before reading any parent working file.
	root, err := r.dir.Stat()
	if err != nil {
		return s, err
	}
	if r.scope.metadataDirs[directoryIdentity(root)] {
		return s, errExposed
	}
	for p, v := range idx {
		if v.Mode == "160000" {
			continue
		}
		e, _, err := r.file(p, false)
		if err != nil {
			return s, err
		}
		if e.Mode != "" {
			s.Work[p] = e
		}
	}
	for item := range bytes.SplitSeq(other, []byte{0}) {
		if len(item) == 0 || item[len(item)-1] == '/' {
			continue
		}
		p := string(item)
		if staged[p] {
			continue
		}
		e, _, err := r.file(p, false)
		if err != nil {
			return s, err
		}
		if e.Mode == "" {
			return s, errChanged
		}
		s.Work[p] = e
	}
	if err := r.verifyEnumeration(other, r.scope.ignored); err != nil {
		return s, err
	}
	endHead, endBranch, err := r.head()
	if err != nil {
		return s, err
	}
	if head != endHead || branch != endBranch {
		return s, errChanged
	}
	if indexFile == nil {
		if _, err = r.meta.Lstat("index"); !errors.Is(err, os.ErrNotExist) {
			return s, errChanged
		}
	} else if !unchangedPath(r.meta, "index", indexFile) {
		return s, errChanged
	}
	if scan.owner == r {
		if err := r.checkStorageLinks(); err != nil {
			return s, err
		}
	}
	return s, r.checkLocation()
}

// Keep only the child's commit and summary in its parent. Match direct
// inspection even when Git status normalizes bytes or ignores file modes.
func (r *repo) moduleSummary(scan *metadataScan) (string, string, error) {
	s, err := r.captureTree(nil, scan)
	if err != nil {
		return "", "", err
	}
	if s.Head == "" {
		return "", "", errUnsupported
	}
	base, err := r.base(s.Head)
	if err != nil {
		return "", "", err
	}
	if !maps.Equal(base, s.Index) || !maps.Equal(s.Index, s.Work) {
		return s.Head, "modified", nil
	}
	for _, state := range s.Modules {
		if state != "clean" && state != "uninitialized" {
			return s.Head, "modified", nil
		}
	}
	return s.Head, "clean", nil
}
