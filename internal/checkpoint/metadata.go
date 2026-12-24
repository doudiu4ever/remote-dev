package checkpoint

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var errExposed = errors.New("Git metadata exposed inside working tree; cannot capture safely")

type directoryID struct{ device, inode uint64 }

func directoryIdentity(st os.FileInfo) directoryID {
	stat := st.Sys().(*syscall.Stat_t)
	return directoryID{stat.Dev, stat.Ino}
}

func (r *repo) checkMetadataLocation(path string) error {
	// Nested .git directories are excluded by validPath as well.
	visible := func(name string) bool {
		return within(r.workPath, name) && !slices.Contains(strings.Split(strings.TrimPrefix(name, r.workPath), "/"), ".git")
	}
	if visible(path) {
		return errExposed
	}
	// An individual metadata file (or an intermediate link) may live in
	// an otherwise ordinary external directory mounted into the project.
	// Check the exact entry, without treating all its siblings as Git data.
	for _, m := range viewsOf(r.scope.mounts, path) {
		for _, w := range r.scope.workViews {
			if m.device != w.device {
				continue
			}
			if within(w.root, m.root) && visible(filepath.Join(w.at, strings.TrimPrefix(m.root, w.root))) {
				return errExposed
			}
			if within(m.root, w.root) && visible(w.at) {
				return errExposed
			}
		}
	}
	return nil
}

// Check each link as well as the destination. Removing an intermediate
// link could disconnect an otherwise external Git directory. Interpret ".."
// only after resolving any preceding links.
func (r *repo) metadataPath(path string) (string, error) {
	return r.resolveMetadata(path, false)
}

// A link found during enumeration may point to an unborn ref or an
// uninstalled hook. Only a missing destination is optional. Protect the
// link chain and the first missing entry, which a restore could create.
func (r *repo) resolveMetadata(path string, optionalLink bool) (string, error) {
	resolved, err := resolveLinks(path, optionalLink, func(name string, _ os.FileInfo) error {
		return r.checkMetadataLocation(name)
	})
	if err != nil || resolved == "" {
		return resolved, err
	}
	return resolved, r.checkMetadataLocation(resolved)
}

// Visit every symlink before following it. For optional Git declarations
// also visit the first missing component, with nil file information.
func resolveLinks(path string, optionalLink bool, visit func(string, os.FileInfo) error) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errUnsupported
	}
	dir := "/"
	links := 0
	for path != "" {
		part, rest, _ := strings.Cut(path, "/")
		path = rest
		switch part {
		case "", ".":
			continue
		case "..":
			dir = filepath.Dir(dir)
			continue
		}
		name := filepath.Join(dir, part)
		st, err := os.Lstat(name)
		if optionalLink && links > 0 && errors.Is(err, os.ErrNotExist) {
			return "", visit(name, nil)
		}
		if err != nil {
			return "", errUnsupported
		}
		if st.Mode()&os.ModeSymlink == 0 {
			if path != "" && !st.IsDir() {
				return "", errUnsupported
			}
			dir = name
			continue
		}
		if err := visit(name, st); err != nil {
			return "", err
		}
		links++
		if links > 40 {
			return "", errUnsupported
		}
		dest, err := os.Readlink(name)
		if err != nil {
			return "", errUnsupported
		}
		if filepath.IsAbs(dest) {
			dir = "/"
		}
		if path != "" {
			dest += "/" + path
		}
		path = dest
	}
	return dir, nil
}

// Git reports canonical paths for gitfiles, commondir and alternates.
// Read their declarations too, so links hidden by that resolution are checked.
func metadataFile(name string) (string, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", errUnsupported
	}
	data, err := io.ReadAll(io.LimitReader(f, maxOutput+1))
	if err != nil || len(data) > maxOutput {
		return "", errUnsupported
	}
	return string(data), nil
}

func (r *repo) declaredPath(base, path string) (string, error) {
	if path == "" {
		return "", errUnsupported
	}
	if !filepath.IsAbs(path) {
		path = base + "/" + path
	}
	return r.metadataPath(path)
}

// A HEAD filename alone does not identify a repository. First require
// the layout of a common or per-worktree Git directory, then check the
// HEAD marker. Only plausible candidates require reading a bounded prefix.
func gitDirectory(root *os.Root, base, dir string) (bool, error) {
	entry := func(part string) (os.FileInfo, error) {
		name := filepath.Join(dir, part)
		st, err := root.Lstat(name)
		if err == nil && st.Mode()&os.ModeSymlink != 0 {
			// Git storage may live outside the working tree. The metadata
			// scan checks the individual links and resolved locations.
			return os.Stat(filepath.Join(base, name))
		}
		return st, err
	}
	common, err := entry("commondir")
	switch {
	case err == nil:
		if !common.Mode().IsRegular() {
			return false, nil
		}
	case errors.Is(err, os.ErrNotExist):
		for _, part := range []string{"objects", "refs"} {
			st, err := entry(part)
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if !st.IsDir() {
				return false, nil
			}
		}
	default:
		return false, err
	}

	name := filepath.Join(dir, "HEAD")
	st, err := root.Lstat(name)
	if err != nil {
		return false, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		dest, err := root.Readlink(name)
		if err != nil {
			return false, err
		}
		// A symbolic HEAD can point to an unborn branch.
		if strings.HasPrefix(dest, "refs/") {
			return true, nil
		}
	} else if !st.Mode().IsRegular() {
		return false, nil
	}
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false, errUnsupported
	}
	data, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return false, err
	}
	if ref, ok := bytes.CutPrefix(data, []byte("ref:")); ok {
		return bytes.HasPrefix(bytes.TrimLeft(ref, " \t\r\n\v\f"), []byte("refs/")), nil
	}
	// Detached HEADs in either supported object format start with at
	// least 40 hexadecimal digits. Full object validation belongs to Git.
	return len(data) >= 40 && validHash.Match(bytes.ToLower(data[:40])), nil
}

// A single capture can visit several Git directories, including the
// retained data of deinitialized submodules. Always compare their actual
// locations to the worktree whose files may be restored.
type metadataScan struct {
	owner    *repo
	trees    map[string]string // absolute worktree path to the discovered repository identity
	seen     map[string]bool
	stores   map[string]bool
	retained map[string]bool
}

// The grant determines which repositories can have storage here. The
// selected worktree alone determines which files are being captured.
// Inspect directory entries without following working-tree symlinks or
// using another repository's ignore rules to decide what to protect.
func (s *metadataScan) project() error {
	r := s.owner
	s.trees = make(map[string]string)
	err := fs.WalkDir(r.grantRoot.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := r.ctx.Err(); err != nil {
			return err
		}
		switch d.Name() {
		case ".git":
			tree := filepath.Dir(path)
			if tree == r.selection {
				s.trees[r.workPath] = r.storage
			} else {
				other, err := openRepository(r.ctx, r.grantRoot, tree, r)
				if err != nil {
					return fmt.Errorf("%w: %w", errNested, err)
				}
				defer other.close()
				s.trees[other.workPath] = other.storage
				if err := s.repository(other); err != nil {
					return fmt.Errorf("%w: %w", errNested, err)
				}
			}
			// repository walked the actual administration directories.
			if d.IsDir() {
				return fs.SkipDir
			}
		case "HEAD":
			// Bare repositories and separate administration directories
			// can exist without a .git entry in this grant.
			if !d.IsDir() {
				dir := filepath.Dir(path)
				ok, err := gitDirectory(r.grantRoot, r.grant, dir)
				if err != nil {
					return err
				}
				if ok {
					if err := s.administration(filepath.Join(r.grant, dir), ""); err != nil {
						return fmt.Errorf("%w: %w", errNested, err)
					}
				}
			}
		}
		return nil
	})
	if err == nil && s.trees[r.workPath] != r.storage {
		return errChanged
	}
	return err
}

func (s *metadataScan) repository(r *repo) error {
	if r.pointer != nil {
		raw, err := metadataFile(filepath.Join(r.workPath, ".git"))
		name, ok := strings.CutPrefix(strings.TrimRight(raw, "\r\n"), "gitdir: ")
		if err != nil || !ok {
			return errUnsupported
		}
		declared, err := s.owner.declaredPath(r.workPath, name)
		if err != nil {
			return err
		}
		if declared != r.gitDir {
			return errChanged
		}
	}
	if err := s.administration(r.gitDir, r.commonDir); err != nil {
		return err
	}
	return s.objectStore(r.objects)
}

// A standalone Git directory and a worktree's .git can both use a
// separate common directory. Validate the raw declaration even when
// Git also reported a canonical location during worktree discovery.
func (s *metadataScan) administration(dir, common string) error {
	raw, err := metadataFile(filepath.Join(dir, "commondir"))
	if err == nil {
		declared, err := s.owner.declaredPath(dir, strings.TrimRight(raw, "\r\n"))
		if err != nil {
			return err
		}
		if common != "" && declared != common {
			return errChanged
		}
		common = declared
	} else if !errors.Is(err, os.ErrNotExist) {
		return errUnsupported
	}
	if common == "" {
		common = dir
	}
	if err := s.walk(dir); err != nil {
		return err
	}
	if err := s.walk(common); err != nil {
		return err
	}
	if err := s.objectStore(filepath.Join(common, "objects")); err != nil {
		return err
	}
	// A linked worktree can have its own submodules. The common
	// directory also retains worktrees and deinitialized submodules.
	if common != dir {
		if err := s.retainedRepos(filepath.Join(dir, "modules")); err != nil {
			return err
		}
	}
	for _, part := range []string{"modules", "worktrees"} {
		if err := s.retainedRepos(filepath.Join(common, part)); err != nil {
			return err
		}
	}
	return nil
}

// The physical walk protects all directories and links. Interpret Git
// declarations only at repository roots, including retained checkouts
// with no .git marker. Submodule names may span several directories.
func (s *metadataScan) retainedRepos(path string) error {
	if err := s.owner.ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && !info.IsDir() {
		return nil
	}
	if err != nil {
		return err
	}
	dir, err := s.owner.metadataPath(path)
	if err != nil || s.retained[dir] {
		return err
	}
	if s.retained == nil {
		s.retained = make(map[string]bool)
	}
	s.retained[dir] = true
	if head, err := os.Lstat(filepath.Join(dir, "HEAD")); err == nil && !head.IsDir() {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		ok, err := gitDirectory(root, dir, ".")
		root.Close()
		if err != nil {
			return err
		}
		if ok {
			return s.administration(dir, "")
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, child := range entries {
		if child.IsDir() || child.Type()&os.ModeSymlink != 0 {
			if err := s.retainedRepos(filepath.Join(dir, child.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// A prior physical visit through an alias does not inspect alternates.
// Conversely, a branch named objects/info does not define an object store.
func (s *metadataScan) objectStore(path string) error {
	dir, err := s.owner.metadataPath(path)
	if err != nil || s.stores[dir] {
		return err
	}
	if s.stores == nil {
		s.stores = make(map[string]bool)
	}
	s.stores[dir] = true
	if err := s.alternates(dir); err != nil {
		return err
	}
	return s.walk(dir)
}

// Walk administration directories, not the child working files. A link can
// relocate a whole namespace or just one file such as a submodule's index.
func (s *metadataScan) walk(path string) error {
	return s.walkEntry(path, false)
}

func (s *metadataScan) walkEntry(path string, optionalLink bool) error {
	if err := s.owner.ctx.Err(); err != nil {
		return err
	}
	resolved, err := s.owner.resolveMetadata(path, optionalLink)
	if err != nil || resolved == "" {
		return err
	}
	if s.seen[resolved] {
		return nil
	}
	s.seen[resolved] = true
	info, err := os.Stat(resolved)
	if err != nil {
		return errUnsupported
	}
	if !info.IsDir() {
		return nil
	}
	// A bind mount can give the same directory unrelated absolute names.
	// Retain the identity for both current files and missing restore targets.
	if s.owner.scope.metadataDirs == nil {
		s.owner.scope.metadataDirs = make(map[directoryID]bool)
	}
	s.owner.scope.metadataDirs[directoryIdentity(info)] = true
	dir, err := os.Open(resolved)
	if err != nil {
		return errUnsupported
	}
	defer dir.Close()
	for {
		if err := s.owner.ctx.Err(); err != nil {
			return err
		}
		entries, err := dir.ReadDir(256)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errUnsupported
		}
		for _, child := range entries {
			if child.IsDir() || child.Type()&os.ModeSymlink != 0 {
				if err := s.walkEntry(filepath.Join(resolved, child.Name()), child.Type()&os.ModeSymlink != 0); err != nil {
					return err
				}
			}
		}
	}
}

func (s *metadataScan) alternateLinks(dir string) (bool, error) {
	data, err := metadataFile(filepath.Join(dir, "info", "alternates"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errUnsupported
	}
	for line := range strings.SplitSeq(data, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, `"`) {
			line, err = strconv.Unquote(line)
			if err != nil {
				return false, errUnsupported
			}
		}
		if _, err := s.owner.declaredPath(dir, line); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Let Git enumerate every active store, including indirect alternates.
// Check the raw links for each before walking the canonical paths.
func (s *metadataScan) alternates(dir string) error {
	if ok, err := s.alternateLinks(dir); err != nil || !ok {
		return err
	}
	raw, err := s.owner.command([]string{"GIT_OBJECT_DIRECTORY=" + dir}, nil, maxOutput, "count-objects", "-v")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		path, ok := strings.CutPrefix(line, "alternate: ")
		if !ok {
			continue
		}
		if strings.HasPrefix(path, "\"") {
			path, err = strconv.Unquote(path)
			if err != nil {
				return errUnsupported
			}
		}
		if !filepath.IsAbs(path) {
			return errUnsupported
		}
		if _, err := s.alternateLinks(path); err != nil {
			return err
		}
		if err := s.walk(path); err != nil {
			return err
		}
	}
	return nil
}

// Git lists untracked repositories as a single name ending in '/'.
// Verify each worktree. captureTree also checks tracked paths, which
// Git can omit from both lists when a repository replaces a file.
func (s *metadataScan) embedded(r *repo, modules map[string]string) ([]byte, error) {
	other, ignored, err := r.untracked()
	if err != nil {
		return nil, err
	}
	if r == s.owner {
		if err := s.project(); err != nil {
			return nil, err
		}
	}
	r.scope.ignored = ignored
	for i, raw := range [][]byte{other, ignored} {
		for item := range bytes.SplitSeq(raw, []byte{0}) {
			if len(item) == 0 || item[len(item)-1] != '/' {
				continue
			}
			name := string(item[:len(item)-1])
			if !validPath(name) || s.trees[filepath.Join(r.workPath, name)] == "" {
				return nil, errNested
			}
			if i == 0 {
				modules[name] = "embedded"
			}
		}
	}
	return other, nil
}
