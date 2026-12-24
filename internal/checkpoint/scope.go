package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// One view per capture. Never persist the mount table, actual filenames of
// ignored entries or file identities in the public Git state. A subsequent
// capture (including the one before publication) replaces the entire view.
type workScope struct {
	mounts, workViews, grantViews []mountView
	metadataDirs, storageLinks    map[directoryID]bool
	ignored                       []byte
}

// An embedded working tree and its separate administration directory can
// appear at unrelated paths. Check each directory on the actual path, even
// if the embedded working tree was ignored by Git.
func (r *repo) checkDirectory(dir string, st os.FileInfo) error {
	if r.scope.metadataDirs[directoryIdentity(st)] {
		return errExposed
	}
	if _, err := r.root.Lstat(dir + "/.git"); !errors.Is(err, os.ErrNotExist) {
		return errNested
	}
	head, err := r.root.Lstat(dir + "/HEAD")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if head.IsDir() {
		return nil
	}
	ok, err := gitDirectory(r.root, r.workPath, dir)
	if err != nil {
		return err
	}
	if ok {
		return errNested
	}
	return nil
}

// Diffs and index changes can refer to a path hidden by a working-tree
// symlink. Check the captured link itself without following it.
func (r *repo) capturedBoundary(path string, work files) error {
	for name := path; name != "."; name = filepath.Dir(name) {
		if work[name].Mode == "120000" {
			if !r.matchesWork(name, work[name]) {
				return errChanged
			}
			return nil
		}
	}
	return r.liveBoundary(path)
}

// A gitlink hidden by a replaced ancestor is missing, even if a directory
// with the same name exists on the other side of a symlink.
func (r *repo) gitlinkDirectory(path string) (bool, error) {
	node, err := r.resolvePath(path, capturePath)
	if err != nil || node.info == nil {
		return false, err
	}
	if !node.info.IsDir() {
		return false, errUnsupported
	}
	return true, nil
}

// Adding an entry also evicts incompatible ancestors and descendants.
func (index files) conflicts(path string) bool {
	for p := range index {
		if p != path && (within(path, p) || within(p, path)) {
			return true
		}
	}
	return false
}

func (s snapshot) scopes() []files {
	boundaries := files{}
	for p := range s.Modules {
		boundaries[p] = entry{Mode: "160000"}
	}
	return []files{s.Work, s.Index, boundaries}
}

func checkBoundary(p string, sets []files) error {
	for component := p; component != "."; component = filepath.Dir(component) {
		for _, set := range sets {
			if set[component].Mode == "160000" {
				return errors.New("submodule boundary; inspect and handle the child separately")
			}
		}
	}
	return nil
}

func fileScope(path string, sets []files) error {
	// A gitlink itself has a useful pointer diff. Its descendants never
	// belong to the parent working tree.
	if err := checkBoundary(filepath.Dir(path), sets); err != nil {
		return err
	}
	for _, set := range sets {
		for name := range set {
			if strings.HasPrefix(name, path+"/") {
				return errors.New("single file path required; directory scope is not supported")
			}
		}
	}

	return nil
}

func (r *repo) others(ignored bool) ([]byte, error) {
	if ignored {
		return r.git("ls-files", "--others", "--ignored", "--exclude-standard", "-z")
	}
	return r.git("ls-files", "--others", "--exclude-standard", "-z")
}

// Git enumerates visible and ignored files separately. Reject conflicting
// classifications before inspecting any embedded repositories.
func (r *repo) untracked() (visible, ignored []byte, err error) {
	// Validate once per capture. A case-folding repository could hide
	// an untracked file beside a tracked name or use different ignore rules.
	fold, err := r.git("config", "--bool", "--default=false", "--get", "core.ignoreCase")
	if err != nil {
		return nil, nil, err
	}
	if string(fold) != "false\n" {
		return nil, nil, errors.New("core.ignoreCase must be false for complete Git enumeration")
	}
	visible, err = r.others(false)
	if err != nil {
		return nil, nil, err
	}
	ignored, err = r.others(true)
	if err != nil {
		return nil, nil, err
	}
	smaller, larger := visible, ignored
	if len(smaller) > len(larger) {
		smaller, larger = larger, smaller
	}
	if len(smaller) > 0 {
		names := make(map[string]bool)
		for p := range bytes.SplitSeq(smaller, []byte{0}) {
			if len(p) != 0 {
				names[string(p)] = true
			}
		}
		for p := range bytes.SplitSeq(larger, []byte{0}) {
			if names[string(p)] {
				return nil, nil, errChanged
			}
		}
	}
	return visible, ignored, nil
}

// A rule change can omit a path from both lists or occur while hashing
// the rule file itself. Check both lists again after the scan.
func (r *repo) verifyEnumeration(visible, ignored []byte) error {
	for i, want := range [][]byte{visible, ignored} {
		got, err := r.others(i == 1)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return errChanged
		}
	}
	return nil
}

// A bind mount can expose an ignored file under a different pathname
// without changing its link count. Identify the actual directory entry.
// For an excluded repository ending in '/', identify the directory itself.
func (r *repo) ignoredLocation(name string) (string, error) {
	dir, base := filepath.Split(name)
	if dir == "" {
		dir = "."
	}
	st, err := r.root.Lstat(strings.TrimSuffix(dir, "/"))
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", errUnsupported
	}
	id := directoryIdentity(st)
	return fingerprint([]byte(fmt.Sprintf("%d:%d\x00%s", id.device, id.inode, base))), nil
}

// --directory can collapse individually ignored children into an
// unignored directory. Retain exact membership, never ignored content.
func (r *repo) exclusions() (map[string]bool, string, error) {
	raw := r.scope.ignored
	ignored := map[string]bool{}
	guard := sha256.New()
	guard.Write(raw)
	for p := range bytes.SplitSeq(raw, []byte{0}) {
		if len(p) == 0 {
			continue
		}
		if err := r.ctx.Err(); err != nil {
			return nil, "", err
		}
		if len(ignored) > maxOutput/64 {
			return nil, "", errLimit
		}
		ignored[fingerprint(p)] = true
		location, err := r.ignoredLocation(string(p))
		if err != nil {
			return nil, "", err
		}
		ignored[location] = true
		io.WriteString(guard, location)
	}
	return ignored, fmt.Sprintf("%x", guard.Sum(nil)), nil
}

// Check both the original spelling and the underlying directory entry.
// Git reports an excluded repository as a directory ending in '/'.
func (r *repo) checkIgnored(path string, protected map[string]bool) error {
	if len(protected) == 0 {
		return nil
	}
	for name := path; ; {
		loc, err := r.ignoredLocation(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if protected[fingerprint([]byte(name))] || protected[loc] {
			return errProtected
		}
		parent := filepath.Dir(strings.TrimSuffix(name, "/"))
		if parent == "." {
			return nil
		}
		name = parent + "/"
	}
}

type pathUse int

const (
	capturePath pathUse = iota
	boundaryPath
	targetPath
)

// Parent is the nearest existing directory. The first missing component
// must be created through it. Never follow a symlink in a parent component.
type pathNode struct {
	parent string
	info   os.FileInfo
}

func (r *repo) resolvePath(path string, use pathUse) (pathNode, error) {
	node := pathNode{parent: "."}
	if !validPath(path) {
		return node, errInvalid
	}
	if err := r.ctx.Err(); err != nil {
		return node, err
	}
	for i := 0; i <= len(path); i++ {
		if i < len(path) && path[i] != '/' {
			continue
		}
		name := path[:i]
		st, err := r.root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			return node, nil
		}
		if err != nil {
			return node, err
		}
		if i == len(path) {
			if st.IsDir() && use == boundaryPath {
				return node, r.checkDirectory(name, st)
			}
			if use == targetPath && !st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
				return node, errUnsupported
			}
			node.info = st
			return node, nil
		}
		if !st.IsDir() {
			// Git represents the descendants of a replaced directory as
			// deletions. No write may traverse the replacement.
			if use != targetPath && (st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
				return node, nil
			}
			return node, errUnsupported
		}
		if err := r.checkDirectory(name, st); err != nil {
			return node, err
		}
		node.parent = name
	}
	return node, errInvalid
}

func (r *repo) liveBoundary(path string) error {
	_, err := r.resolvePath(path, boundaryPath)
	return err
}

// PathInfo reports the scope of a single directory entry, not permission
// to change it. The Worker never returns unrelated paths or ignored data.
type PathInfo struct {
	IndexOID        string `json:"index_oid,omitempty"`
	ChildHead       string `json:"child_head,omitempty"`
	IndexConflict   bool   `json:"index_conflict"`
	Path            string `json:"path"`
	Kind            string `json:"kind"`
	Tracked         bool   `json:"tracked"`
	Captured        bool   `json:"captured"`
	Ignored         bool   `json:"ignored"`
	HardLinks       uint64 `json:"hard_links"`
	ParentAlias     bool   `json:"parent_alias"`
	FileAlias       bool   `json:"file_alias"`
	MountPoint      bool   `json:"mount_point"`
	EntryIsolated   bool   `json:"entry_isolated"`
	InPlaceIsolated bool   `json:"in_place_isolated"`
	Saved           string `json:"saved,omitempty"`
}

func (p PathInfo) entryIsolated() bool {
	return p.Kind != "gitlink" && !p.ParentAlias && !p.MountPoint && p.HardLinks <= 1
}
func (p PathInfo) inPlaceIsolated() bool {
	return p.Kind == "file" && p.entryIsolated() && !p.FileAlias
}

func (p PathInfo) valid(q Request) bool {
	if p.Path != q.Path || p.EntryIsolated != p.entryIsolated() || p.InPlaceIsolated != p.inPlaceIsolated() || p.Tracked && p.Ignored {
		return false
	}
	if q.ID == "" && p.Saved != "" || q.ID != "" && p.Saved != "match" && p.Saved != "different" && p.Saved != "excluded" && p.Saved != "absent" {
		return false
	}
	if p.Kind == "gitlink" {
		return p.Tracked && p.Captured && !p.IndexConflict && p.HardLinks == 0 && !p.ParentAlias && !p.FileAlias && !p.MountPoint && validHash.MatchString(p.IndexOID) && validHash.MatchString(p.ChildHead) && len(p.IndexOID) == len(p.ChildHead)
	}
	if p.IndexOID != "" || p.ChildHead != "" {
		return false
	}
	if p.Kind == "missing" {
		return p.HardLinks == 0 && !p.Captured && !p.FileAlias && !p.MountPoint
	}
	return (p.Kind == "file" || p.Kind == "symlink") && p.HardLinks > 0 && p.Captured != p.Ignored
}

func (r *repo) impact(path string) (pathNode, PathInfo, error) {
	node, err := r.resolvePath(path, targetPath)
	p := PathInfo{Path: path, Kind: "missing"}
	if err != nil {
		return node, p, err
	}
	p.ParentAlias, _ = r.scope.aliases(filepath.Join(r.workPath, node.parent))
	if node.info != nil {
		p.Kind = "file"
		if node.info.Mode()&os.ModeSymlink != 0 {
			if r.scope.storageLinks[directoryIdentity(node.info)] {
				return node, p, errors.New("link required to access checkpoint or temporary storage")
			}
			p.Kind = "symlink"
		}
		p.HardLinks = uint64(node.info.Sys().(*syscall.Stat_t).Nlink)
		p.FileAlias, p.MountPoint = r.scope.aliases(filepath.Join(r.workPath, path))
	}
	p.EntryIsolated = p.entryIsolated()
	p.InPlaceIsolated = p.inPlaceIsolated()
	return node, p, nil
}

var (
	errNotIgnored = errors.New("not ignored")
	errProtected  = errors.New("previously ignored path; refusing ambiguous restore")
)

func (r *repo) pathInfo(path string, s snapshot, old *record) (*PathInfo, error) {
	sets := s.scopes()
	if old != nil {
		sets = append(sets, old.Snapshot.scopes()...)
	}
	var p *PathInfo
	if index := s.Index[path]; index.Mode == "160000" && (s.Modules[path] == "clean" || s.Modules[path] == "modified") {
		// This answers only for the parent index pointer. Neither file
		// replacement nor traversal through the gitlink is permitted.
		if err := checkBoundary(filepath.Dir(path), sets); err != nil {
			return nil, err
		}
		p = &PathInfo{Path: path, Kind: "gitlink", IndexOID: index.OID, ChildHead: s.Work[path].OID}
	} else {
		var err error
		p, err = r.fileInfo(path, s, sets)
		if err != nil {
			return nil, err
		}
	}
	_, p.Tracked = s.Index[path]
	p.IndexConflict = s.Index.conflicts(path)
	current, visible := s.Work[path]
	p.Captured = visible
	if old != nil {
		stored, saved := old.Snapshot.Work[path]
		switch err := r.checkIgnored(path, old.Ignored); {
		case errors.Is(err, errProtected):
			p.Saved = "excluded"
		case err != nil:
			return nil, err
		case !saved:
			p.Saved = "absent"
		case visible && stored == current:
			p.Saved = "match"
		default:
			p.Saved = "different"
		}
	}
	return p, nil
}

func (r *repo) fileInfo(path string, s snapshot, sets []files) (*PathInfo, error) {
	if err := checkBoundary(path, sets); err != nil {
		return nil, err
	}
	node, p, err := r.impact(path)
	if err != nil {
		return nil, err
	}
	_, p.Tracked = s.Index[path]
	current, visible := s.Work[path]
	if node.info == nil {
		if visible {
			return nil, errChanged
		}
		if !p.Tracked {
			_, err = r.git("check-ignore", "-q", "--no-index", "--", "./"+path)
			if err != nil && !errors.Is(err, errNotIgnored) {
				return nil, err
			}
			p.Ignored = err == nil
		}
	} else if visible {
		actual, _, err := r.readEntry(path, node.info, false)
		if err != nil {
			return nil, err
		}
		if actual != current {
			return nil, errChanged
		}
	} else {
		// Lack of a tracked entry alone never establishes Git coverage.
		for name := range bytes.SplitSeq(r.scope.ignored, []byte{0}) {
			if string(name) == path {
				p.Ignored = true
				break
			}
		}
		if !p.Ignored || p.Tracked {
			return nil, errChanged
		}
	}
	return &p, nil
}
