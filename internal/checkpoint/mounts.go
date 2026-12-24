package checkpoint

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Mount roots in /proc/self/mountinfo are relative to the underlying
// filesystem. This detects a second view of even a single private blob
// without opening or enumerating every checkpoint on every capture.
type mountView struct {
	device, root, at string
}

func mountViews() ([]mountView, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var views []mountView
	scan := bufio.NewScanner(f)
	scan.Buffer(nil, 1<<20)
	for scan.Scan() {
		fields := strings.SplitN(scan.Text(), " ", 6)
		if len(fields) != 6 {
			return nil, errUnsupported
		}
		views = append(views, mountView{fields[2], unescape.Replace(fields[3]), unescape.Replace(fields[4])})
	}
	return views, scan.Err()
}

// Include the containing mount and any mounts nested below the directory.
func viewsOf(mounts []mountView, path string) []mountView {
	var containing mountView
	var result []mountView
	for _, v := range mounts {
		if within(v.at, path) && len(v.at) >= len(containing.at) {
			containing = v
		} else if within(path, v.at) {
			result = append(result, v)
		}
	}
	if containing.at == "" {
		return nil
	}
	containing.root = filepath.Join(containing.root, strings.TrimPrefix(path, containing.at))
	containing.at = path
	return append(result, containing)
}

func (r *repo) checkStorage() error {
	exposed := errors.New("checkpoint or scratch directory is inside the project")
	if within(r.grant, r.storage) || within(r.grant, r.scratchBase) {
		return exposed
	}
	mounts, err := mountViews()
	if err != nil {
		return err
	}
	work := viewsOf(mounts, r.grant)
	r.scope = workScope{mounts: mounts, workViews: viewsOf(mounts, r.workPath), grantViews: work}
	stores := viewsOf(mounts, filepath.Dir(r.storage))
	scratch := viewsOf(mounts, r.scratchBase)
	if len(work) == 0 || len(stores) == 0 || len(scratch) == 0 {
		return errUnsupported
	}
	// The grant itself can be a child of the temporary directory.
	tmp := scratch[len(scratch)-1]
	for _, w := range work {
		if w.device == tmp.device && within(w.root, tmp.root) {
			return exposed
		}
		for _, store := range stores {
			if w.device == store.device && (within(w.root, store.root) || within(store.root, w.root)) {
				return exposed
			}
		}
	}
	return nil
}

// Project the actual directory or file onto every mount in the grant,
// including sibling views outside the selected child repository. For a
// missing path the caller checks the first existing parent. An alias of
// the file alone affects in-place writes, not renaming its source entry.
func (s *workScope) containing(path string) mountView {
	var containing mountView
	for _, v := range s.grantViews {
		if within(v.at, path) && len(v.at) >= len(containing.at) {
			containing = v
		}
	}
	return containing
}

func (s *workScope) aliases(path string) (alias, mountPoint bool) {
	containing := s.containing(path)
	if containing.at == "" {
		return true, false
	}
	physical := filepath.Join(containing.root, strings.TrimPrefix(path, containing.at))
	for _, v := range s.grantViews {
		if v.device == containing.device && within(v.root, physical) && filepath.Join(v.at, strings.TrimPrefix(physical, v.root)) != path {
			return true, containing.at == path
		}
	}
	return false, containing.at == path
}
