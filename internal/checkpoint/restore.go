package checkpoint

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"

	"remote-dev/internal/workspace"
)

type restorePreview struct {
	Binding    string `json:"target_binding"`
	identities []string
	Checkpoint string   `json:"checkpoint"`
	Scope      string   `json:"file,omitempty"`
	State      string   `json:"expected_state"`
	Index      []string `json:"replace_index"`
	Work       []string `json:"replace_worktree"`
}

func (r *repo) restorePlan(old record, now snapshot, path string) (*restorePreview, error) {
	if old.Snapshot.Head != now.Head || old.Snapshot.Branch != now.Branch {
		return nil, errors.New("HEAD or branch changed; refusing to rewrite history")
	}
	sets := append(old.Snapshot.scopes(), now.scopes()...)
	if path != "" {
		if err := fileScope(path, sets); err != nil {
			return nil, err
		}
		covered := false
		for _, set := range sets {
			if _, ok := set[path]; ok {
				covered = true
				break
			}
		}
		if !covered {
			return nil, errors.New("file is outside the captured scope")
		}
	}
	index := changed(now.Index, old.Snapshot.Index, path)
	work := changed(now.Work, old.Snapshot.Work, path)
	if path != "" && len(index) > 0 && old.Snapshot.Index[path].Mode != "" && now.Index.conflicts(path) {
		return nil, errors.New("index file/directory conflict outside the selected file")
	}
	checks := [][]string{index, work}
	if path != "" {
		// Check even an unchanged selection. Actual replacements also
		// require a writable target with no symlink ancestors below.
		checks = [][]string{{path}}
	}
	for _, paths := range checks {
		for _, p := range paths {
			if err := r.capturedBoundary(p, now.Work); err != nil {
				return nil, err
			}
			if err := checkBoundary(p, sets); err != nil {
				return nil, err
			}
		}
	}
	// An ignored file can be absent from both work maps but become
	// visible as soon as the old index entry is reinstated.
	for _, p := range index {
		if old.Snapshot.Index[p].Mode != "" && now.Work[p] == old.Snapshot.Work[p] {
			if !r.matchesWork(p, now.Work[p]) {
				return nil, errors.New("index restoration conflicts with a working file")
			}
		}
	}
	// Do not issue approval for a transition that requires recursively
	// deleting a directory or following a non-directory ancestor.
	replace := work[:0]
	binding := sha256.New()
	var identities []string
	for _, p := range work {
		// A new ignore rule can hide an unchanged checkpoint file.
		// Preserve its inode and omit it from the approved writes.
		if now.Work[p].Mode == "" && r.matchesWork(p, old.Snapshot.Work[p]) {
			continue
		}
		if err := r.checkIgnored(p, old.Ignored); err != nil {
			return nil, err
		}
		id, err := r.targetIdentity(p, now.Work[p])
		if err != nil {
			return nil, err
		}
		io.WriteString(binding, id)
		identities = append(identities, id)
		replace = append(replace, p)
	}
	return &restorePreview{Checkpoint: old.ID, Scope: path, State: now.state(), Index: index, Work: replace, Binding: fmt.Sprintf("%x", binding.Sum(nil)), identities: identities}, nil
}

// Reinstating an index entry does not replace a working directory.
// A directory at the location of an indexed file means a Git deletion.
func (r *repo) matchesWork(path string, want entry) bool {
	v, _, err := r.file(path, false)
	return err == nil && v == want
}

func (r *repo) checkFile(p string, want entry) error {
	_, err := r.targetIdentity(p, want)
	return err
}

type directoryPin struct {
	file    *os.File
	version string
}

// A removed directory's inode can be recycled immediately. Prefer the
// filesystem's opaque handle (which can include the inode generation),
// then birth time. Neither changes as we add and rename staged siblings.
func (r *repo) directoryVersion(name string) (string, error) {
	f, err := r.root.OpenFile(name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil || !st.IsDir() {
		return "", errChanged
	}
	id := directoryIdentity(st)
	base := fmt.Sprintf("%d:%d", id.device, id.inode)
	fd := int(f.Fd())
	if handle, _, e := unix.NameToHandleAt(fd, ".", 0); e == nil && handle.Size() > 0 {
		return fmt.Sprintf("%s:handle:%d:%x", base, handle.Type(), handle.Bytes()), nil
	}
	var info unix.Statx_t
	if unix.Statx(fd, ".", 0, unix.STATX_BTIME, &info) == nil && info.Mask&unix.STATX_BTIME != 0 {
		return fmt.Sprintf("%s:birth:%v", base, info.Btime), nil
	}
	// On filesystems without either facility, check change time up to
	// staging and keep the directory open from then through publication.
	if pin, ok := r.directoryPins[name]; ok {
		original, err := pin.file.Stat()
		if err != nil || !os.SameFile(original, st) {
			return "", errChanged
		}
		return pin.version, nil
	}
	version := fmt.Sprintf("%s:change:%v", base, st.Sys().(*syscall.Stat_t).Ctim)
	if r.createdDirs != nil {
		if r.directoryPins == nil {
			r.directoryPins = make(map[string]directoryPin)
		}
		r.directoryPins[name] = directoryPin{f, version}
		keep = true
	}
	return version, nil
}

// Bind approval to the actual file and filesystem view, even if its Git
// bytes did not change. Creating missing parent directories during staging
// does not change the location of an absent entry on its filesystem.
func (r *repo) targetIdentity(path string, want entry) (string, error) {
	node, scope, err := r.impact(path)
	if err != nil {
		return "", err
	}
	if !scope.EntryIsolated {
		return "", errors.New("restore target has a directory alias, mount point or multiple hard links")
	}
	mount := r.scope.containing(filepath.Join(r.workPath, path))
	id := fmt.Sprintf("%s\x00%s\x00%s\x00%s", path, mount.device, mount.root, mount.at)
	if node.info == nil {
		if want.Mode != "" {
			return "", errChanged
		}
		parent := node.parent
		for {
			actual, err := r.directoryVersion(parent)
			if err != nil {
				return "", err
			}
			created, ok := r.createdDirs[parent]
			if !ok {
				id += fmt.Sprintf("\x00%s\x00%s", parent, actual)
				break
			}
			if actual != created {
				return "", errChanged
			}
			parent = filepath.Dir(parent)
		}
	} else {
		if want.Mode == "" {
			return "", errChanged
		}
		actual, _, err := r.readEntry(path, node.info, false)
		if err != nil || actual != want {
			return "", errChanged
		}
		st := node.info.Sys().(*syscall.Stat_t)
		id += fmt.Sprintf("\x00%d:%d:%d:%d:%d:%v:%t", st.Dev, st.Ino, st.Mode, st.Uid, st.Gid, st.Ctim, scope.FileAlias)
	}
	return fingerprint([]byte(id)), nil
}

// Make missing parents once, before parallel staging. Only directories
// created here and still at the same identity can be skipped when checking
// the nearest existing directory from the approved preview.
func (r *repo) prepareParents(plan *restorePreview, work files) error {
	r.createdDirs = make(map[string]string)
	for i, path := range plan.Work {
		if work[path].Mode != "" {
			continue
		}
		id, err := r.targetIdentity(path, entry{})
		if err != nil || id != plan.identities[i] {
			return errChanged
		}
		node, err := r.resolvePath(path, targetPath)
		if err != nil || node.info != nil {
			return errChanged
		}
		dir := node.parent
		rest := strings.TrimPrefix(path, dir+"/")
		for {
			component, tail, more := strings.Cut(rest, "/")
			if !more {
				break
			}
			dir = filepath.Join(dir, component)
			if err := r.root.Mkdir(dir, 0755); err != nil {
				return err
			}
			generation, err := r.directoryVersion(dir)
			if err != nil {
				return err
			}
			r.createdDirs[dir] = generation
			rest = tail
		}
	}
	return nil
}

// Stage the slow writes and syncs before any approved path is replaced.
// Each candidate is on the destination filesystem, including nested mounts.
func (r *repo) stageFile(p string, next entry, missing bool) (string, error) {
	if _, err := r.resolvePath(p, targetPath); err != nil {
		return "", err
	}
	dir := filepath.Dir(p)
	tmp := filepath.Join(dir, ".remote-dev-restore-"+rand.Text())
	blob := filepath.Join(r.scratch, next.OID)
	if next.Mode == "120000" {
		b, err := os.ReadFile(blob)
		if err != nil {
			return "", err
		}
		if err = r.root.Symlink(string(b), tmp); err != nil {
			return "", err
		}
	} else {
		// Git records executability, not the original read permissions.
		// Recreate a missing file privately.
		perm := os.FileMode(0600)
		if st, e := r.root.Lstat(p); e == nil && st.Mode().IsRegular() {
			perm = st.Mode().Perm()
		}
		if next.Mode == "100755" {
			perm |= 0100
		} else {
			perm &^= 0111
		}
		src, err := os.Open(blob)
		if err != nil {
			return "", err
		}
		defer src.Close()
		f, e := r.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return "", e
		}
		_, err = io.Copy(f, cancellableReader{r.ctx, src})
		if err == nil {
			err = f.Chmod(perm)
		}
		if err == nil {
			err = f.Sync()
		}
		if e = f.Close(); err == nil {
			err = e
		}
		if err != nil {
			r.root.Remove(tmp)
			return "", err
		}
	}
	if missing {
		// Exercise the same no-replace operation on the actual destination
		// filesystem before publishing any of the approved paths.
		ready := filepath.Join(dir, ".remote-dev-restore-"+rand.Text())
		if err := workspace.PublishNew(r.ctx, r.root, tmp, ready); err != nil {
			r.root.Remove(tmp)
			return "", fmt.Errorf("cannot stage no-replace rename: %w", err)
		}
		tmp = ready
	}
	return tmp, nil
}

func (r *repo) publishFile(tmp, p, identity string, old, next entry) error {
	if next.Mode != "" {
		if err := r.checkFile(tmp, next); err != nil {
			return err
		}
	}
	if id, err := r.targetIdentity(p, old); err != nil || id != identity {
		return errChanged
	}
	if next.Mode == "" {
		return r.root.Remove(p)
	}
	if old.Mode == "" {
		return workspace.PublishNew(r.ctx, r.root, tmp, p)
	}
	return r.root.Rename(tmp, p)
}

// Hold Git's normal index lock through preflight and publication. Only the
// affected index entries change. Never reset HEAD or clean unrelated files.
func (r *repo) restore(q Request, point record, s snapshot) error {
	plan, err := r.restorePlan(point, s, q.Path)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	if !q.Confirm || q.Plan != fingerprint(encoded) {
		return errors.New("explicit confirmation and current restore preview digest required")
	}
	target := point.Snapshot
	// A partial restore leaves the current parent directories and all
	// other working files in place, even if they differ from the point.
	if q.Path != "" {
		expected := maps.Clone(s.Work)
		if v, ok := target.Work[q.Path]; ok {
			expected[q.Path] = v
		} else {
			delete(expected, q.Path)
		}
		target.Work = expected
	}
	index, work := plan.Index, plan.Work
	if len(index)+len(work) == 0 {
		return r.verifyIndexObjects(target.Index, q.Path)
	}
	if err = r.temp(); err != nil {
		return err
	}
	if err = r.checkLocation(); err != nil {
		return err
	}
	const name = "index"
	const lockName = name + ".lock"
	if err := workspace.CheckStagingParent(r.ctx, r.meta, lockName); err != nil {
		return err
	}
	lock, err := r.meta.OpenFile(lockName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("cannot lock repository index")
	}
	published := false
	lockInfo, err := lock.Stat()
	if err != nil {
		lock.Close()
		r.meta.Remove(lockName)
		return err
	}
	defer func() {
		lock.Close()
		if !published {
			if current, err := r.meta.Lstat(lockName); err == nil && os.SameFile(lockInfo, current) {
				r.meta.Remove(lockName)
			}
		}
	}()
	for _, p := range work {
		if err = r.checkFile(p, s.Work[p]); err != nil {
			return err
		}
		if s.Work[p].Mode != "" {
			if err := workspace.CheckRemoval(r.ctx, r.root, p); err != nil {
				return err
			}
		} else if err := workspace.CheckStagingParent(r.ctx, r.root, p); err != nil {
			return err
		}
	}
	if err := r.prepareRestore(plan, target); err != nil {
		return err
	}
	if len(index) > 0 {
		tmp := filepath.Join(r.scratch, "restore-index")
		data, e := r.meta.ReadFile(name)
		if e == nil {
			if err = workspace.CheckRemoval(r.ctx, r.meta, name); err != nil {
				return err
			}
			if err = os.WriteFile(tmp, data, 0600); err != nil {
				return err
			}
			st, e := r.meta.Stat(name)
			if e != nil {
				return e
			}
			if err = lock.Chmod(st.Mode().Perm()); err != nil {
				return err
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		var buf bytes.Buffer
		for _, p := range index {
			if err = indexInfo(&buf, p, entry{}, r.width); err != nil {
				return err
			}
		}
		for _, p := range index {
			v := target.Index[p]
			if v.Mode == "" {
				continue
			}
			if err = indexInfo(&buf, p, v, r.width); err != nil {
				return err
			}
		}
		if _, err = r.command([]string{"GIT_INDEX_FILE=" + tmp}, &buf, 1024, "update-index", "-z", "--index-info"); err != nil {
			return err
		}
		expected := maps.Clone(s.Index)
		for _, p := range index {
			if v, ok := target.Index[p]; ok {
				expected[p] = v
			} else {
				delete(expected, p)
			}
		}
		f, e := os.Open(tmp)
		if e != nil {
			return e
		}
		_, err = io.Copy(lock, f)
		f.Close()
		if err != nil {
			return err
		}
		if err = lock.Sync(); err != nil {
			return err
		}
		// Git reopens the lock using its final mode. The scratch index
		// may be readable even when the replacement would not be.
		ready, e := lock.Stat()
		if e != nil {
			return e
		}
		lockInfo = ready
		candidate, e := r.index("GIT_INDEX_FILE=" + pinnedGitDir + "/" + lockName)
		if e != nil || !maps.Equal(candidate, expected) {
			return errors.New("cannot verify replacement Git index before publication")
		}
	}
	if err := r.prepareParents(plan, s.Work); err != nil {
		return err
	}
	temps := make([]string, len(work))
	defer func() {
		for _, name := range temps {
			if name != "" {
				r.root.Remove(name)
			}
		}
	}()
	group, stageCtx := errgroup.WithContext(r.ctx)
	group.SetLimit(32)
	for i, p := range work {
		if stageCtx.Err() != nil {
			break
		}
		if target.Work[p].Mode == "" {
			continue
		}
		group.Go(func() error {
			if err := stageCtx.Err(); err != nil {
				return err
			}
			name, err := r.stageFile(p, target.Work[p], s.Work[p].Mode == "")
			temps[i] = name
			return err
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	// Ignore only this request's candidate names. Other edits, including
	// changes to repository metadata, invalidate the approved state.
	staged := make(map[string]bool, len(temps))
	for _, name := range temps {
		if name != "" {
			staged[name] = true
		}
	}
	current, err := r.captureTree(staged, nil)
	if err != nil {
		return err
	}
	// Reopen under the final permissions before publishing even the first
	// path. The Worker owns each candidate, not necessarily the old file.
	for i, name := range temps {
		if name != "" {
			if err := r.checkFile(name, target.Work[work[i]]); err != nil {
				return fmt.Errorf("cannot verify restore candidate before publication: %w", err)
			}
		}
	}
	// A state digest alone cannot cover ignored files. Repeat the same
	// preflight that authorized the restore, including index-only paths
	// and unchanged files omitted from the list of replacements.
	fresh, err := r.restorePlan(point, current, q.Path)
	if err != nil {
		return err
	}
	confirmed, err := json.Marshal(fresh)
	if err != nil || !bytes.Equal(confirmed, encoded) || !unchangedPath(r.meta, lockName, lockInfo) {
		return errChanged
	}
	for n, p := range work {
		if r.ctx.Err() != nil || r.checkLocation() != nil || r.checkIgnored(p, point.Ignored) != nil || r.publishFile(temps[n], p, plan.identities[n], s.Work[p], target.Work[p]) != nil {
			return fmt.Errorf("restore stopped after %d of %d paths; inspect files and index before retrying", n, len(work))
		}
		temps[n] = ""
	}
	if len(index) > 0 {
		for _, p := range index {
			if (target.Index[p].Mode != "" && !r.matchesWork(p, target.Work[p])) || r.capturedBoundary(p, target.Work) != nil {
				return errors.New("working file changed before index publication; inspect files and index")
			}
		}
		if r.ctx.Err() != nil || r.checkLocation() != nil || !unchangedPath(r.meta, lockName, lockInfo) || lock.Close() != nil || r.meta.Rename(lockName, name) != nil {
			return errors.New("working files changed but index not published; inspect before retrying")
		}
		published = true
	}
	return nil
}

// A restored, previously untracked file may now be ignored. Verify actual
// bytes in that case, without including the file in a new Git snapshot.
func (r *repo) restored(fresh, want snapshot, path string, excluded []byte, out *Result) bool {
	if len(changed(fresh.Index, want.Index, path)) != 0 {
		return false
	}
	exposed := map[string]bool{}
	for item := range bytes.SplitSeq(excluded, []byte{0}) {
		if len(item) > 0 && fresh.Work[string(item)].Mode != "" {
			exposed[string(item)] = true
		}
	}
	for _, p := range changed(fresh.Work, want.Work, path) {
		// Reverting ignore rules can expose untouched files. Account for
		// those exact paths only; new concurrent additions still conflict.
		if fresh.Work[p].Mode != "" && want.Work[p].Mode == "" && want.Index[p].Mode == "" && exposed[p] {
			out.Exposed++
			continue
		}
		if fresh.Work[p].Mode != "" || want.Index[p].Mode != "" || want.Work[p].Mode == "160000" || !r.matchesWork(p, want.Work[p]) {
			return false
		}
	}
	return true
}
