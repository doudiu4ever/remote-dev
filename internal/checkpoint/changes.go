package checkpoint

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Git accepts unquoted paths except for the list separator. For a
// quoted entry it expects C byte escapes, not Go Unicode escapes.
func alternate(path string) string {
	if !strings.Contains(path, ":") && !strings.HasPrefix(path, "\"") {
		return path
	}
	return quoteGitPath(path)
}

func quoteGitPath(path string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, b := range []byte(path) {
		fmt.Fprintf(&out, "\\%03o", b)
	}
	out.WriteByte('"')
	return out.String()
}

func (r *repo) environment(id string) []string {
	alt := []string{alternate(r.objects)}
	if id != "" {
		alt = append(alt, alternate(filepath.Join(r.storage, id, "objects")))
	}
	return []string{"GIT_OBJECT_DIRECTORY=" + filepath.Join(r.scratch, "objects"), "GIT_ALTERNATE_OBJECT_DIRECTORIES=" + strings.Join(alt, ":")}
}

func indexInfo(buf *bytes.Buffer, name string, v entry, width int) error {
	if !validPath(name) {
		return errInvalid
	}
	if v.Mode == "" {
		v = entry{"0", strings.Repeat("0", width)}
	} else {
		switch v.Mode {
		case "100644", "100755", "120000", "160000":
		default:
			return errUnsupported
		}
		if !validHash.MatchString(v.OID) || len(v.OID) != width {
			return errUnsupported
		}
	}
	fmt.Fprintf(buf, "%s %s\t%s%c", v.Mode, v.OID, name, 0)
	return nil
}

func (r *repo) tree(env []string, tag string, state files) (string, error) {
	var buf bytes.Buffer
	for _, p := range slices.Sorted(maps.Keys(state)) {
		if err := indexInfo(&buf, p, state[p], r.width); err != nil {
			return "", err
		}
	}
	env = append(env, "GIT_INDEX_FILE="+filepath.Join(r.scratch, tag))
	if _, err := r.command(env, &buf, 1024, "update-index", "-z", "--index-info"); err != nil {
		return "", err
	}
	// update-index can report success while skipping a protected name.
	// Never sign off on a patch built from a subset of the snapshot.
	actual, err := r.index(env...)
	if err != nil {
		return "", err
	}
	if !maps.Equal(actual, state) {
		return "", errors.New("incomplete temporary Git index; cannot produce a complete patch")
	}
	b, err := r.command(env, nil, 128, "write-tree")
	return strings.TrimSpace(string(b)), err
}

// Pages belongs to one Worker grant, serialized by its edit queue.
// Keep at most one bounded diff. Every continuation still checks the
// repository identity, checkpoint, exact request and freshly captured state.
type Pages struct {
	mu     sync.Mutex
	cached *patchBuffer
}

type patchBuffer struct {
	timer                  *time.Timer
	project, state, digest string
	request                Request
	data                   []byte
	expires                time.Time
}

func (p *Pages) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clearLocked()
}

func (p *Pages) clearLocked() {
	if p.cached != nil {
		p.cached.timer.Stop()
		p.cached = nil
	}
}

func (p *Pages) save(b *patchBuffer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clearLocked()
	const lifetime = 2 * time.Minute
	b.expires = time.Now().Add(lifetime)
	p.cached = b
	b.timer = time.AfterFunc(lifetime, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.cached == b {
			p.cached = nil
		}
	})
}

func (p *Pages) lookup(project, state string, request Request, continuing bool) *patchBuffer {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.cached
	if continuing && b != nil && b.project == project && b.state == state && b.request == request && time.Now().Before(b.expires) {
		return b
	}
	p.clearLocked()
	return nil
}

func (p *Pages) patch(r *repo, q Request, s snapshot, old *record, o *Result) ([]byte, error) {
	if parent := filepath.Dir(q.Path); parent != "." {
		if err := r.capturedBoundary(parent, s.Work); err != nil {
			return nil, err
		}
	}
	request := q
	request.Cursor = ""
	if p != nil {
		if b := p.lookup(r.storage, o.State, request, q.Cursor != ""); b != nil {
			o.Digest = b.digest
			return b.data, nil
		}
	}
	b, err := r.changes(s, old, q.Path)
	if err == nil && p != nil && len(b) > 2048 && len(b) <= maxOutput {
		o.Digest = fingerprint(b)
		p.save(&patchBuffer{project: r.storage, state: o.State, digest: o.Digest, request: request, data: b})
	}
	return b, err
}

func (r *repo) changes(s snapshot, from *record, path string) ([]byte, error) {
	base, err := r.base(s.Head)
	if err != nil {
		return nil, err
	}
	if path != "" {
		sets := s.scopes()
		if from == nil {
			sets = append(sets, base)
		} else {
			sets = append(sets, from.Snapshot.scopes()...)
		}
		if err := fileScope(path, sets); err != nil {
			return nil, err
		}
		only := func(entries files) files {
			if v, ok := entries[path]; ok {
				return files{path: v}
			}
			return files{}
		}
		s.Work, s.Index = only(s.Work), only(s.Index)
		if from != nil {
			old := *from
			old.Snapshot.Work, old.Snapshot.Index = only(old.Snapshot.Work), only(old.Snapshot.Index)
			from = &old
		}
	}
	if err := r.temp(); err != nil {
		return nil, err
	}
	if _, err := r.materialize(r.scratch, s, base, false); err != nil {
		return nil, err
	}
	var id string
	if from != nil {
		id = from.ID
	}
	env := r.environment(id)
	// Git diff trusts the object name. Verify both sides of the actual
	// differences in the same object search order used by the diff.
	needed := map[string]bool{}
	add := func(before, after files) {
		for _, name := range changed(before, after, path) {
			for _, v := range []entry{before[name], after[name]} {
				if v.Mode != "" && v.Mode != "160000" {
					needed[v.OID] = true
				}
			}
		}
	}
	if from == nil {
		add(base, s.Index)
		add(s.Index, s.Work)
	} else {
		add(from.Snapshot.Index, s.Index)
		add(from.Snapshot.Work, s.Work)
	}
	if _, err := r.readBlobs(env, slices.Collect(maps.Keys(needed)), "", math.MaxInt64); err != nil {
		return nil, fmt.Errorf("cannot verify diff objects: %w", err)
	}
	index, err := r.tree(env, "index", s.Index)
	if err != nil {
		return nil, err
	}
	work, err := r.tree(env, "work", s.Work)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	diff := func(title, a, b string) error {
		fmt.Fprintf(&out, "## %s\n", title)
		args := []string{"diff", "--no-ext-diff", "--no-textconv", "--no-color", "--binary", "--no-renames", "--ignore-submodules=none", "--submodule=short", a, b, "--"}
		if path != "" {
			args = append(args, path)
		}
		data, err := r.command(env, nil, maxOutput-out.Len(), args...)
		if err == nil {
			out.Write(data)
		}
		return err
	}
	if from != nil {
		oldIndex, e := r.tree(env, "old-index", from.Snapshot.Index)
		if e != nil {
			return nil, e
		}
		oldWork, e := r.tree(env, "old-work", from.Snapshot.Work)
		if e != nil {
			return nil, e
		}
		if err = diff("Index since checkpoint", oldIndex, index); err == nil {
			err = diff("Working tree since checkpoint", oldWork, work)
		}
	} else {
		head := s.Head
		if head == "" {
			head, err = r.tree(env, "empty", nil)
			if err != nil {
				return nil, err
			}
		}
		if err = diff("Staged", head, index); err == nil {
			err = diff("Unstaged and untracked", index, work)
		}
	}
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func changed(a, b files, path string) []string {
	paths := map[string]bool{}
	for _, m := range []files{a, b} {
		for p := range m {
			if (path == "" || path == p) && a[p] != b[p] {
				paths[p] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(paths))
}
func status(base files, s snapshot) ([]byte, error) {
	buf := limited{limit: maxOutput}
	enc := json.NewEncoder(&buf)
	line := func(kind, p string, a, b entry) error {
		return enc.Encode(map[string]string{"kind": kind, "path": p, "before": a.OID, "after": b.OID, "old_mode": a.Mode, "mode": b.Mode})
	}
	for _, p := range changed(base, s.Index, "") {
		if e := line("staged", p, base[p], s.Index[p]); e != nil {
			return nil, e
		}
	}
	for _, p := range changed(s.Index, s.Work, "") {
		kind := "unstaged"
		if s.Index[p].Mode == "" {
			kind = "untracked"
		}
		if e := line(kind, p, s.Index[p], s.Work[p]); e != nil {
			return nil, e
		}
	}
	for _, p := range slices.Sorted(maps.Keys(s.Modules)) {
		if e := line("submodule_"+s.Modules[p], p, s.Index[p], s.Work[p]); e != nil {
			return nil, e
		}
	}
	return buf.buf.Bytes(), nil
}

// The cursor covers the entire output and request, not just a path or offset.
func pageKey(q Request, state, digest string) string {
	return fingerprint([]byte(q.Action + "\x00" + q.Repo + "\x00" + q.ID + "\x00" + q.Path + "\x00" + state + digest))
}

func (o *Result) page(q Request, b []byte) error {
	if len(b) > maxOutput {
		return errLimit
	}
	if o.Digest == "" {
		o.Digest = fingerprint(b)
	}
	key := pageKey(q, o.State, o.Digest)
	start := 0
	if q.Cursor != "" {
		tag, n, _ := strings.Cut(q.Cursor, ".")
		i, err := strconv.Atoi(n)
		if tag != key || err != nil || i <= 0 || i >= len(b) {
			return errors.New("stale page; restart from the first page")
		}
		start = i
	}
	end := min(len(b), start+8192)
	for {
		for end < len(b) && end > start && !utf8.RuneStart(b[end]) {
			end--
		}
		if end == start && start < len(b) {
			end = min(len(b), start+2048)
		}
		o.Text = string(b[start:end])
		o.Base64 = false
		if !utf8.ValidString(o.Text) {
			o.Base64 = true
			o.Text = base64.StdEncoding.EncodeToString(b[start:end])
		}
		raw, _ := json.Marshal(o.Text)
		if len(raw) <= 12000 {
			break
		}
		end = (start + end) / 2
	}
	o.Bytes = len(b)
	if end < len(b) {
		o.Next = key + "." + strconv.Itoa(end)
	}
	return nil
}
