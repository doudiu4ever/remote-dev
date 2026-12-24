package checkpoint

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type Point struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created int64  `json:"created_unix"`
	State   string `json:"state"`
	Size    int64  `json:"bytes"`
	Damaged bool   `json:"damaged,omitempty"`
}
type record struct {
	Point
	Snapshot snapshot
	Ignored  map[string]bool
}

var validID = regexp.MustCompile("^[a-z2-7A-Z0-9]{26}$")
var validHash = regexp.MustCompile("^[0-9a-f]{40}([0-9a-f]{24})?$")

func (r *repo) lock(create bool) (func(), error) {
	if create {
		if err := makeStorage(r.storage, r.storageRoot); err != nil {
			return nil, err
		}
	}
	d, err := os.OpenFile(r.storage, unix.O_DIRECTORY|unix.O_NOFOLLOW|os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	st, err := d.Stat()
	if err != nil || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		d.Close()
		return nil, errors.New("checkpoint storage must be private")
	}
	if unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		d.Close()
		return nil, errors.New("checkpoint store busy")
	}
	if create {
		entries, e := d.ReadDir(-1)
		if e != nil {
			d.Close()
			return nil, e
		}
		synced := false
		for _, item := range entries {
			if item.IsDir() && (strings.HasPrefix(item.Name(), ".create-") || strings.HasPrefix(item.Name(), ".deleted-")) {
				if !synced && strings.HasPrefix(item.Name(), ".deleted-") {
					// A previous unpublication may have failed its sync.
					if e = syncPath(r.storage); e != nil {
						d.Close()
						return nil, e
					}
					synced = true
				}
				if e = os.RemoveAll(filepath.Join(r.storage, item.Name())); e != nil {
					d.Close()
					return nil, e
				}
			}
		}
	}
	return func() { d.Close() }, nil
}

// A small separate summary keeps listing and pruning independent of
// repository size. A selected point must match both the summary and body.
type summary struct {
	Point
	Sequence   uint64 `json:"sequence,omitempty"`
	Digest     string
	Exclusions string
	Checksum   string
}

// Retention decisions use the small summary without reading every record.
// Cover its own fields too, including the timestamp and accounting size.
func (s summary) checksum() string {
	s.Checksum = ""
	data, _ := json.Marshal(s)
	return fingerprint(data)
}

func (r *repo) summary(id string) (summary, error) {
	var meta summary
	if !validID.MatchString(id) {
		return meta, errInvalid
	}
	dir := filepath.Join(r.storage, id)
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return meta, errMissing
	}
	damaged := summary{Point: Point{ID: id, Damaged: true}}
	f, err := os.OpenFile(filepath.Join(dir, "summary"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ELOOP) {
			return damaged, nil
		}
		return meta, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil && !errors.Is(err, unix.EISDIR) {
		return meta, err
	}
	valid := func(s string) bool { return len(s) == 64 && validHash.MatchString(s) }
	if len(raw) > 4096 || json.Unmarshal(raw, &meta) != nil || meta.ID != id || meta.Damaged || meta.Created <= 0 || meta.Size <= 0 || meta.Size > maxStore || len(meta.Name) > 128 || !valid(meta.Digest) || !valid(meta.State) || !valid(meta.Exclusions) || meta.Checksum != meta.checksum() {
		return damaged, nil
	}
	return meta, nil
}
func (r *repo) read(id string) (record, error) {
	var item record
	if !validID.MatchString(id) {
		return item, errInvalid
	}
	f, err := os.OpenFile(filepath.Join(r.storage, id, "record"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return item, errMissing
	}
	if err != nil {
		return item, err
	}
	defer f.Close()
	meta, err := r.summary(id)
	if err != nil {
		return item, err
	}
	if meta.Damaged {
		return item, errMissing
	}
	raw, err := io.ReadAll(cancellableReader{r.ctx, io.LimitReader(f, maxOutput+1)})
	if err != nil {
		return item, err
	}
	if len(raw) > maxOutput || fingerprint(raw) != meta.Digest || json.Unmarshal(raw, &item) != nil || item.Point != meta.Point || item.Snapshot.state() != item.State {
		return record{}, errMissing
	}
	return item, nil
}
func (r *repo) list() ([]Point, error) {
	points, _, err := r.history()
	return points, err
}

// The store lock serializes creation. Keep that ordering in the checked
// summaries, independently of the seconds exposed to clients.
func (r *repo) history() ([]Point, uint64, error) {
	items, err := os.ReadDir(r.storage)
	if err != nil {
		return nil, 0, err
	}
	list := []Point{}
	sequence := make(map[string]uint64)
	var latest uint64
	for _, item := range items {
		if !item.IsDir() || !validID.MatchString(item.Name()) {
			continue
		}
		if err := r.ctx.Err(); err != nil {
			return nil, 0, err
		}
		rec, err := r.summary(item.Name())
		if err != nil {
			return nil, 0, err
		}
		list = append(list, rec.Point)
		sequence[rec.ID] = rec.Sequence
		latest = max(latest, rec.Sequence)
	}
	slices.SortFunc(list, func(a, b Point) int {
		if sequence[a.ID] > sequence[b.ID] {
			return -1
		}
		if sequence[a.ID] < sequence[b.ID] {
			return 1
		}
		if a.Created > b.Created {
			return -1
		}
		if a.Created < b.Created {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return list, latest, nil
}

func (r *repo) base(head string) (files, error) {
	return r.baseEntries(head, nil)
}

func (r *repo) baseEntries(head string, saving *snapshot) (files, error) {
	result := files{}
	if head == "" {
		return result, nil
	}
	if !validHash.MatchString(head) {
		return nil, errInvalid
	}
	raw, err := r.git("ls-tree", "-rz", head)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var required []string
	for item := range bytes.SplitSeq(raw, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		meta, p, ok := strings.Cut(string(item), "\t")
		a := strings.Fields(meta)
		if !ok || !validPath(p) || len(a) != 3 {
			return nil, errUnsupported
		}
		if saving != nil && a[0] != "160000" && !seen[a[2]] &&
			(saving.Work[p].OID == a[2] || saving.Index[p].OID == a[2]) {
			required = append(required, a[2])
			seen[a[2]] = true
		}
		result[p] = entry{a[0], a[2]}
	}
	// These blobs are only available through HEAD. Enforce the same size,
	// type and content checks as restoration before accepting a checkpoint.
	if _, err := r.readBlobs(nil, required, "", math.MaxInt64); err != nil {
		return nil, err
	}
	return result, nil
}

// Only changed index and worktree blobs need private storage. Materialize
// raw data once in the unpublished directory, then let Git import the batch.
func (r *repo) materialize(dir string, s snapshot, base files, persist bool) (int64, error) {
	raw := filepath.Join(dir, "raw")
	if err := os.Mkdir(raw, 0700); err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	var ids []string
	if persist {
		for p, v := range s.Index {
			if v.Mode != "160000" && v.OID != base[p].OID && !seen[v.OID] {
				ids = append(ids, v.OID)
				seen[v.OID] = true
			}
		}
	}
	total, err := r.readBlobs(nil, ids, raw, maxStore)
	if err != nil {
		return 0, err
	}
	for p, v := range s.Work {
		if v.Mode == "160000" || v.OID == base[p].OID || seen[v.OID] || (!persist && v.OID == s.Index[p].OID) {
			continue
		}
		now, data, err := r.file(p, true)
		if err != nil {
			return 0, err
		}
		if now != v {
			return 0, errChanged
		}
		total += int64(len(data))
		if total > maxStore {
			return 0, errLimit
		}
		if err = os.WriteFile(filepath.Join(raw, v.OID), data, 0600); err != nil {
			return 0, err
		}
		ids = append(ids, v.OID)
		seen[v.OID] = true
	}
	objects := filepath.Join(dir, "objects")
	env := []string{"GIT_OBJECT_DIRECTORY=" + objects}
	if err = r.writeBlobs(env, ids, raw); err != nil {
		return 0, err
	}
	// Error paths discard the entire unpublished parent directory.
	if err = os.RemoveAll(raw); err != nil {
		return 0, err
	}
	if persist {
		if err := r.syncObjects(objects, ids); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// The record authenticates the expected IDs, not the presence of their
// private data. Check each distinct saved blob without falling back to
// objects that might be garbage-collected in the user's repository.
func (r *repo) reusable(id string) (bool, error) {
	item, err := r.read(id)
	if errors.Is(err, errMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	base, err := r.baseEntries(item.Snapshot.Head, &item.Snapshot)
	if err != nil {
		return false, err
	}
	dir := filepath.Join(r.storage, id, "objects")
	env := []string{"GIT_OBJECT_DIRECTORY=" + dir}
	seen := map[string]bool{}
	var ids []string
	staged := 0
	for i, set := range []files{item.Snapshot.Index, item.Snapshot.Work} {
		for path, v := range set {
			if v.Mode != "160000" && v.OID != base[path].OID && !seen[v.OID] {
				ids = append(ids, v.OID)
				seen[v.OID] = true
			}
		}
		if i == 0 {
			staged = len(ids)
		}
	}
	// baseEntries already verified the HEAD-backed index entries. Check
	// the remaining ones in the live repository, independently of the
	// backup. A live object failure must never quarantine a private point.
	if _, err = r.readBlobs(nil, ids[:staged], "", maxStore); err != nil {
		return false, fmt.Errorf("cannot verify live staged objects: %w", err)
	}
	_, err = r.readBlobs(env, ids, "", maxStore)
	var failed *blobReadError
	if errors.As(err, &failed) && r.damagedBlob(dir, failed.id) {
		return false, nil
	}
	return err == nil, err
}

func (r *repo) create(s snapshot, name string) (Point, bool, error) {
	list, latest, err := r.history()
	if err != nil {
		return Point{}, false, err
	}
	now := time.Now()
	ignored, guard, err := r.exclusions()
	if err != nil {
		return Point{}, false, err
	}
	rec := record{Point{ID: rand.Text(), Name: name, Created: now.Unix(), State: s.state()}, s, ignored}
	verify := func() error {
		fresh, err := r.capture()
		if err != nil {
			return err
		}
		if fresh.state() != rec.State {
			return errChanged
		}
		_, updated, err := r.exclusions()
		if err != nil {
			return err
		}
		if updated != guard {
			return errChanged
		}
		return nil
	}
	for i, p := range list {
		if p.State == rec.State && p.Created >= now.Add(-maxAge).Unix() {
			meta, err := r.summary(p.ID)
			if err != nil {
				return Point{}, false, err
			}
			if meta.Exclusions != guard {
				continue
			}
			ok, err := r.reusable(p.ID)
			if err != nil {
				return Point{}, false, err
			}
			if !ok {
				// Preserve all data for inspection and explicit deletion.
				// A missing summary is already treated as damaged by list.
				dir := filepath.Join(r.storage, p.ID)
				if err := os.Rename(filepath.Join(dir, "summary"), filepath.Join(dir, "damaged-summary")); err != nil {
					return Point{}, false, err
				}
				if err := syncPath(dir); err != nil {
					return Point{}, false, err
				}
				list[i].Damaged = true
				continue
			}
			if err = verify(); err != nil {
				return Point{}, false, err
			}
			// A prior attempt may have renamed the point but failed to
			// sync the publication directory. Retry before pruning.
			if err := syncPath(r.storage); err != nil {
				return Point{}, false, err
			}
			if err := r.trim(list, p.ID, p.Size, now); err != nil {
				return Point{}, false, err
			}
			return p, true, nil
		}
	}
	tmp, err := os.MkdirTemp(r.storage, ".create-")
	if err != nil {
		return Point{}, false, err
	}
	defer os.RemoveAll(tmp)
	if err = os.Mkdir(filepath.Join(tmp, "objects"), 0700); err != nil {
		return Point{}, false, err
	}
	base, err := r.baseEntries(s.Head, &s)
	if err != nil {
		return Point{}, false, err
	}
	rec.Size, err = r.materialize(tmp, s, base, true)
	if err != nil {
		return Point{}, false, err
	}
	data, err := json.Marshal(rec)
	if err != nil || len(data)+128 > maxOutput {
		return Point{}, false, errLimit
	}
	rec.Size += int64(len(data) + 4096)
	if rec.Size > maxStore {
		return Point{}, false, errLimit
	}
	data, err = json.Marshal(rec)
	if err != nil {
		return Point{}, false, err
	}
	if latest == math.MaxUint64 {
		return Point{}, false, errLimit
	}
	meta := summary{Point: rec.Point, Sequence: latest + 1, Digest: fingerprint(data), Exclusions: guard}
	meta.Checksum = meta.checksum()
	header, err := json.Marshal(meta)
	if err != nil || len(header) > 4096 {
		return Point{}, false, errLimit
	}
	if err = writeRecordFile(filepath.Join(tmp, "summary"), header); err != nil {
		return Point{}, false, err
	}
	if err = writeRecordFile(filepath.Join(tmp, "record"), data); err != nil {
		return Point{}, false, err
	}
	if err = syncPath(tmp); err != nil {
		return Point{}, false, err
	}
	if err = verify(); err != nil {
		return Point{}, false, err
	}
	if err = r.ctx.Err(); err != nil {
		return Point{}, false, err
	}
	if err = os.Rename(tmp, filepath.Join(r.storage, rec.ID)); err != nil {
		return Point{}, false, err
	}
	if err = syncPath(r.storage); err != nil {
		return rec.Point, false, errors.New("checkpoint visible but publication sync failed; previous points retained")
	}
	if err = r.trim(list, rec.ID, rec.Size, now); err != nil {
		return rec.Point, false, errors.New("checkpoint saved but expired entries could not be removed")
	}
	return rec.Point, false, nil
}
func (r *repo) trim(list []Point, keep string, size int64, now time.Time) error {
	count := 1
	for _, p := range list {
		if p.Damaged || p.ID == keep {
			continue
		}
		if count >= maxPoints || p.Size > maxStore-size || p.Created < now.Add(-maxAge).Unix() {
			if err := r.delete(p.ID); err != nil {
				return err
			}
			continue
		}
		size += p.Size
		count++
	}
	return nil
}
func (r *repo) delete(id string) error {
	if !validID.MatchString(id) {
		return errInvalid
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	// Once unpublished, partial cleanup can never be mistaken for a
	// valid point. Retry abandoned cleanup on the next create.
	discard := filepath.Join(r.storage, ".deleted-"+id)
	if err := os.Rename(filepath.Join(r.storage, id), discard); err != nil {
		return err
	}
	if err := syncPath(r.storage); err != nil {
		return errors.New("checkpoint hidden but deletion sync failed; contents retained for cleanup")
	}
	if err := os.RemoveAll(discard); err != nil {
		return errors.New("checkpoint removed but private storage cleanup incomplete")
	}
	return nil
}
func fingerprint(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
