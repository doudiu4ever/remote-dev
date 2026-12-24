package checkpoint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

type Request struct {
	Action  string `json:"action,omitempty" jsonschema:"status, changes, list, create, delete, preview or restore"`
	Repo    string `json:"repo,omitempty" jsonschema:"Repository directory relative to the authorized root. Use an explicit submodule path for a child."`
	ID      string `json:"checkpoint,omitempty" jsonschema:"Checkpoint ID. Omit for all uncommitted changes."`
	Name    string `json:"name,omitempty"`
	Path    string `json:"path,omitempty" jsonschema:"Single exact file relative to the repository. Omit for whole repo."`
	Cursor  string `json:"cursor,omitempty"`
	Plan    string `json:"plan,omitempty" jsonschema:"Digest from a fully reviewed preview with identical scope."`
	Confirm bool   `json:"confirm,omitempty" jsonschema:"Only after explicit user approval of restore or delete."`
}
type Result struct {
	Scope     *PathInfo `json:"scope,omitempty"`
	Exposed   int       `json:"exposed_untracked,omitempty"`
	Available bool      `json:"available"`
	Action    string    `json:"action"`
	Head      string    `json:"head,omitempty"`
	Branch    string    `json:"branch,omitempty"`
	State     string    `json:"state,omitempty"`
	Point     *Point    `json:"point,omitempty"`
	Reused    bool      `json:"reused,omitempty"`
	Text      string    `json:"text,omitempty"`
	Base64    bool      `json:"base64,omitempty"`
	Bytes     int       `json:"bytes,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	Next      string    `json:"next_cursor,omitempty"`
	Error     string    `json:"error,omitempty"`
}

func (q Request) Mutating() bool {
	return q.Action == "create" || q.Action == "delete" || q.Action == "restore"
}
func (q Request) Valid() bool {
	if (q.Path != "" && (!validPath(q.Path) || q.Action != "scope" && q.Action != "changes" && q.Action != "preview" && q.Action != "restore")) ||
		(q.Repo != "" && q.Repo != "." && !validPath(q.Repo)) || q.Mutating() && q.Cursor != "" ||
		len(q.Cursor) > 100 || len(q.Name) > 128 || !utf8.ValidString(q.Name) || strings.ContainsRune(q.Name, 0) || q.Name != "" && q.Action != "create" ||
		q.Plan != "" && q.Action != "restore" || q.Confirm && q.Action != "delete" && q.Action != "restore" {
		return false
	}
	switch q.Action {
	case "list", "status", "create":
		return q.ID == ""
	case "scope":
		return q.Path != "" && q.Cursor == "" && (q.ID == "" || validID.MatchString(q.ID))
	case "changes":
		return q.ID == "" || validID.MatchString(q.ID)
	case "preview":
		return validID.MatchString(q.ID)
	case "delete":
		return validID.MatchString(q.ID) && q.Confirm
	case "restore":
		return validID.MatchString(q.ID) && q.Confirm && len(q.Plan) == 64
	}
	return false
}

func (pages *Pages) Run(ctx context.Context, root *os.Root, q Request) (Result, error) {
	var o Result
	if !q.Valid() {
		return o, errInvalid
	}
	o.Action = q.Action
	r, err := open(ctx, root, q.Repo)
	if errors.Is(err, errUnavailable) && q.Action == "status" {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	defer r.close()
	o.Available = true
	var old *record
	if q.ID != "" || q.Action == "list" || q.Action == "create" {
		done, e := r.lock(q.Action == "create")
		if errors.Is(e, os.ErrNotExist) {
			if q.Action == "list" {
				err := o.page(q, []byte("[]"))
				return o, err
			}
			return o, errMissing
		}
		if e != nil {
			return o, e
		}
		defer done()
		if q.Action == "delete" {
			meta, e := r.summary(q.ID)
			if e != nil {
				return o, e
			}
			o.Point = &meta.Point
			return o, r.delete(q.ID)
		}
		if q.ID != "" {
			rec, e := r.read(q.ID)
			if e != nil {
				return o, e
			}
			old = &rec
		}
	}
	if q.Action == "list" {
		list, e := r.list()
		if e != nil {
			return o, e
		}
		data, e := json.Marshal(list)
		if e != nil {
			return o, e
		}
		e = o.page(q, data)
		return o, e
	}
	s, err := r.capture()
	if err != nil {
		return o, err
	}
	o.Head = s.Head
	o.Branch = s.Branch
	o.State = s.state()
	var b []byte
	switch q.Action {
	case "status":
		base, e := r.base(s.Head)
		if e != nil {
			return o, e
		}
		b, err = status(base, s)
	case "scope":
		o.Scope, err = r.pathInfo(q.Path, s, old)
		return o, err
	case "changes":
		b, err = pages.patch(r, q, s, old, &o)
	case "preview":
		plan, e := r.restorePlan(*old, s, q.Path)
		if e != nil {
			return o, e
		}
		b, err = json.Marshal(plan)
	case "restore":
		if err = r.restore(q, *old, s); err != nil {
			return o, err
		}
		// The last successful capture in restore is its publication preflight.
		// Rules can come from any configured excludes file.
		var excluded []byte
		if q.Path == "" {
			excluded = r.scope.ignored
		}
		fresh, e := r.capture()
		if e != nil || fresh.Head != s.Head || fresh.Branch != s.Branch || !r.restored(fresh, old.Snapshot, q.Path, excluded, &o) {
			return o, errors.New("restore result unconfirmed; inspect files and index")
		}
		o.State = fresh.state()
		return o, nil
	case "create":
		point, reused, e := r.create(s, q.Name)
		o.Point = &point
		o.Reused = reused
		return o, e
	}
	if err != nil {
		return o, err
	}
	err = o.page(q, b)
	return o, err
}

func (o Result) ValidFor(q Request) bool {
	if (o.Scope != nil) != (q.Action == "scope") || o.Error != "" || o.Action != q.Action || o.Exposed < 0 || o.Exposed != 0 && q.Action != "restore" {
		return false
	}
	if !o.Available {
		return q.Action == "status" && o.State == "" && o.Next == "" && o.Text == ""
	}
	if q.Action != "delete" && q.Action != "list" && (!validHash.MatchString(o.State) || len(o.State) != 64) {
		return false
	}
	if q.Action == "scope" {
		return o.Scope.valid(q) && o.Point == nil && o.Text == "" && o.Next == ""
	}
	if q.Action == "create" || q.Action == "delete" {
		return o.Point != nil && validID.MatchString(o.Point.ID) && ((q.Action == "create" && o.Point.State == o.State) || (q.Action == "delete" && o.Point.ID == q.ID))
	}
	if q.Action == "restore" {
		return o.Point == nil && o.Next == ""
	}
	if len(o.Digest) != 64 || !validHash.MatchString(o.Digest) || o.Bytes < 0 || o.Bytes > maxOutput || o.Bytes > 0 && o.Text == "" {
		return false
	}
	data := []byte(o.Text)
	if o.Base64 {
		var err error
		if data, err = base64.StdEncoding.DecodeString(o.Text); err != nil {
			return false
		}
	}
	key := pageKey(q, o.State, o.Digest)
	offset := 0
	if q.Cursor != "" {
		var err error
		offset, err = strconv.Atoi(strings.TrimPrefix(q.Cursor, key+"."))
		if err != nil || offset <= 0 || offset >= o.Bytes || q.Cursor != key+"."+strconv.Itoa(offset) {
			return false
		}
	}
	end := offset + len(data)
	if end < o.Bytes {
		return o.Next == key+"."+strconv.Itoa(end)
	}
	return end == o.Bytes && o.Next == "" && (offset != 0 || fingerprint(data) == o.Digest)
}
