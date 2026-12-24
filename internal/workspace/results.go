package workspace

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

// A successful tools/call does not guarantee a structured payload. Validate
// required fields before typed decoding can turn missing data into an EOF.
func StructuredDecoder[O any]() func(json.RawMessage) (O, error) {
	schema, err := jsonschema.For[O](nil)
	if err != nil {
		panic(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		panic(err)
	}
	return func(raw json.RawMessage) (O, error) {
		var v any
		var out O
		if len(raw) > MaxResult || json.Unmarshal(raw, &v) != nil || resolved.Validate(v) != nil ||
			json.Unmarshal(raw, &out) != nil {
			var zero O
			return zero, errors.New("invalid workspace response")
		}
		return out, nil
	}
}

func ResultDecoder[I any, O interface{ valid(I) bool }]() func(json.RawMessage, I) (O, error) {
	decode := StructuredDecoder[O]()
	return func(raw json.RawMessage, in I) (O, error) {
		out, err := decode(raw)
		if err != nil || !out.valid(in) {
			var zero O
			return zero, errors.New("invalid workspace response")
		}
		return out, nil
	}
}

var cursorPattern = regexp.MustCompile("^[A-Za-z0-9]{20,64}$")

func (opts PageOptions) validPage(count int, next string) bool {
	limit := opts.Limit
	if limit == 0 {
		limit = 100
	}
	return count <= limit && (next == "" || next != opts.Cursor && cursorPattern.MatchString(next))
}

func (out DirPage) valid(in DirInput) bool {
	if out.Entries == nil || out.SkippedEntries < 0 || !in.validPage(len(out.Entries), out.NextCursor) {
		return false
	}
	for _, e := range out.Entries {
		if e.Name == "." || strings.Contains(e.Name, "/") || projectPath(e.Name) != nil || e.Size < 0 {
			return false
		}
		switch e.Type {
		case "file", "directory", "symlink", "special":
		default:
			return false
		}
	}
	return true
}

func (out SearchPage) valid(in SearchInput) bool {
	if out.Matches == nil || out.SkippedFiles < 0 || out.SkippedLines < 0 || !in.validPage(len(out.Matches), out.NextCursor) {
		return false
	}
	dir, err := relativePath(in.Path, true)
	if err != nil {
		return false
	}
	for _, m := range out.Matches {
		if m.Path == "." || projectPath(m.Path) != nil || m.Line < 1 || len(m.Before) > in.Context || len(m.After) > in.Context {
			return false
		}
		if dir != "." && !strings.HasPrefix(m.Path, dir+"/") {
			return false
		}
		if in.Glob != "" {
			if ok, _ := path.Match(in.Glob, path.Base(m.Path)); !ok {
				return false
			}
		}
	}
	return true
}

func (out FileChunk) valid(in ReadInput) bool {
	if in.WithHash && (!IsHash(out.SHA256) || out.HardLinks == 0) || !in.WithHash && (out.SHA256 != "" || out.HardLinks != 0) {
		return false
	}
	if out.Offset < 0 || out.NextOffset < 0 || in.StartLine <= 1 && out.Offset != in.Offset {
		return false
	}
	if out.NextCursor != "" && (in.EndLine == 0 || out.NextOffset == 0 ||
		out.NextCursor == in.Cursor || !cursorPattern.MatchString(out.NextCursor)) {
		return false
	}
	data := []byte(out.Content)
	switch out.Encoding {
	case "base64":
		b, err := base64.StdEncoding.DecodeString(out.Content)
		if err != nil {
			return false
		}
		data = b
	case "utf-8":
		if in.Base64 {
			return false
		}
	default:
		return false
	}
	n := len(data)
	if in.EndLine > 0 {
		// A resumed offset may already be partway through the range. Enforce
		// the maximum number of lines provable from this request alone.
		remaining := in.EndLine - max(1, in.StartLine) + 1
		for i, b := range data {
			if b == '\n' {
				remaining--
				if remaining <= 0 && (remaining < 0 || i+1 < n || out.NextOffset != 0) {
					return false
				}
			}
		}
	}
	// Reaching line N requires at least N-1 newline bytes. An empty
	// result beyond EOF can legitimately have a smaller offset.
	if n > 0 && in.StartLine > 1 && out.Offset < in.StartLine-1 {
		return false
	}
	if n > chunkSize || in.Limit != 0 && n > in.Limit {
		return false
	}
	return out.NextOffset == 0 || n > 0 && out.NextOffset-out.Offset == int64(n)
}

// ValidMutationResult checks the acknowledgement against the requested paths
// when the caller has the mutation. The Hub never buffers an entire upload.
func ValidMutationResult(op string, m *Mutation, result *MutationResult) bool {
	if result == nil || len(result.Files) == 0 || len(result.Files) > MaxActions {
		return false
	}
	var plan []action
	if m != nil {
		var err error
		plan, err = m.plan(op)
		if err != nil || len(plan) != len(result.Files) {
			return false
		}
	}
	single := op == "write_file" || op == "edit_file"
	failed := false
	for i, f := range result.Files {
		if projectPath(f.Path) != nil || f.Path == "." || f.To != "" && (projectPath(f.To) != nil || f.To == ".") {
			return false
		}
		if single && (len(result.Files) != 1 || f.To != "") {
			return false
		}
		if plan != nil && (plan[i].name != f.Path || plan[i].to != f.To) {
			return false
		}
		switch f.State {
		case "applied", "copied_source_retained":
			if failed {
				return false
			}
			if f.State == "copied_source_retained" {
				if f.To == "" || plan != nil && len(plan[i].hunks) == 0 {
					return false
				}
				failed = true
			}
			if plan != nil {
				a := plan[i]
				switch a.kind {
				case "delete":
					if f.Hash != "" {
						return false
					}
					continue
				case "add", "overwrite":
					if f.Hash != Hash([]byte(a.content)) {
						return false
					}
				case "update":
					if len(a.hunks) == 0 && a.base != f.Hash {
						return false
					}
				}
			}
			if (plan != nil || single || f.To != "" || f.Hash != "") && !IsHash(f.Hash) {
				return false
			}
		case "failed":
			if failed || f.Hash != "" {
				return false
			}
			failed = true
		case "not_executed":
			if !failed || f.Hash != "" {
				return false
			}
		default:
			return false
		}
	}
	return failed == (result.Failure != "")
}
