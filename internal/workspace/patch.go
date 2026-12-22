package workspace

import (
	"context"
	"strings"
)

type hunk struct {
	anchor   string
	old, new []string
	eof      bool
	// When the final edit just removes lines after unchanged context,
	// the preceding line retains its own real terminator.
	deletesTail bool
}

// The envelope uses Codex patch markers, with versions passed separately so
// deleting or moving a file cannot silently act on a newer revision.
func parsePatch(patch string, hashes map[string]string) ([]action, error) {
	if !textOK(patch) || len(patch) > MaxEdit || strings.Count(patch, "\n") > 500000 {
		return nil, ErrEdit
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(patch, "\r\n", "\n"), "\n"), "\n")
	if len(lines) < 3 || lines[0] != "*** Begin Patch" || lines[len(lines)-1] != "*** End Patch" {
		return nil, ErrEdit
	}
	lines = lines[1 : len(lines)-1]
	var out []action
	used := 0
	for len(lines) > 0 {
		head := lines[0]
		lines = lines[1:]
		var a action
		switch {
		case strings.HasPrefix(head, "*** Delete File: "):
			a.kind = "delete"
			a.name = strings.TrimPrefix(head, "*** Delete File: ")
		case strings.HasPrefix(head, "*** Add File: "):
			a.kind = "add"
			a.name = strings.TrimPrefix(head, "*** Add File: ")
			var content strings.Builder
			for len(lines) > 0 && strings.HasPrefix(lines[0], "+") {
				content.WriteString(lines[0][1:])
				content.WriteByte('\n')
				lines = lines[1:]
			}
			a.content = content.String()
		case strings.HasPrefix(head, "*** Update File: "):
			a.kind = "update"
			a.name = strings.TrimPrefix(head, "*** Update File: ")
			if len(lines) > 0 && strings.HasPrefix(lines[0], "*** Move to: ") {
				a.to = strings.TrimPrefix(lines[0], "*** Move to: ")
				lines = lines[1:]
				if a.to == "" {
					return nil, ErrEdit
				}
			}
			for len(lines) > 0 && !strings.HasPrefix(lines[0], "*** ") {
				var h hunk
				if lines[0] == "@@" || strings.HasPrefix(lines[0], "@@ ") {
					if lines[0] != "@@" {
						h.anchor = lines[0][3:]
					}
					lines = lines[1:]
				}
				changed, lastAdded := false, false
				for len(lines) > 0 && len(lines[0]) > 0 && strings.ContainsRune(" +-", rune(lines[0][0])) {
					line := lines[0]
					lines = lines[1:]
					if line[0] != '+' {
						h.old = append(h.old, line[1:])
					}
					if line[0] != '-' {
						h.new = append(h.new, line[1:])
					}
					changed = changed || line[0] != ' '
					if line[0] != '-' {
						lastAdded = line[0] == '+'
					}
					h.deletesTail = line[0] == '-' && !lastAdded
				}
				if len(lines) > 0 && lines[0] == "*** End of File" {
					lines = lines[1:]
					h.eof = true
				}
				if !changed || len(a.hunks) >= MaxActions || (len(a.hunks) > 0 && a.hunks[len(a.hunks)-1].eof) {
					return nil, ErrEdit
				}
				a.hunks = append(a.hunks, h)
			}
			if len(a.hunks) == 0 && a.to == "" {
				return nil, ErrEdit
			}
		default:
			return nil, ErrEdit
		}
		if hash, ok := hashes[a.name]; ok {
			if a.kind == "add" || !IsHash(hash) {
				return nil, ErrEdit
			}
			used++
			a.base = hash
		}
		out = append(out, a)
		if len(out) > MaxActions {
			return nil, ErrLargeEdit
		}
	}
	if used != len(hashes) {
		return nil, ErrEdit
	}
	return out, nil
}

// Match complete lines against the original bytes. A leading newline is
// an artificial line boundary. Never normalize spaces or pick a first hit.
func applyHunks(ctx context.Context, original string, hunks []hunk) (string, error) {
	if len(hunks) == 0 {
		return original, nil
	}
	eol := "\n"
	if strings.Contains(original, "\r\n") {
		if strings.Count(original, "\r\n") != strings.Count(original, "\n") {
			return "", ErrConflict
		}
		eol = "\r\n"
	}
	final := strings.HasSuffix(original, "\n")
	src := eol + original
	if !final && len(original) > 0 {
		src += eol
	}
	var result strings.Builder
	at := len(eol)
	for _, h := range hunks {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		start := at
		if h.anchor != "" {
			anchor := eol + h.anchor + eol
			i := strings.Index(src[at-len(eol):], anchor)
			if i < 0 {
				return "", ErrConflict
			}
			start = at + i + len(h.anchor) + len(eol)
			if strings.Contains(src[start-len(eol):], anchor) {
				return "", ErrConflict
			}
		}
		old := ""
		if len(h.old) > 0 {
			old = strings.Join(h.old, eol) + eol
			if h.eof {
				pos := len(src) - len(old)
				if pos < start || !strings.HasSuffix(src, eol+old) {
					return "", ErrConflict
				}
				start = pos
			} else {
				pattern := eol + old
				i := strings.Index(src[start-len(eol):], pattern)
				if i < 0 {
					return "", ErrConflict
				}
				start += i
				if strings.Contains(src[start-len(eol)+1:], pattern) {
					return "", ErrConflict
				}
			}
		} else if h.eof {
			start = len(src)
		} else if h.anchor == "" && len(original) != 0 {
			return "", ErrConflict
		}
		result.WriteString(src[at:start])
		if len(h.new) > 0 {
			result.WriteString(strings.Join(h.new, eol))
			result.WriteString(eol)
		}
		at = start + len(old)
	}
	result.WriteString(src[at:])
	v := result.String()
	last := hunks[len(hunks)-1]
	// An explicit empty final line needs a terminator of its own, even
	// if the old final line did not have one.
	blank := len(last.new) > 0 && last.new[len(last.new)-1] == ""
	if !final && len(original) > 0 && (at < len(src) || !last.deletesTail && !blank) {
		v = strings.TrimSuffix(v, eol)
	}
	if len(v) > MaxEdit {
		return "", ErrLargeEdit
	}
	return v, nil
}
