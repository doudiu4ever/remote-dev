package workspace

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Return names, not injected instructions. The client reads relevant files
// using the ordinary, bounded read_file API before applying project rules.
type InstructionsInput struct {
	Location
	Agent string `json:"agent" jsonschema:"codex, claude or agy"`
}
type Guide struct {
	Path     string `json:"path"`
	Fallback bool   `json:"fallback,omitempty"`
}
type Guides struct {
	Files []Guide `json:"files"`
}

func Instructions(ctx context.Context, root *os.Root, in InstructionsInput) (Guides, error) {
	out := Guides{Files: []Guide{}}
	dir, err := relativePath(in.Path, true)
	if err != nil {
		return out, err
	}
	primary := []string{"AGENTS.md"}
	switch in.Agent {
	case "claude":
		primary = []string{"CLAUDE.md", ".claude/CLAUDE.md"}
	case "agy":
		primary = append(primary, "GEMINI.md")
	case "codex":
		primary = []string{"AGENTS.override.md", "AGENTS.md"}
	default:
		return out, errInput
	}
	levels := []string{"."}
	if dir != "." {
		for part := range strings.SplitSeq(dir, "/") {
			levels = append(levels, path.Join(levels[len(levels)-1], part))
		}
	}
	seen := make(map[string]bool)
	for _, level := range levels {
		if ctx.Err() != nil {
			return out, errTimeout
		}
		for phase, names := range [][]string{primary, {"AGENTS.md", "CLAUDE.md", "GEMINI.md"}} {
			found := false
			for _, name := range names {
				p := path.Join(level, name)
				// A hidden Claude guide also counts as the primary guide
				// when the next level is .claude itself.
				if seen[p] {
					found = true
					continue
				}
				st, e := root.Stat(p)
				if errors.Is(e, fs.ErrNotExist) {
					continue
				}
				if e != nil || !st.Mode().IsRegular() {
					return out, errType
				}
				if st.Size() == 0 {
					continue
				}
				seen[p], found = true, true
				out.Files = append(out.Files, Guide{p, phase == 1})
				if phase == 0 && in.Agent == "codex" {
					break
				}
			}
			if found {
				break
			}
		}
		if EncodedSize(out) > pageBudget {
			return Guides{}, ErrTooLarge
		}
	}
	return out, nil
}
