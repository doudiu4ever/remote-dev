// Package workspace confines read-only operations to operator-selected directories.
package workspace

import (
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

var validName = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")

// Only the operator supplies paths. The Hub publishes aliases, never the paths.
type Specs map[string]string

func (r Specs) Add(v string) error {
	name, dir, _ := strings.Cut(v, "=")
	if _, exists := r[name]; exists {
		return errors.New("duplicate root alias")
	}
	r[name] = dir
	return r.Validate()
}

func (r Specs) Validate() error {
	if len(r) > 32 {
		return errors.New("at most 32 workspace roots")
	}
	for name, dir := range r {
		if !validName.MatchString(name) || !path.IsAbs(dir) || path.Clean(dir) != dir ||
			!utf8.ValidString(dir) || strings.ContainsAny(dir, "\x00\n\r") {
			return errors.New("expected --root alias=/absolute/directory with a simple lowercase alias and a clean path")
		}
	}
	return nil
}

// SSH passes a single command string to the login shell. Quote each complete
// argument, including embedded single quotes. No MCP input reaches this code.
func (r Specs) SSHArgs() string {
	var b strings.Builder
	for _, name := range SortedNames(r) {
		fmt.Fprintf(&b, " --root '%s=%s'", name, strings.ReplaceAll(r[name], "'", "'\\''"))
	}
	return b.String()
}

func SortedNames[T any](m map[string]T) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

type Directories map[string]*os.Root

func (d Directories) Close() {
	for _, root := range d {
		root.Close()
	}
}

func OpenRoots(specs Specs) (Directories, error) {
	if err := specs.Validate(); err != nil {
		return nil, err
	}
	roots := make(Directories)
	for alias, dir := range specs {
		root, err := openAbsoluteDirectory(dir)
		if err != nil {
			roots.Close()
			return nil, fmt.Errorf("cannot open workspace root %s", alias)
		}
		roots[alias] = root
	}
	return roots, nil
}

// Each SSH reconnect starts a new process. A directory may have become a
// symlink since the operator authorized the path. Walk from / using only
// directory descriptors and never reopen a component by its original path.
func openAbsoluteDirectory(dir string) (*os.Root, error) {
	const flags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_PATH
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(dir[1:], "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	defer unix.Close(fd)
	// Go accepts a path rather than an open descriptor for OpenRoot. Linux
	// procfs resolves this path to the directory pinned by our final fd.
	return os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", fd))
}

type Location struct {
	Workspace string `json:"workspace" jsonschema:"Handle returned by open_workspace"`
	Host      string `json:"host,omitempty" jsonschema:"If supplied must match the handle"`
	Path      string `json:"path,omitempty" jsonschema:"Relative to this project, default . for directory operations"`
}

func (l Location) Where() Location { return l }
