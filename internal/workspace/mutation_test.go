package workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type cancelAfterRead struct {
	*strings.Reader
	cancel context.CancelFunc
}

func (r cancelAfterRead) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.cancel()
	return n, err
}

func TestSnapshotCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src := cancelAfterRead{strings.NewReader(strings.Repeat("a", 128<<10)), cancel}
	if _, err := readSnapshot(ctx, src, MaxEdit+1); err != context.Canceled || src.Len() != 96<<10 {
		t.Fatal("snapshot read past cancellation", src.Len(), err)
	}
	_, root := createProject(t, map[string]string{"code": "old"})
	_, err := new(Reader).ReadFile(ctx, root, ReadInput{Location: Location{Path: "code"}, WithHash: true, Limit: 1})
	if err != context.Canceled {
		t.Fatal("cancelled hash request", err)
	}
}

func TestVersionedEdit(t *testing.T) {
	dir, r := createProject(t, map[string]string{"code": "one two three\n"})
	ctx := t.Context()
	snapshot, err := new(Reader).ReadFile(ctx, r, ReadInput{Location: Location{Path: "code"}, WithHash: true, Limit: 3})
	if err != nil || snapshot.Content != "one" || snapshot.SHA256 != Hash([]byte("one two three\n")) {
		t.Fatal(snapshot, err)
	}
	assertText := func(want string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "code"))
		if err != nil || string(b) != want {
			t.Fatal(string(b), err)
		}
	}
	body := "changed"
	m := Mutation{Path: "code", Content: &body}
	if _, err = Apply(ctx, r, "write_file", m); !errors.Is(err, ErrConflict) {
		t.Fatal("overwrote existing", err)
	}
	edits := Mutation{Path: "code", Edits: []Replacement{{"three", new("first")}, {"one", new("third")}}}
	if _, err = Apply(ctx, r, "edit_file", edits); err != nil {
		t.Fatal(err)
	}
	assertText("third two first\n")
	m.BaseHash = BaseHash(snapshot.SHA256)
	if _, err = Apply(ctx, r, "write_file", m); !errors.Is(err, ErrConflict) {
		t.Fatal("stale write", err)
	}
	for _, es := range [][]Replacement{{{"t", new("x")}}, {{"third", new("a")}, {"ird", new("b")}}, {{"other", new("")}}} {
		if _, err = Apply(ctx, r, "edit_file", Mutation{Path: "code", Edits: es}); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	assertText("third two first\n")
	m.BaseHash = BaseHash(Hash([]byte("third two first\n")))
	if _, err = Apply(ctx, r, "write_file", m); err != nil {
		t.Fatal(err)
	}
	assertText(body)
	m = Mutation{Path: "code", Edits: []Replacement{{Old: "changed"}}}
	if _, err = Apply(ctx, r, "edit_file", m); !errors.Is(err, ErrEdit) {
		t.Fatal("missing replacement must not remove text", err)
	}
	assertText(body)
	m.Edits[0].New = new("")
	if _, err = Apply(ctx, r, "edit_file", m); err != nil {
		t.Fatal(err)
	}
	assertText("")
}

func TestPatchPreflight(t *testing.T) {
	dir, r := createProject(t, map[string]string{"one": "A\r\nB\r\nC\r\n", "two": "old", "remove": "gone", "dup": "a\na\n"})
	ctx := t.Context()
	apply := func(body string, hashes map[string]string) (MutationResult, error) {
		return Apply(ctx, r, "apply_patch", Mutation{Patch: "*** Begin Patch\n" + body + "\n*** End Patch\n", Hashes: hashes})
	}
	create := "*** Add File: x/y/test\n+hello\n"
	for _, bad := range []string{
		"*** Update File: one\n@@\n-notpresent\n+ok",
		"*** Update File: dup\n@@\n-a\n+b",
		"*** Delete File: remove",
		"*** Update File: two\n*** Move to: another",
		"*** Add File: x\n+bad", "*** Add File: ./x/y/test\n+duplicate",
		"*** Add File: remove\n+overwrite", "*** Update File: one\n@@\n",
	} {
		if _, err := apply(create+bad, nil); err == nil {
			t.Fatal("accepted", bad)
		}
		if _, err := os.Stat(filepath.Join(dir, "x")); !os.IsNotExist(err) {
			t.Fatal("side effect during preflight")
		}
	}
	patch := create + "*** Update File: one\n@@\n-B\n+changed\n*** Update File: two\n*** Move to: x/new\n*** Delete File: remove"
	hashes := map[string]string{"two": Hash([]byte("old")), "remove": Hash([]byte("gone"))}
	out, err := apply(patch, hashes)
	if err != nil || out.Failure != "" || len(out.Files) != 4 {
		t.Fatal(out, err)
	}
	for _, f := range out.Files {
		if f.State != "applied" {
			t.Fatal(out)
		}
	}
	for name, want := range map[string]string{"one": "A\r\nchanged\r\nC\r\n", "x/new": "old", "x/y/test": "hello\n"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != want {
			t.Fatal(name, string(b), err)
		}
	}
	for _, name := range []string{"remove", "two"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatal(name, err)
		}
	}
}

func TestEditNoEscapeOrRedirect(t *testing.T) {
	dir, r := createProject(t, nil)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "redirect")); err != nil {
		t.Fatal(err)
	}
	body := "safe"
	for _, name := range []string{"../outside", outside + "/outside", "./../outside", "redirect/x", "redirect/dir/x", "redirect", "."} {
		if _, err := Apply(t.Context(), r, "write_file", Mutation{Path: name, Content: &body}); err == nil {
			t.Fatal(name)
		}
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) > 0 {
		t.Fatal(entries, err)
	}
}
func TestPatchHunks(t *testing.T) {
	for _, tc := range []struct{ input, body, want string }{
		{"A\nB\nA\n", "@@ B\n-A\n+C", "A\nB\nC\n"},
		{"A\nB\nA\n", "@@\n-A\n+C\n*** End of File", "A\nB\nC\n"},
		{"a\nb\nc", "@@\n-a\n+x\n@@\n-c\n+z", "x\nb\nz"},
		{"A\nB", "@@\n-B", "A\n"},
		{"A\r\nB", "@@\n A\n-B", "A\r\n"},
		{"A\nB", "@@\n-A\n+C\n B", "C\nB"},
		{"A\nB", "@@\n A\n-B\n+C", "A\nC"},
		{"x", "@@\n x\n+", "x\n\n"},
		{"A\r\nx", "@@\n x\n+", "A\r\nx\r\n\r\n"},
		{"x", "@@\n-x\n+", "\n"},
		{"x\ny", "@@\n x\n+", "x\n\ny"},
		{"x\n\n", "@@\n x\n-\n+y", "x\ny\n"},
		{"", "@@\n+x", "x\n"},
		{"a\n", "@@\n+b\n*** End of File", "a\nb\n"},
	} {
		a, err := parsePatch("*** Begin Patch\n*** Update File: example\n"+tc.body+"\n*** End Patch", nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := applyHunks(context.Background(), tc.input, a[0].hunks)
		if err != nil || got != tc.want {
			t.Fatalf("%q -> %q want %q: %v", tc.body, got, tc.want, err)
		}
	}
	if _, err := parsePatch(strings.Repeat("bad", 10), nil); err == nil {
		t.Fatal("invalid accepted")
	}
	if _, err := applyHunks(t.Context(), "old\r\nold\n", []hunk{{old: []string{"old"}, new: []string{"new"}}}); !errors.Is(err, ErrConflict) {
		t.Fatal("ambiguous mixed line endings", err)
	}
}

func TestPartialCommitWhenDestinationAppears(t *testing.T) {
	dir, root := createProject(t, nil)
	var actions []action
	var result MutationResult
	for _, name := range []string{"first", "second", "third"} {
		a := action{name: name, content: "planned", kind: "add"}
		if _, err := a.prepare(t.Context(), root, Mutation{}, MaxEdit); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, a)
		result.Files = append(result.Files, Change{Path: name, State: "not_executed", Hash: Hash([]byte(a.content))})
	}
	if err := os.WriteFile(filepath.Join(dir, "second"), []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	got := commit(t.Context(), root, actions, result)
	if got.Failure == "" || got.Files[0].State != "applied" || got.Files[1].State != "failed" || got.Files[2].State != "not_executed" || got.Files[1].Hash != "" || got.Files[2].Hash != "" {
		t.Fatal(got)
	}
	for name, want := range map[string]string{"first": "planned", "second": "external"} {
		b, err := root.ReadFile(name)
		if err != nil || string(b) != want {
			t.Fatal(err, string(b))
		}
	}
	if _, err := root.Stat("third"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestContentRecheckedBeforeCommit(t *testing.T) {
	dir, root := createProject(t, map[string]string{"target": "one"})
	f, err := os.OpenFile(filepath.Join(dir, "target"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	page, err := unix.Mmap(int(f.Fd()), 0, 3, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(page)
	copy(page, "two")
	a := action{kind: "overwrite", name: "target", content: "replacement", base: Hash(page)}
	if _, err = a.prepare(t.Context(), root, Mutation{}, MaxEdit); err != nil {
		t.Fatal(err)
	}
	copy(page, "new")
	// Even on a filesystem that does update timestamps for the second
	// mapped write, force the content check to be the deciding factor.
	if err = unix.Fstat(int(f.Fd()), a.before); err != nil {
		t.Fatal(err)
	}
	if _, err = a.install(t.Context(), root); !errors.Is(err, ErrConflict) {
		t.Fatal("unnoticed external edit", err)
	}
	if got, e := os.ReadFile(f.Name()); e != nil || string(got) != "new" {
		t.Fatal(string(got), e)
	}
}

func TestMutationAcknowledgement(t *testing.T) {
	m := Mutation{Path: "./file", Content: new("hello")}
	ok := Change{Path: "file", Hash: Hash([]byte("hello")), State: "applied"}
	validate := func(files ...Change) bool {
		return ValidMutationResult("write_file", &m, &MutationResult{Files: files})
	}
	if !validate(ok) || validate(ok, ok) {
		t.Fatal("incorrect action count or normalized path")
	}
	for _, change := range []Change{
		{Path: "other", Hash: ok.Hash, State: "applied"}, {Path: ok.Path, To: "other", Hash: ok.Hash, State: "applied"},
		{Path: ok.Path, State: "applied"}, {Path: ok.Path, Hash: Hash(nil), State: "applied"},
	} {
		if validate(change) {
			t.Fatal("unexpected acknowledgement", change)
		}
	}
	m = Mutation{Patch: "*** Begin Patch\n*** Update File: file\n*** Move to: next\n*** End Patch", Hashes: map[string]string{"file": ok.Hash}}
	ok.To = "next"
	res := &MutationResult{Files: []Change{ok}}
	if !ValidMutationResult("apply_patch", &m, res) {
		t.Fatal("valid move rejected")
	}
	res.Files[0].To = "unrelated"
	if ValidMutationResult("apply_patch", &m, res) {
		t.Fatal("wrong destination accepted")
	}
}

func TestPatchHardLinksRejectedBeforeCommit(t *testing.T) {
	dir, root := createProject(t, map[string]string{"first": "old\n"})
	if err := os.Link(filepath.Join(dir, "first"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	patch := "*** Begin Patch\n*** Add File: extra\n+new\n*** Update File: first\n@@\n-old\n+one\n*** Update File: alias\n@@\n-old\n+two\n*** End Patch"
	if _, err := Apply(t.Context(), root, "apply_patch", Mutation{Patch: patch}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := root.Stat("extra"); !os.IsNotExist(err) {
		t.Fatal("partial commit", err)
	}
	for _, p := range []string{"first", "alias"} {
		if data, err := root.ReadFile(p); err != nil || string(data) != "old\n" {
			t.Fatal(p, err)
		}
	}
}

func TestPatchAtSizeLimit(t *testing.T) {
	data := strings.Repeat("a", MaxEdit-2) + "\nb"
	h := []hunk{{old: []string{"b"}, new: []string{"c"}}}
	got, err := applyHunks(t.Context(), data, h)
	if err != nil || len(got) != MaxEdit || !strings.HasSuffix(got, "\nc") {
		t.Fatal(len(got), err)
	}
	h[0].new = []string{"cc"}
	if _, err := applyHunks(t.Context(), data, h); !errors.Is(err, ErrLargeEdit) {
		t.Fatal(err)
	}
}

func TestParentReplacementBeforePublication(t *testing.T) {
	for _, which := range []string{"src", "dst"} {
		t.Run(which, func(t *testing.T) {
			dir, r := createProject(t, map[string]string{"src/file": "text\n", "dst/other": "retained"})
			a := action{kind: "update", name: "src/file", to: "dst/file", base: Hash([]byte("text\n")), hunks: []hunk{{old: []string{"text"}, new: []string{"edited"}}}}
			if _, e := a.prepare(t.Context(), r, Mutation{}, MaxEdit); e != nil {
				t.Fatal(e)
			}
			pin := func(name string) int {
				fd, e := parentFD(t.Context(), r, name, false)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { unix.Close(fd) })
				return fd
			}
			src, dst := pin(a.name), pin(a.to)
			if e := a.checkPaths(t.Context(), r, src, dst); e != nil {
				t.Fatal(e)
			}
			changed := filepath.Join(dir, which)
			if e := os.Rename(changed, changed+".old"); e != nil {
				t.Fatal(e)
			}
			if e := os.Mkdir(changed, 0700); e != nil {
				t.Fatal(e)
			}
			if e := a.checkPaths(t.Context(), r, src, dst); !errors.Is(e, ErrConflict) {
				t.Fatal("renamed directory accepted", e)
			}
		})
	}
}

func TestPublishNewProtectsConcurrentCreation(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"candidate", "late"} {
		if err := root.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := PublishNew(t.Context(), root, "candidate", "late"); !os.IsExist(err) {
		t.Fatal(err)
	}
	for _, name := range []string{"candidate", "late"} {
		if data, err := root.ReadFile(name); err != nil || string(data) != name {
			t.Fatal(name, err)
		}
	}
	if err := PublishNew(t.Context(), root, "candidate", "ready"); err != nil {
		t.Fatal(err)
	}
	if data, err := root.ReadFile("ready"); err != nil || string(data) != "candidate" {
		t.Fatal(err)
	}
}
