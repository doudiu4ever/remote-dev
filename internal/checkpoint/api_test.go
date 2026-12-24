package checkpoint

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func Run(ctx context.Context, root *os.Root, q Request) (Result, error) {
	return (*Pages)(nil).Run(ctx, root, q)
}

type fixture struct {
	*testing.T
	dir  string
	root *os.Root
}

func setup(t *testing.T) *fixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires Git")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	f := &fixture{t, t.TempDir(), nil}
	f.git("init", "-q")
	f.git("config", "user.email", "test@example.invalid")
	f.git("config", "user.name", "Tester")
	f.write(".gitignore", "ignored\n")
	f.write("a", "start\n")
	f.write("b", "B\n")
	f.git("add", ".")
	f.git("commit", "-qm", "base")
	var err error
	f.root, err = os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.root.Close() })
	return f
}
func (f *fixture) git(args ...string) string {
	f.Helper()
	c := exec.Command("git", args...)
	c.Dir = f.dir
	b, e := c.CombinedOutput()
	if e != nil {
		f.Fatal(args, e, string(b))
	}
	return string(b)
}
func (f *fixture) write(p, s string) {
	f.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, p), []byte(s), 0644); err != nil {
		f.Fatal(err)
	}
}
func (f *fixture) run(q Request) Result {
	f.Helper()
	out, e := Run(f.Context(), f.root, q)
	if e != nil {
		f.Fatal(q, e)
	}
	return out
}
func (f *fixture) read(p string) string {
	f.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, p))
	if err != nil {
		f.Fatal(err)
	}
	return string(b)
}

func TestLifecycle(t *testing.T) {
	f := setup(t)
	f.write("a", "staged\n")
	f.git("add", "a")
	f.write("a", "unstaged\n")
	f.write("untracked x", "original\n")
	f.write("ignored", "ignored\n")
	before := f.read(".git/index")
	a := f.run(Request{Action: "create", Name: "pre-edit"})
	if a.Point == nil || a.Reused || a.State == "" {
		t.Fatal(a)
	}
	b := f.run(Request{Action: "create", Name: "unchanged"})
	if !b.Reused || b.Point.ID != a.Point.ID {
		t.Fatal(b)
	}
	all := f.run(Request{Action: "changes"})
	if !strings.Contains(all.Text, "+staged") || !strings.Contains(all.Text, "+unstaged") || !strings.Contains(all.Text, "+original") || strings.Contains(all.Text, "+ignored") {
		t.Fatal(all)
	}
	if f.read(".git/index") != before {
		t.Fatal("index changed")
	}
	f.write("a", "other\n")
	f.git("add", "a")
	f.write("untracked x", "updated\n")
	f.write("ignored", "ignored again\n")
	f.write("added", "test\n")
	p := a.Point.ID
	diff := f.run(Request{Action: "changes", ID: p})
	if !strings.Contains(diff.Text, "-unstaged") || !strings.Contains(diff.Text, "-staged") {
		t.Fatal(diff.Text)
	}
	if !strings.Contains(f.run(Request{Action: "list"}).Text, p) {
		t.Fatal("missing checkpoint")
	}
	preview := f.run(Request{Action: "preview", ID: p})
	f.write("b", "manual\n")
	if _, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p, Plan: preview.Digest, Confirm: true}); err == nil || f.read("b") != "manual\n" {
		t.Fatal("ignored conflict")
	}
	one := f.run(Request{Action: "preview", ID: p, Path: "a"})
	f.run(Request{Action: "restore", ID: p, Path: "a", Confirm: true, Plan: one.Digest})
	if f.read("a") != "unstaged\n" || f.read("b") != "manual\n" || f.git("show", ":a") != "staged\n" {
		t.Fatal("incorrect partial restore")
	}
	preview = f.run(Request{Action: "preview", ID: p})
	f.run(Request{Action: "restore", ID: p, Confirm: true, Plan: preview.Digest})
	if f.read("ignored") != "ignored again\n" || f.read("untracked x") != "original\n" || f.run(Request{Action: "status"}).State != a.State {
		t.Fatal("restore lost state")
	}
	f.run(Request{Action: "delete", ID: p, Confirm: true})
	if f.run(Request{Action: "list"}).Text != "[]" {
		t.Fatal("delete")
	}
}
func TestUnbornAndPaging(t *testing.T) {
	f := setup(t)
	f.git("checkout", "--orphan", "orphan")
	f.write("new", strings.Repeat("one two three &<>中文\n", 1200))
	var stream bytes.Buffer
	q := Request{Action: "changes"}
	first := f.run(q)
	if first.Next == "" {
		t.Fatal("no cursor")
	}
	for {
		o := f.run(q)
		stream.WriteString(o.Text)
		if o.Next == "" {
			break
		}
		q.Cursor = o.Next
	}
	if stream.Len() != first.Bytes || fingerprint(stream.Bytes()) != first.Digest {
		t.Fatal("partial diff")
	}
	f.write("a", "updated\n")
	if _, err := Run(t.Context(), f.root, q); err == nil {
		t.Fatal("stale page")
	}
}
func TestSubmodule(t *testing.T) {
	f := setup(t)
	src := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", src.dir, "child")
	f.git("commit", "-qm", "child")
	p := f.run(Request{Action: "create"})
	f.write("child/a", "child only\n")
	if !strings.Contains(f.run(Request{Action: "status"}).Text, "submodule_modified") {
		t.Fatal("missing dirty child")
	}
	if !strings.Contains(f.run(Request{Action: "changes", Repo: "child"}).Text, "+child only") {
		t.Fatal("missing child content")
	}
	if strings.Contains(f.run(Request{Action: "preview", ID: p.Point.ID}).Text, "child/a") {
		t.Fatal("cross-repo restore")
	}
}
func TestUnsupportedAndCleanup(t *testing.T) {
	f := setup(t)
	d, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	x, e := Run(t.Context(), d, Request{Action: "status"})
	if e != nil || x.Available {
		t.Fatal(x, e)
	}
	id := f.run(Request{Action: "create"}).Point.ID
	for _, q := range []Request{{Action: "delete", ID: id}, {Action: "restore", ID: id}, {Action: "status", Repo: ".."}, {Action: "changes", Path: ".git/config"}, {Action: "preview", ID: "../"}} {
		if _, err := Run(context.Background(), f.root, q); err == nil {
			t.Fatal(q)
		}
	}
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	items, err := r.list()
	if err != nil {
		t.Fatal(err)
	}
	if err = r.trim(items, "", 0, time.Now().Add(2*maxAge)); err != nil {
		t.Fatal(err)
	}
	if _, e := r.read(id); e == nil {
		t.Fatal("expired checkpoint kept")
	}
}

func TestPrivateRestoreAndIndexLock(t *testing.T) {
	f := setup(t)
	f.write("private", "binary\x00test")
	if err := f.root.Chmod("private", 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Symlink("private", "link"); err != nil {
		t.Fatal(err)
	}
	point := f.run(Request{Action: "create"}).Point
	if !strings.Contains(f.run(Request{Action: "changes"}).Text, "GIT binary patch") {
		t.Fatal("missing binary patch")
	}
	for _, name := range []string{"private", "link"} {
		if err := f.root.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	f.write("a", "new")
	f.git("add", "a")
	q := Request{Action: "preview", ID: point.ID}
	q.Plan = f.run(q).Digest
	q.Action = "restore"
	q.Confirm = true
	f.write(".git/index.lock", "other writer")
	if _, err := Run(t.Context(), f.root, q); err == nil || f.read(".git/index.lock") != "other writer" || f.read("a") != "new" {
		t.Fatal("did not respect index lock")
	}
	if err := f.root.Remove(".git/index.lock"); err != nil {
		t.Fatal(err)
	}
	if f.run(q).State != point.State {
		t.Fatal("content not restored")
	}
	st, err := f.root.Lstat("private")
	if err != nil || st.Mode().Perm() != 0600 || f.read("link") != "binary\x00test" {
		t.Fatal("file permission or link changed", err)
	}
}

func TestGitEnvironment(t *testing.T) {
	f := setup(t)
	if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), ".gitconfig"), []byte("[core]\nexcludesFile = ~/excluded\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), "excluded"), []byte("local-only\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.write("local-only", "private")
	f.write("empty", "")
	f.git("add", "empty")
	if got := f.run(Request{Action: "status"}); strings.Contains(got.Text, "local-only") || !strings.Contains(got.Text, "empty") {
		t.Fatal(got)
	}
	f.write("intent", "new")
	f.git("add", "-N", "intent")
	if _, err := Run(t.Context(), f.root, Request{Action: "create"}); err != errUnsupported {
		t.Fatal(err)
	}
	f.git("reset", "--", "intent")
	f.git("update-index", "--assume-unchanged", "a")
	if _, err := Run(t.Context(), f.root, Request{Action: "create"}); err != errUnsupported {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	if f.run(Request{Action: "status"}).Available {
		t.Fatal("missing Git reported available")
	}
}

func TestRejectDamagedPages(t *testing.T) {
	f := setup(t)
	f.write("large", strings.Repeat("x", 12000))
	q := Request{Action: "changes"}
	for {
		good := f.run(q)
		if !good.ValidFor(q) {
			t.Fatal("rejected real page")
		}
		bad := good
		bad.Text = bad.Text[1:]
		if bad.ValidFor(q) {
			t.Fatal("accepted truncated page")
		}
		if good.Next == "" {
			break
		}
		q.Cursor = good.Next
	}
}
