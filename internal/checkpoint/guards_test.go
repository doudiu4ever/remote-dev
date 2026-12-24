package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestProtectPreviouslyExcluded(t *testing.T) {
	f := setup(t)
	f.write(".gitignore", "local.env\nprivate/\n")
	f.write("local.env", "local")
	if err := f.root.Mkdir("private", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("private/key", "value")
	point := f.run(Request{Action: "create"}).Point
	f.write(".gitignore", "")
	for _, p := range []string{"", "local.env", "private/key"} {
		_, err := Run(t.Context(), f.root, Request{Action: "preview", ID: point.ID, Path: p})
		if err == nil || !strings.Contains(err.Error(), "previously ignored") {
			t.Fatal(p, err)
		}
	}
	if f.read("local.env") != "local" || f.read("private/key") != "value" {
		t.Fatal("lost excluded data")
	}
}

func TestIndexScopeAndFileTransitions(t *testing.T) {
	f := setup(t)
	point := f.run(Request{Action: "create"}).Point
	if err := f.root.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("a", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("a/b", "staged child\n")
	diff := f.run(Request{Action: "changes"})
	if !strings.Contains(diff.Text, "-start") || !strings.Contains(diff.Text, "+staged child") {
		t.Fatal(diff)
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "changes", Path: "a"}); err == nil {
		t.Fatal("recursive path")
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: point.ID}); err == nil {
		t.Fatal("approved directory removal")
	}
	f.git("add", "-A")
	for _, p := range []string{"a/b", "a"} {
		if err := f.root.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: point.ID, Path: "a"}); err == nil {
		t.Fatal("out of scope")
	}
	full := f.run(Request{Action: "preview", ID: point.ID})
	if f.git("show", ":a/b") != "staged child\n" {
		t.Fatal("index changed")
	}
	f.run(Request{Action: "restore", ID: point.ID, Plan: full.Digest, Confirm: true})
	if f.git("show", ":a") != "start\n" {
		t.Fatal("full index")
	}
	f.git("rm", "--cached", "a")
	f.git("add", "-N", "a")
	if _, err := Run(t.Context(), f.root, Request{Action: "create"}); err != errUnsupported {
		t.Fatal(err)
	}
}

func TestEnumerationFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root permissions")
	}
	f := setup(t)
	if err := f.root.Mkdir("hidden", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("hidden/user", "original")
	if err := f.root.Chmod("hidden", 0); err != nil {
		t.Fatal(err)
	}
	defer f.root.Chmod("hidden", 0700)
	if _, err := f.root.Open("hidden"); err == nil {
		t.Skip("privileged reader")
	}
	for _, action := range []string{"create", "status", "changes"} {
		if _, err := Run(t.Context(), f.root, Request{Action: action}); err == nil || !strings.Contains(err.Error(), "enumeration") {
			t.Fatal(action, err)
		}
	}
}

func TestPinnedFilesAndLimits(t *testing.T) {
	f := setup(t)
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if _, err = r.command(nil, nil, 3, "cat-file", "blob", "HEAD:a"); !errors.Is(err, errLimit) {
		t.Fatal("unbounded output", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	reader := cancellableReader{ctx, strings.NewReader("payload")}
	cancel()
	if _, err = io.ReadAll(reader); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	st, err := r.root.Lstat("a")
	if err != nil {
		t.Fatal(err)
	}
	f.write("other", "start\n")
	if err = r.root.Rename("other", "a"); err != nil {
		t.Fatal(err)
	}
	if unchangedPath(r.root, "a", st) {
		t.Fatal("missed replacement")
	}
	original := f.read(".git/index")
	if err = f.root.Rename(".git", "old-git"); err != nil {
		t.Fatal(err)
	}
	if err = f.root.Mkdir(".git", 0700); err != nil {
		t.Fatal(err)
	}
	f.write(".git/index", "other")
	data, err := r.meta.ReadFile("index")
	if err != nil || string(data) != original || r.checkLocation() == nil {
		t.Fatal("changed Git directory")
	}
}

func (p *Pages) cachedPatch() *patchBuffer {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cached
}

func TestPatchPages(t *testing.T) {
	f := setup(t)
	f.write("new", strings.Repeat("data\n", 5000))
	var pages Pages
	defer pages.Reset()
	q := Request{Action: "changes"}
	first, err := pages.Run(t.Context(), f.root, q)
	cached := pages.cachedPatch()
	if err != nil || cached == nil || len(cached.data) == 0 || first.Next == "" {
		t.Fatal(err)
	}
	q.Cursor = first.Next
	if _, err = pages.Run(t.Context(), f.root, q); err != nil || cached != pages.cachedPatch() {
		t.Fatal("rebuilt diff", err)
	}
	f.write("a", "updated")
	if _, err = pages.Run(t.Context(), f.root, q); err == nil {
		t.Fatal("accepted stale continuation")
	}
}

func TestSubmoduleIgnores(t *testing.T) {
	f := setup(t)
	src := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", src.dir, "child")
	f.git("commit", "-qm", "child")
	home := os.Getenv("HOME")
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[core]\nexcludesFile = ~/excluded\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "excluded"), []byte("local-only\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.write("child/local-only", "private")
	if !strings.Contains(f.run(Request{Action: "status"}).Text, "submodule_clean") || f.run(Request{Action: "status", Repo: "child"}).Text != "" {
		t.Fatal("inconsistent submodule ignores")
	}
}

func TestStageDuringCapture(t *testing.T) {
	f := setup(t)
	clean := f.run(Request{Action: "create"})
	f.write("next", "concurrent edit")
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	tools := t.TempDir()
	if err = os.Symlink(bin, filepath.Join(tools, "real-git")); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
case " $* " in
  *" ls-files --others --exclude-standard "*) real-git add next || exit 1;;
esac
exec real-git "$@"
`
	if err = os.WriteFile(filepath.Join(tools, "git"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	originalPath := os.Getenv("PATH")
	t.Setenv("PATH", tools+":"+os.Getenv("PATH"))
	if _, err = Run(t.Context(), f.root, Request{Action: "create"}); err != errChanged {
		t.Fatal("mixed capture", err)
	}
	t.Setenv("PATH", originalPath)
	if next := f.run(Request{Action: "create"}); next.Reused || next.State == clean.State {
		t.Fatal("reused clean state")
	}
}

func TestRestoreGuardsAcrossSubmodule(t *testing.T) {
	f := setup(t)
	src := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", src.dir, "child")
	before := f.run(Request{Action: "create"})
	q := Request{Action: "preview", ID: before.Point.ID, Path: "child/a"}
	if _, err := Run(t.Context(), f.root, q); err == nil || !strings.Contains(err.Error(), "submodule") {
		t.Fatal(err)
	}
	f.git("rm", "--cached", "-f", "child")
	if err := f.root.Remove("child/.git"); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), f.root, q); err == nil || !strings.Contains(err.Error(), "submodule") {
		t.Fatal(err)
	}
	if f.read("child/a") != "start\n" {
		t.Fatal("child changed")
	}
}

func TestDeepDirectoriesAndPreview(t *testing.T) {
	f := setup(t)
	if err := f.root.MkdirAll("deep/tree", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("deep/tree/c", "original")
	f.git("add", "deep")
	point := f.run(Request{Action: "create"})
	if err := f.root.RemoveAll("deep"); err != nil {
		t.Fatal(err)
	}
	f.write("deep", "replacement")
	diff := f.run(Request{Action: "changes"})
	if !strings.Contains(diff.Text, "-original") || !strings.Contains(diff.Text, "+replacement") {
		t.Fatal(diff.Text)
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: point.Point.ID}); err == nil {
		t.Fatal("approved a blocked path")
	}
}

func TestInterruptedDeletion(t *testing.T) {
	f := setup(t)
	point := f.run(Request{Action: "create"})
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	pending := filepath.Join(r.storage, ".deleted-"+point.Point.ID)
	if err = os.Rename(filepath.Join(r.storage, point.Point.ID), pending); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(pending, "record")); err != nil {
		t.Fatal(err)
	}
	if f.run(Request{Action: "list"}).Text != "[]" || f.run(Request{Action: "create"}).Reused {
		t.Fatal("published a partial point")
	}
	if _, err = os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestCheckpointRechecksReuse(t *testing.T) {
	f := setup(t)
	f.run(Request{Action: "create"})
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	s, err := r.capture()
	if err != nil {
		t.Fatal(err)
	}
	f.write("backup", "must not be missed")
	if _, _, err = r.create(s, "reuse"); err != errChanged {
		t.Fatal("reused stale state", err)
	}
}

func TestExplicitScopesAndIgnoredSiblings(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("output", 0700); err != nil {
		t.Fatal(err)
	}
	f.write(".gitignore", "*.log\n")
	f.write("output/build.log", "old")
	p := f.run(Request{Action: "create"}).Point
	f.write("output/code", "new")
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: p.ID, Path: "output"}); err == nil {
		t.Fatal("directory scope accepted")
	}
	q := Request{Action: "preview", ID: p.ID, Path: "output/code"}
	plan := f.run(q)
	q.Action = "restore"
	q.Confirm = true
	q.Plan = plan.Digest
	if f.run(q).State != p.State || f.read("output/build.log") != "old" {
		t.Fatal("ignored sibling")
	}
}

func TestLinkedTreeMetadata(t *testing.T) {
	f := setup(t)
	path := filepath.Join(t.TempDir(), "linked")
	f.git("worktree", "add", "-q", "--detach", path)
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r, err := open(t.Context(), root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	point, err := Run(t.Context(), root, Request{Action: "create"})
	if err != nil {
		t.Fatal(err)
	}
	if err = root.WriteFile("a", []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	q := Request{Action: "preview", ID: point.Point.ID}
	plan, err := Run(t.Context(), root, q)
	if err != nil {
		t.Fatal(err)
	}
	q.Action = "restore"
	q.Plan = plan.Digest
	q.Confirm = true
	if out, e := Run(t.Context(), root, q); e != nil || out.State != point.State {
		t.Fatal(e)
	}
	if err = root.WriteFile(".git", []byte("gitdir: "+filepath.Join(f.dir, ".git")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = r.capture(); err == nil {
		t.Fatal("used remapped metadata")
	}
}

func TestBranchAndSummary(t *testing.T) {
	f := setup(t)
	f.git("checkout", "-qb", "feature")
	p := f.run(Request{Action: "create"}).Point
	f.git("checkout", "-qb", "feature\u00a0")
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: p.ID}); err == nil {
		t.Fatal("normalized branch name")
	}
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if err = os.WriteFile(filepath.Join(r.storage, p.ID, "record"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.run(Request{Action: "list"}).Text, p.ID) {
		t.Fatal("summary not available")
	}
	if _, err = r.read(p.ID); err == nil {
		t.Fatal("accepted corrupt payload")
	}
}

func TestUnusablePointIsNotReused(t *testing.T) {
	f := setup(t)
	f.write("local", "unique content")
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	for _, damage := range []string{"missing", "corrupt", "record"} {
		p := f.run(Request{Action: "create"}).Point
		point := filepath.Join(r.storage, p.ID)
		oid := r.bytesID([]byte("unique content"))
		path := filepath.Join(point, "objects", oid[:2], oid[2:])
		if damage == "record" {
			path = filepath.Join(point, "record")
		}
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if damage != "missing" {
			if err = os.WriteFile(path, []byte("broken"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		fresh := f.run(Request{Action: "create"})
		if fresh.Reused || fresh.Point.ID == p.ID {
			t.Fatal(damage, "reused broken point")
		}
		if meta, err := r.summary(p.ID); err != nil || !meta.Damaged {
			t.Fatal("known damage not reflected in listing", damage, err)
		}
		f.run(Request{Action: "delete", ID: p.ID, Confirm: true})
		if _, err = os.Stat(point); !os.IsNotExist(err) {
			t.Fatal("not deleted", err)
		}
		f.write("local", "changed")
		preview := f.run(Request{Action: "preview", ID: fresh.Point.ID})
		f.run(Request{Action: "restore", ID: fresh.Point.ID, Confirm: true, Plan: preview.Digest})
		if f.read("local") != "unique content" {
			t.Fatal(damage)
		}
	}
}

func TestRestoreIntoNewIgnoreRule(t *testing.T) {
	f := setup(t)
	f.write("settings", "local")
	p := f.run(Request{Action: "create"}).Point
	if err := f.root.Remove("settings"); err != nil {
		t.Fatal(err)
	}
	f.write(".gitignore", "settings\n")
	q := Request{Action: "preview", Path: "settings", ID: p.ID}
	plan := f.run(q)
	q.Action = "restore"
	q.Plan = plan.Digest
	q.Confirm = true
	f.run(q)
	if f.read("settings") != "local" || f.read(".gitignore") != "settings\n" {
		t.Fatal("ignored restore")
	}
}

func TestNestedModuleStatus(t *testing.T) {
	f := setup(t)
	child := setup(t)
	grand := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", child.dir, "child")
	f.git("-C", "child", "-c", "protocol.file.allow=always", "submodule", "add", "-q", grand.dir, "grand")
	f.git("-C", "child", "-c", "user.email=test@example.invalid", "-c", "user.name=Tester", "commit", "-qm", "grandchild")
	f.git("add", "child")
	f.git("commit", "-qm", "child")
	initial := f.run(Request{Action: "create"})
	if !strings.Contains(f.run(Request{Action: "status"}).Text, "submodule_clean") {
		t.Fatal("initial submodule status")
	}
	f.write("child/grand/a", "changed\n")
	status := f.run(Request{Action: "status"})
	if !strings.Contains(status.Text, "submodule_modified") || status.State == initial.State {
		t.Fatal(status)
	}
	for _, id := range []string{"", initial.Point.ID} {
		if _, err := Run(t.Context(), f.root, Request{Action: "changes", ID: id, Path: "child/grand/a"}); err == nil || !strings.Contains(err.Error(), "submodule") {
			t.Fatal(err)
		}
	}
	if !strings.Contains(f.run(Request{Action: "changes", Repo: "child/grand", Path: "a"}).Text, "+changed") {
		t.Fatal("missing change")
	}
}

func TestIndexOnlyConflict(t *testing.T) {
	f := setup(t)
	f.write("ignored", "staged")
	f.git("add", "-f", "ignored")
	if err := f.root.Remove("ignored"); err != nil {
		t.Fatal(err)
	}
	p := f.run(Request{Action: "create"}).Point
	f.git("reset", "--", "ignored")
	f.write("ignored", "user")
	before := f.read(".git/index")
	for _, path := range []string{"", "ignored"} {
		if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: p.ID, Path: path}); err == nil || !strings.Contains(err.Error(), "index restoration") {
			t.Fatal(err)
		}
	}
	if f.read(".git/index") != before || f.read("ignored") != "user" {
		t.Fatal("preflight side effects")
	}
}

func TestDamagedSummaryIsolated(t *testing.T) {
	f := setup(t)
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	for _, missing := range []bool{true, false} {
		p := f.run(Request{Action: "create"}).Point
		path := filepath.Join(r.storage, p.ID, "summary")
		if missing {
			err = os.Remove(path)
		} else {
			err = os.WriteFile(path, []byte("damaged"), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if fresh := f.run(Request{Action: "create"}); fresh.Reused || fresh.Point.ID == p.ID {
			t.Fatal("reused broken summary")
		}
		if got := f.run(Request{Action: "list"}); !strings.Contains(got.Text, `"damaged":true`) || !strings.Contains(got.Text, p.ID) {
			t.Fatal(got)
		}
		f.run(Request{Action: "delete", ID: p.ID, Confirm: true})
		if got := f.run(Request{Action: "list"}); strings.Contains(got.Text, p.ID) {
			t.Fatal(got)
		}
	}
}

func TestGitAlternatePaths(t *testing.T) {
	f := setup(t)
	t.Setenv("HOME", filepath.Join(t.TempDir(), "home:\u00a0quoted\"path"))
	if err := os.Mkdir(os.Getenv("HOME"), 0700); err != nil {
		t.Fatal(err)
	}
	f.write("a", "edited\n")
	p := f.run(Request{Action: "create"}).Point
	f.write("a", "another\n")
	if !strings.Contains(f.run(Request{Action: "changes", ID: p.ID}).Text, "-edited") {
		t.Fatal("missing changes")
	}
	plan := f.run(Request{Action: "preview", ID: p.ID})
	f.run(Request{Action: "restore", ID: p.ID, Confirm: true, Plan: plan.Digest})
	if f.read("a") != "edited\n" {
		t.Fatal("missing restore")
	}
}

func TestEmbeddedRepository(t *testing.T) {
	f := setup(t)
	f.git("init", "-q", "child")
	f.write("child/original", "user")
	f.git("-C", "child", "add", ".")
	f.git("-C", "child", "-c", "user.email=a@example.invalid", "-c", "user.name=Tester", "commit", "-qm", "base")
	f.write("a", "parent")
	if got := f.run(Request{Action: "status"}); !strings.Contains(got.Text, "submodule_embedded") {
		t.Fatal(got)
	}
	if got := f.run(Request{Action: "changes", Path: "a"}); !strings.Contains(got.Text, "+parent") {
		t.Fatal(got)
	}
	p := f.run(Request{Action: "create"}).Point
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: p.ID, Path: "child/original"}); err == nil {
		t.Fatal("crossed embedded repository")
	}
	f.write(".gitignore", "child/\n")
	ignored := f.run(Request{Action: "create"}).Point
	if err := f.root.RemoveAll("child/.git"); err != nil {
		t.Fatal(err)
	}
	f.write(".gitignore", "")
	for _, point := range []string{p.ID, ignored.ID} {
		for _, path := range []string{"", "child/original"} {
			if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: point, Path: path}); err == nil {
				t.Fatal("would erase a former child", point, path)
			}
		}
	}
	if f.read("child/original") != "user" {
		t.Fatal("lost child content")
	}
}

func TestEmbeddedRepositoryAtTrackedPath(t *testing.T) {
	for _, kind := range []string{"file", "ignored replacement of symlink"} {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			if kind != "file" {
				if err := f.root.Remove("a"); err != nil {
					t.Fatal(err)
				}
				if err := f.root.Symlink("b", "a"); err != nil {
					t.Fatal(err)
				}
				f.git("add", "a")
				f.write(".git/info/exclude", "a/\n")
			}
			if err := f.root.Remove("a"); err != nil {
				t.Fatal(err)
			}
			deleted := f.run(Request{Action: "create"}).Point
			f.git("clone", "-q", "--no-local", f.dir, "a")
			f.write("a/local", "child edit")
			index := f.read(".git/index")
			point := f.run(Request{Action: "create"}).Point
			if point.ID == deleted.ID || !strings.Contains(f.run(Request{Action: "status"}).Text, "submodule_embedded") {
				t.Error("treated a child repository as a deleted file")
			}
			if got := f.run(Request{Action: "status", Repo: "a"}); !strings.Contains(got.Text, "local") {
				t.Fatal("child not independently accessible")
			}
			plan := f.run(Request{Action: "preview", ID: point.ID})
			if err := os.Rename(filepath.Join(f.dir, "a/.git"), filepath.Join(t.TempDir(), "git")); err != nil {
				t.Fatal(err)
			}
			f.write(".git/info/exclude", "")
			for _, q := range []Request{
				{Action: "preview", ID: point.ID},
				{Action: "preview", ID: point.ID, Path: "a/local"},
				{Action: "restore", ID: point.ID, Plan: plan.Digest, Confirm: true},
				{Action: "scope", ID: point.ID, Path: "a/local"},
				{Action: "changes", ID: point.ID, Path: "a/local"},
			} {
				if _, err := Run(t.Context(), f.root, q); err == nil || !strings.Contains(err.Error(), "boundary") {
					t.Errorf("%s %q lost the saved child boundary: %v", q.Action, q.Path, err)
				}
			}
			f.write("b", "parent edit")
			one := f.run(Request{Action: "preview", ID: point.ID, Path: "b"})
			f.run(Request{Action: "restore", ID: point.ID, Path: "b", Plan: one.Digest, Confirm: true})
			if f.read("b") != "B\n" || f.read("a/a") != "start\n" || f.read("a/local") != "child edit" || f.read(".git/index") != index {
				t.Fatal("unrelated restore changed the child or parent index")
			}
		})
	}
}

func TestRestoreMixedFileShapes(t *testing.T) {
	f := setup(t)
	if err := f.root.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("a", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("a/b", "work")
	p := f.run(Request{Action: "create"}).Point
	f.git("rm", "--cached", "a")
	if err := f.root.RemoveAll("a"); err != nil {
		t.Fatal(err)
	}
	plan := f.run(Request{Action: "preview", ID: p.ID})
	out := f.run(Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
	if out.State != p.State || f.read("a/b") != "work" || f.git("show", ":a") != "start\n" {
		t.Fatal("mixed shape restore")
	}
}

func TestNewHiddenRepositoryBoundary(t *testing.T) {
	f := setup(t)
	if err := f.root.MkdirAll("child/dir", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("child/dir/a", "original")
	p := f.run(Request{Action: "create"}).Point
	if err := f.root.RemoveAll("child"); err != nil {
		t.Fatal(err)
	}
	f.write(".gitignore", "child/\n")
	preview := f.run(Request{Action: "preview", ID: p.ID, Path: "child/dir/a"})
	f.git("init", "-q", "child")
	for _, id := range []string{"", p.ID} {
		if _, err := Run(t.Context(), f.root, Request{Action: "changes", ID: id, Path: "child/dir/a"}); err == nil || !strings.Contains(err.Error(), "boundary") {
			t.Fatal("crossed live child", err)
		}
	}
	for _, scope := range []string{"child/dir/a", ""} {
		if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: p.ID, Path: scope}); err == nil || !strings.Contains(err.Error(), "boundary") {
			t.Fatal(scope, err)
		}
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Path: "child/dir/a", Plan: preview.Digest, Confirm: true}); err == nil {
		t.Fatal("crossed a new boundary")
	}
	if _, err := f.root.Stat("child/dir"); !os.IsNotExist(err) {
		t.Fatal("created a directory in independent repository", err)
	}
}

func TestScanBufferReuse(t *testing.T) {
	f := setup(t)
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if _, _, err = r.file("a", false); err != nil {
		t.Fatal(err)
	}
	first := &r.scanBuffer[0]
	if _, _, err = r.file("b", false); err != nil || first != &r.scanBuffer[0] {
		t.Fatal("buffer not reused", err)
	}
}

func TestStorageMustRemainOutsideGrant(t *testing.T) {
	for _, which := range []string{"home", "temporary"} {
		t.Run(which, func(t *testing.T) {
			f := setup(t)
			if err := f.root.Mkdir("internal", 0700); err != nil {
				t.Fatal(err)
			}
			if which == "home" {
				local := filepath.Join(os.Getenv("HOME"), ".local")
				if err := os.Mkdir(local, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(f.dir, "internal"), filepath.Join(local, "state")); err != nil {
					t.Fatal(err)
				}
			} else {
				scratch := filepath.Join(t.TempDir(), "tmp")
				if err := os.Symlink(filepath.Join(f.dir, "internal"), scratch); err != nil {
					t.Fatal(err)
				}
				t.Setenv("TMPDIR", scratch)
			}
			for _, act := range []string{"create", "changes"} {
				if _, err := Run(t.Context(), f.root, Request{Action: act}); err == nil || !strings.Contains(err.Error(), "inside the project") {
					t.Fatal(act, err)
				}
			}
			entries, err := os.ReadDir(filepath.Join(f.dir, "internal"))
			if err != nil || len(entries) > 0 {
				t.Fatal(entries, err)
			}
		})
	}
}

func TestRestoreSymlinkReplacingStagedDirectory(t *testing.T) {
	f := setup(t)
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "file"), []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Symlink(target, "a"); err != nil {
		t.Fatal(err)
	}
	f.git("add", "a")
	p := f.run(Request{Action: "create"}).Point
	if err := f.root.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("a", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("a/file", "new")
	f.git("add", "-A")
	if err := f.root.RemoveAll("a"); err != nil {
		t.Fatal(err)
	}
	plan := f.run(Request{Action: "preview", ID: p.ID})
	out := f.run(Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
	if out.State != p.State || f.git("show", ":a") != target {
		t.Fatal("index or worktree not restored")
	}
	if data, err := os.ReadFile(filepath.Join(target, "file")); err != nil || string(data) != "untouched" {
		t.Fatal("followed link", err)
	}
}

func TestRestoreOnlyStagedChildOfFormerSymlink(t *testing.T) {
	f := setup(t)
	if err := f.root.Symlink("b", "d"); err != nil {
		t.Fatal(err)
	}
	f.git("add", "d")
	p := f.run(Request{Action: "create"}).Point
	if err := f.root.Remove("d"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("d", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("d/file", "staged\n")
	f.git("add", "-A")
	plan := f.run(Request{Action: "preview", ID: p.ID, Path: "d/file"})
	f.run(Request{Action: "restore", ID: p.ID, Path: "d/file", Plan: plan.Digest, Confirm: true})
	if info, err := f.root.Lstat("d"); err != nil || !info.IsDir() {
		t.Fatal("replaced unselected ancestor", err)
	}
	if _, err := f.root.Stat("d/file"); !os.IsNotExist(err) || f.git("ls-files", "--", "d") != "" || f.read("b") != "B\n" {
		t.Fatal("incorrect scope", err)
	}
}

func TestTrackedParentPathsInNewRepository(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("child", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("child/file", "parent\n")
	f.git("add", "child/file")
	f.git("commit", "-qm", "parent file")
	f.git("init", "-q", "child")
	f.write("child/file", "child content\n")
	for _, action := range []string{"status", "changes", "create"} {
		_, err := Run(t.Context(), f.root, Request{Action: action})
		if !errors.Is(err, errNested) {
			t.Fatal(action, err)
		}
	}
	if !strings.Contains(f.run(Request{Action: "changes", Repo: "child"}).Text, "+child content") {
		t.Fatal("independent child change missing")
	}
}

func TestRestoreIgnoreRuleExposesPreservedFiles(t *testing.T) {
	f := setup(t)
	p := f.run(Request{Action: "create"}).Point
	f.write(".gitignore", "ignored\nbuild.log\n")
	f.write("build.log", "preserve")
	plan := f.run(Request{Action: "preview", ID: p.ID})
	out := f.run(Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
	if out.Exposed != 1 || f.read(".gitignore") != "ignored\n" || f.read("build.log") != "preserve" ||
		f.git("ls-files", "--others", "--exclude-standard") != "build.log\n" || out.State != f.run(Request{Action: "status"}).State {
		t.Fatal(out)
	}
}

func TestCachedChangesRecheckIgnoredRepository(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("child", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("child/file", strings.Repeat("text\n", 5000))
	p := f.run(Request{Action: "create"}).Point
	if err := f.root.Remove("child/file"); err != nil {
		t.Fatal(err)
	}
	f.write(".gitignore", "ignored\nchild/\n")
	var pages Pages
	defer pages.Reset()
	q := Request{Action: "changes", ID: p.ID, Path: "child/file"}
	first, err := pages.Run(t.Context(), f.root, q)
	if err != nil || first.Next == "" {
		t.Fatal("expected multiple pages", err)
	}
	f.git("init", "-q", "child")
	q.Cursor = first.Next
	if _, err = pages.Run(t.Context(), f.root, q); !errors.Is(err, errNested) {
		t.Fatal("cached page crossed a new boundary", err)
	}
}

func TestCaseFoldedEnumeration(t *testing.T) {
	f := setup(t)
	f.write("A", "untracked")
	if f.read("a") == "untracked" {
		t.Skip("requires distinct case-sensitive paths")
	}
	f.git("config", "--global", "core.ignoreCase", "yes")
	if got := f.git("ls-files", "--others", "--exclude-standard"); got != "" {
		t.Logf("Git enumerated %q with ignoreCase", got)
	}
	for _, action := range []string{"status", "changes", "create"} {
		if _, err := Run(t.Context(), f.root, Request{Action: action}); err == nil || !strings.Contains(err.Error(), "core.ignoreCase") {
			t.Errorf("%s failed to reject case folding: %v", action, err)
		}
	}
	f.git("config", "core.ignoreCase", "false")
	if out := f.run(Request{Action: "changes"}); !strings.Contains(out.Text, "+untracked") {
		t.Fatal("missing distinct untracked file")
	}
	p := f.run(Request{Action: "create"}).Point
	f.git("config", "core.ignoreCase", "on")
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: p.ID}); err == nil || !strings.Contains(err.Error(), "core.ignoreCase") {
		t.Fatal("case-folded preview", err)
	}
	if f.read("A") != "untracked" || f.read("a") != "start\n" {
		t.Fatal("affected distinct names")
	}
}

func TestReuseRequiresHeadObjects(t *testing.T) {
	f := setup(t)
	q := Request{Action: "create"}
	first := f.run(q)
	if !f.run(q).Reused {
		t.Fatal("expected healthy point to be reused")
	}
	oid := strings.TrimSpace(f.git("rev-parse", "HEAD:a"))
	object := ".git/objects/" + oid[:2] + "/" + oid[2:]
	if err := f.root.Rename(object, ".git/saved-object"); err != nil {
		t.Fatal(err)
	}
	if result, err := Run(t.Context(), f.root, q); err == nil || result.Reused {
		t.Fatal("accepted missing HEAD blob", result, err)
	}
	if err := f.root.Rename(".git/saved-object", object); err != nil {
		t.Fatal(err)
	}
	if result := f.run(q); !result.Reused || result.Point.ID != first.Point.ID {
		t.Fatal("damaged saved point", result)
	}
}

func TestUnchangedIgnoredFileNeedsNoReplacement(t *testing.T) {
	f := setup(t)
	f.write("build.log", "kept")
	before, err := f.root.Stat("build.log")
	if err != nil {
		t.Fatal(err)
	}
	p := f.run(Request{Action: "create"}).Point
	const rule = "ignored\nbuild.log\n"
	f.write(".gitignore", rule)
	plan := f.run(Request{Action: "preview", ID: p.ID})
	if strings.Contains(plan.Text, "build.log") || !strings.Contains(plan.Text, ".gitignore") {
		t.Fatal(plan.Text)
	}
	q := Request{Action: "restore", ID: p.ID, Confirm: true, Plan: plan.Digest}
	f.write("build.log", "user")
	for _, req := range []Request{{Action: "preview", ID: p.ID}, q} {
		if _, err := Run(t.Context(), f.root, req); err == nil || f.read(".gitignore") != rule || f.read("build.log") != "user" {
			t.Fatal("ignored conflicting content", err)
		}
	}
	f.write("build.log", "kept")
	if out := f.run(q); out.State != p.State || out.Exposed != 0 {
		t.Fatal(out)
	}
	if after, err := f.root.Stat("build.log"); err != nil || !os.SameFile(before, after) || f.read("build.log") != "kept" {
		t.Fatal("replaced unchanged path", err)
	}
}

func TestRepositoryDiscoveryTraversal(t *testing.T) {
	f := setup(t)
	for _, p := range []string{"missing/child", "a/child"} {
		if f.run(Request{Action: "status", Repo: p}).Available {
			t.Fatal(p)
		}
	}
	if err := f.root.Mkdir("private", 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("private/child", 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Chmod("private", 0); err != nil {
		t.Fatal(err)
	}
	defer f.root.Chmod("private", 0700)
	if _, err := f.root.Stat("private/child"); !errors.Is(err, os.ErrPermission) {
		t.Skip("requires non-privileged traversal")
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "status", Repo: "private/child"}); !errors.Is(err, os.ErrPermission) {
		t.Fatal("lost traversal error", err)
	}
}

func TestHardLinkedIgnoredAlias(t *testing.T) {
	f := setup(t)
	if err := f.root.Link("a", "ignored"); err != nil {
		t.Fatal(err)
	}
	saved := f.run(Request{Action: "create"}).Point
	f.write("a", "changed")
	diff := f.run(Request{Action: "changes", ID: saved.ID})
	if f.read("ignored") != "changed" || !strings.Contains(diff.Text, "+changed") || strings.Contains(diff.Text, "ignored") {
		t.Fatal(diff)
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", ID: saved.ID}); err == nil || f.read("ignored") != "changed" {
		t.Fatal("accepted replacement of hard link", err)
	}
}

func TestPatchMustIncludeEveryCapturedFile(t *testing.T) {
	f := setup(t)
	f.git("config", "core.protectNTFS", "true")
	f.write("git~1", "must appear\n")
	p := f.run(Request{Action: "create"}).Point
	if !strings.Contains(f.run(Request{Action: "status"}).Text, "git~1") {
		t.Fatal("untracked test path not captured")
	}
	assertComplete := func(q Request, expected string) {
		t.Helper()
		o, err := Run(t.Context(), f.root, q)
		if err == nil && !strings.Contains(o.Text, expected) {
			t.Errorf("accepted incomplete diff: %s", o.Text)
		}
		if err != nil && !strings.Contains(err.Error(), "incomplete") && !strings.Contains(err.Error(), "git update-index failed") {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"", "git~1"} {
		assertComplete(Request{Action: "changes", Path: path}, "+must appear")
	}
	if err := f.root.Remove("git~1"); err != nil {
		t.Fatal(err)
	}
	assertComplete(Request{Action: "changes", ID: p.ID}, "-must appear")
	if err := f.root.Symlink("a", ".gitmodules"); err != nil {
		t.Fatal(err)
	}
	assertComplete(Request{Action: "changes"}, ".gitmodules")
}

func TestRelocatedGitMetadata(t *testing.T) {
	for _, layout := range []string{"internal", "objects", "external"} {
		t.Run(layout, func(t *testing.T) {
			f := setup(t)
			switch layout {
			case "internal":
				f.git("init", "-q", "--separate-git-dir="+filepath.Join(f.dir, ".metadata"))
			case "objects":
				if err := f.root.Rename(".git/objects", ".data"); err != nil {
					t.Fatal(err)
				}
				if err := f.root.Symlink("../.data", ".git/objects"); err != nil {
					t.Fatal(err)
				}
			case "external":
				f.git("init", "-q", "--separate-git-dir="+filepath.Join(t.TempDir(), "meta"))
			}
			f.write(".gitignore", "*.lock\n")
			f.git("branch", "keep")
			ref := f.git("rev-parse", "keep")
			if layout == "external" {
				point := f.run(Request{Action: "create"}).Point
				f.git("branch", "new")
				f.write("a", "after")
				preview := f.run(Request{Action: "preview", ID: point.ID})
				f.run(Request{Action: "restore", ID: point.ID, Plan: preview.Digest, Confirm: true})
				if f.git("rev-parse", "new") != ref || f.read("a") != "start\n" {
					t.Fatal("affected branch or missed content")
				}
				return
			}
			if !strings.Contains(f.git("ls-files", "--others", "--exclude-standard"), ".") {
				t.Fatal("metadata not exposed")
			}
			for _, action := range []string{"status", "create", "changes"} {
				if _, err := Run(t.Context(), f.root, Request{Action: action}); err == nil || !strings.Contains(err.Error(), "Git metadata") {
					t.Errorf("%s did not reject exposed metadata: %v", action, err)
				}
			}
			if f.git("rev-parse", "keep") != ref {
				t.Fatal("affected branch")
			}
		})
	}
}

func TestChildWithSeparateGitDirectory(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("admin", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("admin/old", "parent")
	p := f.run(Request{Action: "create"}).Point
	if err := f.root.RemoveAll("admin"); err != nil {
		t.Fatal(err)
	}
	f.write(".gitignore", "admin/\nchild/\n")
	plan := f.run(Request{Action: "preview", ID: p.ID})
	f.git("init", "-q", "--separate-git-dir="+filepath.Join(f.dir, "admin"), "child")
	f.write("child/code", "user")
	f.git("-C", "child", "add", ".")
	f.git("-C", "child", "-c", "user.name=Tester", "-c", "user.email=a@example.invalid", "commit", "-qm", "child")
	head := f.git("-C", "child", "rev-parse", "HEAD")
	for _, req := range []Request{
		{Action: "preview", ID: p.ID}, {Action: "restore", ID: p.ID, Confirm: true, Plan: plan.Digest},
		{Action: "changes", ID: p.ID, Path: "admin/old"},
	} {
		if _, err := Run(t.Context(), f.root, req); !errors.Is(err, errNested) {
			t.Errorf("entered hidden Git directory %s: %v", req.Action, err)
		}
	}
	if _, err := f.root.Stat("admin/old"); !os.IsNotExist(err) {
		t.Fatal("changed metadata")
	}
	f.write(".gitignore", "")
	for _, action := range []string{"status", "changes", "create"} {
		if _, err := Run(t.Context(), f.root, Request{Action: action}); !errors.Is(err, errNested) {
			t.Errorf("included child metadata %s: %v", action, err)
		}
	}
	if f.run(Request{Action: "status", Repo: "child"}).Head != strings.TrimSpace(head) || f.git("-C", "child", "show", "HEAD:code") != "user" {
		t.Fatal("child state changed")
	}
}

func TestHeadObjectWithIncorrectContents(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		f := setup(t)
		q := Request{Action: "create"}
		if reuse {
			f.run(q)
		}
		f.write("replacement", "wrong\n")
		alt := strings.TrimSpace(f.git("hash-object", "-w", "--", "replacement"))
		if err := f.root.Remove("replacement"); err != nil {
			t.Fatal(err)
		}
		id := strings.TrimSpace(f.git("rev-parse", "HEAD:a"))
		path := ".git/objects/" + id[:2] + "/" + id[2:]
		data, err := f.root.ReadFile(".git/objects/" + alt[:2] + "/" + alt[2:])
		if err != nil {
			t.Fatal(err)
		}
		if err := f.root.Rename(path, ".git/saved"); err != nil {
			t.Fatal(err)
		}
		if err := f.root.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if f.git("cat-file", "-s", id) != "6\n" {
			t.Fatal("expected plausible object header")
		}
		if result, err := Run(t.Context(), f.root, q); err == nil || result.Reused {
			t.Fatal("accepted incorrect HEAD bytes", reuse, err)
		}
		if err := f.root.Rename(".git/saved", path); err != nil {
			t.Fatal(err)
		}
		if result := f.run(q); result.Reused != reuse {
			t.Fatal("bad healthy reuse")
		}
	}
}

func TestValidJSONWithDamagedSummary(t *testing.T) {
	f := setup(t)
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	for _, name := range []string{"created_unix", "bytes"} {
		p := f.run(Request{Action: "create"}).Point
		file := filepath.Join(r.storage, p.ID, "summary")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(data, &raw); err != nil {
			t.Fatal(err)
		}
		raw[name] = json.RawMessage("1")
		data, err = json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		f.write("a", name)
		f.run(Request{Action: "create"})
		m, err := r.summary(p.ID)
		if err != nil || !m.Damaged {
			t.Fatal("pruned or accepted damaged summary", name, err)
		}
		f.run(Request{Action: "delete", ID: p.ID, Confirm: true})
	}
}

func TestReuseRequiresLiveStagedData(t *testing.T) {
	f := setup(t)
	f.write("a", "saved in index")
	f.git("add", "a")
	f.write("a", "different worktree")
	q := Request{Action: "create"}
	p := f.run(q).Point
	id := strings.TrimSpace(f.git("rev-parse", ":a"))
	path := ".git/objects/" + id[:2] + "/" + id[2:]
	if err := f.root.Rename(path, ".git/saved-object"); err != nil {
		t.Fatal(err)
	}
	if out, err := Run(t.Context(), f.root, q); err == nil || out.Reused {
		t.Fatal("accepted missing staged data", err)
	}
	if list := f.run(Request{Action: "list"}); strings.Contains(list.Text, `"damaged":true`) {
		t.Fatal("healthy private backup quarantined")
	}
	if err := f.root.Rename(".git/saved-object", path); err != nil {
		t.Fatal(err)
	}
	if got := f.run(q); !got.Reused || got.Point.ID != p.ID {
		t.Fatal("failed to reuse after object repair")
	}
}

func TestStorageBelowTraversalOnlyParent(t *testing.T) {
	for _, link := range []bool{false, true} {
		f := setup(t)
		ancestor := t.TempDir()
		base := filepath.Join(ancestor, "account")
		if err := os.Mkdir(base, 0700); err != nil {
			t.Fatal(err)
		}
		if link {
			if err := os.Symlink(base, filepath.Join(os.Getenv("HOME"), ".local")); err != nil {
				t.Fatal(err)
			}
		} else {
			t.Setenv("HOME", base)
		}
		if err := os.Chmod(ancestor, 0111); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(ancestor, 0700)
		q := Request{Action: "create"}
		p := f.run(q).Point
		if next := f.run(q); !next.Reused || next.Point.ID != p.ID {
			t.Fatal("unable to reuse")
		}
	}
}

func TestHeadDistinguishesGitFailures(t *testing.T) {
	f := setup(t)
	q := Request{Action: "status"}
	attached := f.run(q)
	if attached.Branch == "" || attached.Head == "" {
		t.Fatal("missing attached branch")
	}
	path := os.Getenv("PATH")
	gitShim(t, `case " $* " in
    *" symbolic-ref "*) exit 128 ;;
esac
exec real-git "$@"
`)
	if _, err := Run(t.Context(), f.root, q); err == nil {
		t.Fatal("mistook failed symbolic-ref for detached HEAD")
	}
	t.Setenv("PATH", path)
	f.git("checkout", "-q", "--detach")
	if out := f.run(q); out.Branch != "" || out.Head != attached.Head {
		t.Fatal(out)
	}
	f.git("checkout", "-q", "--orphan", "fresh")
	if out := f.run(q); out.Branch != "refs/heads/fresh" || out.Head != "" {
		t.Fatal(out)
	}
	gitShim(t, `case " $* " in
    *" rev-parse "*" HEAD "*) exit 128 ;;
esac
exec real-git "$@"
`)
	if _, err := Run(t.Context(), f.root, q); err == nil {
		t.Fatal("mistook failed rev-parse for unborn HEAD")
	}
}

func TestIdlePatchExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p Pages
		p.save(&patchBuffer{data: []byte("first")})
		time.Sleep(time.Minute)
		second := &patchBuffer{data: []byte("second")}
		p.save(second)
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if p.cachedPatch() != second {
			t.Fatal("evicted replacement")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if p.cachedPatch() != nil {
			t.Fatal("retained idle patch")
		}
		p.save(&patchBuffer{data: []byte("third")})
		p.Reset()
		if p.cachedPatch() != nil {
			t.Fatal("retained patch after release")
		}
	})
}

func TestStorageIntermediateLink(t *testing.T) {
	for _, when := range []string{"preview", "publication"} {
		t.Run(when, func(t *testing.T) {
			f := setup(t)
			id := f.run(Request{Action: "create"}).Point.ID
			f.write("a", "changed")
			before := f.read(".git/index")
			home := os.Getenv("HOME")
			local := filepath.Join(home, ".local")
			if err := os.Rename(local, local+"-real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(".local-real", local); err != nil {
				t.Fatal(err)
			}
			if err := f.root.Symlink(local+"-real", "bridge"); err != nil {
				t.Fatal(err)
			}
			q := Request{Action: "preview", ID: id}
			plan := f.run(q)
			if !strings.Contains(plan.Text, "bridge") {
				t.Fatal(plan.Text)
			}
			if when == "preview" {
				if err := os.Remove(local); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(f.dir, "bridge"), local); err != nil {
					t.Fatal(err)
				}
				if _, err := Run(t.Context(), f.root, q); err == nil {
					t.Error("approved removal of a storage link")
				}
			} else {
				gitShim(t, `if test -e .git/index.lock && ! test -f "$HOME/switched"; then
    ln -sfn "$(pwd)/bridge" "$HOME/.local" || exit 1
    touch "$HOME/switched"
fi
exec real-git "$@"
`)
			}
			_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: id, Plan: plan.Digest, Confirm: true})
			if link, e := os.Readlink(local); e != nil || link != filepath.Join(f.dir, "bridge") {
				t.Fatal("storage path did not change", link, e)
			}
			if err == nil || f.read("a") != "changed" || f.read(".git/index") != before {
				t.Fatal("changed a storage link or other files", err)
			}
			if list := f.run(Request{Action: "list"}); !strings.Contains(list.Text, id) {
				t.Fatal("checkpoint inaccessible", list.Text)
			}
			f.run(Request{Action: "preview", ID: id, Path: "a"})
		})
	}
}

func TestCheckpointCreationOrder(t *testing.T) {
	f := setup(t)
	first := f.run(Request{Action: "create"}).Point.ID
	f.write("a", "second")
	second := f.run(Request{Action: "create"}).Point.ID
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	// Preserve the actual summaries' ordering data, but force a tie in
	// wall-clock seconds and IDs that would sort in the wrong order.
	now := time.Now()
	for i, id := range []string{first, second} {
		meta, err := r.summary(id)
		if err != nil {
			t.Fatal(err)
		}
		meta.ID = strings.Repeat([]string{"a", "z"}[i], 26)
		meta.Created, meta.Size = now.Unix(), 100
		meta.Checksum = meta.checksum()
		b, err := json.Marshal(meta)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(r.storage, meta.ID)
		if err := os.Rename(filepath.Join(r.storage, id), dir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "summary"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := r.list()
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	if err := r.trim(list, "", maxStore-100, now); err != nil {
		t.Fatal(err)
	}
	if left, err := r.list(); err != nil || len(left) != 1 || left[0].ID != strings.Repeat("z", 26) {
		t.Fatal("newer checkpoint was pruned", left, err)
	}
}
