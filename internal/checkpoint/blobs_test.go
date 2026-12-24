package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExposedRefStorage(t *testing.T) {
	for _, name := range []string{"refs", "refs/heads", "logs/refs", "packed-refs"} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			if name == "packed-refs" {
				f.git("pack-refs", "--all")
			}
			point := f.run(Request{Action: "create"}).Point
			f.write("a", "user")
			preview := f.run(Request{Action: "preview", ID: point.ID})
			from := filepath.Join(f.dir, ".git", name)
			exposed := filepath.Join(f.dir, "relocated")
			if err := os.Rename(from, exposed); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(exposed, from); err != nil {
				t.Fatal(err)
			}
			f.git("branch", "keep")
			ref := f.git("rev-parse", "keep")
			for _, q := range []Request{
				{Action: "status"}, {Action: "create"}, {Action: "changes"},
				{Action: "preview", ID: point.ID}, {Action: "restore", ID: point.ID, Plan: preview.Digest, Confirm: true},
			} {
				if _, err := Run(t.Context(), f.root, q); err == nil || !strings.Contains(err.Error(), "Git metadata") {
					t.Errorf("failed to reject %s: %v", q.Action, err)
				}
			}
			if f.git("rev-parse", "keep") != ref || f.read("a") != "user" {
				t.Fatal("changed branch or worktree")
			}
		})
	}
}

func TestRestoreUnderWorkerDeadline(t *testing.T) {
	f := setup(t)
	const count = 650
	for i := range count {
		f.write(fmt.Sprintf("file-%04d", i), fmt.Sprintf("saved %d\n", i))
	}
	f.git("add", ".")
	f.git("commit", "-qm", "many files")
	f.write("a", "saved in index")
	f.git("add", "a")
	f.write("a", "saved on disk")
	p := f.run(Request{Action: "create"}).Point
	for i := range count {
		f.write(fmt.Sprintf("file-%04d", i), "other")
	}
	f.write("a", "other")
	f.git("add", ".")
	plan := f.run(Request{Action: "preview", ID: p.ID})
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
    *" cat-file "*) echo read >> "$HOME/count" ;;
    *" hash-object "*) echo write >> "$HOME/count" ;;
esac
exec real-git "$@"
`
	if err = os.WriteFile(filepath.Join(tools, "git"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tools+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	start := time.Now()
	out, err := Run(ctx, f.root, Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
	t.Log("restore duration", time.Since(start))
	if err != nil || out.State != p.State || f.git("show", ":a") != "saved in index" || f.read("a") != "saved on disk" {
		t.Fatal("restore failed", err)
	}
	counts, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), "count"))
	if err != nil || string(counts) != "read\nwrite\nread\n" {
		t.Fatal("expected batch read, import and repository verification", len(counts), err)
	}
}

func TestMissingBlobAbortsBeforePublishing(t *testing.T) {
	f := setup(t)
	f.write("z", "private")
	p := f.run(Request{Action: "create"}).Point
	f.write("a", "changed")
	f.write("z", "later")
	f.git("add", "a")
	plan := f.run(Request{Action: "preview", ID: p.ID})
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	id := r.bytesID([]byte("private"))
	if err := os.Remove(filepath.Join(r.storage, p.ID, "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
	_, err = Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
	if err == nil || f.read("a") != "changed" || f.read("z") != "later" || f.git("show", ":a") != "changed" {
		t.Fatal("partial restore after missing blob", err)
	}
	if _, e := f.root.Stat(".git/index.lock"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("index locked", e)
	}
}

func TestRestoreBatchBinaryAndRepeatedPaths(t *testing.T) {
	f := setup(t)
	tmp := filepath.Join(t.TempDir(), "objects with spaces\nand a colon:")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	content := strings.Repeat("binary\x00\n", 12000)
	f.write("a", content)
	f.write("b", content)
	f.write("empty", "")
	f.git("add", "a", "b", "empty")
	if err := f.root.Symlink("a", "link"); err != nil {
		t.Fatal(err)
	}
	f.git("add", "link")
	p := f.run(Request{Action: "create"}).Point
	f.git("rm", "-fq", "a", "b", "empty", "link")
	f.git("prune", "--expire=now")
	preview := f.run(Request{Action: "preview", ID: p.ID})
	out := f.run(Request{Action: "restore", ID: p.ID, Plan: preview.Digest, Confirm: true})
	if out.State != p.State || f.read("a") != content || f.read("b") != content || f.read("empty") != "" || f.git("show", ":a") != content || f.git("show", ":link") != "a" {
		t.Fatal("batch did not restore the saved bytes")
	}
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 0 {
		t.Fatal("scratch not removed", entries, err)
	}
}

func TestExposedObjectStorage(t *testing.T) {
	for _, kind := range []string{"pack", "loose"} {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			p := f.run(Request{Action: "create"}).Point
			f.write("a", "edit")
			plan := f.run(Request{Action: "preview", ID: p.ID})
			name := "pack"
			if kind == "pack" {
				f.git("repack", "-ad")
				f.git("prune-packed")
			} else {
				name = f.git("rev-parse", "HEAD:a")[:2]
			}
			from := filepath.Join(f.dir, ".git", "objects", name)
			to := filepath.Join(f.dir, "stored")
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(to, from); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(f.git("ls-files", "--others", "--exclude-standard"), "stored/") {
				t.Fatal("fixture not exposed")
			}
			for _, q := range []Request{
				{Action: "create"}, {Action: "changes"}, {Action: "preview", ID: p.ID},
				{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true},
			} {
				if _, e := Run(t.Context(), f.root, q); e == nil || !strings.Contains(e.Error(), "Git metadata") {
					t.Errorf("exposed %s %v", q.Action, e)
				}
			}
			if f.git("show", "HEAD:a") != "start\n" || f.read("a") != "edit" {
				t.Fatal("lost stored objects or files")
			}
		})
	}
}

func TestCreateAndReuseUnderWorkerDeadline(t *testing.T) {
	f := setup(t)
	for i := range 2000 {
		f.write(fmt.Sprintf("staged-%04d", i), fmt.Sprintf("staged %d\n", i))
	}
	f.git("add", ".")
	f.write("staged-0001", "unstaged")
	f.write("new", "untracked")
	create := func() Result {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		start := time.Now()
		out, err := Run(ctx, f.root, Request{Action: "create"})
		t.Log("create or reuse duration", time.Since(start))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := create()
	again := create()
	if first.Reused || !again.Reused || again.Point.ID != first.Point.ID {
		t.Fatal("unexpected reuse", first, again)
	}
	if f.git("show", ":staged-0001") != "staged 1\n" || f.read("staged-0001") != "unstaged" || f.read("new") != "untracked" {
		t.Fatal("affected original files or index")
	}
}

func TestRestorePreparationFailureDoesNotPublish(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("z", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("z/last", "saved")
	for i := range 12 {
		f.write(fmt.Sprintf("early-%02d", i), "saved")
	}
	p := f.run(Request{Action: "create"}).Point
	for i := range 12 {
		f.write(fmt.Sprintf("early-%02d", i), "current")
	}
	f.write("z/last", "current")
	f.git("add", "-A")
	if err := f.root.Chmod("z", 0555); err != nil {
		t.Fatal(err)
	}
	defer f.root.Chmod("z", 0700)
	if err := f.root.WriteFile("z/probe", []byte("x"), 0600); err == nil {
		t.Skip("requires non-privileged file creation")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	preview := f.run(Request{Action: "preview", ID: p.ID})
	before := f.read(".git/index")
	_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Plan: preview.Digest, Confirm: true})
	if !errors.Is(err, os.ErrPermission) || f.read(".git/index") != before || f.run(Request{Action: "status"}).State != preview.State {
		t.Fatal("preparation failure changed index or working files", err)
	}
	for _, name := range []string{".remote-dev-restore-*", "z/.remote-dev-restore-*", ".git/index.lock"} {
		if matches, err := filepath.Glob(filepath.Join(f.dir, name)); err != nil || len(matches) > 0 {
			t.Fatal("unclean restore", matches, err)
		}
	}
}

func TestRestoreDeletionPermissionCheckedBeforePublication(t *testing.T) {
	f := setup(t)
	p := f.run(Request{Action: "create"}).Point
	f.write("a", "user")
	if err := f.root.Mkdir("z", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("z/last", "remove")
	f.git("add", "-A")
	preview := f.run(Request{Action: "preview", ID: p.ID})
	before := f.read(".git/index")
	if err := f.root.Chmod("z", 0555); err != nil {
		t.Fatal(err)
	}
	defer f.root.Chmod("z", 0700)
	if err := f.root.WriteFile("z/probe", []byte("x"), 0600); err == nil {
		t.Skip("requires non-privileged access")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Plan: preview.Digest, Confirm: true})
	if err == nil || f.read("a") != "user" || f.read("z/last") != "remove" || before != f.read(".git/index") {
		t.Fatal("late deletion failure", err)
	}
}

func TestRestoreHiddenUnchangedHardLink(t *testing.T) {
	f := setup(t)
	f.write("other", "value")
	if err := f.root.Link("other", "ignored"); err != nil {
		t.Fatal(err)
	}
	p := f.run(Request{Action: "create"}).Point
	f.write(".gitignore", "other\nignored\n")
	for _, path := range []string{"other", ""} {
		plan := f.run(Request{Action: "preview", ID: p.ID, Path: path})
		var changes restorePreview
		if err := json.Unmarshal([]byte(plan.Text), &changes); err != nil || slices.Contains(changes.Work, "other") {
			t.Fatal("would overwrite hardlink", plan.Text)
		}
		f.run(Request{Action: "restore", ID: p.ID, Path: path, Plan: plan.Digest, Confirm: true})
	}
	a, e := f.root.Stat("other")
	b, e2 := f.root.Stat("ignored")
	if e != nil || e2 != nil || !os.SameFile(a, b) || f.read("other") != "value" || f.read(".gitignore") != "ignored\n" {
		t.Fatal(e, e2)
	}
}

func TestRestoreChecksAllCandidatesBeforePublishing(t *testing.T) {
	f := setup(t)
	f.write("z", "last")
	point := f.run(Request{Action: "create"}).Point
	f.write("a", "first edit")
	f.write("z", "last edit")
	f.git("add", "-A")
	plan := f.run(Request{Action: "preview", ID: point.ID})
	before := f.read(".git/index")
	// During the final Git scan change only the later candidate.
	gitShim(t, `for name in .remote-dev-restore-*; do
    if test -f "$name" && test "$(cat "$name")" = last; then
        echo changed >"$name"
        touch "$HOME/modified"
    fi
done
exec real-git "$@"
`)
	_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: point.ID, Plan: plan.Digest, Confirm: true})
	if _, e := os.Stat(filepath.Join(os.Getenv("HOME"), "modified")); e != nil {
		t.Fatal("did not change later candidate", e)
	}
	if err == nil || f.read("a") != "first edit" || f.read("z") != "last edit" || f.read(".git/index") != before {
		t.Fatal("partial publication", err)
	}
	if names, err := filepath.Glob(filepath.Join(f.dir, ".remote-dev-restore-*")); err != nil || len(names) != 0 {
		t.Fatal("candidates left behind", names, err)
	}
}

func TestRestoreRechecksIndexLock(t *testing.T) {
	f := setup(t)
	p := f.run(Request{Action: "create"}).Point
	f.write("a", "current")
	f.git("add", "a")
	before := f.read(".git/index")
	plan := f.run(Request{Action: "preview", ID: p.ID})
	gitShim(t, `if test -s .git/index.lock; then
    : >.git/index.lock
    touch "$HOME/changed"
fi
exec real-git "$@"
`)
	_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
	if _, e := os.Stat(filepath.Join(os.Getenv("HOME"), "changed")); e != nil {
		t.Fatal("index lock not exercised", e)
	}
	if err == nil || f.read("a") != "current" || f.read(".git/index") != before {
		t.Fatal("published after lock corruption", err)
	}
	if _, e := f.root.Stat(".git/index.lock"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("lock not released", e)
	}
}

func TestObjectSyncFailureDoesNotPublish(t *testing.T) {
	f := setup(t)
	old := f.run(Request{Action: "create"}).Point
	f.write("a", "new content")
	gitShim(t, `case " $* " in
    *" hash-object "*)
        real-git "$@" || exit 1
        case "$GIT_OBJECT_DIRECTORY" in
          "$HOME"/*/.create-*/objects)
            rm "$GIT_OBJECT_DIRECTORY"/??/* || exit 1
            touch "$HOME/removed" ;;
        esac
        exit 0 ;;
esac
exec real-git "$@"
`)
	_, err := Run(t.Context(), f.root, Request{Action: "create"})
	if _, e := os.Stat(filepath.Join(os.Getenv("HOME"), "removed")); e != nil {
		t.Fatal("did not interrupt object storage", e)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected missing object on sync", err)
	}
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	items, err := os.ReadDir(r.storage)
	ok, e := r.reusable(old.ID)
	if err != nil || len(items) != 1 || items[0].Name() != old.ID || !ok || e != nil {
		t.Fatal("old point lost or unpublished state left behind", items, err)
	}
}

func gitShim(t *testing.T, script string) {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(bin, filepath.Join(dir, "real-git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func TestRestoreNeedsUnchangedIndexObjects(t *testing.T) {
	for _, edited := range []bool{false, true} {
		f := setup(t)
		f.write("a", "new staged object")
		f.git("add", "a")
		f.write("a", "working copy")
		p := f.run(Request{Action: "create"}).Point
		if edited {
			f.write("a", "later edit")
		}
		before, index := f.read("a"), f.read(".git/index")
		id := strings.TrimSpace(f.git("rev-parse", ":a"))
		if err := f.root.Remove(".git/objects/" + id[:2] + "/" + id[2:]); err != nil {
			t.Fatal(err)
		}
		for _, scope := range []string{"a", ""} {
			plan := f.run(Request{Action: "preview", ID: p.ID, Path: scope})
			_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Path: scope, Confirm: true, Plan: plan.Digest})
			if err == nil || f.read("a") != before || f.read(".git/index") != index {
				t.Fatal("reported success or published with broken index", scope, edited, err)
			}
		}
		f.write("b", "other edit")
		plan := f.run(Request{Action: "preview", ID: p.ID, Path: "b"})
		f.run(Request{Action: "restore", ID: p.ID, Path: "b", Confirm: true, Plan: plan.Digest})
		if f.read("b") != "B\n" || f.read("a") != before || f.read(".git/index") != index {
			t.Fatal("changed an unrelated path")
		}
	}
}

func TestRestoreProtectsRelocatedIgnoredDirectory(t *testing.T) {
	for _, replace := range []bool{false, true} {
		f := setup(t)
		if err := f.root.Mkdir("ignored", 0700); err != nil {
			t.Fatal(err)
		}
		if err := f.root.Mkdir("visible", 0700); err != nil {
			t.Fatal(err)
		}
		if replace {
			f.write("visible/keep", "point")
		}
		f.write("ignored/keep", "private")
		p := f.run(Request{Action: "create"}).Point
		f.write("visible/keep", "private")
		approval := f.run(Request{Action: "preview", ID: p.ID})
		if err := f.root.Rename("visible", "ignored-now"); err != nil {
			t.Fatal(err)
		}
		if err := f.root.Rename("ignored", "visible"); err != nil {
			t.Fatal(err)
		}
		for _, q := range []Request{{Action: "preview", ID: p.ID}, {Action: "preview", ID: p.ID, Path: "visible/keep"}, {Action: "restore", ID: p.ID, Plan: approval.Digest, Confirm: true}} {
			if _, err := Run(t.Context(), f.root, q); err == nil || !strings.Contains(err.Error(), "ignored") || f.read("visible/keep") != "private" {
				t.Fatal("did not protect ignored file", q, err)
			}
		}
	}
}

func TestReuseDependsOnIgnoredParent(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("ignored", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("ignored/file", "original")
	point := f.run(Request{Action: "create"}).Point
	if err := f.root.Rename("ignored", ".git/old-ignored"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("ignored", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("ignored/file", "new")
	next := f.run(Request{Action: "create"})
	if next.Reused || next.Point.ID == point.ID {
		t.Fatal("retained stale identity")
	}
}

func TestChangedPatchSourcesAreVerified(t *testing.T) {
	for _, source := range []string{"checkpoint", "head", "index"} {
		t.Run(source, func(t *testing.T) {
			f := setup(t)
			q := Request{Action: "changes"}
			obj := filepath.Join(f.dir, ".git/objects")
			var id string
			switch source {
			case "checkpoint":
				f.write("a", "saved\n")
				q.ID = f.run(Request{Action: "create"}).Point.ID
				r, err := open(t.Context(), f.root, "")
				if err != nil {
					t.Fatal(err)
				}
				defer r.close()
				id = r.bytesID([]byte("saved\n"))
				obj = filepath.Join(r.storage, q.ID, "objects")
			case "head":
				id = strings.TrimSpace(f.git("rev-parse", "HEAD:a"))
				f.write("a", "staged")
				f.git("add", "a")
			case "index":
				f.write("a", "saved\n")
				f.git("add", "a")
				id = strings.TrimSpace(f.git("rev-parse", ":a"))
			}
			f.write("a", "changed")
			f.write("b", "wrong\n")
			alt := strings.TrimSpace(f.git("hash-object", "-w", "b"))
			b, err := f.root.ReadFile(".git/objects/" + alt[:2] + "/" + alt[2:])
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(obj, id[:2], id[2:])
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, b, 0600); err != nil {
				t.Fatal(err)
			}
			for _, q.Path = range []string{"", "a"} {
				if result, err := Run(t.Context(), f.root, q); err == nil || result.Digest != "" {
					t.Fatal("returned incorrect patch", q.Path, err)
				}
			}
			q.Path = "b"
			if !strings.Contains(f.run(q).Text, "+wrong") {
				t.Fatal("unrelated patch missing")
			}
		})
	}
}

func TestTransientVerificationErrorDoesNotQuarantine(t *testing.T) {
	f := setup(t)
	f.write("a", "private")
	q := Request{Action: "create"}
	p := f.run(q).Point
	path := os.Getenv("PATH")
	gitShim(t, `case "$GIT_OBJECT_DIRECTORY:$*" in
    */checkpoints/*/objects:*cat-file*) exit 1 ;;
esac
exec real-git "$@"
`)
	if _, err := Run(t.Context(), f.root, q); err == nil {
		t.Fatal("failure treated as successful verification")
	}
	t.Setenv("PATH", path)
	if got := f.run(q); !got.Reused || got.Point.ID != p.ID {
		t.Fatal("quarantined usable point")
	}
}

func TestRestoreRechecksIgnoredDependencies(t *testing.T) {
	for _, kind := range []string{"staged", "hidden", "removed"} {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			f.write("build.log", "old")
			if kind == "staged" {
				f.git("add", "build.log")
				if err := f.root.Remove("build.log"); err != nil {
					t.Fatal(err)
				}
			}
			p := f.run(Request{Action: "create"}).Point
			if kind == "staged" {
				f.git("reset", "--", "build.log")
			}
			f.write(".gitignore", "ignored\nbuild.log\n")
			f.write("a", "current")
			before := f.read(".git/index")
			plan := f.run(Request{Action: "preview", ID: p.ID})
			command := "echo generated >build.log"
			if kind == "removed" {
				command = "rm -f build.log"
			}
			gitShim(t, `for name in .remote-dev-restore-*; do
  if test -f "$name" && ! test -f "$HOME/done"; then
    `+command+`
    touch "$HOME/done"
  fi
done
exec real-git "$@"
`)
			_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: p.ID, Plan: plan.Digest, Confirm: true})
			if _, e := os.Stat(filepath.Join(os.Getenv("HOME"), "done")); e != nil {
				t.Fatal("missing injected change", e)
			}
			if err == nil || f.read("a") != "current" || f.read(".gitignore") != "ignored\nbuild.log\n" || f.read(".git/index") != before {
				t.Fatal("partial restore", err)
			}
			if kind == "removed" {
				if _, e := f.root.Stat("build.log"); !os.IsNotExist(e) {
					t.Fatal(e)
				}
			} else if f.read("build.log") != "generated\n" {
				t.Fatal("overwrote ignored data")
			}
		})
	}
}
