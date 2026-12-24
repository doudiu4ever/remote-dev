package checkpoint

import (
	"os"
	"strings"
	"testing"
)

func (f *fixture) scope(path, id string) PathInfo {
	f.Helper()
	q := Request{Action: "scope", Path: path, ID: id}
	result := f.run(q)
	if !result.ValidFor(q) {
		f.Fatal(q, result.Scope)
	}
	return *result.Scope
}

func TestPathScope(t *testing.T) {
	f := setup(t)
	f.write(".gitignore", "ignored\n*.tmp\n!visible.tmp\n")
	f.write("ignored", "private")
	f.write("name *\n", "untracked")
	if err := f.root.Symlink("a", "link"); err != nil {
		t.Fatal(err)
	}
	point := f.run(Request{Action: "create"}).Point
	before := f.read(".git/index")
	for _, tc := range []struct {
		path, kind, saved string
		tracked, ignored  bool
	}{
		{"a", "file", "match", true, false},
		{"name *\n", "file", "match", false, false},
		{"ignored", "file", "excluded", false, true},
		{"other.tmp", "missing", "absent", false, true},
		{"visible.tmp", "missing", "absent", false, false},
		{":magic", "missing", "absent", false, false},
		{"new/path", "missing", "absent", false, false},
		{"link", "symlink", "match", false, false},
	} {
		p := f.scope(tc.path, point.ID)
		if p.Tracked != tc.tracked || p.Ignored != tc.ignored || p.Kind != tc.kind || p.Saved != tc.saved || !p.EntryIsolated || p.InPlaceIsolated != (tc.kind == "file") || p.Captured != (tc.kind != "missing" && !tc.ignored) {
			t.Fatal(tc, p)
		}
	}
	f.write(".gitignore", "")
	if p := f.scope("ignored", point.ID); p.Ignored || !p.Captured || p.Saved != "excluded" {
		t.Fatal(p)
	}
	f.write("a", "updated")
	if p := f.scope("a", point.ID); p.Saved != "different" {
		t.Fatal(p)
	}
	if f.read(".git/index") != before {
		t.Fatal("query changed index")
	}
	for _, q := range []Request{{Action: "scope"}, {Action: "scope", Path: "a", Cursor: "token"}, {Action: "scope", Path: ".git/config"}, {Action: "scope", Path: "link/child"}} {
		if _, err := Run(t.Context(), f.root, q); err == nil {
			t.Fatal(q)
		}
	}
}

func TestConfiguredExcludesRestore(t *testing.T) {
	f := setup(t)
	f.write("rules", "")
	f.git("add", "rules")
	f.git("config", "core.excludesFile", f.dir+"/rules")
	saved := f.run(Request{Action: "create"}).Point
	f.write("rules", "*.scratch\n")
	f.write("file.scratch", "kept")
	if p := f.scope("file.scratch", saved.ID); !p.Ignored || p.Captured || p.Saved != "absent" {
		t.Fatal(p)
	}
	plan := f.run(Request{Action: "preview", ID: saved.ID})
	if strings.Contains(plan.Text, "file.scratch") {
		t.Fatal(plan)
	}
	result := f.run(Request{Action: "restore", ID: saved.ID, Plan: plan.Digest, Confirm: true})
	if result.Exposed != 1 || f.read("rules") != "" || f.read("file.scratch") != "kept" || !f.scope("file.scratch", "").Captured {
		t.Fatal(result)
	}
}

func TestScopeRechecksTargets(t *testing.T) {
	f := setup(t)
	saved := f.run(Request{Action: "create"}).Point
	f.write("a", "updated")
	preview := f.run(Request{Action: "preview", ID: saved.ID})
	before := f.read(".git/index")
	f.write("same", "updated")
	if err := f.root.Rename("same", "a"); err != nil {
		t.Fatal(err)
	}
	q := Request{Action: "restore", ID: saved.ID, Plan: preview.Digest, Confirm: true}
	if f.run(Request{Action: "status"}).State != preview.State {
		t.Fatal("different Git state")
	}
	if _, err := Run(t.Context(), f.root, q); err == nil {
		t.Fatal("stale identity")
	}
	if err := f.root.Link("a", "ignored"); err != nil {
		t.Fatal(err)
	}
	if p := f.scope("a", saved.ID); p.EntryIsolated || p.InPlaceIsolated || p.HardLinks != 2 || !p.Captured {
		t.Fatal(p)
	}
	if !strings.Contains(f.run(Request{Action: "changes", ID: saved.ID}).Text, "+updated") {
		t.Fatal("missing visible change")
	}
	for _, req := range []Request{{Action: "preview", ID: saved.ID}, q} {
		if _, err := Run(t.Context(), f.root, req); err == nil || f.read("a") != "updated" || f.read("ignored") != "updated" || f.read(".git/index") != before {
			t.Fatal(req, err)
		}
	}
}

func TestChildScope(t *testing.T) {
	f := setup(t)
	f.git("worktree", "add", "-q", "--detach", "linked")
	f.git("init", "-q", "child")
	f.write("child/a", "other")
	for _, repo := range []string{"linked", "child"} {
		q := Request{Action: "scope", Path: repo + "/a"}
		if _, err := Run(t.Context(), f.root, q); err == nil {
			t.Fatal(q)
		}
		q.Repo = repo
		q.Path = "a"
		if got := f.run(q); !got.ValidFor(q) || !got.Scope.Captured || !got.Scope.EntryIsolated {
			t.Fatal(q, got)
		}
	}
	if err := os.Remove(f.dir + "/a"); err != nil {
		t.Fatal(err)
	}
	if p := f.scope("a", ""); !p.Tracked || p.Captured || p.Kind != "missing" {
		t.Fatal(p)
	}
}

func TestIgnoreRulesDuringEnumeration(t *testing.T) {
	for _, change := range []string{"hide", "show"} {
		t.Run(change, func(t *testing.T) {
			f := setup(t)
			point := f.run(Request{Action: "create"}).Point
			f.write("a", "user edit")
			f.git("add", "a")
			f.write("later", "user content")
			before := f.read(".git/index")
			update := "echo later > .git/info/exclude"
			if change == "show" {
				f.write(".git/info/exclude", "later\n")
				update = ": > .git/info/exclude"
			}
			preview := f.run(Request{Action: "preview", ID: point.ID})
			if strings.Contains(preview.Text, "later") != (change == "hide") {
				t.Fatal(preview.Text)
			}
			gitShim(t, `case " $* " in
 *" ls-files --others --exclude-standard "*)
    if test -e .git/index.lock && ! test -f "$HOME/switched"; then
      real-git "$@" || exit 1
      `+update+`
      touch "$HOME/switched"
      exit 0
    fi;;
esac
exec real-git "$@"
`)
			_, err := Run(t.Context(), f.root, Request{Action: "restore", ID: point.ID, Plan: preview.Digest, Confirm: true})
			if _, e := os.Stat(os.Getenv("HOME") + "/switched"); e != nil {
				t.Fatal("missed publication preflight", e)
			}
			if err != errChanged || f.read("a") != "user edit" || f.read("later") != "user content" || f.read(".git/index") != before {
				t.Fatal("inconsistent enumeration", err)
			}
			if _, e := f.root.Stat(".git/index.lock"); !os.IsNotExist(e) {
				t.Fatal("lock retained", e)
			}
			if names, err := os.ReadDir(f.dir); err != nil {
				t.Fatal(err)
			} else {
				for _, d := range names {
					if strings.HasPrefix(d.Name(), ".remote-dev-restore-") {
						t.Fatal(d.Name())
					}
				}
			}
		})
	}
}

func TestIgnoreRulesDuringWorkScan(t *testing.T) {
	for _, action := range []string{"status", "changes"} {
		for _, change := range []string{"hide", "show"} {
			t.Run(action+"/"+change, func(t *testing.T) {
				f := setup(t)
				f.git("init", "-q", "embedded")
				f.write("embedded/child-marker", "")
				f.write("later", "user content")
				update := "echo later > ../.gitignore"
				if change == "show" {
					f.write(".gitignore", "later\n")
					update = ": > ../.gitignore"
				}
				before := f.read(".git/index")
				// The child is inspected after the parent's lists are read
				// and before the parent hashes its tracked .gitignore.
				gitShim(t, `if test -e ./child-marker && ! test -e "$HOME/switched"; then
  `+update+`
  touch "$HOME/switched"
fi
exec real-git "$@"
`)
				q := Request{Action: action}
				_, err := Run(t.Context(), f.root, q)
				if _, e := os.Stat(os.Getenv("HOME") + "/switched"); e != nil {
					t.Fatal("did not change rules during scan", e)
				}
				if err != errChanged || f.read(".git/index") != before || f.read("later") != "user content" {
					t.Fatal("inconsistent capture", err)
				}
				if out := f.run(q); strings.Contains(out.Text, map[string]string{"status": `"later"`, "changes": "+user content"}[action]) != (change == "show") {
					t.Fatal("unstable retry", out.Text)
				}
			})
		}
	}
}

func TestRawSubmoduleSummary(t *testing.T) {
	f := setup(t)
	child := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", child.dir, "child")
	f.git("commit", "-qm", "child")
	f.git("-C", "child", "config", "core.fileMode", "false")
	initial := f.run(Request{Action: "status"})
	if !strings.Contains(initial.Text, "submodule_clean") {
		t.Fatal(initial.Text)
	}
	check := func() {
		t.Helper()
		if got := f.git("-C", "child", "status", "--porcelain"); got != "" {
			t.Fatal("ordinary Git fixture", got)
		}
		if got := f.run(Request{Action: "status", Repo: "child"}); !strings.Contains(got.Text, "unstaged") {
			t.Fatal(got.Text)
		}
		got := f.run(Request{Action: "status"})
		if !strings.Contains(got.Text, "submodule_modified") || got.State == initial.State {
			t.Fatal(got.Text)
		}
	}
	if err := f.root.Chmod("child/a", 0755); err != nil {
		t.Fatal(err)
	}
	check()
	if err := f.root.Chmod("child/a", 0644); err != nil {
		t.Fatal(err)
	}
	f.git("-C", "child", "config", "core.autocrlf", "true")
	f.write("child/a", "start\r\n")
	f.git("-C", "child", "add", "a") // Refresh the cached stat without changing normalized Git bytes.
	check()
}

func TestIndexScopeConflict(t *testing.T) {
	f := setup(t)
	f.write("new", "user index")
	f.git("add", "new")
	before := f.read(".git/index")
	if err := f.root.Remove("new"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("new", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("new/path", "ours")
	f.write("newer", "other")
	if p := f.scope("new/path", ""); !p.IndexConflict || !p.Captured || p.Tracked {
		t.Fatal(p)
	}
	if p := f.scope("newer", ""); p.IndexConflict {
		t.Fatal(p)
	}
	if f.read(".git/index") != before {
		t.Fatal("query changed index")
	}
	// Compare to Git's actual choice using only a copy of the index.
	alt := t.TempDir() + "/index"
	if err := os.WriteFile(alt, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_INDEX_FILE", alt)
	f.git("--literal-pathspecs", "add", "--", "new/path")
	if got := f.git("ls-files", "--", "new"); got != "new/path\n" || f.read(".git/index") != before {
		t.Fatal(got)
	}
	t.Setenv("GIT_INDEX_FILE", f.dir+"/.git/index")
	f.git("add", "--", "new/path")
	if err := f.root.RemoveAll("new"); err != nil {
		t.Fatal(err)
	}
	f.write("new", "another")
	if p := f.scope("new", ""); !p.IndexConflict || !p.Captured {
		t.Fatal(p)
	}
}

func TestIndexOnlyBehindLinkedSymlink(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("d", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("d/file", "index")
	f.git("add", "d/file")
	if err := f.root.RemoveAll("d"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Symlink("b", "d"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Link("d", "second"); err != nil {
		t.Fatal(err)
	}
	before, err := f.root.Lstat("d")
	if err != nil {
		t.Fatal(err)
	}
	id := f.run(Request{Action: "create"}).Point.ID
	for _, path := range []string{"", "d/file"} {
		f.git("reset", "-q", "--", "d/file")
		if path != "" {
			f.write("a", "staged")
			f.git("add", "a")
			f.write("a", "working")
		}
		plan := f.run(Request{Action: "preview", ID: id, Path: path})
		f.run(Request{Action: "restore", ID: id, Path: path, Plan: plan.Digest, Confirm: true})
		for _, name := range []string{"d", "second"} {
			st, err := f.root.Lstat(name)
			if err != nil || !os.SameFile(st, before) {
				t.Fatal(name, err)
			}
		}
		if f.read("b") != "B\n" || f.git("show", ":d/file") != "index" {
			t.Fatal("incorrect index-only restore", path)
		}
		if path != "" && (f.git("show", ":a") != "staged" || f.read("a") != "working") {
			t.Fatal("unrelated change lost")
		}
	}
}

func TestNoReplacePublication(t *testing.T) {
	f := setup(t)
	f.write("new", "saved")
	if err := f.root.Symlink("new", "link"); err != nil {
		t.Fatal(err)
	}
	id := f.run(Request{Action: "create"}).Point.ID
	for _, p := range []string{"new", "link"} {
		if err := f.root.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	plan := f.run(Request{Action: "preview", ID: id})
	f.run(Request{Action: "restore", ID: id, Confirm: true, Plan: plan.Digest})
	if link, err := f.root.Readlink("link"); err != nil || link != "new" || f.read("new") != "saved" {
		t.Fatal(link, err)
	}
}

func TestMissingTargetBinding(t *testing.T) {
	f := setup(t)
	if err := f.root.MkdirAll("tree/one/two", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("tree/one/two/a", "data")
	f.write("tree/one/two/b", "sibling")
	id := f.run(Request{Action: "create"}).Point.ID
	if err := f.root.RemoveAll("tree/one"); err != nil {
		t.Fatal(err)
	}
	f.write("a", "user work")
	before := f.read(".git/index")
	plan := f.run(Request{Action: "preview", ID: id})
	if err := f.root.Rename("tree", "previous"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("tree", 0700); err != nil {
		t.Fatal(err)
	}
	q := Request{Action: "restore", ID: id, Confirm: true, Plan: plan.Digest}
	if got := f.run(Request{Action: "status"}); got.State != plan.State {
		t.Fatal("expected identical Git state")
	}
	if _, err := Run(t.Context(), f.root, q); err == nil || f.read("a") != "user work" || f.read(".git/index") != before {
		t.Fatal("replaced directory accepted", err)
	}
	if _, err := f.root.Stat("tree/one"); !os.IsNotExist(err) {
		t.Fatal("unexpected directory", err)
	}
	q.Plan = f.run(Request{Action: "preview", ID: id}).Digest
	f.run(q)
	if f.read("tree/one/two/a") != "data" || f.read("tree/one/two/b") != "sibling" || f.read("a") != "start\n" {
		t.Fatal("failed to recreate nested files")
	}
}

func TestStorageRequiresProvisionedRoot(t *testing.T) {
	f := setup(t)
	parent := t.TempDir() + "/missing"
	t.Setenv("HOME", parent+"/home")
	for range 2 {
		if _, err := Run(t.Context(), f.root, Request{Action: "create"}); err == nil || !strings.Contains(err.Error(), "existing accessible") {
			t.Fatal(err)
		}
		if _, err := os.Stat(parent); !os.IsNotExist(err) {
			t.Fatal("created home ancestor", err)
		}
	}
	if err := os.MkdirAll(os.Getenv("HOME"), 0700); err != nil {
		t.Fatal(err)
	}
	f.run(Request{Action: "create"})
}

func TestGitlinkScope(t *testing.T) {
	f := setup(t)
	src := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", src.dir, "child")
	f.git("commit", "-qm", "module")
	f.write("b", "staged by user")
	f.git("add", "b")
	f.write("b", "user work")
	pt := f.run(Request{Action: "create"}).Point
	original := strings.TrimSpace(f.git("-C", "child", "rev-parse", "HEAD"))
	f.write("child/a", "child change")
	f.git("-C", "child", "-c", "user.name=Tester", "-c", "user.email=test@example.invalid", "commit", "-qm", "child change", "--only", "--", "a")
	next := strings.TrimSpace(f.git("-C", "child", "rev-parse", "HEAD"))
	p := f.scope("child", pt.ID)
	if p.Kind != "gitlink" || p.EntryIsolated || p.InPlaceIsolated || p.ChildHead != next || p.IndexOID != original || p.IndexConflict || p.Saved != "different" {
		t.Fatal(p)
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "scope", Path: "child/a"}); err == nil {
		t.Fatal("queried child file from parent")
	}
	if !strings.Contains(f.run(Request{Action: "changes", Path: "child"}).Text, next) {
		t.Fatal("missing pointer diff")
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "preview", Path: "child", ID: pt.ID}); err == nil {
		t.Fatal("parent restore crossed boundary")
	}
	f.git("--literal-pathspecs", "commit", "--only", "-qm", "authorized pointer", "--", "child")
	if got := f.scope("child", ""); got.IndexOID != next || f.read("b") != "user work" || f.git("show", ":b") != "staged by user" || f.git("show", "HEAD:b") != "B\n" {
		t.Fatal(got)
	}
}

func TestMissingParentRecreated(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("empty", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("empty/a", "saved")
	id := f.run(Request{Action: "create"}).Point.ID
	if err := f.root.Remove("empty/a"); err != nil {
		t.Fatal(err)
	}
	plan := f.run(Request{Action: "preview", ID: id})
	before, err := f.root.Stat("empty")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.root.Remove("empty"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Mkdir("empty", 0700); err != nil {
		t.Fatal(err)
	}
	after, err := f.root.Stat("empty")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("inode reused", os.SameFile(before, after))
	q := Request{Action: "restore", ID: id, Confirm: true, Plan: plan.Digest}
	if _, err := Run(t.Context(), f.root, q); err == nil {
		t.Fatal("old preview accepted")
	}
	if _, err := f.root.Stat("empty/a"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	q.Plan = f.run(Request{Action: "preview", ID: id}).Digest
	f.run(q)
	if f.read("empty/a") != "saved" {
		t.Fatal("new preview failed")
	}
}

func TestCheckpointWithSmallPackThreshold(t *testing.T) {
	f := setup(t)
	f.git("config", "core.bigFileThreshold", "1m")
	data := strings.Repeat("abc\x00", 512<<10)
	f.write("a", data)
	p := f.run(Request{Action: "create"}).Point
	if q := f.run(Request{Action: "create"}); !q.Reused || q.Point.ID != p.ID {
		t.Fatal(q)
	}
	f.write("a", "later")
	if out := f.run(Request{Action: "changes", ID: p.ID}); out.Bytes == 0 {
		t.Fatal("empty diff")
	}
	plan := f.run(Request{Action: "preview", ID: p.ID})
	f.run(Request{Action: "restore", ID: p.ID, Confirm: true, Plan: plan.Digest})
	if f.read("a") != data || f.git("config", "core.bigFileThreshold") != "1m\n" {
		t.Fatal("missing contents or changed threshold")
	}
}

func TestGitlinkBehindSymlink(t *testing.T) {
	f := setup(t)
	oid := strings.TrimSpace(f.git("rev-parse", "HEAD"))
	f.git("update-index", "--add", "--cacheinfo", "160000,"+oid+",modules/lib")
	if err := f.root.MkdirAll("other/lib", 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Symlink("other", "modules"); err != nil {
		t.Fatal(err)
	}
	if out := f.run(Request{Action: "status"}); !strings.Contains(out.Text, "submodule_missing") {
		t.Error(out.Text)
	}
	if out := f.run(Request{Action: "changes", Path: "modules/lib"}); !strings.Contains(out.Text, "-Subproject commit "+oid) {
		t.Error(out.Text)
	}
	// Also inspect the same layout during metadata-only child discovery.
	f.git("init", "-q", "nested")
	f.git("-C", "nested", "update-index", "--add", "--cacheinfo", "160000,"+oid+",modules/lib")
	f.git("init", "-q", "nested/other/lib")
	if err := f.root.Symlink("other", "nested/modules"); err != nil {
		t.Fatal(err)
	}
	f.run(Request{Action: "status"})
}

func TestExactDeletionBehindSymlink(t *testing.T) {
	f := setup(t)
	const name = "pkg/sub/file.go"
	if err := f.root.MkdirAll("pkg/sub", 0700); err != nil {
		t.Fatal(err)
	}
	f.write(name, "original\n")
	f.git("add", name)
	f.git("commit", "-qm", "deep file")
	id := f.run(Request{Action: "create"}).Point.ID
	if err := f.root.Rename("pkg", "other"); err != nil {
		t.Fatal(err)
	}
	f.write("other/sub/file.go", "unrelated\n")
	if err := f.root.Symlink("other", "pkg"); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"", "pkg\n"} {
		f.write(".gitignore", rule)
		for _, point := range []string{"", id} {
			all := f.run(Request{Action: "changes", ID: point})
			file := f.run(Request{Action: "changes", ID: point, Path: name})
			if !strings.Contains(all.Text, "-original") || !strings.Contains(file.Text, "-original") || strings.Contains(file.Text, "unrelated") {
				t.Fatal(all.Text, file.Text)
			}
		}
		if _, err := Run(t.Context(), f.root, Request{Action: "preview", Path: name, ID: id}); err == nil || f.read("other/sub/file.go") != "unrelated\n" {
			t.Fatal("approved a working-tree write through a link", err)
		}
	}
}
