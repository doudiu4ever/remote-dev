package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParentProtectsChildStorage(t *testing.T) {
	for _, part := range []string{"refs/heads", "objects", "objects/pack"} {
		t.Run(part, func(t *testing.T) {
			f := setup(t)
			src := setup(t)
			f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", src.dir, "child")
			f.git("commit", "-qm", "child")
			p := f.run(Request{Action: "create"}).Point
			f.write("a", "user")
			preview := f.run(Request{Action: "preview", ID: p.ID})
			if part == "objects/pack" {
				f.git("-C", "child", "repack", "-ad")
			}
			meta := strings.TrimSpace(f.git("-C", "child", "rev-parse", "--absolute-git-dir"))
			from := filepath.Join(meta, part)
			to := filepath.Join(f.dir, "child-storage")
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(to, from); err != nil {
				t.Fatal(err)
			}
			f.git("-C", "child", "branch", "keep")
			checkStorageGuard(f, p.ID, preview.Digest)
			if f.git("-C", "child", "show", "keep:a") != "start\n" || f.read("a") != "user" {
				t.Fatal("lost content")
			}
			if !f.run(Request{Action: "status", Repo: "child"}).Available {
				t.Fatal("child should remain accessible")
			}
		})
	}
}

func checkStorageGuard(f *fixture, id, plan string) {
	f.Helper()
	for _, q := range []Request{
		{Action: "status"}, {Action: "create"}, {Action: "changes"}, {Action: "preview", ID: id},
		{Action: "restore", ID: id, Confirm: true, Plan: plan},
	} {
		if _, err := Run(f.Context(), f.root, q); err == nil || !strings.Contains(err.Error(), "Git metadata") {
			f.Errorf("did not protect metadata for %s: %v", q.Action, err)
		}
	}
}

func TestAlternateStorage(t *testing.T) {
	for _, indirect := range []bool{false, true} {
		f := setup(t)
		p := f.run(Request{Action: "create"}).Point
		f.write("a", "user")
		preview := f.run(Request{Action: "preview", ID: p.ID})
		alt := filepath.Join(f.dir, "store with spaces")
		if err := os.Mkdir(alt, 0700); err != nil {
			t.Fatal(err)
		}
		oid := strings.TrimSpace(f.git("rev-parse", "HEAD:a"))
		if err := os.Rename(filepath.Join(f.dir, ".git", "objects", oid[:2]), filepath.Join(alt, oid[:2])); err != nil {
			t.Fatal(err)
		}
		next := alt
		if indirect {
			next = t.TempDir()
			if err := os.Mkdir(filepath.Join(next, "info"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(next, "info", "alternates"), []byte(alt+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		rel, err := filepath.Rel(filepath.Join(f.dir, ".git", "objects"), next)
		if err != nil {
			t.Fatal(err)
		}
		f.write(".git/objects/info/alternates", rel+"\n")
		if f.git("show", "HEAD:a") != "start\n" {
			t.Fatal("broken alternate fixture")
		}
		checkStorageGuard(f, p.ID, preview.Digest)
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.Rename(alt, outside); err != nil {
			t.Fatal(err)
		}
		f.write(".git/objects/info/alternates", outside+"\n")
		if f.run(Request{Action: "status"}).Head == "" || f.git("show", "HEAD:a") != "start\n" {
			t.Fatal("external alternate")
		}
	}
}

func TestGrandchildStorageInParent(t *testing.T) {
	f := setup(t)
	child := setup(t)
	grand := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", child.dir, "child")
	f.git("-C", "child", "-c", "protocol.file.allow=always", "submodule", "add", "-q", grand.dir, "grand")
	f.git("-C", "child", "-c", "user.email=test@example.invalid", "-c", "user.name=Tester", "commit", "-qm", "nested")
	f.git("add", "child")
	f.git("commit", "-qm", "child")
	meta := strings.TrimSpace(f.git("-C", "child/grand", "rev-parse", "--absolute-git-dir"))
	old := filepath.Join(meta, "refs", "heads")
	dest := filepath.Join(f.dir, "grandchild-heads")
	if err := os.Rename(old, dest); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dest, old); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "create"}); err == nil || !strings.Contains(err.Error(), "Git metadata") {
		t.Fatal("accepted exposed nested metadata", err)
	}
	if !f.run(Request{Action: "status", Repo: "child"}).Available {
		t.Fatal("wrong protected scope")
	}
}

func TestEmbeddedRefsOutsideIgnoredChild(t *testing.T) {
	f := setup(t)
	f.git("init", "-q", "child")
	f.write("child/first", "data")
	f.git("-C", "child", "add", ".")
	f.git("-C", "child", "-c", "user.name=Tester", "-c", "user.email=test@example.invalid", "commit", "-qm", "initial")
	f.write(".gitignore", "child/\n")
	refs := filepath.Join(f.dir, "child", ".git", "refs")
	dst := filepath.Join(f.dir, "other")
	if err := os.Rename(refs, dst); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dst, refs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.git("ls-files", "--others", "--ignored", "--exclude-standard"), "child/") {
		t.Fatal("ignored child missing")
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "create"}); err == nil || !strings.Contains(err.Error(), "Git metadata") {
		t.Fatal("included ignored child's ref store", err)
	}
}

func TestParentProtectsRetainedMetadata(t *testing.T) {
	for _, kind := range []string{"child index", "deinitialized refs", "embedded grandchild", "ignored grandchild"} {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			child := setup(t)
			f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", child.dir, "child")
			f.git("commit", "-qm", "child")
			meta := strings.TrimSpace(f.git("-C", "child", "rev-parse", "--absolute-git-dir"))
			p := f.run(Request{Action: "create"}).Point
			f.write("a", "edited")
			plan := f.run(Request{Action: "preview", ID: p.ID})
			source := filepath.Join(meta, "refs", "heads")
			switch kind {
			case "child index":
				f.write("child/a", "staged child")
				f.git("-C", "child", "add", "a")
				source = filepath.Join(meta, "index")
			case "deinitialized refs":
				f.git("submodule", "deinit", "-f", "--", "child")
			default:
				f.git("init", "-q", "child/nested")
				f.write("child/nested/file", "nested data")
				f.git("-C", "child/nested", "add", "file")
				f.git("-C", "child/nested", "-c", "user.email=test@example.invalid", "-c", "user.name=Tester", "commit", "-qm", "nested")
				source = filepath.Join(f.dir, "child/nested/.git/refs/heads")
				if kind == "ignored grandchild" {
					f.write("child/.gitignore", "nested/\n")
				}
			}
			dest := filepath.Join(f.dir, "detached")
			if err := os.Rename(source, dest); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dest, source); err != nil {
				t.Fatal(err)
			}
			checkStorageGuard(f, p.ID, plan.Digest)
			if f.read("a") != "edited" {
				t.Fatal("parent changed")
			}
			if kind == "child index" && f.git("-C", "child", "show", ":a") != "staged child" {
				t.Fatal("index changed")
			}
			if kind == "deinitialized refs" && f.git("--git-dir="+meta, "--work-tree="+f.dir, "show", "HEAD:a") != "start\n" {
				t.Fatal("damaged deinitialized repository")
			}
		})
	}
}

func TestMetadataIntermediateLinks(t *testing.T) {
	for _, kind := range []string{"refs", "gitfile", "commondir", "alternate", "indirect alternate"} {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			outside := t.TempDir()
			meta := filepath.Join(f.dir, ".git")
			if kind == "gitfile" {
				if err := os.Rename(meta, filepath.Join(outside, "meta")); err != nil {
					t.Fatal(err)
				}
				f.write(".git", "gitdir: "+outside+"/meta\n")
			}
			p := f.run(Request{Action: "create"}).Point
			f.write("a", "user")
			preview := f.run(Request{Action: "preview", ID: p.ID})
			alias := filepath.Join(f.dir, "alias")
			if err := os.Symlink(outside, alias); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "refs":
				from := filepath.Join(meta, "refs/heads")
				if err := os.Rename(from, filepath.Join(outside, "heads")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../alias/heads", from); err != nil {
					t.Fatal(err)
				}
				f.git("branch", "keep")
			case "gitfile":
				f.write(".git", "gitdir: alias/meta\n")
			case "commondir":
				if err := os.Symlink(meta, filepath.Join(outside, "common")); err != nil {
					t.Fatal(err)
				}
				f.write(".git/commondir", "../alias/common\n")
			default:
				oid := strings.TrimSpace(f.git("rev-parse", "HEAD:a"))
				if err := os.Rename(filepath.Join(meta, "objects", oid[:2]), filepath.Join(outside, oid[:2])); err != nil {
					t.Fatal(err)
				}
				pointer := filepath.Join(meta, "objects/info/alternates")
				if kind == "indirect alternate" {
					base := t.TempDir()
					if err := os.Mkdir(filepath.Join(base, "info"), 0700); err != nil {
						t.Fatal(err)
					}
					f.write(".git/objects/info/alternates", base+"\n")
					pointer = filepath.Join(base, "info/alternates")
				}
				if err := os.WriteFile(pointer, []byte(alias+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(f.git("ls-files", "--others", "--exclude-standard"), "alias\n") || f.git("show", "HEAD:a") != "start\n" {
				t.Fatal("fixture requires an exposed link and readable objects")
			}
			checkStorageGuard(f, p.ID, preview.Digest)
			if f.git("show", "HEAD:a") != "start\n" || f.read("a") != "user" {
				t.Fatal("changed working files or metadata")
			}
		})
	}
}

func TestObjectAliasVisitedFirst(t *testing.T) {
	f := setup(t)
	p := f.run(Request{Action: "create"}).Point
	f.write("a", "user")
	preview := f.run(Request{Action: "preview", ID: p.ID})
	pool := filepath.Join(f.dir, ".git", "pool")
	if err := f.root.Rename(".git/objects", ".git/pool"); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Symlink("pool", ".git/objects"); err != nil {
		t.Fatal(err)
	}
	oid := strings.TrimSpace(f.git("rev-parse", "HEAD:a"))
	if err := f.root.Mkdir("alternate", 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.root.Rename(".git/pool/"+oid[:2], "alternate/"+oid[:2]); err != nil {
		t.Fatal(err)
	}
	f.write(".git/pool/info/alternates", "../../alternate\n")
	if f.git("show", "HEAD:a") != "start\n" {
		t.Fatal("missing alternate")
	}
	// Force the less favorable directory order independently of the filesystem.
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	scan := metadataScan{owner: r, seen: make(map[string]bool)}
	if err := scan.walk(pool); err != nil {
		t.Fatal(err)
	}
	if err := scan.repository(r); err == nil || !strings.Contains(err.Error(), "Git metadata") {
		t.Error("pool visit skipped alternate discovery", err)
	}
	checkStorageGuard(f, p.ID, preview.Digest)
}

func TestMetadataDirectoryIdentity(t *testing.T) {
	f := setup(t)
	r, err := open(t.Context(), f.root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	if _, err := r.capture(); err != nil {
		t.Fatal(err)
	}
	// Relocate a directory after enumeration to exercise a second name
	// for the same inode without needing mount privileges on the host.
	if err := f.root.Rename(".git/refs/tags", "alias"); err != nil {
		t.Fatal(err)
	}
	if err := r.liveBoundary("alias/missing"); !errors.Is(err, errExposed) {
		t.Fatal("missing target inside metadata", err)
	}
	f.write("alias/keep", "content")
	if _, _, err := r.file("alias/keep", false); !errors.Is(err, errExposed) {
		t.Fatal("captured metadata", err)
	}
	if err := f.root.Mkdir(".git/refs/tags", 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := r.capture(); err != nil {
		t.Fatal("directory no longer used for metadata", err)
	}
}

func TestMissingMetadataLinkTarget(t *testing.T) {
	f := setup(t)
	if err := f.root.Symlink(t.TempDir()+"/not-installed", ".git/hooks/pre-commit"); err != nil {
		t.Fatal(err)
	}
	f.git("config", "core.preferSymlinkRefs", "true")
	f.git("symbolic-ref", "HEAD", "refs/heads/empty")
	if link, err := f.root.Readlink(".git/HEAD"); err != nil || link != "refs/heads/empty" {
		t.Fatal(link, err)
	}
	if got := f.run(Request{Action: "status"}); got.Head != "" || got.Branch != "refs/heads/empty" {
		t.Fatal(got)
	}
	point := f.run(Request{Action: "create"}).Point
	f.write("a", "edit")
	plan := f.run(Request{Action: "preview", ID: point.ID})
	f.run(Request{Action: "restore", ID: point.ID, Confirm: true, Plan: plan.Digest})
	if f.read("a") != "start\n" {
		t.Fatal("restore failed")
	}
	if err := f.root.Symlink("../../missing", ".git/hooks/post-commit"); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), f.root, Request{Action: "status"}); !errors.Is(err, errExposed) {
		t.Fatal("accepted exposed destination", err)
	}
}

func TestChildProtectsEnclosingStorage(t *testing.T) {
	f := setup(t)
	const sub = "outer/group/child"
	f.git("init", "-q", "outer")
	f.git("init", "-q", sub)
	f.write(sub+"/code", "staged")
	f.git("-C", sub, "add", "code")
	id := f.run(Request{Action: "create", Repo: sub}).Point.ID
	f.write(sub+"/code", "user")
	before := f.read(sub + "/.git/index")

	// Approve deletion of what are still ordinary files. The enclosing
	// repository subsequently starts using the same directory for heads.
	f.git("branch", "keep")
	heads := filepath.Join(f.dir, ".git/refs/heads")
	moved := filepath.Join(f.dir, sub, "branches")
	if err := os.Rename(heads, moved); err != nil {
		t.Fatal(err)
	}
	plan := f.run(Request{Action: "preview", Repo: sub, ID: id})
	if !strings.Contains(plan.Text, "branches/keep") {
		t.Fatal(plan.Text)
	}
	if err := os.Symlink(moved, heads); err != nil {
		t.Fatal(err)
	}
	for _, q := range []Request{
		{Action: "status"}, {Action: "changes"}, {Action: "create"},
		{Action: "scope", Path: "branches/keep"}, {Action: "preview", ID: id},
		{Action: "restore", ID: id, Confirm: true, Plan: plan.Digest},
	} {
		q.Repo = sub
		if _, err := Run(t.Context(), f.root, q); !errors.Is(err, errExposed) {
			t.Errorf("did not protect ancestor for %s: %v", q.Action, err)
		}
	}
	if f.git("show", "keep:a") != "start\n" || f.read(sub+"/code") != "user" || f.read(sub+"/.git/index") != before {
		t.Fatal("changed parent branch or child state")
	}
}

func TestChildOutsideEnclosingStorage(t *testing.T) {
	f := setup(t)
	f.git("init", "-q", "child")
	f.write("child/user", "original")
	from := filepath.Join(f.dir, ".git/objects")
	to := filepath.Join(f.dir, "parent-objects")
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(to, from); err != nil {
		t.Fatal(err)
	}
	// The parent's own worktree overlaps its store. The child does not.
	if _, err := Run(t.Context(), f.root, Request{Action: "status"}); !errors.Is(err, errExposed) {
		t.Fatal(err)
	}
	id := f.run(Request{Action: "create", Repo: "child"}).Point.ID
	f.write("child/user", "edit")
	plan := f.run(Request{Action: "preview", ID: id, Repo: "child"})
	f.run(Request{Action: "restore", ID: id, Repo: "child", Plan: plan.Digest, Confirm: true})
	if f.read("child/user") != "original" || f.git("show", "HEAD:a") != "start\n" {
		t.Fatal("incorrect child scope")
	}
}

func TestSiblingStorage(t *testing.T) {
	for _, kind := range []string{"sibling", "ignored", "workspace", "bare"} {
		t.Run(kind, func(t *testing.T) {
			f := setup(t)
			const selected = "A"
			sibling := "B"
			f.git("init", "-q", selected)
			switch kind {
			case "ignored":
				f.write(".gitignore", "group/\n")
				f.git("init", "-q", "group")
				sibling = "group/B"
			case "workspace":
				if err := f.root.RemoveAll(".git"); err != nil {
					t.Fatal(err)
				}
			}
			f.git("init", "-q", sibling)
			f.write(sibling+"/code", "sibling")
			f.git("-C", sibling, "add", "code")
			f.git("-C", sibling, "-c", "user.name=Tester", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
			admin := filepath.Join(f.dir, sibling, ".git")
			if kind == "bare" {
				f.git("clone", "-q", "--bare", sibling, "bare.git")
				sibling = "bare.git"
				admin = filepath.Join(f.dir, sibling)
			}
			f.write("A/file", "staged")
			f.git("-C", "A", "add", "file")
			before := f.read("A/.git/index")
			id := f.run(Request{Action: "create", Repo: selected}).Point.ID
			f.write("A/file", "user")
			f.git("-C", sibling, "branch", "keep")
			from := filepath.Join(admin, "refs/heads")
			to := filepath.Join(f.dir, selected, "branches")
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
			q := Request{Action: "preview", Repo: selected, ID: id}
			plan := f.run(q)
			if !strings.Contains(plan.Text, "branches/keep") {
				t.Fatal(plan.Text)
			}
			if err := os.Symlink(to, from); err != nil {
				t.Fatal(err)
			}
			for _, request := range []Request{
				q, {Action: "create", Repo: selected},
				{Action: "restore", ID: id, Repo: selected, Confirm: true, Plan: plan.Digest},
			} {
				if _, err := Run(t.Context(), f.root, request); !errors.Is(err, errExposed) {
					t.Errorf("did not protect sibling for %s: %v", request.Action, err)
				}
			}
			if f.git("-C", sibling, "show", "keep:code") != "sibling" || f.read("A/file") != "user" || f.read("A/.git/index") != before {
				t.Fatal("changed sibling branch or selected worktree")
			}
		})
	}
}

func TestStandaloneCommonDirectory(t *testing.T) {
	f := setup(t)
	common := filepath.Join(t.TempDir(), "external")
	f.git("clone", "-q", "--bare", f.dir, common)
	f.git("init", "-q", "A")
	if err := f.root.Mkdir("admin", 0700); err != nil {
		t.Fatal(err)
	}
	f.write("admin/HEAD", "ref: refs/heads/standalone\n")
	f.write("admin/commondir", common+"\n")
	id := f.run(Request{Action: "create", Repo: "A"}).Point.ID
	f.git("--git-dir=admin", "branch", "keep", strings.TrimSpace(f.git("rev-parse", "HEAD")))
	from := filepath.Join(common, "refs/heads")
	to := filepath.Join(f.dir, "A/branches")
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	q := Request{Action: "preview", Repo: "A", ID: id}
	plan := f.run(q)
	if err := os.Symlink(to, from); err != nil {
		t.Fatal(err)
	}
	if got := f.git("--git-dir=admin", "show", "keep:a"); got != "start\n" {
		t.Fatal(got)
	}
	for _, request := range []Request{q, {Action: "restore", ID: id, Repo: "A", Confirm: true, Plan: plan.Digest}} {
		if _, err := Run(t.Context(), f.root, request); !errors.Is(err, errExposed) {
			t.Errorf("accepted exposed common storage for %s: %v", request.Action, err)
		}
	}
	if f.git("--git-dir=admin", "show", "keep:a") != "start\n" {
		t.Fatal("lost branch in common directory")
	}
}

func TestOrdinaryGitNames(t *testing.T) {
	f := setup(t)
	if err := f.root.Mkdir("sample", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"HEAD", "objects", "refs"} {
		f.write("sample/"+name, "ordinary")
	}
	id := f.run(Request{Action: "create"}).Point.ID
	f.write("sample/objects", "edited")
	if out := f.run(Request{Action: "changes", ID: id, Path: "sample/objects"}); !strings.Contains(out.Text, "+edited") {
		t.Fatal(out.Text)
	}
}

func TestOneProjectScanPerCapture(t *testing.T) {
	f := setup(t)
	src := setup(t)
	names := []string{"one", "two", "three"}
	for _, name := range names {
		f.git("clone", "-q", src.dir, name)
	}
	f.git("add", "-A")
	f.write("three/a", "modified")
	gitShim(t, `case " $* " in
  *" rev-parse --show-toplevel "*) echo discovery >>"$HOME/count" ;;
esac
exec real-git "$@"
`)
	status := f.run(Request{Action: "status"})
	if strings.Count(status.Text, "submodule_clean") != 2 || strings.Count(status.Text, "submodule_modified") != 1 {
		t.Fatal(status.Text)
	}
	b, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), "count"))
	// One root, one discovery per child and one reopen for its summary.
	if n := strings.Count(string(b), "discovery"); err != nil || n == 0 || n > 1+2*len(names) {
		t.Fatal("unexpected repository discovery count", n, err)
	}
}

func TestRetainedCommonDirectory(t *testing.T) {
	f := setup(t)
	src := setup(t)
	f.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", src.dir, "group/child")
	f.git("commit", "-qm", "child")
	admin := strings.TrimSpace(f.git("-C", "group/child", "rev-parse", "--absolute-git-dir"))
	f.git("submodule", "deinit", "-f", "--", "group/child")
	common := filepath.Join(src.dir, ".git")
	if err := os.WriteFile(filepath.Join(admin, "commondir"), []byte(common+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	id := f.run(Request{Action: "create"}).Point.ID
	src.git("branch", "keep")
	from := filepath.Join(common, "refs/heads")
	to := filepath.Join(f.dir, "branches")
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
	plan := f.run(Request{Action: "preview", ID: id})
	if err := os.Symlink(to, from); err != nil {
		t.Fatal(err)
	}
	if f.git("--git-dir="+admin, "--work-tree="+f.dir, "show", "keep:a") != "start\n" {
		t.Fatal("bad fixture")
	}
	checkStorageGuard(f, id, plan.Digest)
	if f.git("--git-dir="+admin, "--work-tree="+f.dir, "show", "keep:a") != "start\n" {
		t.Fatal("lost retained ref")
	}
}

func TestObjectNamedBranches(t *testing.T) {
	f := setup(t)
	f.git("branch", "objects/info")
	f.git("branch", "feature/objects/info/alternates")
	id := f.run(Request{Action: "create"}).Point.ID
	f.write("a", "edit")
	plan := f.run(Request{Action: "preview", ID: id})
	f.run(Request{Action: "restore", ID: id, Plan: plan.Digest, Confirm: true})
	if f.read("a") != "start\n" || f.git("show", "objects/info:a") != "start\n" || f.git("show", "feature/objects/info/alternates:a") != "start\n" {
		t.Fatal("incorrect restore or branch")
	}
}

func TestGitMarkerFixtures(t *testing.T) {
	f := setup(t)
	for _, dir := range []string{"fixtures/commondir", "placeholder", "pseudo/objects", "pseudo/refs"} {
		if err := f.root.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	f.write("fixtures/HEAD", "ref: refs/heads/fixture\n")
	f.write("fixtures/commondir/sample", "ordinary\n")
	f.write("placeholder/HEAD", "sample text\n")
	f.write("placeholder/commondir", "ordinary file\n")
	f.write("pseudo/HEAD", "sample HEAD\n")
	f.git("init", "-q", "child")
	f.run(Request{Action: "status", Repo: "child"})
	id := f.run(Request{Action: "create"}).Point.ID
	f.write("fixtures/commondir/sample", "edit\n")
	out := f.run(Request{Action: "changes", ID: id, Path: "fixtures/commondir/sample"})
	if !strings.Contains(out.Text, "+edit") {
		t.Fatal(out.Text)
	}
}

func TestBareHeadMarkers(t *testing.T) {
	f := setup(t)
	f.git("clone", "-q", "--bare", f.dir, "repo")
	f.git("init", "-q", "child")
	for _, head := range []string{f.git("rev-parse", "HEAD"), "ref: refs/heads/new\n"} {
		f.write("repo/HEAD", head)
		if _, err := Run(t.Context(), f.root, Request{Action: "status"}); !errors.Is(err, errExposed) {
			t.Fatal("accepted a visible bare repository", err)
		}
	}
	if err := f.root.Chmod("repo/HEAD", 0); err != nil {
		t.Fatal(err)
	}
	if file, err := f.root.Open("repo/HEAD"); err == nil {
		file.Close() // A privileged test process can still read it.
	} else if _, err := Run(t.Context(), f.root, Request{Action: "status", Repo: "child"}); err == nil {
		t.Fatal("accepted an unreadable repository marker")
	}
}
