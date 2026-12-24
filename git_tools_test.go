package main

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"os"
	"os/exec"
	"path/filepath"
	"remote-dev/internal/checkpoint"
	"remote-dev/internal/workspace"
	"strings"
	"testing"
)

func TestReviewAndGitAccess(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires Git")
	}
	t.Setenv("HOME", t.TempDir())
	ctx, dir := testLab(t)
	h := serveTestHub(t, ctx, dir)
	root := t.TempDir()
	if err := exec.Command("git", "init", "-q", root).Run(); err != nil {
		t.Fatal(err)
	}
	write := func(p, b string) {
		if err := os.WriteFile(filepath.Join(root, p), []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("AGENTS.md", "shared")
	if err := os.Mkdir(filepath.Join(root, "pkg"), 0700); err != nil {
		t.Fatal(err)
	}
	write("pkg/CLAUDE.md", "child")
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	conn, err := localConn(ctx, filepath.Join(dir, "hub"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c, err := dialMCP(ctx, stream(conn))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	reopen := func(access string) handleInfo {
		for _, d := range h.r.sessions(false) {
			if d.Host == "one" {
				if _, e := h.r.closeSession(d.ID); e != nil {
					t.Fatal(e)
				}
			}
		}
		if _, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"api": root}, Access: access}); err != nil {
			t.Fatal(err)
		}
		w, e := invoke[handleInfo](ctx, c, "open_workspace", openRoot{"one", "api"})
		if e != nil {
			t.Fatal(e)
		}
		return w
	}
	if err := os.Link(filepath.Join(root, "AGENTS.md"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{accessRead, accessWrite} {
		w := reopen(mode)
		for _, hash := range []bool{false, true} {
			read, err := invoke[result[workspace.FileChunk]](ctx, c, "read_file", workspace.ReadInput{
				Location: workspace.Location{Workspace: w.Workspace, Path: "AGENTS.md"}, WithHash: hash,
			})
			if err != nil || read.Data.Content != "shared" || hash && (read.Data.HardLinks != 2 || read.Data.SHA256 != workspace.Hash([]byte("shared"))) || !hash && read.Data.HardLinks != 0 {
				t.Fatal(mode, read, err)
			}
		}
		if _, e := gitInvoke(ctx, c, w, checkpoint.Request{Action: "scope", Path: "AGENTS.md"}); e == nil {
			t.Fatal("unauthorized scope")
		}
		if _, e := gitInvoke(ctx, c, w, checkpoint.Request{Action: "status"}); e == nil {
			t.Fatal("Git must require exec")
		}
		l := h.r.get("one")
		if _, e := invoke[checkpoint.Result](ctx, l.session, "project_git", workerRequest[checkpoint.Request]{l.grant, "api", checkpoint.Request{Action: "status"}}); e == nil {
			t.Fatal("Worker accepted unauthorized Git")
		}
	}
	if err := os.Remove(filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"mcp", "--dir", filepath.Join(dir, "hub"), "--check"}); err != nil {
		t.Fatal(err)
	}
	w := reopen(accessExec)
	info, err := gitInvoke(ctx, c, w, checkpoint.Request{Action: "scope", Path: "AGENTS.md"})
	if err != nil || !info.Data.Scope.Captured || !info.Data.Scope.EntryIsolated {
		t.Fatal(info, err)
	}
	for _, name := range []string{"git_path_info", "checkpoint"} {
		if _, err := invoke[any](ctx, c, name, map[string]string{"workspace": w.Workspace, "action": "scope", "path": "AGENTS.md"}); err == nil {
			t.Fatal("unexpected scope route", name)
		}
	}
	got, e := invoke[result[workspace.Guides]](ctx, c, "project_instructions", workspace.InstructionsInput{Location: workspace.Location{Workspace: w.Workspace, Path: "pkg"}, Agent: "claude"})
	if e != nil || len(got.Data.Files) != 2 || !got.Data.Files[0].Fallback || got.Data.Files[1].Fallback {
		t.Fatal(got, e)
	}
	if err := os.Mkdir(filepath.Join(root, ".claude"), 0700); err != nil {
		t.Fatal(err)
	}
	write(".claude/CLAUDE.md", "hidden guide")
	got, e = invoke[result[workspace.Guides]](ctx, c, "project_instructions", workspace.InstructionsInput{Location: workspace.Location{Workspace: w.Workspace, Path: "pkg"}, Agent: "claude"})
	if e != nil || len(got.Data.Files) != 2 || got.Data.Files[0].Fallback || got.Data.Files[0].Path != ".claude/CLAUDE.md" || got.Data.Files[1].Path != "pkg/CLAUDE.md" {
		t.Fatal(got, e)
	}
	write(".claude/AGENTS.md", "fallback")
	if err := os.Mkdir(filepath.Join(root, ".claude", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	write(".claude/nested/CLAUDE.md", "nested")
	got, e = invoke[result[workspace.Guides]](ctx, c, "project_instructions", workspace.InstructionsInput{Location: workspace.Location{Workspace: w.Workspace, Path: ".claude/nested"}, Agent: "claude"})
	if e != nil || len(got.Data.Files) != 2 || got.Data.Files[0].Path != ".claude/CLAUDE.md" || got.Data.Files[1].Path != ".claude/nested/CLAUDE.md" {
		t.Fatal("duplicate instruction or spurious fallback", got, e)
	}
	if err := os.Symlink("../AGENTS.md", filepath.Join(root, "pkg", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	guides, e := invoke[result[workspace.Guides]](ctx, c, "project_instructions", workspace.InstructionsInput{Location: workspace.Location{Workspace: w.Workspace, Path: "pkg"}, Agent: "codex"})
	if e != nil || len(guides.Data.Files) != 2 || guides.Data.Files[1].Path != "pkg/AGENTS.md" {
		t.Fatal(guides, e)
	}
	if err := os.Remove(filepath.Join(root, "pkg", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "outside"), filepath.Join(root, "pkg", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	if _, e = invoke[any](ctx, c, "project_instructions", workspace.InstructionsInput{Location: workspace.Location{Workspace: w.Workspace, Path: "pkg"}, Agent: "codex"}); e == nil {
		t.Fatal("followed external instruction link")
	}
	if err := os.Remove(filepath.Join(root, "pkg", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	write("AGENTS.override.md", "override")
	write("pkg/AGENTS.md", "local")
	write("pkg/AGENTS.override.md", "")
	codex, e := invoke[result[workspace.Guides]](ctx, c, "project_instructions", workspace.InstructionsInput{Location: workspace.Location{Workspace: w.Workspace, Path: "pkg"}, Agent: "codex"})
	if e != nil || len(codex.Data.Files) != 2 || codex.Data.Files[0].Path != "AGENTS.override.md" || codex.Data.Files[1].Path != "pkg/AGENTS.md" {
		t.Fatal(codex, e)
	}
	if e = gitCLI(ctx, []string{"create", "--dir", filepath.Join(dir, "hub"), "--host", "one", "--root", "api", "--workspace", "one.expired"}); e == nil || !strings.Contains(e.Error(), "workspace changed") {
		t.Fatal(e)
	}
	for _, key := range []string{"repo", "path", "checkpoint"} {
		if _, err := invoke[any](ctx, c, "show_changes", map[string]string{"workspace": w.Workspace, key: ""}); err == nil {
			t.Fatal("gateway ignored empty", key)
		}
		l := h.r.get("one")
		raw := map[string]any{"grant": l.grant, "root": "api", "input": map[string]string{"action": "changes", key: ""}}
		if _, err := invoke[any](ctx, l.session, "project_git", raw); err == nil {
			t.Fatal("worker ignored empty", key)
		}
	}
	a, e := gitInvoke(ctx, c, w, checkpoint.Request{Action: "create"})
	if e != nil {
		t.Fatal(e)
	}
	if os.Geteuid() != 0 {
		dirs, err := filepath.Glob(filepath.Join(os.Getenv("HOME"), ".local/state/remote-dev/checkpoints/*"))
		if err != nil || len(dirs) != 1 {
			t.Fatal(dirs, err)
		}
		if err = os.Chmod(dirs[0], 0500); err != nil {
			t.Fatal(err)
		}
		_, err = gitInvoke(ctx, c, w, checkpoint.Request{Action: "delete", ID: a.Data.Point.ID, Confirm: true})
		if e := os.Chmod(dirs[0], 0700); e != nil {
			t.Fatal(e)
		}
		if err == nil || !strings.Contains(err.Error(), "filesystem operation failed") || strings.Contains(err.Error(), dirs[0]) {
			t.Fatal("rename error not redacted", err)
		}
	}
	target := reviewTarget{c, w, "", a.Data.State}
	server, e := target.server(ctx)
	if e != nil {
		t.Fatal(e)
	}
	up, down := mcp.NewInMemoryTransports()
	go server.Run(ctx, down)
	reviewer, e := dialMCP(ctx, up)
	if e != nil {
		t.Fatal(e)
	}
	defer reviewer.Close()
	// Use the SDK directly. The ordinary CLI already rejects oversized
	// arguments before they reach the review proxy.
	large := &mcp.CallToolParams{Name: "show_changes", Arguments: map[string]string{"cursor": strings.Repeat("x", maxFrame)}}
	if _, err := reviewer.CallTool(ctx, large); err == nil || !strings.Contains(err.Error(), workspace.ErrTooLarge.Error()) {
		t.Errorf("review did not reject oversized arguments locally: %v", err)
	}
	if got, e := invoke[gitReply](ctx, reviewer, "git_status", nil); e != nil || got.Data.State != target.state {
		t.Fatal("omitted arguments", e)
	}
	for _, op := range []string{"git_path_info", "checkpoint", "apply_patch", "exec_command", "terminal", "list_hosts", "open_workspace", "write_file"} {
		if _, e := invoke[any](ctx, reviewer, op, map[string]any{"action": "create"}); e == nil {
			t.Fatal(op)
		}
	}
	if _, e := invoke[any](ctx, reviewer, "git_status", map[string]string{"host": "two"}); e == nil {
		t.Fatal("rerouting")
	}
	if _, e := invoke[any](ctx, reviewer, "read_file", map[string]string{"path": "AGENTS.md"}); e != nil {
		t.Fatal(e)
	}
	out, e := invoke[gitReply](ctx, reviewer, "show_changes", empty{})
	if e != nil || !strings.Contains(out.Data.Text, "+shared") {
		t.Fatal(out, e)
	}
	file := filepath.Join(t.TempDir(), "review")
	if err = target.export(ctx, file); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), "+child") {
		t.Fatal(err)
	}
	if target.export(ctx, file) == nil {
		t.Fatal("overwrote file")
	}
	write("new", "after")
	if _, e := invoke[any](ctx, reviewer, "read_file", map[string]string{"path": "AGENTS.md"}); e == nil {
		t.Fatal("stale review")
	}
}

func TestExplicitEmptyGitFlags(t *testing.T) {
	for _, key := range []string{"state", "workspace", "path", "repo", "checkpoint"} {
		err := gitCLI(t.Context(), []string{"review-mcp", "--dir", t.TempDir(), "--host", "one", "--root", "test", "--" + key, ""})
		if err == nil || !strings.Contains(err.Error(), "empty --"+key) {
			t.Fatal(key, err)
		}
	}
}

func TestExportSubmoduleIndicator(t *testing.T) {
	for raw, expected := range map[string]bool{
		`{"kind":"staged","old_mode":"160000","mode":""}`: true,
		`{"kind":"staged","old_mode":"","mode":"160000"}`: true,
		`{"kind":"submodule_clean","path":"lib"}`:         true,
		`{"kind":"unstaged","path":"submodule_notes"}`:    false,
		"": false,
	} {
		got, err := inspectSubmodules([]byte(raw))
		if err != nil || got != expected {
			t.Fatal(raw, err)
		}
	}
	if _, err := inspectSubmodules([]byte("truncated")); err == nil {
		t.Fatal("invalid export")
	}
}

func TestInvalidReviewPath(t *testing.T) {
	for _, action := range []string{"review-mcp", "export"} {
		args := []string{action, "--dir", t.TempDir(), "--host", "one", "--root", "api", "--repo", "bad\xff"}
		if action == "export" {
			args = append(args, "--out", filepath.Join(t.TempDir(), "new"))
		}
		if err := gitCLI(t.Context(), args); err == nil || !strings.Contains(err.Error(), "UTF-8") {
			t.Fatal(action, err)
		}
	}
}

func TestGitToolsFitFrame(t *testing.T) {
	ctx := t.Context()
	server := newRegistry("").gateway()
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	list, err := c.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 23 || list.NextCursor != "" {
		t.Fatal("incomplete tool list")
	}
	if n := workspace.EncodedSize(list); n > maxFrame-1024 {
		t.Fatal(n)
	}
}

func TestGitBusyBeforeAdmission(t *testing.T) {
	ctx := t.Context()
	w := newProjects(ctx, nil)
	defer w.close()
	root := t.TempDir()
	_, conf, err := w.configure(ctx, nil, configuration{Access: accessExec, Grant: "g", Roots: workspace.Specs{"api": root}})
	if err != nil || conf.Rejected {
		t.Fatal(conf, err)
	}
	server := mcp.NewServer(impl("worker"), nil)
	registerGitWorker(server, w)
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newRegistry("")
	l := &link{session: c, grant: "g", workspaces: makeWorkspaces("one", 1, []string{"api"}, accessExec), workspaceCalls: make(chan struct{}, 4)}
	r.peers["one"] = &peer{ctx: ctx, ready: true}
	r.byHost["one"] = &hubSession{ctx: ctx, live: l}
	ref := projectRef{l.workspaces["api"].Workspace, "one"}
	for range cap(w.slots.regular) {
		w.slots.regular <- struct{}{}
	}
	for _, action := range []string{"status", "create"} {
		if _, err := r.callGit(ctx, gitInput{ref, checkpoint.Request{Action: action}}); err != workspace.ErrBusy {
			t.Fatal(action, err)
		}
	}
	<-w.slots.regular
	if reply, err := r.callGit(ctx, gitInput{ref, checkpoint.Request{Action: "status"}}); err != nil || reply.Data.Available {
		t.Fatal(reply, err)
	}
}
