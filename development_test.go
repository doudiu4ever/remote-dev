package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

func TestDevelopmentSession(t *testing.T) {
	ctx, dir := testLab(t)
	h := serveTestHub(t, ctx, dir)
	root := t.TempDir()
	roots := workspace.Specs{"api": root}
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	dial := func() *mcp.ClientSession {
		conn, err := localConn(ctx, filepath.Join(dir, "hub"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := dialMCP(ctx, stream(conn))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(); conn.Close() })
		return c
	}
	client := dial()
	checkDevelopmentTools(t, client)
	open := func(mode string) operation {
		w, err := invoke[handleInfo](ctx, client, "open_workspace", openRoot{"one", "api"})
		if err != nil || w.Access != mode || w.Workspace == "" {
			t.Fatal(w, err)
		}
		return operation{projectRef{w.Workspace, w.Host}, rand.Text()}
	}
	reopen := func(access string) operation {
		list := h.r.sessions(false)
		for _, info := range list {
			if info.Host == "one" {
				if _, err := h.r.closeSession(info.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := h.open(openOptions{Host: "one", Roots: roots, Access: access}); err != nil {
			t.Fatal(err)
		}
		return open(access)
	}
	if _, err := h.r.change("one", roots); err != nil {
		t.Fatal(err)
	}
	read := open(accessRead)
	for _, op := range []string{"write", "edit", "patch"} {
		args := []string{op, "--dir", filepath.Join(dir, "hub"), "--host", "one", "--root", "api", "--file", filepath.Join(root, "no-input")}
		if op != "patch" {
			args = append(args, "--path", "test")
		}
		if err := run(ctx, args); err != workspace.ErrAccess {
			t.Fatal("expected rejection before opening input", op, err)
		}
	}
	content := "original"
	req := mutationRequest{read, workspace.Mutation{Path: "test", Content: &content}}
	if _, err := invoke[devReply](ctx, client, "write_file", req); err == nil {
		t.Fatal("read-only write accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "test")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	write := reopen(accessWrite)
	raw := json.RawMessage(`{"workspace":"` + write.Workspace + `","op_id":"invalid","path":"bad","content":"\ud800"}`)
	if _, err := invoke[devReply](ctx, client, "write_file", raw); err == nil {
		t.Fatal("malformed Unicode accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "bad")); !os.IsNotExist(err) {
		t.Fatal("invalid Unicode changed the project", err)
	}
	for _, base := range []any{"", nil, "wrong"} {
		in := map[string]any{"workspace": write.Workspace, "op_id": rand.Text(), "path": "missing", "content": "unexpected", "base_hash": base}
		if _, err := invoke[devReply](ctx, client, "write_file", in); err == nil {
			t.Fatal("invalid replacement became create", base)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "missing")); !os.IsNotExist(err) {
		t.Fatal("invalid precondition created a file", err)
	}
	if _, err := invoke[devReply](ctx, client, "write_file", map[string]any{
		"workspace": write.Workspace, "host": "", "op_id": rand.Text(), "path": "wrong", "content": "unexpected",
	}); err == nil {
		t.Fatal("write accepted empty host")
	}
	if _, err := os.Stat(filepath.Join(root, "wrong")); !os.IsNotExist(err) {
		t.Fatal("write changed project", err)
	}
	req.operation = write
	for range 2 {
		got, err := invoke[devReply](ctx, client, "write_file", req)
		if err != nil || got.Data.Edit == nil || got.Data.Edit.Files[0].Hash != digest([]byte(content)) {
			t.Fatal(got, err)
		}
	}
	if _, err := invoke[devReply](ctx, client, "operation_status", write); err != nil {
		t.Fatal(err)
	}
	content = "different"
	if _, err := invoke[devReply](ctx, client, "write_file", req); err == nil {
		t.Fatal("op_id reused with different content")
	}
	start := commandRequest{write, jobs.Command{Cmd: "echo ok"}}
	if _, err := invoke[devReply](ctx, client, "exec_command", start); err == nil {
		t.Fatal("write-only ran command")
	}
	// Also exercise denial on the authenticated downstream channel.
	l := h.r.get("one")
	res, err := invoke[devResult](ctx, l.session, "develop", workerRequest[devCall]{l.grant, "api", devCall{Workspace: write.Workspace, ID: write.ID, Command: &start.Command, Tool: "exec_command"}})
	if err != nil || res.Error != workspace.ErrAccess.Error() {
		t.Fatal(res, err)
	}
	exec := reopen(accessExec)
	if _, err := invoke[devReply](ctx, client, "write_file", req); err == nil {
		t.Fatal("old grant accepted")
	}
	if _, err := invoke[devReply](ctx, client, "exec_command", map[string]any{
		"workspace": exec.Workspace, "host": "", "op_id": exec.ID, "cmd": "touch wrong",
	}); err == nil {
		t.Fatal("exec accepted empty host")
	}
	if _, err := os.Stat(filepath.Join(root, "wrong")); !os.IsNotExist(err) {
		t.Fatal("exec changed project", err)
	}
	exec.Host = "" // omitted host is allowed
	ms := 0
	start = commandRequest{exec, jobs.Command{Cmd: "printf started; sleep 60", Yield: &ms}}
	task, err := invoke[devReply](ctx, client, "exec_command", start)
	if err != nil || task.Data.Task == nil || task.Data.Task.State != "running" {
		t.Fatal(task, err)
	}
	id := task.Data.Task.ID
	for name, args := range map[string]map[string]any{
		"task_status": {"stream": "stderr"},
		"task_logs":   {"yield_time_ms": 10},
		"cancel_task": {"tail": 1},
	} {
		args["task_id"] = id
		if _, err := invoke[devReply](ctx, client, name, args); err == nil {
			t.Fatal("unsupported argument accepted", name, args)
		}
	}
	for _, args := range []map[string]any{{"tail": 0}, {"limit": 0}, {"offset": 0, "tail": 10}, {"tail": 10, "limit": 5}} {
		args["task_id"] = id
		if _, err := invoke[devReply](ctx, client, "task_logs", args); err == nil {
			t.Fatal("invalid log range accepted", args)
		}
	}
	if _, err := invoke[devReply](ctx, client, "task_logs", map[string]any{"task_id": id, "offset": 0}); err != nil {
		t.Fatal(err)
	}
	client.Close()
	client = dial()
	again, err := invoke[devReply](ctx, client, "exec_command", start)
	if err != nil || again.Data.Task.ID != id {
		t.Fatal(again, err)
	}
	if _, err = h.r.change("one", nil); err == nil || !strings.Contains(err.Error(), id) {
		t.Fatal("missing blocker", err)
	}
	if _, err = h.r.changeRoots("one", workspace.Specs{"bad": filepath.Join(root, "missing")}, true); err == nil {
		t.Fatal("force ignored validation")
	}
	q := jobs.Query{ID: id}
	s, err := invoke[devReply](ctx, client, "task_status", q)
	if err != nil || s.Data.Task.State != "running" {
		t.Fatal(s, err)
	}
	if _, err = h.r.changeRoots("one", roots, true); err != nil {
		t.Fatal(err)
	}
	if _, err = invoke[devReply](ctx, client, "task_status", q); err == nil {
		t.Fatal("stale task accepted")
	}
	fresh := open(accessExec)
	test := commandRequest{fresh, jobs.Command{Cmd: "cat test"}}
	s, err = invoke[devReply](ctx, client, "exec_command", test)
	if err != nil || s.Data.Task.Stdout.Content != "original" || s.Data.Task.Code == nil || *s.Data.Task.Code != 0 {
		t.Fatal(s, err)
	}
	late := fresh
	late.ID = rand.Text()
	timedCommand := commandRequest{late, jobs.Command{Cmd: "sleep 0.5; exit 7", Yield: new(700)}}
	ended, err := invoke[devReply](ctx, client, "exec_command", timedCommand)
	if err != nil || ended.Data.Task == nil || ended.Data.Task.State != "exited" || ended.Data.Task.Code == nil || *ended.Data.Task.Code != 7 {
		t.Fatal("missed exit before yield deadline", ended, err)
	}
	old := fresh
	fresh.ID = rand.Text()
	content = strings.Repeat("x", 125000)
	result, err := sendMutation(ctx, client, "write_file", mutationRequest{fresh, workspace.Mutation{Path: "big", Content: &content}})
	if err != nil || result.Data.Edit.Files[0].Hash != digest([]byte(content)) {
		t.Fatal(result, err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "big")); err != nil || string(b) != content {
		t.Fatal("bad upload", err)
	}
	old.Host = "two"
	if _, err = invoke[devReply](ctx, client, "operation_status", old); err == nil {
		t.Fatal("wrong host")
	}
}

func TestEditQueueCancellation(t *testing.T) {
	d := newDevelopment(t.Context(), accessWrite)
	defer d.revoke()
	d.edits <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	q := devCall{Tool: "operation_status", ID: rand.Text()}
	done := make(chan error, 1)
	go func() {
		_, err := d.dispatch(ctx, nil, "api", q)
		done <- err
	}()
	select {
	case err := <-done:
		<-d.edits
		if err != context.DeadlineExceeded {
			t.Fatal(err)
		}
		if got := safeDevError(err); got != workspace.SafeError(context.DeadlineExceeded) {
			t.Fatal("lost deadline when reporting queue timeout", got)
		}
	case <-time.After(time.Second):
		<-d.edits
		t.Fatal("expired request remained queued")
	}
	if _, err := d.dispatch(t.Context(), nil, "api", q); err != errUnknownOp {
		t.Fatal(err)
	}
}

func TestUnicodeInputs(t *testing.T) {
	for _, v := range []string{`"\ud800"`, `"\uDFFF"`, `"\ud800\u0041"`, `"\ud800\\udc00"`, `"\uDE00\uD83D"`} {
		var edits []workspace.Replacement
		if decodeJSON([]byte(`[{"old_text":"x","new_text":`+v+`}]`), &edits) == nil {
			t.Fatal("invalid replacement accepted", v)
		}
	}
	for raw, want := range map[string]string{`"\uD83D\uDE00"`: "😀", `"\\uD800"`: `\uD800`, `"\ufffd"`: "�", `"中文"`: "中文"} {
		var got string
		if err := decodeJSON([]byte(raw), &got); err != nil || got != want {
			t.Fatal(raw, got, err)
		}
	}
}

func TestAmbiguousEditFields(t *testing.T) {
	for _, raw := range []string{`{"hashes":null}`, `{"hashes":[]}`} {
		if decodeJSON([]byte(raw), new(workspace.Mutation)) == nil {
			t.Fatal("invalid explicit hashes accepted", raw)
		}
	}

	for _, name := range []string{"edits", "Edits", `ed\u0069ts`} {
		raw := `{"edits":[{"old_text":"X","new_text":""}],"` + name + `":[{"old_text":"Y"}]}`
		var m workspace.Mutation
		if decodeJSON([]byte(raw), &m) == nil || len(m.Edits) != 0 {
			t.Fatalf("ambiguous array decoded: %s", raw)
		}
	}
	for _, raw := range []string{
		`[{"old_text":"Y","new_text":"keep","new_text":""}]`,
		`[{"old_text":"Y","New_text":""}]`,
	} {
		var edits []workspace.Replacement
		if decodeJSON([]byte(raw), &edits) == nil {
			t.Fatal("accepted ambiguous replacement", raw)
		}
	}
	var hashes map[string]string
	if decodeJSON([]byte(`{"A":"one","a":"two"}`), &hashes) != nil || len(hashes) != 2 {
		t.Fatal("distinct paths rejected")
	}
	if decodeJSON([]byte(`{"A":"one","\u0041":"two"}`), &hashes) == nil {
		t.Fatal("duplicate path accepted")
	}
}

func TestEditCollectionLimits(t *testing.T) {
	value := strings.Repeat(",[]{}\"\\", 140)
	for _, count := range []int{workspace.MaxActions, workspace.MaxActions + 1} {
		input := workspace.Mutation{Edits: make([]workspace.Replacement, count)}
		hashes := map[string]string{}
		for i := range input.Edits {
			input.Edits[i] = workspace.Replacement{Old: value, New: &value}
			hashes[rand.Text()] = digest([]byte(value))
		}
		for _, tc := range []struct{ in, out any }{
			{input.Edits, new([]workspace.Replacement)},
			{input, new(workspace.Mutation)},
			{hashes, new(map[string]string)},
			{workspace.Mutation{Hashes: hashes}, new(workspace.Mutation)},
		} {
			raw, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if err = decodeJSON(raw, tc.out); (err == nil) != (count == workspace.MaxActions) {
				t.Fatalf("%T with %d entries: %v", tc.in, count, err)
			}
		}
	}
}

func TestPartialAndCorruptUploads(t *testing.T) {
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d := newDevelopment(t.Context(), accessWrite)
	defer d.revoke()
	bad := []byte(`{"path":"\udfff","content":"x"}`)
	part := &editPart{Tool: "write_file", Size: len(bad), Hash: digest(bad), Data: base64.StdEncoding.EncodeToString(bad)}
	if _, err := d.dispatch(t.Context(), r, "api", devCall{Tool: "upload_edit", Workspace: "one", ID: rand.Text(), Part: part}); err != workspace.ErrEdit || len(d.uploads) != 0 {
		t.Fatal("malformed uploaded path accepted", err)
	}
	if _, err := r.Stat("�"); !os.IsNotExist(err) {
		t.Fatal("lossy path created", err)
	}
	content := "data"
	b, err := json.Marshal(workspace.Mutation{Path: "out", Content: &content})
	if err != nil {
		t.Fatal(err)
	}
	p := &editPart{Tool: "write_file", Size: len(b), Hash: digest(b), Data: base64.StdEncoding.EncodeToString(b[:3])}
	c := devCall{Tool: "upload_edit", Workspace: "one", ID: rand.Text(), Part: p}
	if out, err := d.dispatch(t.Context(), r, "api", c); err != nil || out.Next != 3 {
		t.Fatal(out, err)
	}
	p.Offset = 4
	if _, err = d.dispatch(t.Context(), r, "api", c); err == nil {
		t.Fatal("unexpected offset accepted")
	}
	b[5] ^= 1
	p.Offset = 3
	p.Data = base64.StdEncoding.EncodeToString(b[3:])
	if _, err = d.dispatch(t.Context(), r, "api", c); err == nil || len(d.uploads) != 0 {
		t.Fatal("bad hash accepted", err)
	}
	if _, err := r.Stat("out"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	p.Offset = 0
	p.Data = "YWJj"
	if _, err := d.dispatch(context.Background(), r, "api", c); err != nil {
		t.Fatal(err)
	}
	file := d.uploads["one/"+c.ID].f
	d.revoke()
	if _, err := file.Stat(); err == nil {
		t.Fatal("upload leaked")
	}
}

func TestTaskCancellationOnClose(t *testing.T) {
	ctx, dir := testLab(t)
	h := serveTestHub(t, ctx, dir)
	root := t.TempDir()
	for _, s := range h.r.sessions(false) {
		h.r.closeSession(s.ID)
	}
	info, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"api": root}})
	if err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	handle := h.r.get("one").workspaces["api"]
	out, err := h.r.callDev(ctx, projectRef{handle.Workspace, "one"}, devCall{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "echo $$ > pid; sleep 60"}})
	if err != nil || out.Data.Task.State != "running" {
		t.Fatal(out, err)
	}
	var pid []byte
	for i := 0; i < 200 && len(pid) == 0; i++ {
		pid, _ = os.ReadFile(filepath.Join(root, "pid"))
		time.Sleep(5 * time.Millisecond)
	}
	if len(pid) == 0 {
		t.Fatal("command did not start")
	}
	if _, err = h.r.closeSession(info.ID); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if _, err = os.Stat(filepath.Join("/proc", strings.TrimSpace(string(pid)))); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("session close left command running")
}

func TestReopenCannotSkipRevocation(t *testing.T) {
	ctx, dir, h := newSessionTest(t)
	root := t.TempDir()
	info, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"api": root}})
	if err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	p := waitPeer(t, h, "one")
	old := h.r.get("one")
	// Reserve the next session before the asynchronous reset can acquire
	// the transport. A rejected replacement must still revoke the old grant.
	p.mu.Lock()
	_, closeErr := h.r.closeSession(info.ID)
	bad := workspace.Specs{"api": filepath.Join(root, "missing")}
	next, err := h.reserve(h.r.snapshot("one"), bad)
	p.mu.Unlock()
	if closeErr != nil || err != nil {
		t.Fatal(closeErr, err)
	}
	if err := h.r.setGrant(t.Context(), p, next, bad, openGrant); err != errRootRejected {
		t.Fatal("missing root accepted", err)
	}
	// Check the Worker directly. The Hub already dropped the old route.
	check := workerRequest[devCall]{old.grant, "api", devCall{Workspace: old.workspaces["api"].Workspace, Tool: "list_tasks"}}
	out, err := invoke[devResult](ctx, old.session, "develop", check)
	if err != nil || out.Error != workspace.ErrAccess.Error() {
		t.Fatal("closed grant still active on Worker", out, err)
	}
	if _, err := h.r.closeSession(next.info.ID); err != nil {
		t.Fatal(err)
	}
	fresh, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"api": root}})
	if err != nil || fresh.Access != accessRead || fresh.State != "online" || h.r.peer("one") != p {
		t.Fatal("could not reuse standby connection", fresh, err)
	}
}

func TestDevelopmentAdmissionAndYield(t *testing.T) {
	ctx := t.Context()
	server := mcp.NewServer(impl("slow-worker"), nil)
	polled := make(chan struct{}, 1)
	busy := make(chan struct{}, 1)
	busy <- struct{}{}
	mcp.AddTool(server, &mcp.Tool{Name: "develop"}, func(ctx context.Context, _ *mcp.CallToolRequest, in workerRequest[devCall]) (*mcp.CallToolResult, devResult, error) {
		select {
		case <-busy:
			return nil, devResult{Error: workspace.ErrBusy.Error()}, nil
		default:
		}
		polled <- struct{}{}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
		return nil, devResult{}, jobs.ErrMissing
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newRegistry("")
	l := &link{session: c, workspaces: makeWorkspaces("one", 1, []string{"api"}, accessExec), workspaceCalls: make(chan struct{}, 1), cancelCalls: make(chan struct{}, 1)}
	r.peers["one"] = &peer{ctx: ctx, ready: true}
	r.byHost["one"] = &hubSession{ctx: ctx, live: l}
	w := l.workspaces["api"]
	ref := projectRef{w.Workspace, "one"}
	id := w.Workspace + "." + rand.Text()
	l.workspaceCalls <- struct{}{}
	l.cancelCalls <- struct{}{}
	for _, call := range []devCall{
		{Tool: "write_file", ID: rand.Text(), Mutation: &workspace.Mutation{Path: "test", Content: new("hello")}},
		{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "true"}},
		{Tool: "cancel_task", Query: &jobs.Query{ID: id}},
	} {
		if _, err := r.callDev(ctx, ref, call); err != workspace.ErrBusy {
			t.Fatalf("expected busy for %s, got %v", call.Tool, err)
		}
	}
	<-l.workspaceCalls
	<-l.cancelCalls
	known := devReply{w, devResult{ID: rand.Text(), Task: &jobs.Output{Status: jobs.Status{ID: id, Root: "api", State: "running"}}}}
	started := time.Now()
	out, err := r.awaitTask(ctx, known, 350)
	if err != nil || out.Data.Task == nil || out.Data.Task.ID != id || out.Data.Task.State != "running" || time.Since(started) > time.Second {
		t.Fatal("yield did not return the running task", out, err)
	}
	select {
	case <-polled:
	default:
		t.Fatal("did not retry after busy and exercise an in-flight poll")
	}
	expired, cancel := context.WithCancel(ctx)
	cancel()
	r.mu.Lock()
	delete(r.byHost, "one")
	r.mu.Unlock()
	if _, err := r.awaitTask(expired, known, 1000); err == nil || !strings.Contains(err.Error(), id) {
		t.Fatal("stale cached running result", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = sendMutation(ctx, c, "write_file", mutationRequest{operation{ref, rand.Text()}, workspace.Mutation{Path: "test", Content: new("hello")}})
	if err == nil || !strings.Contains(err.Error(), "outcome_unknown") {
		t.Fatal("local RPC loss omitted uncertainty", err)
	}
}

func TestTaskAndChunkResponses(t *testing.T) {
	l := &link{workspaces: makeWorkspaces("one", 1, []string{"api"}, accessExec)}
	w := l.workspaces["api"]
	id := w.Workspace + "." + rand.Text()
	log := &jobs.Chunk{Encoding: "utf-8", Content: "hello", Size: 5, Next: 5}
	task := &jobs.Output{Status: jobs.Status{ID: id, Root: "api", State: "exited", Started: 1, Code: new(0)}, Stderr: log}
	q := devCall{Tool: "task_logs", Query: &jobs.Query{ID: id, Stream: "stderr"}}
	valid := func() bool { return validDevResult(l, w, q, devResult{Task: task}) }
	if !valid() {
		t.Fatal("valid log rejected")
	}
	task.Code = nil
	if valid() {
		t.Fatal("missing exit code")
	}
	task.Code = new(1)
	log.Next = 4
	if valid() {
		t.Fatal("short offset")
	}
	log.Next = 5
	task.Stderr = nil
	if valid() {
		t.Fatal("missing stderr")
	}
	task.Stdout = log
	if valid() {
		t.Fatal("wrong stream")
	}
	task.Stderr = log
	q.Tool = "task_status"
	if !valid() {
		t.Fatal("valid status rejected")
	}
	task.State = "unknown"
	if valid() {
		t.Fatal("invalid state")
	}
	if _, err := decodeDevelopment(json.RawMessage(`{"task":{"task_id":"id","root":"api","state":"running","started_ms":1,"stdout":{"encoding":"utf-8","size":0}}}`)); err == nil {
		t.Fatal("missing required chunk fields")
	}

	p := &editPart{Tool: "write_file", Hash: digest([]byte("abcdef")), Size: 6, Data: "YWJj"}
	c := devCall{ID: "upload", Tool: "upload_edit", Part: p}
	edit := &workspace.MutationResult{Files: []workspace.Change{{Path: "file", State: "applied", Hash: digest(nil)}}}
	ack := func(next int, completed *workspace.MutationResult) bool {
		return validDevResult(l, w, c, devResult{ID: c.ID, Next: next, Edit: completed})
	}
	if !ack(3, nil) || ack(2, nil) || ack(4, nil) || ack(0, edit) || ack(3, edit) {
		t.Fatal("wrong intermediate ack")
	}
	p.Offset, p.Data = 3, "ZGVm"
	if !ack(0, edit) || ack(4, nil) || ack(6, nil) {
		t.Fatal("wrong final ack")
	}
}

func TestContradictoryDevelopmentResponse(t *testing.T) {
	ctx := t.Context()
	server := mcp.NewServer(impl("bad-receipt"), nil)
	mcp.AddTool(server, &mcp.Tool{Name: "develop"}, func(ctx context.Context, _ *mcp.CallToolRequest, in workerRequest[devCall]) (*mcp.CallToolResult, devResult, error) {
		out := devResult{Error: workspace.ErrBusy.Error()}
		if in.Input.ID != "busy" {
			out.Next = 1
		}
		return nil, out, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newRegistry("")
	l := &link{session: c, workspaces: makeWorkspaces("one", 1, []string{"api"}, accessExec), workspaceCalls: make(chan struct{}, 1), cancelCalls: make(chan struct{}, 1)}
	r.peers["one"] = &peer{ctx: ctx, ready: true}
	r.byHost["one"] = &hubSession{ctx: ctx, live: l}
	w := l.workspaces["api"]
	for _, id := range []string{"rejected", "busy"} {
		_, err = r.callDev(ctx, projectRef{w.Workspace, "one"}, devCall{Tool: "exec_command", ID: id, Command: &jobs.Command{Cmd: "true"}})
		if id == "busy" && err != workspace.ErrBusy || id != "busy" && (err == nil || !strings.Contains(err.Error(), "outcome_unknown")) {
			t.Fatal(id, err)
		}
	}
}

func TestEmptyOperationID(t *testing.T) {
	for _, op := range []string{"write", "edit", "patch", "exec", "receipt"} {
		args := []string{op, "--dir", t.TempDir(), "--host", "one", "--root", "api", "--op-id", ""}
		if op == "exec" {
			args = append(args, "--", "true")
		}
		if err := run(t.Context(), args); err == nil || !strings.Contains(err.Error(), "invalid operation ID") {
			t.Fatal(op, err)
		}
	}
}

func TestEmptyWritePrecondition(t *testing.T) {
	err := run(t.Context(), []string{"write", "--dir", t.TempDir(), "--host", "one", "--root", "api", "--path", "missing", "--base-hash", ""})
	if err == nil || !strings.Contains(err.Error(), "invalid base hash") {
		t.Fatal(err)
	}
	var m workspace.Mutation
	for _, v := range []string{`""`, "null", `"bad"`} {
		if decodeJSON([]byte(`{"path":"missing","content":"x","base_hash":`+v+"}"), &m) == nil {
			t.Fatal("invalid precondition in upload", v)
		}
	}
}

func TestWorkerCancellationWhileWorkspaceBusy(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	w := newProjects(ctx, nil)
	defer w.close()
	_, conf, err := w.configure(t.Context(), nil, configuration{Grant: "grant", Access: accessExec, Roots: workspace.Specs{"api": t.TempDir()}})
	if err != nil || conf.Rejected {
		t.Fatal(conf, err)
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	out, err := w.dev.tasks.Start(t.Context(), w.roots["api"], "wk", "api", jobs.Command{Cmd: "exec sleep 15"})
	if err != nil {
		t.Fatal(err)
	}
	changed := make(chan configured, 1)
	go func() {
		_, result, _ := w.configure(ctx, nil, configuration{Grant: "replacement", Access: accessExec})
		changed <- result
	}()
	select {
	case result := <-changed:
		if !result.Rejected || !slices.Equal(result.Running, []string{out.ID}) || w.grant != "grant" {
			t.Fatal("replacement did not preserve the active grant", result)
		}
	case <-time.After(time.Second):
		t.Fatal("replacement waited for a stalled reader despite an active task")
	}
	stop()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		now, err := w.dev.tasks.Query(jobs.Query{ID: out.ID}, "task_status")
		if err != nil {
			t.Fatal(err)
		}
		if now.State == "cancelled" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("worker cancellation waited for workspace lock")
}

func TestReverseDisconnectLeavesBlockedCallBounded(t *testing.T) {
	t.Run("disconnect", func(t *testing.T) { checkBlockedDisconnect(t, false) })
	t.Run("revoke before disconnect", func(t *testing.T) { checkBlockedDisconnect(t, true) })
}

func checkBlockedDisconnect(t *testing.T, revoke bool) {
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	remote := &workerRuntime{slots: newProjectSlots()}
	w := newProjects(ctx, remote)
	defer w.close()
	dir := t.TempDir()
	_, conf, err := w.configure(ctx, nil, configuration{Grant: "old", Access: accessExec, Roots: workspace.Specs{"api": dir}})
	if err != nil || conf.Rejected {
		t.Fatal(conf, err)
	}
	entered := make(chan struct{})
	unblock := make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	defer release()
	returned := make(chan error, 1)
	drained := make(chan error, 1)
	go func() {
		req := workerRequest[string]{Grant: "old", Root: "api"}
		_, err := projectCall(t.Context(), w, w.slots.regular, req, func(ctx context.Context, root *os.Root, _ string) (bool, error) {
			close(entered)
			<-unblock
			drained <- ctx.Err()
			return false, ctx.Err()
		})
		returned <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("call never started")
	}
	revoked := make(chan configured, 1)
	if revoke {
		cancelled := w.dev.tasks.Lifetime.Done()
		go func() { revoked <- w.revoke("standby") }()
		select {
		case <-cancelled:
		case <-time.After(time.Second):
			t.Fatal("revoke waited for a blocked reader before cancelling work")
		}
	}
	disconnect()
	if revoke {
		select {
		case result := <-revoked:
			if !result.Rejected || !result.StopFailed {
				t.Fatal("revoke acknowledged unconfirmed cleanup", result)
			}
		case <-time.After(time.Second):
			t.Fatal("pending revoke prevented redial")
		}
	}
	select {
	case err := <-returned:
		if err != workspace.ErrAccess || !w.draining.Load() {
			t.Fatal("old connection still active", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked call prevented redial")
	}
	next := newProjects(t.Context(), remote)
	defer next.close()
	if len(next.slots.regular) != 1 || len(next.slots.cancellation) != 0 {
		t.Fatal("lost outstanding call or reserved cancellation slot")
	}
	release()
	select {
	case err := <-drained:
		if err != context.Canceled {
			t.Fatal("old call not canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("old call did not drain")
	}
}

func TestRevokeWhileWorkspaceBusy(t *testing.T) {
	w := newProjects(t.Context(), nil)
	defer w.close()
	spec := workspace.Specs{"api": t.TempDir()}
	_, conf, err := w.configure(t.Context(), nil, configuration{Grant: "old", Access: accessExec, Roots: spec})
	if err != nil || conf.Rejected {
		t.Fatal(conf, err)
	}
	// Model a blocked reader while one command runs and another queues.
	w.mu.RLock()
	d, root := w.dev, w.roots["api"]
	d.edits <- struct{}{}
	defer func() {
		<-d.edits
		w.mu.RUnlock()
	}()
	job, err := d.tasks.Start(t.Context(), root, "wk", "api", jobs.Command{Cmd: "exec sleep 10"})
	if err != nil {
		t.Fatal(err)
	}
	queued := make(chan error, 1)
	go func() {
		_, err := d.dispatch(t.Context(), root, "api", devCall{
			Tool: "exec_command", ID: "queued", Command: &jobs.Command{Cmd: "touch unexpected"},
		})
		queued <- err
	}()
	go w.configure(t.Context(), nil, configuration{Grant: "standby", Force: true, Revoke: true})
	select {
	case err := <-queued:
		if err != workspace.ErrAccess {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not wake queued command")
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		now, err := d.tasks.Query(jobs.Query{ID: job.ID}, "task_status")
		if err != nil {
			t.Fatal(err)
		}
		if now.State == "cancelled" {
			if _, err = root.Stat("unexpected"); !os.IsNotExist(err) {
				t.Fatal("queued command ran", err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("permanent revocation blocked behind reader")
}

func TestSwitchWithStalledReader(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { checkStalledReader(t, false) })
	t.Run("forced", func(t *testing.T) { checkStalledReader(t, true) })
}

func checkStalledReader(t *testing.T, force bool) {
	w := newProjects(t.Context(), nil)
	w.grant = "original"
	defer w.close()
	w.mu.RLock()
	defer w.mu.RUnlock()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	done := make(chan configured, 1)
	go func() {
		_, reply, _ := w.configure(ctx, nil, configuration{Grant: "new", Force: force})
		done <- reply
	}()
	select {
	case reply := <-done:
		if !reply.Rejected || !reply.Retryable || w.grant != "original" || ctx.Err() != context.DeadlineExceeded {
			t.Fatal("unexpected replacement", reply)
		}
	case <-time.After(time.Second):
		t.Fatal("switch stuck behind reader")
	}
}

func TestBusyAndInvalidRoots(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// A lookup from the last connection is still outstanding. Closing its
	// workspace must not allow another lookup until the first one returns.
	old := newProjects(ctx, nil)
	old.validating.Store(true)
	old.close()
	w := newProjects(ctx, &workerRuntime{validating: old.validating})
	w.grant = "original"
	defer w.close()
	server := mcp.NewServer(impl("worker"), nil)
	mcp.AddTool(server, &mcp.Tool{Name: "configure"}, w.configure)
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := &peer{ctx: ctx, cancel: cancel, base: &link{session: c}}
	root := t.TempDir()
	in := configuration{Force: true, Access: accessExec, Roots: workspace.Specs{"api": filepath.Join(root, "missing")}}
	for _, want := range []error{errRootBusy, errRootRejected} {
		_, err := prepareGrant(p, in)
		w.mu.RLock()
		grant := w.grant
		w.mu.RUnlock()
		if err != want || ctx.Err() != nil || grant != "original" {
			t.Fatal("incorrect rejection or lost grant", want, err, grant)
		}
		old.validating.Store(false)
	}
	in.Roots["api"] = root
	live, err := prepareGrant(p, in)
	if err != nil || live.access != accessExec || live.grant == "original" {
		t.Fatal("retry failed", err)
	}
}

func TestMissingEditPath(t *testing.T) {
	for _, op := range []string{"write", "edit"} {
		args := []string{op, "--dir", t.TempDir(), "--host", "one", "--root", "api"}
		for _, input := range [][]string{args, append(args, "--path", "")} {
			if err := run(t.Context(), input); err == nil || err.Error() != usage {
				t.Fatal(input, err)
			}
		}
	}
}

func TestRejectedPatchHashes(t *testing.T) {
	for _, v := range []string{"", "null", "[]", "invalid"} {
		err := run(t.Context(), []string{"patch", "--dir", t.TempDir(), "--host", "one", "--root", "api", "--hashes", v})
		if err == nil || !strings.Contains(err.Error(), "--hashes must be a JSON object") {
			t.Fatal(v, err)
		}
	}
}

func TestTimedConnectionCancellation(t *testing.T) {
	for _, op := range []string{"read", "write"} {
		t.Run(op, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			transport := timedConn{a, time.Second, cancel}
			b.Close()
			var err error
			if op == "read" {
				_, err = transport.Read(make([]byte, 1))
			} else {
				_, err = transport.Write([]byte("x"))
			}
			if err == nil || ctx.Err() == nil || t.Context().Err() != nil {
				t.Fatal("transport error did not cancel only the connection", err, ctx.Err())
			}
		})
	}
}

func TestCLILogRanges(t *testing.T) {
	id := "one." + rand.Text() + "." + rand.Text()
	for _, options := range [][]string{{"--tail", "0"}, {"--limit", "0"}, {"--offset", "0", "--tail", "10"}, {"--tail", "10", "--limit", "1"}} {
		args := append([]string{"task", "logs", id, "--dir", t.TempDir()}, options...)
		if err := run(t.Context(), args); err != jobs.ErrInvalid {
			t.Fatal(options, err)
		}
	}
}

func checkDevelopmentTools(t *testing.T, c *mcp.ClientSession) {
	t.Helper()
	tools, err := c.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	wants := map[string]struct{ required, optional []string }{
		"write_file":  {[]string{"op_id", "workspace", "path", "content"}, []string{"host", "base_hash"}},
		"edit_file":   {[]string{"op_id", "workspace", "path", "edits"}, []string{"host"}},
		"apply_patch": {[]string{"op_id", "workspace", "patch"}, []string{"host", "hashes"}},
		"task_status": {[]string{"task_id"}, []string{"yield_time_ms"}},
		"task_logs":   {[]string{"task_id"}, []string{"stream", "offset", "tail", "limit"}},
		"cancel_task": {[]string{"task_id"}, nil},
	}
	for _, tool := range tools.Tools {
		want, ok := wants[tool.Name]
		if !ok {
			continue
		}
		raw, e := json.Marshal(tool.InputSchema)
		var schema jsonschema.Schema
		if e != nil || json.Unmarshal(raw, &schema) != nil {
			t.Fatal("missing schema", tool.Name)
		}
		if len(schema.Properties) != len(want.required)+len(want.optional) {
			t.Fatalf("%s advertises unexpected fields: %v", tool.Name, schema.Properties)
		}
		for _, key := range slices.Concat(want.required, want.optional) {
			if schema.Properties[key] == nil || slices.Contains(schema.Required, key) != slices.Contains(want.required, key) {
				t.Fatalf("%s invalid field %s", tool.Name, key)
			}
		}
		delete(wants, tool.Name)
	}
	if len(wants) != 0 {
		t.Fatal("missing tools", wants)
	}
}

func TestCancellationWithSaturatedSlots(t *testing.T) {
	ctx := t.Context()
	w := newProjects(ctx, nil)
	defer w.close()
	_, conf, err := w.configure(ctx, nil, configuration{Access: accessExec, Grant: "g", Roots: workspace.Specs{"api": t.TempDir()}})
	if err != nil || conf.Rejected {
		t.Fatal(conf, err)
	}
	server := mcp.NewServer(impl("worker"), nil)
	registerWorkerDevelopment(server, w)
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := newRegistry("")
	l := &link{session: c, grant: "g", workspaces: makeWorkspaces("one", 1, []string{"api"}, accessExec), workspaceCalls: make(chan struct{}, 4), cancelCalls: make(chan struct{}, 1)}
	r.peers["one"] = &peer{ctx: ctx, ready: true}
	r.byHost["one"] = &hubSession{ctx: ctx, live: l}
	ref := projectRef{l.workspaces["api"].Workspace, "one"}
	created, err := r.callDev(ctx, ref, devCall{ID: rand.Text(), Tool: "exec_command", Command: &jobs.Command{Cmd: "exec sleep 20"}})
	if err != nil {
		t.Fatal(err)
	}
	query := &jobs.Query{ID: created.Data.Task.ID}
	for range 4 {
		w.slots.regular <- struct{}{}
		l.workspaceCalls <- struct{}{}
	}
	if _, err := r.callDev(ctx, ref, devCall{Tool: "task_status", Query: query}); err != workspace.ErrBusy {
		t.Fatal(err)
	}
	if _, err := r.callDev(ctx, ref, devCall{Tool: "cancel_task", Query: query}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if w.dev.tasks.List()[0].State == "cancelled" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("cancel never reached the running command")
}
