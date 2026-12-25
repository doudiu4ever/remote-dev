package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"remote-dev/internal/checkpoint"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

func TestConversationIsolation(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	connect := func() context.CancelFunc {
		life, stop := context.WithCancel(ctx)
		go reverseOnce(life, filepath.Join(root, "one"), h.ingress.Addr().String())
		waitPeer(t, h, "one")
		return stop
	}
	cut := connect()
	defer cut()
	peer := h.r.peer("one")
	dialog := func(secret []byte) *mcp.ClientSession {
		conn, err := net.Dial("unix", filepath.Join(root, "hub", dialogSocket))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conn.Write(secret); err != nil {
			t.Fatal(err)
		}
		c, err := dialMCP(ctx, stream(conn))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(); conn.Close() })
		return c
	}
	a, b := make([]byte, 32), make([]byte, 32)
	rand.Read(a)
	rand.Read(b)
	ca, cb := dialog(a), dialog(b)
	oa := openOptions{Host: "one", Conversation: digest(a), Roots: workspace.Specs{"app": t.TempDir()}}
	ob := oa
	ob.Conversation = digest(b)
	ob.Access = accessExec
	ob.Offline = 10 * time.Second
	one, err := h.open(oa)
	if err != nil {
		t.Fatal(err)
	}
	if hosts, e := allHosts(ctx, cb); e != nil || len(hosts.Hosts) > 0 || h.r.get("one") != nil {
		t.Fatal("leaked host", hosts, e)
	}
	two, err := h.open(ob)
	if err != nil {
		t.Fatal(err)
	}
	open := func(c *mcp.ClientSession) handleInfo {
		w, e := invoke[handleInfo](ctx, c, "open_workspace", openRoot{"one", "app"})
		if e != nil {
			t.Fatal(e)
		}
		return w
	}
	wa, wb := open(ca), open(cb)
	if wa.Access != accessRead || wb.Access != accessExec || wa.Workspace == wb.Workspace || h.r.peer("one") != peer {
		t.Fatal(wa, wb)
	}
	if _, err = invoke[result[workspace.DirPage]](ctx, ca, "list_dir", workspace.DirInput{Location: workspace.Location{Workspace: wb.Workspace}}); err == nil {
		t.Fatal("cross-dialog workspace")
	}
	oa.Access = accessExec
	if _, err = h.r.changeSession(t.Context(), oa, false, true); err == nil || !strings.Contains(err.Error(), two.ID) {
		t.Fatal("missing writer warning", err)
	}
	oa.Shared = true
	changed, err := h.r.changeSession(t.Context(), oa, false, true)
	if err != nil || changed.ID != one.ID || open(ca).Workspace == wa.Workspace || open(cb) != wb {
		t.Fatal(changed, err)
	}
	view := h.r.forOwner(ob.Conversation)
	cleanupKeeper(t, *view.get("one").recovery)
	run, err := invoke[devReply](ctx, cb, "exec_command", commandRequest{operation{projectRef{wb.Workspace, "one"}, rand.Text()}, jobs.Command{Cmd: "exec sleep 30", Keep: true, Yield: new(0)}})
	if err != nil {
		t.Fatal(err)
	}
	q := jobs.Query{ID: run.Data.Task.ID}
	if _, err = invoke[devReply](ctx, ca, "task_status", q); err == nil {
		t.Fatal("cross-dialog task")
	}
	terminal, err := view.terminal(ctx, terminalParams{Workspace: wb.Workspace, Op: rand.Text(), TerminalRequest: jobs.TerminalRequest{Action: "open"}})
	if err != nil {
		t.Fatal(err)
	}
	checkTerminal := terminalParams{TerminalRequest: jobs.TerminalRequest{Action: "status", ID: terminal.Data.Terminal.ID}}
	if _, err = h.r.forOwner(oa.Conversation).terminal(ctx, checkTerminal); err == nil {
		t.Fatal("cross-dialog terminal")
	}
	// CLI takeover is a dedicated, terminal-only admin connection.
	control, err := dialLocalSocket(ctx, h.r.dir, adminName)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if _, err = exchangeAdmin(ctx, control, adminRequest{Operation: "takeover", ID: two.ID, TerminalID: checkTerminal.ID}); err != nil {
		t.Fatal(err)
	}
	client, err := dialMCP(ctx, stream(control))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	lease := rand.Text()
	for _, action := range []string{"lock", "unlock"} {
		if _, err = attachedCall(ctx, client, terminalParams{TerminalRequest: jobs.TerminalRequest{Action: action, ID: checkTerminal.ID, Lease: lease}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = invoke[devReply](ctx, client, "terminal", terminalParams{TerminalRequest: jobs.TerminalRequest{Action: "status", ID: q.ID}}); err == nil {
		t.Fatal("wrong takeover target")
	}
	if _, err = allHosts(ctx, client); err == nil {
		t.Fatal("takeover exposed other tools")
	}
	firstTask, err := invoke[devReply](ctx, ca, "exec_command", commandRequest{operation{projectRef{open(ca).Workspace, "one"}, rand.Text()}, jobs.Command{Cmd: "exec sleep 30", Yield: new(0)}})
	if err != nil {
		t.Fatal(err)
	}
	if release, e := h.r.guardUpgrade(ctx, "one", peer); e == nil || !strings.Contains(e.Error(), q.ID) || !strings.Contains(e.Error(), firstTask.Data.Task.ID) || !strings.Contains(e.Error(), checkTerminal.ID) {
		if release != nil {
			release()
		}
		t.Fatal("upgrade ignored second conversation", e)
	}
	ob.Access = accessRead
	ob.Offline = 0 // access does not take --offline
	if _, e := h.r.changeSession(t.Context(), ob, false, true); e == nil || !strings.Contains(e.Error(), q.ID) {
		t.Fatal("missing blocker", e)
	}
	cut()
	until(t, ctx, h, "one", false)
	waitAdminSlots(t, h.streams, 0)
	defer connect()()
	if open(ca).Workspace == wa.Workspace || open(cb).Workspace == wb.Workspace {
		t.Fatal("stale handles")
	}
	if _, err = h.r.closeSession(one.ID); err != nil {
		t.Fatal(err)
	}
	if hosts, e := allHosts(ctx, ca); e != nil || len(hosts.Hosts) != 0 {
		t.Fatal("old client retains grant")
	}
	if task, e := invoke[devReply](ctx, dialog(b), "task_status", q); e != nil || task.Data.Task.State != "running" {
		t.Fatal(task, e)
	}
	if _, e := view.terminal(ctx, checkTerminal); e != nil {
		t.Fatal("lost sibling terminal", e)
	}
	if _, err = h.r.changeSession(t.Context(), ob, true, true); err != nil || open(cb).Access != accessRead {
		t.Fatal(err)
	}
	if _, e := invoke[devReply](ctx, cb, "task_status", q); e == nil {
		t.Fatal("old task accepted")
	}
	ob.Access = accessExec
	if renewed, e := h.r.changeSession(t.Context(), ob, false, true); e != nil || renewed.Offline != "10s" {
		t.Fatal("offline policy changed", renewed, e)
	}
}

func waitAdminSlots(t *testing.T, slots chan struct{}, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for len(slots) != want {
		if time.Now().After(deadline) {
			t.Fatalf("occupied admin slots = %d, want %d", len(slots), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestReviewSlotLifetime(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	open := func(owner string) (openOptions, string) {
		t.Helper()
		o := openOptions{Host: "one", Conversation: digest([]byte(owner)), Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}}
		s, err := h.open(o)
		if err != nil {
			t.Fatal(err)
		}
		o.SessionID, o.Generation = s.ID, s.Generation
		return o, s.ID
	}
	review := func(o openOptions) net.Conn {
		t.Helper()
		id := h.r.forOwner(o.Conversation).get("one").workspaces["app"].Workspace
		c, err := dialLocalSocket(ctx, h.r.dir, adminName)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err = exchangeReview(ctx, c, o.Host, id); err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, _ := open("first")
	b, id := open("second")
	survivor := review(b)
	for i := 1; i < cap(h.streams); i++ {
		review(a) // clients stay connected without even initializing MCP
	}
	waitAdminSlots(t, h.streams, cap(h.streams))
	if _, err := admin(ctx, h.r.dir, adminRequest{Operation: "review", Open: a}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatal("stream limit was not enforced", err)
	}
	a.Access, a.Roots = accessRead, nil
	out, err := admin(ctx, h.r.dir, adminRequest{Operation: "access", Open: a})
	if err != nil || out.Session == nil || out.Session.Access != accessRead {
		t.Fatal("could not downgrade at stream limit", err)
	}
	waitAdminSlots(t, h.streams, 1)
	client, err := dialMCP(ctx, stream(survivor))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	from := b.Conversation
	b.Conversation = digest([]byte("third"))
	if _, err = h.r.rebind(t.Context(), id, from, b.Generation, b.Conversation); err != nil {
		t.Fatal(err)
	}
	waitAdminSlots(t, h.streams, 0)
	review(b)
	if _, err = h.r.closeSession(id); err != nil {
		t.Fatal(err)
	}
	waitAdminSlots(t, h.streams, 0)
}

func TestCanceledGatewayAdmission(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	if _, err := h.open(openOptions{Host: "one", Idle: time.Minute, Roots: workspace.Specs{"app": t.TempDir()}}); err != nil {
		t.Fatal(err)
	}
	s := h.r.get("one").activity
	server := h.r.gateway()
	var withdrawn atomic.Bool
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" && withdrawn.Load() {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			return next(ctx, method, req)
		}
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	client, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for name, params := range map[string]any{"probe": target{"one"}, "list_roots": target{"one"}, "open_workspace": openRoot{"one", "app"}} {
		before := s.activity()
		withdrawn.Store(true)
		if _, err := invoke[any](ctx, client, name, params); err == nil || !s.activity().Equal(before) {
			t.Errorf("%s counted a withdrawn call: %v", name, err)
		}
		before = s.activity()
		withdrawn.Store(false)
		if _, err := invoke[any](ctx, client, name, params); err != nil || !s.activity().After(before) {
			t.Errorf("%s missed a valid call: %v", name, err)
		}
	}
}

func TestRebindApprovalBeforeFirstConnection(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	from, to := digest([]byte("old")), digest([]byte("new"))
	s, err := h.open(openOptions{Host: "one", Conversation: from})
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"bind", s.ID, "--dir", h.r.dir, "--conversation", to, "--confirm"}
	for _, flags := range [][]string{nil, {"--generation", "0"}, {"--from-conversation", from}} {
		if err := adminCLI(ctx, "session", append(args, flags...)); err == nil || !strings.Contains(err.Error(), "--generation") {
			t.Fatal("accepted incomplete recovery approval", flags, err)
		}
	}
	if err = adminCLI(ctx, "session", append(args, "--from-conversation", from, "--generation", "0")); err != nil {
		t.Fatal(err)
	}
	if current, err := h.r.show(s.ID); err != nil || current.Conversation != to || current.State != "waiting" {
		t.Fatal("failed to recover a waiting authorization", current, err)
	}
}

func TestAdmissionRechecksOwnerAndLink(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	for _, idle := range []time.Duration{0, time.Minute} {
		from, to := digest([]byte(rand.Text())), digest([]byte(rand.Text()))
		s, err := h.open(openOptions{Host: "one", Access: accessWrite, Conversation: from,
			Idle: idle, Roots: workspace.Specs{"app": t.TempDir()}})
		if err != nil {
			t.Fatal(err)
		}
		old, current := h.r.forOwner(from), h.r.forOwner(to)
		w := old.get("one").workspaces["app"]
		l, _, err := old.resolve(workspace.Location{Host: w.Host, Workspace: w.Workspace})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = h.r.rebind(ctx, s.ID, from, s.Generation, to); err != nil {
			t.Fatal(err)
		}
		reject := func(view *registry) {
			t.Helper()
			before := l.activity.activity()
			for _, kind := range []requestKind{pendingRequest, confirmedRequest, cancelRequest} {
				if done, e := view.admitLink(ctx, w.Host, l, kind); done != nil || !errors.Is(e, errSessionExpired) {
					t.Fatal("accepted stale resolution", idle, kind, e)
				}
			}
			if l.activity.activity() != before {
				t.Fatal("renewed activity for a stale request")
			}
		}
		reject(old)
		done, err := current.admitLink(ctx, w.Host, l, pendingRequest)
		if err != nil {
			t.Fatal("rejected the new owner", err)
		}
		done()
		if _, err = h.r.changeSession(ctx, openOptions{Host: "one", Conversation: to, Access: accessRead}, false, true); err != nil {
			t.Fatal(err)
		}
		reject(current)
		if _, err = h.r.closeSession(s.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConversationIdleAndRecovery(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	a, b := digest([]byte("one")), digest([]byte("two"))
	s, e := h.open(openOptions{Host: "one", Conversation: a, Idle: 300 * time.Millisecond})
	if e != nil {
		t.Fatal(e)
	}
	if _, e := h.r.rebind(t.Context(), s.ID, a, s.Generation, b); e != nil || h.r.forOwner(a).get("one") != nil || h.r.forOwner(b).get("one") == nil {
		t.Fatal(e)
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if info, e := h.r.show(s.ID); e == nil && info.State == "closed" {
			return
		}
	}
	t.Fatal("idle conversation still available")
}

func TestConfirmedHostFingerprint(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("OpenSSH unavailable")
	}
	for _, good := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "SSH fixture")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		path, e := fixture(ctx, dir)
		if e != nil {
			t.Fatal(e)
		}
		h := hub{sshConfig: path, r: newRegistry(t.TempDir())}
		d, e := newSSH("build", sshSettings{Alias: "demo-ssh"}, nil)
		if e != nil {
			t.Fatal(e)
		}
		data, e := os.ReadFile(filepath.Join(dir, "known_hosts"))
		if e != nil {
			t.Fatal(e)
		}
		fp, e := fingerprint(data)
		if e != nil {
			t.Fatal(e)
		}
		pin := fp
		if !good {
			pin += "x"
		}
		err := h.trustSSH(context.WithValue(ctx, sshPinKey{}, pin), d, nil)
		saved, statErr := os.ReadFile(h.hostKeys(d))
		if !good {
			if err == nil || !strings.Contains(err.Error(), "mismatch") || !os.IsNotExist(statErr) {
				t.Fatal(err, statErr)
			}
		} else if actual, e := fingerprint(saved); e != nil || actual != fp || err != nil {
			t.Fatal(err, e)
		}
	}
}

func TestRecoverOneBusyScope(t *testing.T) {
	ctx, base, h := newSessionTest(t)
	path := t.TempDir()
	first, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"app": path}})
	if err != nil {
		t.Fatal(err)
	}
	other := digest([]byte("probe"))
	probe, err := h.open(openOptions{Host: "one", Conversation: other})
	if err != nil {
		t.Fatal(err)
	}
	// Hold just the first scope's previous lookup across the new connection.
	w := &workerRuntime{dir: filepath.Join(base, "one"), checks: new(sync.Map)}
	if err = loadJSON(filepath.Join(w.dir, "device.json"), &w.cred); err != nil {
		t.Fatal(err)
	}
	w.cred.Address = h.ingress.Addr().String()
	w.checks.Store(first.ID, true)
	go w.dial(ctx)
	p := waitPeer(t, h, "one")
	view := h.r.forOwner(other)
	peer := view.get("one")
	if peer == nil || h.r.get("one") != nil {
		t.Fatal("busy authorization blocked a healthy session")
	}
	if _, err = admin(ctx, h.r.dir, adminRequest{Operation: "inspect", ID: probe.ID}); err != nil {
		t.Fatal("probe-only inspection", err)
	}
	w.checks.Delete(first.ID)
	until(t, ctx, h, "one", true)
	if h.r.peer("one") != p || view.get("one") != peer {
		t.Fatal("sibling was reconnected")
	}
	old := h.r.get("one")
	moved := filepath.Join(t.TempDir(), "moved")
	if err = os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = h.r.changeSession(t.Context(), openOptions{Host: "one", Access: accessWrite}, false, true); !errors.Is(err, errRootRejected) || h.r.get("one") != old {
		t.Fatal("access change selected a different directory", err)
	}
	if _, err = h.r.changeRoots("one", first.Projects, false); err != nil {
		t.Fatal(err)
	}
	if _, err = h.r.changeSession(t.Context(), openOptions{Host: "one", Access: accessWrite}, false, true); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyManagementFlags(t *testing.T) {
	for _, test := range []struct{ group, action, flag string }{
		{"session", "access", "conversation"}, {"device", "update", "fingerprint"},
	} {
		err := adminCLI(t.Context(), test.group, []string{test.action, "build", "--dir", t.TempDir(), "--" + test.flag, ""})
		if err == nil || !strings.Contains(err.Error(), "--"+test.flag+" must not be empty") {
			t.Fatal(err)
		}
	}
}

func TestScopedCleanupDoesNotWaitForSharedQueue(t *testing.T) {
	w := newProjects(t.Context(), nil)
	defer w.close()
	req := configuration{Grant: rand.Text() + "." + rand.Text(), Access: accessWrite, Roots: workspace.Specs{"app": t.TempDir()}}
	if _, v, e := w.configure(t.Context(), nil, req); e != nil || v.Rejected {
		t.Fatal(v, e)
	}
	w.serial <- struct{}{}
	defer func() { <-w.serial }()
	done := make(chan configured, 1)
	req.Access = accessRead
	req.AccessOnly = true
	go func() { _, v, _ := w.configure(t.Context(), nil, req); done <- v }()
	select {
	case v := <-done:
		if v.Rejected {
			t.Fatal("independent release rejected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup blocked on sibling")
	}
}

func TestMissingWorkerScopeStillDeliversKeeperRevoke(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := newRegistry(t.TempDir())
	r.devices["one"] = device{ID: "device", Host: "one", Route: reverseRoute, State: "registered"}
	lease := &recovery{Host: "one", Key: rand.Text(), Epoch: 1, Offline: time.Minute}
	r.closedScopes = map[string]closedScope{"device/lost": {id: "lost", lease: lease}}
	w := newProjects(ctx, nil)
	defer w.close()
	server := mcp.NewServer(impl("worker"), nil)
	mcp.AddTool(server, &mcp.Tool{Name: "configure"}, w.configure)
	var received, refuse atomic.Bool
	mcp.AddTool(server, &mcp.Tool{Name: "revoke_keeper"}, func(_ context.Context, _ *mcp.CallToolRequest, in recovery) (*mcp.CallToolResult, ack, error) {
		if refuse.Load() {
			return nil, ack{}, errors.New("cannot stop yet")
		}
		received.Store(in.Key == lease.Key)
		return nil, ack{OK: true}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	c, e := dialMCP(ctx, b)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p := &peer{ctx: ctx, cancel: cancel, pending: []*hubSession{{info: sessionInfo{ID: "lost"}}}, base: &link{session: c, status: status{Host: "one"}}}
	r.peers["one"] = p
	refuse.Store(true)
	if e = r.resetPeer(p); e != nil || ctx.Err() != nil || len(r.closedScopes) != 1 {
		t.Fatal("cleanup rejection dropped transport or lease", e)
	}
	refuse.Store(false)
	// Removing the registration deletes its record before retiring the
	// still-connected peer. The rejected cleanup must follow the old ID.
	if e = (&hub{r: r}).modify("one", "remove", nil); e != nil {
		t.Fatal(e)
	}
	r.retiring.Wait()
	if !received.Load() || len(r.closedScopes) != 0 {
		t.Fatal("lost cleanup during removal")
	}
}

func TestDeferredKeeperOnDeviceRevoke(t *testing.T) {
	ctx, dir, h := newSessionTest(t)
	project := t.TempDir()
	info, e := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"r": project}})
	if e != nil {
		t.Fatal(e)
	}
	life, cut := context.WithCancel(ctx)
	defer cut()
	go reverseOnce(life, filepath.Join(dir, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	l := h.r.get("one")
	cleanupKeeper(t, *l.recovery)
	ref := projectRef{Workspace: l.workspaces["r"].Workspace}
	if _, e = h.r.callDev(ctx, ref, devCall{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "echo $$ > pid;exec sleep 30", Keep: true}}); e != nil {
		t.Fatal(e)
	}
	pid := waitJobPID(t, project)
	cut()
	until(t, ctx, h, "one", false)
	owner := digest([]byte("healthy"))
	if _, e = h.open(openOptions{Host: "one", Conversation: owner}); e != nil {
		t.Fatal(e)
	}
	w := &workerRuntime{dir: filepath.Join(dir, "one"), checks: new(sync.Map)}
	if e = loadJSON(filepath.Join(w.dir, "device.json"), &w.cred); e != nil {
		t.Fatal(e)
	}
	w.cred.Address = h.ingress.Addr().String()
	w.checks.Store(info.ID, true)
	go w.dial(ctx)
	waitPeer(t, h, "one")
	if h.r.get("one") != nil || h.r.forOwner(owner).get("one") == nil {
		t.Fatal("not waiting for the blocked project")
	}
	requireProcessAlive(t, pid, "before device revocation")
	if e = h.modify("one", "revoke", nil); e != nil || !waitProcessGone(pid) {
		t.Fatal("revoke missed deferred keeper", e)
	}
}

func TestRenewBeforeRestoringMultipleGrants(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	owners := []string{"", digest([]byte("second")), digest([]byte("third"))}
	for _, owner := range owners {
		if _, err := h.open(openOptions{Host: "one", Conversation: owner}); err != nil {
			t.Fatal(err)
		}
	}
	// Model a reconnect near expiration without sleeping through the lifetime.
	h.r.mu.Lock()
	d := h.r.devices["one"]
	d.Receipt, d.Issued, d.Deadline = "", nil, 0
	d.Expires = time.Now().Add(8 * time.Second).Unix()
	h.r.devices["one"] = d
	h.r.mu.Unlock()
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	p := waitPeer(t, h, "one")
	for h.r.snapshot("one").Pin == d.Pin {
		select {
		case <-ctx.Done():
			t.Fatal("certificate was not renewed")
		case <-time.After(20 * time.Millisecond):
		}
	}
	for _, owner := range owners {
		for h.r.forOwner(owner).get("one") == nil {
			select {
			case <-ctx.Done():
				t.Fatal("grant was not restored")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	if waitPeer(t, h, "one") != p {
		t.Fatal("lost transport during renewal")
	}
}

func TestDoctorReportsUnconfirmedPersistence(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	for _, pending := range []*build{{}, nil} {
		h.r.mu.Lock()
		d := h.r.devices["one"]
		d.PendingBuild = pending
		h.r.devices["one"] = d
		h.r.mu.Unlock()
		err := diagnose(ctx, filepath.Join(root, "hub"), "one")
		if (err != nil && strings.Contains(err.Error(), "upgrade persistence unconfirmed")) != (pending != nil) {
			t.Fatal("incorrect persistence status", err)
		}
	}
}

func TestDoctorIdentifiesAffectedSession(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	path := t.TempDir()
	first, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"app": path}})
	if err != nil {
		t.Fatal(err)
	}
	want := "one: session " + first.ID + ": "
	if err = diagnose(ctx, h.r.dir, "one"); err == nil || !strings.Contains(err.Error(), want+"check session connectivity") {
		t.Errorf("missing offline session in diagnosis: %v", err)
	}
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	second, err := h.open(openOptions{Host: "one", Conversation: digest([]byte(rand.Text())), Roots: workspace.Specs{"app": t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	err = diagnose(ctx, h.r.dir, "one")
	if err == nil || !strings.Contains(err.Error(), want+"cannot verify project directories") || strings.Contains(err.Error(), second.ID) {
		t.Fatal("incorrect session in diagnosis", err)
	}
}

func TestInitialRestoreKeepsProbingAndReachesSibling(t *testing.T) {
	for _, remaining := range []time.Duration{28 * time.Second, 8 * time.Second} {
		t.Run(remaining.String(), func(t *testing.T) { checkInitialRestore(t, remaining) })
	}
}

func checkInitialRestore(t *testing.T, remaining time.Duration) {
	parent, root := testLab(t)
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	dir := filepath.Join(root, "hub")
	h := &hub{r: newRegistry(dir), ctx: ctx}
	if err := h.r.loadDevices(); err != nil {
		t.Fatal(err)
	}
	if err := loadJSON(filepath.Join(dir, "authority.json"), &h.ca); err != nil {
		t.Fatal(err)
	}
	h.ca.Life = 30 * time.Second
	d := h.r.devices["one"]
	d.Expires = time.Now().Add(remaining).Unix()
	h.r.devices[d.Host] = d
	slow, err := h.reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	owner := digest([]byte("independent"))
	if _, err = h.reserveFor(d, openOptions{Conversation: owner, Access: accessExec, Offline: 3 * time.Second}); err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(impl("remote-dev-worker"), nil)
	id := rand.Text()
	var probes atomic.Int32
	pulse, sibling := make(chan struct{}), make(chan struct{})
	// A disconnected session has left a slow keeper to revoke. It must
	// not delay either the sibling's initial restore or renewal.
	h.r.closedScopes = map[string]closedScope{d.ID + "/closed": {id: "closed", lease: &recovery{Host: d.Host, Key: rand.Text(), Epoch: 1, Offline: time.Minute}}}
	cleanup := make(chan struct{})
	mcp.AddTool(server, tool("revoke_keeper", "cleanup"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
		select {
		case <-sibling:
			close(cleanup)
			return nil, ack{OK: true}, nil
		case <-ctx.Done():
			return nil, ack{}, ctx.Err()
		}
	})
	mcp.AddTool(server, tool("echo_probe", "probe"), func(_ context.Context, _ *mcp.CallToolRequest, in challenge) (*mcp.CallToolResult, reply, error) {
		if probes.Add(1) == 2 {
			close(pulse)
		}
		return nil, reply{true, in.Nonce, id, "linux", "amd64", version, runningDigest(), false}, nil
	})
	mcp.AddTool(server, tool("renew", "renew"), func(_ context.Context, _ *mcp.CallToolRequest, _ renewal) (*mcp.CallToolResult, renewalResult, error) {
		return nil, renewalResult{State: renewalInstalled}, nil
	})
	mcp.AddTool(server, tool("configure", "restore"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if strings.HasPrefix(in.Grant, slow.info.ID+".") {
			for _, needed := range []chan struct{}{sibling, pulse} {
				select {
				case <-needed:
				case <-ctx.Done():
					return nil, configured{}, ctx.Err()
				}
			}
		} else if in.Recovery != nil {
			close(sibling)
		}
		return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
	})
	mcp.AddTool(server, tool("ready", "ready"), func(_ context.Context, _ *mcp.CallToolRequest, _ readyRequest) (*mcp.CallToolResult, readiness, error) {
		return nil, readiness{OK: true}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	done := make(chan error, 1)
	go func() { done <- h.attach(ctx, d, nil, b, nil) }()
	for h.r.forOwner(owner).get("one") == nil || h.r.get("one") == nil {
		select {
		case err = <-done:
			t.Fatal("connection lost during restore", err)
		case <-ctx.Done():
			t.Fatal("restore waited on sibling or missed probe")
		case <-time.After(10 * time.Millisecond):
		}
	}
	select {
	case <-cleanup:
	case <-ctx.Done():
		t.Fatal("missing previous keeper cleanup")
	}
	if remaining < 15*time.Second && h.r.snapshot("one").Pin == d.Pin {
		t.Fatal("missed renewal during restore")
	}
	cancel()
	<-done
	h.wg.Wait()
}

func TestSSHBindingValidatedBeforeCredentials(t *testing.T) {
	h := &hub{r: newRegistry(t.TempDir())}
	d, err := newSSH("one", sshSettings{Alias: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range []openOptions{{Idle: -1}, {Conversation: "wrong"}} {
		if _, err = h.connectSSH(t.Context(), d, o, true, nil, nil); err == nil || !strings.Contains(err.Error(), "invalid conversation") {
			t.Fatal("invalid binding reached SSH setup", err)
		}
	}
}

func TestIdleStartsAfterLastRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &hub{r: newRegistry(""), ctx: t.Context()}
		d := device{Host: "edge", State: "registered", Route: directRoute}
		s, err := h.reserveFor(d, openOptions{Idle: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		first, second := s.inUse(), s.inUse()
		time.Sleep(2 * time.Second)
		first()
		time.Sleep(2 * time.Second)
		second()
		time.Sleep(900 * time.Millisecond)
		if !h.r.hasSession("edge") {
			t.Fatal("closed an active session")
		}
		time.Sleep(200 * time.Millisecond)
		if h.r.hasSession("edge") {
			t.Fatal("idle session not closed")
		}
	})
}

func TestDisconnectedSSHJoinNeverReserves(t *testing.T) {
	h := &hub{r: newRegistry(""), ctx: t.Context()}
	d := device{Host: "edge", ID: rand.Text(), State: "registered", Route: directRoute}
	h.r.devices["edge"] = d
	leader, err := h.reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.join(t.Context(), d, openOptions{Host: "edge", Conversation: digest([]byte("other"))})
	if err == nil || !strings.Contains(err.Error(), "SSH reconnect") || len(h.r.history) != 0 || len(h.r.others) != 0 || h.r.byHost["edge"] != leader {
		t.Fatal("disconnected join changed the active group", err)
	}
}

func TestIdleDuringPollingAndInspection(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	conn, err := localConn(ctx, h.r.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c, err := dialMCP(ctx, stream(conn))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}, Idle: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ref := projectRef{h.r.get("one").workspaces["app"].Workspace, "one"}
	out, err := invoke[devReply](ctx, c, "exec_command", commandRequest{operation{ref, rand.Text()}, jobs.Command{Cmd: "sleep 1.2", Yield: new(2500)}})
	if err != nil || out.Data.Task.State == "running" {
		t.Fatal("lost command while waiting for a result", err)
	}
	before, err := h.r.show(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin(ctx, h.r.dir, adminRequest{Operation: "inspect", ID: s.ID}); err != nil {
		t.Fatal(err)
	}
	if after, err := h.r.show(s.ID); err != nil || !before.LastActivity.Equal(after.LastActivity) {
		t.Fatal("inspection counted as user activity", err)
	}
}

func TestSingleBusyScopeReusesConnection(t *testing.T) {
	ctx, base, h := newSessionTest(t)
	s, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"app": t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	w := &workerRuntime{dir: filepath.Join(base, "one"), checks: new(sync.Map)}
	if err = loadJSON(filepath.Join(w.dir, "device.json"), &w.cred); err != nil {
		t.Fatal(err)
	}
	w.cred.Address = h.ingress.Addr().String()
	w.checks.Store(s.ID, true)
	go w.dial(ctx)
	p := waitPeer(t, h, "one")
	if h.r.get("one") != nil {
		t.Fatal("busy scope published")
	}
	// A rollback can bring the old build back while its project is still
	// busy. The confirmed build must be reported before the retry succeeds.
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err = h.replacement(wait, "one", nil, "other-build", ""); err == nil || !strings.Contains(err.Error(), "different build active") {
		t.Fatal("busy project hid the running build", err)
	}
	if err = h.replacement(wait, "one", nil, p.version, p.hash); err != nil {
		t.Fatal("busy project blocked build confirmation", err)
	}
	w.checks.Delete(s.ID)
	until(t, ctx, h, "one", true)
	if h.r.peer("one") != p {
		t.Fatal("busy scope forced a reconnect")
	}
}

func TestWorkerUploadCapacityAcrossScopes(t *testing.T) {
	w := newProjects(t.Context(), nil)
	defer w.close()
	open := func() *projects {
		grant := rand.Text() + "." + rand.Text()
		_, out, err := w.configure(t.Context(), nil, configuration{Grant: grant, Access: accessWrite, Force: true})
		if err != nil || out.Rejected {
			t.Fatal("grant", err)
		}
		return w.forGrant(grant)
	}
	a, b := open(), open()
	part := editPart{Tool: "write_file", Hash: digest([]byte("ab")), Size: 2, Data: "YQ=="}
	for _, d := range []*development{a.dev, a.dev, b.dev, b.dev} {
		if _, _, err := d.accept(rand.Text(), part); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := b.dev.accept("full", part); !errors.Is(err, workspace.ErrBusy) {
		t.Fatal("exceeded Worker capacity", err)
	}
	a.close()
	if _, _, err := b.dev.accept("reused", part); err != nil || len(b.dev.uploads) != 3 {
		t.Fatal("release affected sibling uploads", err)
	}
}

func TestStaleIdentifiersDoNotRefreshActivity(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	s, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}, Idle: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	w := h.r.get("one").workspaces["app"]
	if _, err = h.r.change("one", workspace.Specs{"app": t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	before, _ := h.r.show(s.ID)
	if _, _, err = h.r.resolve(workspace.Location{Workspace: w.Workspace}); err == nil {
		t.Fatal("accepted stale workspace")
	}
	if _, err = h.r.taskLocation(w.Workspace + "." + rand.Text()); err == nil {
		t.Fatal("accepted stale task")
	}
	if after, _ := h.r.show(s.ID); !before.LastActivity.Equal(after.LastActivity) {
		t.Fatal("stale handle extended authorization")
	}
}

func TestSiblingCleanupDoesNotWaitForBusyReader(t *testing.T) {
	w := newProjects(t.Context(), nil)
	blocked, free := newProjects(t.Context(), nil), newProjects(t.Context(), nil)
	w.scopes.Store("blocked", blocked)
	w.scopes.Store("free", free)
	blocked.mu.RLock()
	done := make(chan struct{})
	go func() { w.close(); close(done) }()
	defer func() { blocked.mu.RUnlock(); <-done }()
	end := time.Now().Add(2 * time.Second)
	for time.Now().Before(end) {
		free.mu.RLock()
		closed := free.closed
		free.mu.RUnlock()
		if closed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("stalled reader blocked sibling cleanup")
}

func TestExpiredRecordsWithinCurrentWorkspaceDoNotRenew(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	s, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}, Idle: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	l := h.r.get("one")
	w := l.workspaces["app"]
	before, _ := h.r.show(s.ID)
	for _, prefix := range []string{w.Workspace, l.recovery.prefix("app")} {
		id := prefix + "." + rand.Text()
		ref, err := h.r.taskLocation(id)
		if err != nil {
			t.Fatal("expected current prefix", err)
		}
		if _, err = h.r.callDev(ctx, ref, devCall{Tool: "task_status", Query: &jobs.Query{ID: id}}); err == nil {
			t.Fatal("accepted missing task")
		}
		if _, err = h.r.terminal(ctx, terminalParams{TerminalRequest: jobs.TerminalRequest{ID: id, Action: "status"}}); err == nil {
			t.Fatal("accepted missing terminal")
		}
		if after, _ := h.r.show(s.ID); !before.LastActivity.Equal(after.LastActivity) {
			t.Fatal("missing task or terminal refreshed the idle timer")
		}
	}
	ref := projectRef{w.Workspace, "one"}
	receipt := devCall{Tool: "operation_status", ID: rand.Text()}
	if _, err = h.r.callDev(ctx, ref, receipt); !errors.Is(err, errUnknownOp) {
		t.Fatal(err)
	}
	if after, _ := h.r.show(s.ID); !before.LastActivity.Equal(after.LastActivity) {
		t.Fatal("missing receipt prolonged authorization")
	}
	write := devCall{Tool: "write_file", ID: receipt.ID, Mutation: &workspace.Mutation{Path: "marker", Content: new("hello")}}
	if _, err = h.r.callDev(ctx, ref, write); err != nil {
		t.Fatal(err)
	}
	before, _ = h.r.show(s.ID)
	if _, err = h.r.callDev(ctx, ref, receipt); err != nil {
		t.Fatal(err)
	}
	if after, _ := h.r.show(s.ID); !after.LastActivity.After(before.LastActivity) {
		t.Fatal("valid receipt did not count as activity")
	}
}

func TestRetirementCompletesBeforeSetupClosesTransport(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	d := h.r.snapshot("one")
	first, err := h.open(openOptions{Host: d.Host, Access: accessExec})
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.open(openOptions{Host: d.Host, Conversation: digest([]byte("waiting"))})
	if err != nil {
		t.Fatal(err)
	}
	server := mcp.NewServer(impl("remote-dev-worker"), nil)
	id := rand.Text()
	mcp.AddTool(server, tool("echo_probe", "probe"), func(_ context.Context, _ *mcp.CallToolRequest, in challenge) (*mcp.CallToolResult, reply, error) {
		return nil, reply{true, in.Nonce, id, "linux", "amd64", version, runningDigest(), false}, nil
	})
	mcp.AddTool(server, tool("ready", "ready"), func(_ context.Context, _ *mcp.CallToolRequest, _ readyRequest) (*mcp.CallToolResult, readiness, error) {
		return nil, readiness{OK: true}, nil
	})
	waiting, resume := make(chan struct{}), make(chan struct{})
	revoking, acknowledge := make(chan struct{}), make(chan struct{})
	mcp.AddTool(server, tool("configure", "configure"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		switch {
		case in.Revoke:
			close(revoking)
			select {
			case <-acknowledge:
			case <-ctx.Done():
				return nil, configured{}, ctx.Err()
			}
		case !strings.HasPrefix(in.Grant, first.ID+"."):
			close(waiting)
			select {
			case <-resume:
			case <-ctx.Done():
				return nil, configured{}, ctx.Err()
			}
		}
		return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	done := make(chan struct{})
	go func() { defer close(done); _ = h.attach(ctx, d, nil, b, nil) }()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("missing slow grant")
	}
	for {
		h.r.mu.RLock()
		p := h.r.peers[d.Host]
		active := p != nil && p.execSessions[first.ID]
		h.r.mu.RUnlock()
		if active {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("first grant was not restored")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err = h.modify(d.Host, "remove", nil); err != nil {
		t.Fatal(err)
	}
	close(resume)
	select {
	case <-revoking:
	case <-done:
		t.Fatal("transport closed before revocation")
	case <-ctx.Done():
		t.Fatal("missing revoke")
	}
	select {
	case <-done:
		t.Fatal("closed before acknowledgment")
	case <-time.After(50 * time.Millisecond):
	}
	close(acknowledge)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("connection did not finish")
	}
}

func TestRejectedLookupCrossesIdleDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &hub{r: newRegistry(""), ctx: t.Context()}
		s, err := h.reserveFor(device{Host: "edge", Route: directRoute, State: "registered"}, openOptions{Idle: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(59 * time.Second)
		finish := s.hold()
		time.Sleep(2 * time.Second)
		if !h.r.hasSession("edge") {
			t.Fatal("revoked during lookup")
		}
		finish()
		synctest.Wait()
		if h.r.hasSession("edge") {
			t.Fatal("failed lookup renewed authorization")
		}
	})
}

func TestRestorationSettlesRefusalsBeforeTransportFailure(t *testing.T) {
	for _, route := range []string{directRoute, reverseRoute} {
		for _, failed := range []int{0, 1, 2} {
			r := newRegistry("")
			p := &peer{base: &link{status: status{Host: "one", Route: route}}}
			r.peers["one"] = p
			var group []*hubSession
			for i := range 3 {
				s := &hubSession{info: sessionInfo{Host: "one", ID: rand.Text(), Generation: 1}}
				if i == 0 {
					r.byHost["one"] = s
				} else {
					r.others[s.info.ID] = s
				}
				group = append(group, s)
			}
			results := restoreGroup(group, func(s *hubSession) (*link, error) {
				if s == group[failed] {
					return nil, net.ErrClosed
				}
				return nil, errRootRejected
			})
			err := r.settleRestoration(p, "id", group, results)
			if !errors.Is(err, net.ErrClosed) || r.byHost["one"] != group[failed] || len(r.others) != 0 || len(r.history) != 2 {
				t.Fatal(route, failed, err, r.history)
			}
		}
	}
}

func TestExpiredBeforeAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &hub{r: newRegistry(""), ctx: t.Context()}
		s, err := h.reserveFor(device{Host: "edge", State: "registered", Route: directRoute}, openOptions{Idle: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		// Keep the link chosen before the idle timer acquired the registry.
		l := &link{activity: s}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if l.activity.hold() != nil || l.activity.inUse() != nil || s.requests != 0 {
			t.Fatal("admitted an operation on an expired link")
		}
	})
}

func TestLocalRejectionDoesNotExtendIdle(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	s, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}, Idle: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.r.changeSession(t.Context(), openOptions{Host: "one", Access: accessWrite}, false, true); err != nil {
		t.Fatal(err)
	}
	w := h.r.get("one").workspaces["app"]
	ref := projectRef{w.Workspace, "one"}
	before, _ := h.r.show(s.ID)
	if _, err = h.r.callDev(ctx, ref, devCall{Tool: "list_tasks"}); !errors.Is(err, workspace.ErrAccess) {
		t.Fatal(err)
	}
	if _, err = h.r.callDev(ctx, ref, devCall{Tool: "write_file", ID: "!"}); !errors.Is(err, workspace.ErrEdit) {
		t.Fatal(err)
	}
	a, b := mcp.NewInMemoryTransports()
	go h.r.gateway().Run(ctx, a)
	client, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	input := workspace.DirInput{Location: workspace.Location{Workspace: ref.Workspace}}
	input.Path = strings.Repeat("x", maxFrame-1024-workspace.EncodedSize(input)-16)
	if _, err = invoke[result[workspace.DirPage]](ctx, client, "list_dir", input); err == nil || err == workspace.ErrTooLarge || !strings.Contains(err.Error(), workspace.ErrTooLarge.Error()) {
		t.Fatal("expected gateway to reject the wrapped request", err)
	}
	after, _ := h.r.show(s.ID)
	if !before.LastActivity.Equal(after.LastActivity) {
		t.Fatal("denied requests prolonged authorization")
	}
	input.Path = ""
	if _, err = invoke[result[workspace.DirPage]](ctx, client, "list_dir", input); err != nil {
		t.Fatal(err)
	}
	if used, _ := h.r.show(s.ID); !used.LastActivity.After(before.LastActivity) {
		t.Fatal("valid request did not extend idle deadline")
	}
}

func TestFullSlotsDoNotRenewAuthorization(t *testing.T) {
	t.Run("Hub", func(t *testing.T) { checkFullSlots(t, false) })
	t.Run("Worker", func(t *testing.T) { checkFullSlots(t, true) })
}

func checkFullSlots(t *testing.T, busyWorker bool) {
	ctx, _, h := newSessionTest(t)
	a, b := mcp.NewInMemoryTransports()
	slots := newProjectSlots()
	go worker(ctx, a, &workerRuntime{slots: slots})
	go h.attach(ctx, h.r.snapshot("one"), nil, b, nil)
	waitPeer(t, h, "one")
	s, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}, Idle: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	l := h.r.get("one")
	ref := projectRef{l.workspaces["app"].Workspace, "one"}
	busy := l.workspaceCalls
	if busyWorker {
		busy = slots.regular
	}
	for range cap(busy) {
		busy <- struct{}{}
	}
	defer func() {
		for range cap(busy) {
			<-busy
		}
	}()
	before, _ := h.r.show(s.ID)
	if before.LastActivity == before.LastActivity.Round(0) {
		t.Fatal("lost monotonic activity clock")
	}
	if _, err = h.r.callDev(ctx, ref, devCall{Tool: "list_tasks"}); !errors.Is(err, workspace.ErrBusy) {
		t.Fatal(err)
	}
	if _, err = h.r.callGit(ctx, gitInput{ref, checkpoint.Request{Action: "status"}}); !errors.Is(err, workspace.ErrBusy) {
		t.Fatal(err)
	}
	a, b = mcp.NewInMemoryTransports()
	go h.r.gateway().Run(ctx, a)
	client, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = invoke[result[workspace.DirPage]](ctx, client, "list_dir", workspace.DirInput{Location: workspace.Location{Workspace: ref.Workspace}}); err == nil || !strings.Contains(err.Error(), workspace.ErrBusy.Error()) {
		t.Fatal(err)
	}
	if after, _ := h.r.show(s.ID); !before.LastActivity.Equal(after.LastActivity) {
		t.Fatal("rejected admission prolonged session")
	}
}

func TestOverlappingLookupsCannotExtendIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &hub{r: newRegistry(""), ctx: t.Context()}
		s, err := h.reserveFor(device{Host: "edge", Route: directRoute, State: "registered"}, openOptions{Idle: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(59 * time.Second)
		first, second := s.hold(), s.hold()
		time.Sleep(2 * time.Second)
		first()
		if s.hold() != nil || !h.r.hasSession("edge") {
			t.Fatal("unresolved lookup extended deadline or lost admission")
		}
		second()
		synctest.Wait()
		if h.r.hasSession("edge") {
			t.Fatal("overlapping failures prevented idle expiry")
		}
	})
}

func TestCanceledBeforeDispatchDoesNotRenewIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, conn, l := heartbeatFixture(t, reverseRoute)
		s := l.activity
		s.idle, s.idleRegistry = time.Second, r
		s.touch()
		before := s.activity()
		s.timer = time.AfterFunc(s.idle, func() { r.mu.Lock(); defer r.mu.Unlock(); r.expireIdleLocked(s) })
		conn.drop.Store(true)
		expired, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		advanceClock(500 * time.Millisecond)
		for _, ctx := range []context.Context{canceled, expired} {
			release := s.hold()
			_, err := l.callWorkspace(ctx, "read_file", empty{})
			release()
			if !errors.Is(err, ctx.Err()) || !before.Equal(s.activity()) || len(l.workspaceCalls) != 0 {
				t.Fatal("dispatched or counted a cancelled request", err)
			}
		}
		conn.drop.Store(false)
		advanceClock(500 * time.Millisecond)
		if r.hasSession("edge") {
			t.Fatal("cancelled requests postponed idle expiry")
		}
	})
}

func TestCancelWhileWaitingForDispatch(t *testing.T) {
	r := newRegistry("")
	s := &hubSession{idle: time.Minute, idleRegistry: r}
	s.touch()
	before := s.activity()
	l := &link{activity: s, workspaceCalls: make(chan struct{}, 1)}
	a, b := mcp.NewInMemoryTransports()
	go worker(t.Context(), a, nil)
	client, err := dialMCP(t.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	l.session = client
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	r.mu.Lock()
	go func() {
		_, err := l.callWorkspace(ctx, "read_file", empty{})
		done <- err
	}()
	deadline := time.Now().Add(time.Second)
	for len(l.workspaceCalls) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	waiting := len(l.workspaceCalls) == 1
	cancel()
	r.mu.Unlock()
	if err := <-done; !waiting || !errors.Is(err, context.Canceled) || !s.activity().Equal(before) || len(s.dispatched) != 0 {
		t.Fatal("cancellation while awaiting dispatch counted as activity", err)
	}
}

func TestSlowWorkspaceAllowsConcurrentLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, conn, l := heartbeatFixture(t, reverseRoute)
		s := l.activity
		s.idle, s.idleRegistry = time.Second, r
		s.touch()
		s.timer = time.AfterFunc(s.idle, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.expireIdleLocked(s)
		})
		conn.drop.Store(true)
		hold := s.hold()
		done := make(chan error, 1)
		go func() {
			_, err := l.callWorkspace(t.Context(), "read_file", empty{})
			hold()
			done <- err
		}()
		synctest.Wait()
		advanceClock(2 * time.Second)
		lookup := s.hold()
		if lookup == nil {
			t.Fatal("in-flight workspace operation rejected concurrent lookup")
		}
		lookup()
		advanceClock(toolTimeout - 2*time.Second)
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) || s.confirmedRequests != 0 || s.requests != 0 {
			t.Fatal("activity outlived the call", err)
		}
		conn.drop.Store(false)
		advanceClock(time.Second)
		if r.hasSession("edge") {
			t.Fatal("idle timer did not resume")
		}
	})
}

func TestClosedProjectHistory(t *testing.T) {
	_, _, h := newSessionTest(t)
	root := t.TempDir()
	roots := workspace.Specs{"app": root}
	active, err := h.open(openOptions{Host: "one", Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	closed, err := h.r.closeSession(active.ID)
	if err != nil {
		t.Fatal(err)
	}
	roots["app"] = "/different"
	lookup, err := h.r.show(active.ID)
	if err != nil {
		t.Fatal(err)
	}
	history := h.r.sessions(true)
	if len(history) != 1 || len(h.r.sessions(false)) != 0 {
		t.Fatal("unexpected session list", history)
	}
	for _, info := range []sessionInfo{closed, lookup, history[0]} {
		if info.ID != active.ID || info.Projects["app"] != root || info.Ended == nil {
			t.Fatal("lost project history", info)
		}
	}
}

func TestCLIResolutionDoesNotRenewStaleWorkspace(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	first, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"app": t.TempDir()}, Idle: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	previous := h.r.get("one").workspaces["app"].Workspace
	if _, err = h.r.change("one", workspace.Specs{"app": t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	flags := []string{"--dir", h.r.dir, "--host", "one", "--root", "app"}
	before, _ := h.r.show(first.ID)
	if err = gitCLI(ctx, append(append([]string{"status"}, flags...), "--workspace", previous)); err == nil || !strings.Contains(err.Error(), "workspace changed") {
		t.Fatal(err)
	}
	if err = developmentCLI(ctx, "receipt", append(flags, "--op-id", rand.Text())); err == nil || !strings.Contains(err.Error(), errUnknownOp.Error()) {
		t.Fatal(err)
	}
	if after, _ := h.r.show(first.ID); !before.LastActivity.Equal(after.LastActivity) {
		t.Fatal("CLI preflight prolonged authorization")
	}
	a, b := mcp.NewInMemoryTransports()
	go h.r.gateway().Run(ctx, a)
	client, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = invoke[handleInfo](ctx, client, "open_workspace", openRoot{"one", "app"}); err != nil {
		t.Fatal(err)
	}
	if after, _ := h.r.show(first.ID); !after.LastActivity.After(before.LastActivity) {
		t.Fatal("explicit workspace open did not update activity")
	}
}

func TestReviewedScopeAndWriterConflicts(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	dir := t.TempDir()
	writer, err := h.open(openOptions{Host: "one", Access: accessWrite, Roots: workspace.Specs{"app": dir}})
	if err != nil {
		t.Fatal(err)
	}
	o := openOptions{Host: "one", Conversation: digest([]byte("reader")), Roots: writer.Projects}
	if _, err = h.open(o); err == nil || !strings.Contains(err.Error(), writer.ID) {
		t.Fatal("silent read-only overlap", err)
	}
	o.Roots = workspace.Specs{"other": t.TempDir()}
	reader, err := h.open(o)
	if err != nil {
		t.Fatal(err)
	}
	change := openOptions{Host: "one", Conversation: o.Conversation, SessionID: reader.ID, Generation: reader.Generation, Roots: writer.Projects}
	if _, err = h.r.changeSession(t.Context(), change, false, false); err == nil || !strings.Contains(err.Error(), writer.ID) {
		t.Fatal("silent read-only switch", err)
	}
	change.Shared = true
	next, err := h.r.changeSession(t.Context(), change, false, false)
	if err != nil {
		t.Fatal(err)
	}
	change.Access = accessWrite
	if _, err = h.r.changeSession(t.Context(), change, false, true); !errors.Is(err, errStaleApproval) {
		t.Fatal("accepted old scope", err)
	}
	change.Generation = next.Generation
	writable, err := h.r.changeSession(t.Context(), change, false, true)
	if err != nil {
		t.Fatal(err)
	}
	recovered := digest([]byte("recovered"))
	for _, stale := range []sessionInfo{reader, next} {
		if _, err = h.r.rebind(t.Context(), stale.ID, stale.Conversation, stale.Generation, recovered); !errors.Is(err, errStaleApproval) {
			t.Fatal("recovery accepted an earlier project or permission", err)
		}
	}
	change.Shared = false
	change.Generation = writable.Generation
	change.Access = accessRead
	approved, err := h.r.changeSession(t.Context(), change, false, true)
	if err != nil {
		t.Fatal("blocked downgrade", err)
	}
	if _, err = h.r.rebind(t.Context(), approved.ID, approved.Conversation, approved.Generation, recovered); err != nil {
		t.Fatal(err)
	}
	if _, err = h.r.rebind(t.Context(), approved.ID, approved.Conversation, approved.Generation, digest([]byte("third"))); !errors.Is(err, errStaleApproval) {
		t.Fatal("recovery accepted an earlier binding", err)
	}
	if h.r.forOwner(recovered).get("one") == nil || h.r.forOwner(approved.Conversation).get("one") != nil {
		t.Fatal("stale approval changed ownership")
	}
	if _, err = h.r.closeSession(reader.ID); err != nil {
		t.Fatal(err)
	}
	replacement, err := h.open(o)
	if err != nil {
		t.Fatal(err)
	}
	change.Generation = replacement.Generation
	change.Access = accessWrite
	if _, err = h.r.changeSession(t.Context(), change, false, true); !errors.Is(err, errStaleApproval) {
		t.Fatal("accepted different session", err)
	}
	if current, e := h.r.show(replacement.ID); e != nil || current.Access != accessRead || current.Generation != replacement.Generation {
		t.Fatal(current, e)
	}
}

func TestPendingWriterIsVisible(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	o := openOptions{Host: "one", Roots: workspace.Specs{"app": t.TempDir()}}
	first, err := h.open(o)
	if err != nil {
		t.Fatal(err)
	}
	second := o
	second.Conversation = digest([]byte("second"))
	secondInfo, err := h.open(second)
	if err != nil {
		t.Fatal(err)
	}
	other := openOptions{Host: "one", Conversation: digest([]byte("third")), Access: accessWrite, Roots: workspace.Specs{"app": t.TempDir()}}
	third, err := h.open(other)
	if err != nil {
		t.Fatal(err)
	}
	o.SessionID, o.Generation = first.ID, first.Generation
	second.SessionID, second.Generation = secondInfo.ID, secondInfo.Generation
	other.SessionID, other.Generation = third.ID, third.Generation
	request := func(op string, options openOptions) (adminResponse, error) {
		return admin(ctx, h.r.dir, adminRequest{Operation: op, Open: options})
	}
	s := h.r.get("one").activity
	s.grantMu.Lock()
	var unlock sync.Once
	defer unlock.Do(s.grantMu.Unlock)
	done := make(chan error, 1)
	o.Access = accessWrite
	go func() { _, e := request("access", o); done <- e }()
	deadline, stop := context.WithTimeout(ctx, toolTimeout)
	defer stop()
	for {
		h.r.mu.RLock()
		pending := s.changing != nil
		h.r.mu.RUnlock()
		if pending {
			break
		}
		if deadline.Err() != nil {
			t.Fatal("no pending write grant")
		}
		time.Sleep(time.Millisecond)
	}
	second.Access = accessWrite
	if _, err = request("access", second); err == nil || !strings.Contains(err.Error(), first.ID) {
		t.Fatal("silent concurrent upgrade", err)
	}
	if _, err = request("open", openOptions{Host: "one", Conversation: digest([]byte("join")), Roots: o.Roots}); err == nil || !strings.Contains(err.Error(), first.ID) {
		t.Fatal("missing pending conflict on join", err)
	}
	if _, err = request("access", o); err == nil {
		t.Fatal("same scope changed twice")
	}
	if _, err = request("upgrade", openOptions{Host: "one"}); err == nil || !strings.Contains(err.Error(), "another operation") {
		t.Fatal("upgrade overlapped change", err)
	}
	other.Access = accessRead
	if out, err := request("access", other); err != nil || out.Session.Access != accessRead {
		t.Fatal("independent downgrade blocked", err)
	}
	unlock.Do(s.grantMu.Unlock)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestInFlightTerminalAllowsConcurrentCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, conn, l := heartbeatGrant(t, reverseRoute, accessExec)
		l.workspaces = makeWorkspaces("edge", l.Generation, []string{"app"}, accessExec)
		s := l.activity
		s.idle, s.idleRegistry = time.Second, r
		s.touch()
		before := s.activity()
		s.timer = time.AfterFunc(s.idle, func() { r.mu.Lock(); defer r.mu.Unlock(); r.expireIdleLocked(s) })
		conn.drop.Store(true)
		id := l.workspaces["app"].Workspace + "." + rand.Text()
		done := make(chan error, 1)
		go func() {
			_, err := r.terminal(t.Context(), terminalParams{Op: rand.Text(), TerminalRequest: jobs.TerminalRequest{ID: id, Action: "write", Input: "ok"}})
			done <- err
		}()
		synctest.Wait()
		advanceClock(2 * time.Second)
		release := s.hold()
		if release == nil {
			t.Fatal("concurrent operation refused during write")
		}
		release()
		advanceClock(toolTimeout - 2*time.Second)
		if err := <-done; err == nil || !before.Equal(s.activity()) || s.confirmedRequests != 0 || r.hasSession("edge") {
			t.Fatal("unconfirmed write extended session", err)
		}
		conn.drop.Store(false)
	})
}

func TestSlowLookupAllowsCancellationOnly(t *testing.T) {
	for _, tool := range []string{"task_logs", "terminal"} {
		t.Run(tool, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, conn, l := heartbeatGrant(t, reverseRoute, accessExec)
				l.workspaces = makeWorkspaces("edge", l.Generation, []string{"app"}, accessExec)
				s := l.activity
				s.idle, s.idleRegistry = time.Second, r
				s.touch()
				before := s.activity()
				s.timer = time.AfterFunc(s.idle, func() { r.mu.Lock(); defer r.mu.Unlock(); r.expireIdleLocked(s) })
				conn.drop.Store(true)
				ref := projectRef{l.workspaces["app"].Workspace, "edge"}
				id := ref.Workspace + "." + rand.Text()
				call := func(stop bool) error {
					if tool == "terminal" {
						q := terminalParams{TerminalRequest: jobs.TerminalRequest{ID: id, Action: "read"}}
						if stop {
							q.Action, q.Op = "close", rand.Text()
						}
						_, err := r.terminal(t.Context(), q)
						return err
					}
					name := "task_logs"
					if stop {
						name = "cancel_task"
					}
					_, err := r.callDev(t.Context(), ref, devCall{Tool: name, Query: &jobs.Query{ID: id}})
					return err
				}
				read, stop := make(chan error, 1), make(chan error, 1)
				go func() { read <- call(false) }()
				synctest.Wait()
				advanceClock(2 * time.Second)
				if len(l.workspaceCalls) != 1 || !errors.Is(call(false), errSessionExpired) {
					t.Fatal("unconfirmed lookup admitted another read")
				}
				go func() { stop <- call(true) }()
				synctest.Wait()
				if len(l.cancelCalls) != 1 {
					t.Fatal("cancellation did not reach the reserved slot")
				}
				advanceClock(toolTimeout - 2*time.Second)
				if err := <-read; err == nil || !errors.Is(call(true), errSessionExpired) {
					t.Fatal("unconfirmed cancellation passed on the grace period", err)
				}
				advanceClock(2 * time.Second)
				if err := <-stop; err == nil || !before.Equal(s.activity()) || r.hasSession("edge") {
					t.Fatal("failed lookup or cancellation extended the session", err)
				}
				conn.drop.Store(false)
			})
		})
	}
}

func TestSSHShutdownWaitsForRetiredScopes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		w := newProjects(ctx, nil)
		child := newProjects(ctx, nil)
		w.scopes.Store("old", child)
		// Model a call still in cmd.Start while holding the project read lock.
		child.mu.RLock()
		var once sync.Once
		defer once.Do(child.mu.RUnlock)
		grant := "old." + rand.Text()
		ack := make(chan configured, 1)
		start := time.Now()
		go func() {
			_, result, _ := w.configure(ctx, nil, configuration{Grant: grant, Force: true, Revoke: true})
			ack <- result
		}()
		select {
		case out := <-ack:
			if !out.StopFailed || w.forGrant(grant) != w || time.Since(start) != toolTimeout/2 {
				t.Fatal("expected bounded unconfirmed retirement", out)
			}
		case <-time.After(toolTimeout):
			t.Fatal("revocation blocked on an existing call")
		}
		closed := make(chan struct{})
		go func() { w.close(); close(closed) }()
		// Wait for shutdown to reach the retired scope while its reader
		// still holds the lock. The cleanup is polling for exclusive access.
		synctest.Wait()
		w.mu.RLock()
		shuttingDown := w.closed
		w.mu.RUnlock()
		if !shuttingDown {
			t.Fatal("shutdown did not reach the cleanup barrier")
		}
		select {
		case <-closed:
			t.Fatal("SSH cleanup returned before the retired call completed")
		default:
		}
		cancel()
		once.Do(child.mu.RUnlock)
		select {
		case <-closed:
			if !child.closed {
				t.Fatal("retired scope abandoned")
			}
		case <-time.After(toolTimeout):
			t.Fatal("retired scope was not released")
		}
		if _, reply, _ := w.configure(t.Context(), nil, configuration{Grant: grant}); !reply.Rejected {
			t.Fatal("admitted after shutdown")
		}
	})
}

func TestOverlappingCallsRequireActualRenewal(t *testing.T) {
	for _, renew := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			h := &hub{r: newRegistry(""), ctx: t.Context()}
			s, err := h.reserveFor(device{Host: "edge", Route: directRoute, State: "registered"}, openOptions{Idle: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			releaseA := s.hold()
			finishA := s.protectCall(admittedCall)
			time.Sleep(2 * time.Second)
			releaseB := s.hold()
			if releaseB == nil {
				t.Fatal("first call lost its protection")
			}
			finishB := s.protectCall(admittedCall)
			if renew {
				s.touch()
			}
			finishA()
			releaseA()
			time.Sleep(2 * time.Second)
			next := s.hold()
			if (next != nil) != renew {
				t.Fatal("wrong protection after overlapping calls", renew)
			}
			if next != nil {
				next()
			}
			finishB()
			releaseB()
			synctest.Wait()
			if len(s.dispatched) != 0 || h.r.hasSession("edge") {
				t.Fatal("retained unconfirmed activity")
			}
		})
	}
}

func TestRebindRequiresCurrentAuthorization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &hub{r: newRegistry(""), ctx: t.Context()}
		from, to := digest([]byte("old")), digest([]byte("new"))
		s, err := h.reserveFor(device{Host: "edge", Route: directRoute, State: "registered"}, openOptions{Conversation: from, Idle: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		last := s.activity()
		generation := s.info.Generation
		req := adminRequest{Operation: "bind", ID: s.info.ID, Force: true, FromConversation: from,
			BindGeneration: &generation, Open: openOptions{Conversation: to}}
		time.Sleep(59 * time.Second)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err = h.handle(ctx, req, nil); !errors.Is(err, context.Canceled) {
			t.Error("ignored canceled bind", err)
		}
		if s.info.Conversation != from || s.activity() != last {
			t.Fatal("canceled bind changed owner or renewed activity")
		}
		finish := s.hold()
		release := s.protectCall(lookupCall)
		time.Sleep(2 * time.Second)
		if _, err = h.handle(t.Context(), req, nil); !errors.Is(err, errSessionExpired) {
			t.Error("accepted bind after deadline", err)
		}
		if s.info.Conversation != from || s.activity() != last {
			t.Fatal("expired bind changed owner or renewed activity")
		}
		release()
		finish()
		synctest.Wait()
		if h.r.hasSession("edge") {
			t.Fatal("expired authorization survived failed lookup")
		}
	})
}
