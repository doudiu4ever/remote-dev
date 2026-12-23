package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"

	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

func TestAttachSeparatesHistoryFromLiveQueries(t *testing.T) {
	const query = "\x1b[6n"
	const history = "之前\r\n" + query + "\xc2\x9b6n\x07\x9b5n"
	const live = query + "\xff"
	for i := 0; i <= len(history); i++ {
		display := attachDisplay{historyEnd: int64(len(history))}
		first := display.render(0, []byte(history[:i]))
		last := display.render(int64(i), []byte(history[i:]+live))
		got := string(first) + string(last)
		if got != "之前\r\n[6n6n\uFFFD5n"+live {
			t.Fatalf("split %d: %q", i, got)
		}
	}
}

func testIdentity(t *testing.T, roots workspace.Directories) string {
	t.Helper()
	id, err := rootIdentity(roots)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The real Worker re-execs /proc/self/exe to own recoverable jobs.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "keeper" {
		if err := serveKeeper(context.Background()); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A fatal assertion can cancel the test connection before the Hub can
// revoke its grant. Keep the original scope even across rebinds and
// replacements, and expire it after all lifecycle assertions have run.
func cleanupKeeper(t *testing.T, scope recovery) {
	t.Helper()
	if !scope.valid() {
		t.Fatal("missing test recovery scope")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		for {
			if err := finishKeeper(ctx, scope, "expire"); err == nil {
				return
			}
			// Normal revocation may already be closing the listener.
			select {
			case <-ctx.Done():
				t.Error("test keeper cleanup not confirmed")
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	})
}

func TestRecoveryAndRevocation(t *testing.T) {
	ctx, base, h := newSessionTest(t)
	root := t.TempDir()
	spec := workspace.Specs{"app": root}
	info, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: spec, Offline: 6 * time.Second})
	if err != nil || info.Offline != "6s" {
		t.Fatal(info, err)
	}
	connect := func() context.CancelFunc {
		life, stop := context.WithCancel(ctx)
		go reverseOnce(life, filepath.Join(base, "one"), h.ingress.Addr().String())
		until(t, ctx, h, "one", true)
		return stop
	}
	cut := connect()
	defer cut()
	link := h.r.get("one")
	cleanupKeeper(t, *link.recovery)
	old := link.workspaces["app"]
	release, err := h.r.guardUpgrade(ctx, "one", h.r.peer("one"))
	if err != nil {
		t.Fatal(err)
	}
	// Deliver calls from before the successful check directly to the
	// Worker, as if their Hub callers had already timed out.
	for _, late := range []devCall{
		{Tool: "exec_command", Command: &jobs.Command{Cmd: "touch late", Keep: true}},
		{Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "open"}},
	} {
		late.ID, late.Workspace = rand.Text(), old.Workspace
		got, e := invoke[devResult](ctx, link.session, "develop", workerRequest[devCall]{link.grant, "app", late})
		if e != nil || got.Error != workspace.ErrBusy.Error() {
			t.Fatal("late start admitted", got, e)
		}
	}
	release()
	op := rand.Text()
	req := devCall{Tool: "exec_command", ID: op, Command: &jobs.Command{Cmd: "echo $$ >> jobpid; echo started >> marker; while ! test -f finish; do sleep .05; done; printf done; exit 7", Keep: true}}
	start, err := h.r.callDev(ctx, projectRef{Workspace: old.Workspace}, req)
	if err != nil || !start.Data.Task.Keep {
		t.Fatal(start, err)
	}
	job := start.Data.Task.ID
	commandPID := waitPIDFile(t, root, "jobpid")
	open := terminalParams{Workspace: old.Workspace, Op: rand.Text(), TerminalRequest: jobs.TerminalRequest{Action: "open"}}
	tty, err := h.r.terminal(ctx, open)
	if err != nil {
		t.Fatal(err)
	}
	id := tty.Data.Terminal.ID
	again, err := h.r.terminal(ctx, open)
	if err != nil || again.Data.Terminal.ID != id {
		t.Fatal("open replay", err)
	}
	command := func(cmd string) jobs.TerminalReply {
		t.Helper()
		reply, e := h.r.terminal(ctx, terminalParams{Op: rand.Text(), Yield: 2500, TerminalRequest: jobs.TerminalRequest{Action: "run", ID: id, Cmd: cmd}})
		if e != nil || reply.Data.Terminal.CommandState != "exited" {
			t.Fatal(reply, e)
		}
		return *reply.Data.Terminal
	}
	if *command("echo $$ >> pid; export SESSION_VAR=survived; false").CommandCode != 1 {
		t.Fatal("lost failure")
	}
	originalPID := waitJobPID(t, root)
	if _, err = h.r.change("one", spec); err == nil || !strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), job) {
		t.Fatal(err)
	}
	for _, starting := range []int32{0, 1} {
		link.starts.Store(starting)
		if _, err = h.r.guardUpgrade(ctx, "one", h.r.peer("one")); err == nil || !strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), job) {
			t.Fatal(starting, err)
		}
	}
	link.starts.Store(0)
	if replay, e := h.r.terminal(ctx, open); e != nil || replay.Data.Terminal.ID != id {
		t.Fatal("upgrade check changed existing receipt", replay, e)
	}
	bad := workspace.Specs{"app": filepath.Join(root, "absent")}
	if _, err = h.r.changeRoots("one", bad, true); !errors.Is(err, errRootRejected) {
		t.Fatal(err)
	}
	requireProcessAlive(t, commandPID, "before retained command disconnect")
	cut()
	until(t, ctx, h, "one", false)
	if err := os.WriteFile(filepath.Join(root, "finish"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !waitProcessGone(commandPID) || h.r.get("one") != nil {
		t.Fatal("retained command did not exit while offline")
	}
	end := connect()
	defer end()
	fresh := h.r.get("one").workspaces["app"]
	if old.Workspace == fresh.Workspace {
		t.Fatal("handle reused")
	}
	if _, err := h.r.terminal(ctx, open); err == nil {
		t.Fatal("stale handle accepted")
	}
	ref := projectRef{Workspace: fresh.Workspace}
	receipt, err := h.r.callDev(ctx, ref, devCall{Tool: "operation_status", ID: op})
	if err != nil || receipt.Data.Task.ID != job {
		t.Fatal("missing receipt", err)
	}
	retry, err := h.r.callDev(ctx, ref, req)
	if err != nil || retry.Data.Task.ID != job {
		t.Fatal("command replay", err)
	}
	result, err := h.r.callDev(ctx, ref, devCall{Tool: "task_status", Query: &jobs.Query{ID: job}})
	if err != nil || result.Data.Task.State != "exited" || *result.Data.Task.Code != 7 || result.Data.Task.Stdout.Content != "done" {
		t.Fatal(result, err)
	}
	if b, e := os.ReadFile(filepath.Join(root, "jobpid")); e != nil || string(b) != commandPID+"\n" {
		t.Fatal("unexpected command PID or count", string(b), e)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "marker")); string(b) != "started\n" {
		t.Fatal("unexpected count", string(b))
	}
	if *command(`test "$SESSION_VAR" = survived && echo $$ > resumed`).CommandCode != 0 {
		t.Fatal("shell changed")
	}
	for _, file := range []string{"pid", "resumed"} {
		if b, e := os.ReadFile(filepath.Join(root, file)); e != nil || string(b) != originalPID+"\n" {
			t.Fatalf("%s: expected original PID exactly once, got %q: %v", file, b, e)
		}
	}
	if _, err = h.r.closeSession(info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = h.open(openOptions{Host: "one", Roots: spec, Access: accessExec}); err != nil {
		t.Fatal(err)
	}
	if _, err = h.r.taskLocation(id); err == nil {
		t.Fatal("reopened grant matched old terminal")
	}
	if _, err = os.Stat("/proc/" + originalPID + "/exe"); !os.IsNotExist(err) {
		t.Fatal("shell not reaped", err)
	}
}

func TestOfflineExpiry(t *testing.T) {
	root := t.TempDir()
	roots, err := workspace.OpenRoots(workspace.Specs{"app": root})
	if err != nil {
		t.Fatal(err)
	}
	defer roots.Close()
	var k keeperClient
	lease := recovery{Host: "edge", Key: rand.Text(), Epoch: 1, Offline: time.Second}
	if err = k.connect(t.Context(), lease, roots, testIdentity(t, roots), t.Context()); err != nil {
		t.Fatal(err)
	}
	cleanupKeeper(t, lease)
	out, err := k.execute(t.Context(), "app", devCall{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "echo $$ > pid; exec sleep 25", Keep: true}})
	if err != nil || out.Task.State != "running" {
		t.Fatal(err)
	}
	path := "/proc/" + waitJobPID(t, root) + "/exe"
	if _, err := os.Stat(path); err != nil {
		t.Fatal("missing command before detach", err)
	}
	detached := time.Now()
	k.detach()
	checkExitWindow(t, path, detached.Add(lease.Offline))
}

// Observe the live process independently of the later task status RPC.
func checkExitWindow(t *testing.T, path string, due time.Time) {
	t.Helper()
	var lastAlive time.Time
	for deadline := due.Add(time.Second); time.Now().Before(deadline); time.Sleep(15 * time.Millisecond) {
		observed := time.Now()
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if lastAlive.IsZero() || lastAlive.Before(due.Add(-50*time.Millisecond)) {
				t.Fatalf("missing live process near deadline, last seen %v, due %v", lastAlive, due)
			}
			return
		} else if err != nil {
			t.Fatal(err)
		}
		lastAlive = observed
	}
	t.Fatal("command survived its deadline")
}

func TestKeeperRevokedBeforeBusyReaderDrains(t *testing.T) {
	ctx := t.Context()
	path := t.TempDir()
	w := newProjects(ctx, nil)
	defer w.close()
	scope := &recovery{Key: rand.Text(), Epoch: 1, Offline: time.Minute, Host: "edge"}
	_, grant, _ := w.configure(ctx, nil, configuration{Grant: "selected", Access: accessExec, Recovery: scope, Roots: workspace.Specs{"r": path}})
	if grant.Rejected {
		t.Fatal(grant)
	}
	cleanupKeeper(t, *scope)
	_, err := w.dev.dispatch(ctx, w.roots["r"], "r", devCall{Tool: "exec_command", Workspace: "edge.w", ID: "block", Command: &jobs.Command{Cmd: "echo $$ > pid; exec sleep 20", Keep: true}})
	if err != nil {
		t.Fatal(err)
	}
	pid := waitJobPID(t, path)
	requireProcessAlive(t, pid, "before revocation with busy reader")
	w.mu.RLock()
	done := make(chan configured, 1)
	go func() { done <- w.revoke("next") }()
	exited := waitProcessGone(pid)
	w.mu.RUnlock()
	if result := <-done; !exited || result.StopFailed || result.Rejected {
		t.Fatal("keeper waited for reader", result)
	}
}

func waitJobPID(t *testing.T, path string) string {
	t.Helper()
	return waitPIDFile(t, path, "pid")
}

func waitPIDFile(t *testing.T, path, name string) string {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if b, e := os.ReadFile(filepath.Join(path, name)); e == nil && len(b) > 0 {
			return strings.TrimSpace(string(b))
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("missing process marker")
	return ""
}
func requireProcessAlive(t *testing.T, pid, stage string) {
	t.Helper()
	if _, err := os.Stat("/proc/" + pid + "/exe"); err != nil {
		t.Fatalf("process %s missing %s: %v", pid, stage, err)
	}
}

func waitProcessGone(pid string) bool {
	if pid == "" {
		return false
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat("/proc/" + pid + "/exe"); os.IsNotExist(err) {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return false
}

func TestKeptDeadlineAndForcedSwitch(t *testing.T) {
	ctx, base, h := newSessionTest(t)
	path := t.TempDir()
	spec := workspace.Specs{"r": path}
	info, err := h.open(openOptions{Host: "one", Access: accessExec, Roots: spec})
	if err != nil || info.Offline != "30m0s" {
		t.Fatal(info, err)
	}
	life, stop := context.WithCancel(ctx)
	defer stop()
	go reverseOnce(life, filepath.Join(base, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	start := func(cmd jobs.Command) string {
		t.Helper()
		out, e := h.r.callDev(ctx, projectRef{Workspace: h.r.get("one").workspaces["r"].Workspace}, devCall{Tool: "exec_command", ID: rand.Text(), Command: &cmd})
		if e != nil || out.Data.Task.State != "running" || out.Data.Task.Keep != cmd.Keep {
			t.Fatal(e, out)
		}
		return out.Data.Task.ID
	}
	cleanupKeeper(t, *h.r.get("one").recovery)
	plain := start(jobs.Command{Cmd: "echo $$ > pid; exec sleep 30"})
	pid := waitJobPID(t, path)
	const timeout = 650 * time.Millisecond
	timed := start(jobs.Command{Cmd: "echo $$ > timedpid; exec sleep 30", Timeout: timeout.Milliseconds(), Keep: true})
	timedPID := waitPIDFile(t, path, "timedpid")
	// The first retained command cold-starts the keeper. Use the first
	// write by the command itself, independent of request and reply delays.
	marker, err := os.Stat(filepath.Join(path, "timedpid"))
	if err != nil {
		t.Fatal(err)
	}
	due := marker.ModTime().Add(timeout)
	if timedPID == pid {
		t.Fatal("expected two distinct processes")
	}
	requireProcessAlive(t, timedPID, "before retained command disconnect")
	requireProcessAlive(t, pid, "before ordinary command disconnect")
	stop()
	until(t, ctx, h, "one", false)
	checkExitWindow(t, "/proc/"+timedPID+"/exe", due)
	if !waitProcessGone(pid) || h.r.get("one") != nil {
		t.Fatal("ordinary task survived or route restored too soon")
	}
	go reverseOnce(ctx, filepath.Join(base, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	if _, e := h.r.taskLocation(plain); e == nil {
		t.Fatal("ordinary ID survived")
	}
	ref, e := h.r.taskLocation(timed)
	if e != nil {
		t.Fatal(e)
	}
	out, e := h.r.callDev(ctx, ref, devCall{Tool: "task_status", Query: &jobs.Query{ID: timed}})
	if e != nil || out.Data.Task.State != "timed_out" {
		t.Fatal(e, out)
	}
	open, e := h.r.terminal(ctx, terminalParams{Workspace: ref.Workspace, Op: rand.Text(), TerminalRequest: jobs.TerminalRequest{Action: "open"}})
	if e != nil {
		t.Fatal(e)
	}
	termID := open.Data.Terminal.ID
	run, e := h.r.terminal(ctx, terminalParams{Op: rand.Text(), Yield: 2000, TerminalRequest: jobs.TerminalRequest{ID: termID, Action: "run", Cmd: "echo $$ > shellpid"}})
	if e != nil || run.Data.Terminal.CommandState != "exited" || run.Data.Terminal.CommandCode == nil || *run.Data.Terminal.CommandCode != 0 {
		t.Fatal("failed to record terminal PID", e, run)
	}
	// An expired record only tests ID isolation. Keep all three
	// execution paths live until the new project is authorized.
	shellPID := waitPIDFile(t, path, "shellpid")
	kept := start(jobs.Command{Cmd: "echo $$ > keptpid; exec sleep 30", Keep: true})
	ordinary := start(jobs.Command{Cmd: "echo $$ > plainpid; exec sleep 30"})
	keptPID := waitPIDFile(t, path, "keptpid")
	ordinaryPID := waitPIDFile(t, path, "plainpid")
	if keptPID == shellPID || ordinaryPID == shellPID || keptPID == ordinaryPID {
		t.Fatal("expected three distinct live processes")
	}
	next := workspace.Specs{"r": t.TempDir()}
	oldIDs := []string{termID, timed, kept, ordinary}
	for _, id := range oldIDs {
		if loc, err := h.r.taskLocation(id); err != nil || loc.Workspace != ref.Workspace {
			t.Fatal("old ID missing before switch", err)
		}
	}
	running := map[string]string{"retained": keptPID, "ordinary": ordinaryPID, "terminal": shellPID}
	for _, pid := range running {
		requireProcessAlive(t, pid, "before forced switch")
	}
	if _, e = h.r.changeRoots("one", next, true); e != nil {
		t.Fatal("forced switch", e)
	}
	for kind, pid := range running {
		if _, err := os.Stat("/proc/" + pid + "/exe"); !os.IsNotExist(err) {
			t.Fatalf("%s process %s not confirmed stopped at switch: %v", kind, pid, err)
		}
	}
	if live := h.r.get("one"); live == nil || live.workspaces["r"].Workspace == "" || live.workspaces["r"].Workspace == ref.Workspace {
		t.Fatal("replacement workspace unavailable")
	}
	for _, id := range oldIDs {
		if _, e := h.r.taskLocation(id); e == nil {
			t.Fatal("old ID usable")
		}
	}
}

func TestKeeperLifecycleDuringBlockedDispatch(t *testing.T) {
	for _, action := range []string{"expiry", "revoke"} {
		t.Run(action, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := recovery{Key: rand.Text(), Host: "edge", Epoch: 1, Offline: 50 * time.Millisecond}
			k := &keeper{lease: r, ctx: ctx, cancel: cancel, dev: newDevelopment(ctx, accessExec)}
			k.arm(0, toolTimeout)
			client, owner := net.Pipe()
			defer client.Close()
			defer owner.Close()
			go k.bind(owner, keeperRequest{Control: "bind", Recovery: r, Binding: rand.Text()})
			var out keeperReply
			if err := json.NewDecoder(client).Decode(&out); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			k.terms.Lifetime = k.dev.tasks.Lifetime
			defer k.terms.Close()
			term, err := k.terms.Do(ctx, root, "a.b", "app", jobs.TerminalRequest{Action: "open"})
			if err != nil || !term.Ready {
				t.Fatal(term, err)
			}
			k.data.RLock() // simulate an unrelated syscall inside dispatch
			var ack net.Conn
			if action == "expiry" {
				client.Close()
			} else {
				c, s := net.Pipe()
				ack = c
				defer c.Close()
				go k.handle(s)
				if err := json.NewEncoder(c).Encode(keeperRequest{Recovery: r, Control: action}); err != nil {
					t.Fatal(err)
				}
			}
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && len(k.terms.Running()) != 0; {
				time.Sleep(10 * time.Millisecond)
			}
			live := k.terms.Running()
			k.data.RUnlock()
			if len(live) > 0 {
				t.Fatal("lifetime waited behind data lock", live)
			}
			if ack != nil {
				if err := json.NewDecoder(ack).Decode(&out); err != nil || out.Error != "" {
					t.Fatal(out, err)
				}
			}
		})
	}
}

func TestKeeperStoppedRecordsSurviveUntilCommit(t *testing.T) {
	ctx := t.Context()
	roots, err := workspace.OpenRoots(workspace.Specs{"app": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer roots.Close()
	var k keeperClient
	if err = k.connect(ctx, recovery{Host: "edge", Key: rand.Text(), Epoch: 1, Offline: time.Second}, roots, testIdentity(t, roots), ctx); err != nil {
		t.Fatal(err)
	}
	defer k.revoke()
	out, err := k.execute(ctx, "app", devCall{Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "open"}, ID: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	id := out.Terminal.ID
	// Even if the stop reply misses the Worker's deadline the old grant
	// still owns its receipts and terminal logs.
	if err = k.stop(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := k.execute(ctx, "app", devCall{Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "read", ID: id}})
	if err != nil || got.Terminal.State != "exited" || !strings.Contains(got.Terminal.Output.Content, "remote-dev$") {
		t.Fatal(got, err)
	}
}

func TestRetirementWaitsForRevocation(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	p := &peer{ctx: ctx, cancel: stop, revoking: true, base: &link{status: status{Host: "one"}}}
	p.mu.Lock()
	r := registry{peers: map[string]*peer{"one": p}}
	r.mu.Lock()
	r.retireLocked("one")
	r.mu.Unlock()
	// The removed device has no certificate entry. Its old maintenance
	// loop must leave the connection alive while the revoke holds p.mu.
	h := hub{r: &r, ca: authority{Life: 30 * time.Second}}
	h.maintain(p)
	early := ctx.Err()
	p.mu.Unlock()
	r.retiring.Wait()
	if early != nil || ctx.Err() == nil {
		t.Fatal("revocation cut short or peer not retired")
	}
}

func TestUpgradeLockTimeoutAllowsReaders(t *testing.T) {
	var mu sync.RWMutex
	mu.RLock()
	defer mu.RUnlock()
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Millisecond)
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- tryExclusive(ctx, &mu) }()
	time.Sleep(25 * time.Millisecond)
	if !mu.TryRLock() {
		t.Fatal("upgrade blocked cancellation")
	}
	mu.RUnlock()
	select {
	case ok := <-done:
		if ok || ctx.Err() == nil {
			t.Fatal("lock should time out")
		}
	case <-time.After(time.Second):
		t.Fatal("upgrade did not time out")
	}
}

func TestAttachBusyReadAndUncertainInput(t *testing.T) {
	ctx := t.Context()
	s := mcp.NewServer(impl("test-poll"), nil)
	var reads, writes atomic.Int32
	issued := make(chan string, 2)
	expose(s, "terminal", "Test", false, func(ctx context.Context, p terminalParams) (devReply, error) {
		if p.Action == "read" {
			if reads.Add(1) <= 2 {
				return devReply{}, workspace.ErrBusy
			}
			return devReply{Data: devResult{Terminal: &jobs.TerminalReply{TerminalStatus: jobs.TerminalStatus{ID: p.ID}}}}, nil
		}
		writes.Add(1)
		issued <- p.Op
		return devReply{}, errUncertain
	})
	a, b := mcp.NewInMemoryTransports()
	go s.Run(ctx, a)
	c, e := dialMCP(ctx, b)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for _, args := range []map[string]any{{"action": "read", "limit": 0}, {"action": "read", "host": ""}} {
		if _, err := invoke[devReply](ctx, c, "terminal", args); err == nil || reads.Load() != 0 {
			t.Fatal("accepted invalid parameters", args)
		}
	}
	in := terminalParams{TerminalRequest: jobs.TerminalRequest{ID: "host.scope.id", Action: "read"}}
	if got, err := attachedCall(ctx, c, in); err != nil || got.ID != in.ID || reads.Load() != 3 {
		t.Fatal(got, err, reads.Load())
	}
	in.Action, in.Input = "write", "input"
	_, err := attachedCall(ctx, c, in)
	if err == nil || writes.Load() != 1 {
		t.Fatal("input lost or repeated", err, writes.Load())
	}
	if op := <-issued; op == "" || !strings.Contains(err.Error(), "op_id="+op) {
		t.Fatal(err)
	}
}

func TestKeeperAdmissionReservesCancel(t *testing.T) {
	ctx := t.Context()
	lease := recovery{Host: "edge", Key: rand.Text(), Epoch: 1, Offline: time.Minute}
	roots, err := workspace.OpenRoots(workspace.Specs{"app": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer roots.Close()
	client, owner := net.Pipe()
	defer client.Close()
	defer owner.Close()
	k := keeper{ctx: ctx, owner: owner, ownerCtx: ctx, lease: lease, epoch: 1, roots: roots, dev: newDevelopment(ctx, accessExec),
		calls: make(chan struct{}, 4), cancels: make(chan struct{}, 1)}
	defer k.dev.revoke()
	prefix := lease.prefix("app")
	job, err := k.dev.tasks.Start(ctx, roots["app"], prefix, "app", jobs.Command{Cmd: "exec sleep 30", Keep: true})
	if err != nil {
		t.Fatal(err)
	}
	k.dev.terminals = &k.terms
	defer k.terms.Close()
	send := func(req keeperRequest) keeperReply {
		c, s := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); k.handle(s) }()
		defer func() { c.Close(); <-done }()
		req.Recovery, req.Root, req.Call.Workspace = lease, "app", prefix
		if err := json.NewEncoder(c).Encode(req); err != nil {
			t.Fatal(err)
		}
		var reply keeperReply
		if err := json.NewDecoder(c).Decode(&reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	// A stalled dispatch holds a read lock. Ordinary preflight may
	// report blockers, but final and upgrade checks must not pass.
	func() {
		k.data.RLock()
		defer k.data.RUnlock()
		limit := time.Now().Add(time.Second)
		got := send(keeperRequest{Control: "snapshot", Deadline: limit})
		if got.Error != "" || len(got.Running) != 1 || got.Running[0] != job.ID || time.Now().After(limit) {
			t.Fatal("preflight missed an active job", got)
		}
		got = send(keeperRequest{Control: "running", MinStart: 3, Deadline: time.Now().Add(60 * time.Millisecond)})
		if got.Error != workspace.ErrBusy.Error() || k.dev.minStart.Load() != 0 {
			t.Fatal("exclusive check did not wait for active dispatch", got)
		}
	}()
	for _, minStart := range []uint64{2, 1} {
		if got := send(keeperRequest{Control: "running", MinStart: minStart}); got.Error != "" || len(got.Running) != 1 {
			t.Fatal(got)
		}
	}
	open := keeperRequest{Call: devCall{Tool: "terminal", ID: rand.Text(), Terminal: &jobs.TerminalRequest{Action: "open"}, StartGeneration: 1}}
	if got := send(open); got.Error != workspace.ErrBusy.Error() {
		t.Fatal("keeper accepted a late open", got)
	}
	open.Call.StartGeneration = 2
	record := send(open)
	if record.Error != "" || record.Result.Terminal == nil {
		t.Fatal(record)
	}
	id := record.Result.Terminal.ID
	for range cap(k.calls) {
		k.calls <- struct{}{}
	}
	query := func(tool string) keeperReply {
		return send(keeperRequest{Call: devCall{Tool: tool, Query: &jobs.Query{ID: job.ID}}})
	}
	closeTerminal := keeperRequest{Call: devCall{Tool: "terminal", ID: rand.Text(), Terminal: &jobs.TerminalRequest{Action: "close", ID: id}}}
	if got := send(closeTerminal); got.Error != "" || got.Result.Terminal == nil || got.Result.Terminal.State != "exited" {
		t.Fatal("blocked close", got)
	}
	if got := query("task_status"); got.Error != workspace.ErrBusy.Error() {
		t.Fatal("admitted excess call", got)
	}
	if got := query("cancel_task"); got.Error != "" || got.Result.Task == nil || got.Result.Task.ID != job.ID {
		t.Fatal("blocked cancellation", got)
	}
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if k.dev.tasks.List()[0].State == "cancelled" {
			return
		}
	}
	t.Fatal("task never stopped", k.dev.tasks.List())
}

func TestTrialRecoveryKeepsPreviousRecordsUntilCommit(t *testing.T) {
	ctx := t.Context()
	roots, err := workspace.OpenRoots(workspace.Specs{"r": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer roots.Close()
	s := new(hubSession)
	s.recovery.Store(&recovery{Host: "edge", Key: rand.Text(), Offline: time.Second})
	prev := s.nextRecovery(false, "previous")
	s.recovery.Store(prev)
	var a, b keeperClient
	if err = a.connect(ctx, *prev, roots, testIdentity(t, roots), ctx); err != nil {
		t.Fatal(err)
	}
	defer a.detach()
	cleanupKeeper(t, *prev)
	out, err := a.execute(ctx, "r", devCall{Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "open"}, ID: rand.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if retireKeeper(ctx, *prev) == nil {
		t.Fatal("released active terminal")
	}
	id := out.Terminal.ID
	if err = a.stop(ctx); err != nil {
		t.Fatal(err)
	}
	a.detach()
	candidate := s.nextRecovery(true, "candidate")
	if candidate.Key == prev.Key || s.recovery.Load() != prev {
		t.Fatal("published trial early")
	}
	// Rollback to the original build after a rejected trial.
	back := s.nextRecovery(false, "previous")
	if back.Key != prev.Key || b.connect(ctx, *back, roots, testIdentity(t, roots), ctx) != nil {
		t.Fatal("rollback lost original grant")
	}
	defer b.revoke()
	if retireKeeper(ctx, *prev) == nil {
		t.Fatal("retired a newer epoch")
	}
	got, err := b.execute(ctx, "r", devCall{Tool: "terminal", Terminal: &jobs.TerminalRequest{ID: id, Action: "read"}})
	if err != nil || got.Terminal.State != "exited" {
		t.Fatal(got, err)
	}
	if s.nextRecovery(false, "candidate").Key == back.Key {
		t.Fatal("changed build inherited old key")
	}
}

func TestKeeperRequestDelimiter(t *testing.T) {
	roots, err := workspace.OpenRoots(workspace.Specs{"r": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer roots.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	scope := recovery{Host: "edge", Key: rand.Text(), Epoch: 1, Offline: time.Minute}
	cleanupKeeper(t, scope)
	var k keeperClient
	if err := k.connect(ctx, scope, roots, testIdentity(t, roots), ctx); err != nil {
		t.Fatal(err)
	}
	defer k.revoke()
	open, err := k.execute(ctx, "r", devCall{Tool: "terminal", ID: rand.Text(), Terminal: &jobs.TerminalRequest{Action: "open"}})
	if err != nil || !open.Terminal.Ready {
		t.Fatal("Bash not ready", err)
	}
	id := open.Terminal.ID
	deadline, _ := ctx.Deadline()
	// The first JSON decoder read holds 512 bytes. At the exact
	// boundary the newline is still on the socket after Decode.
	for _, size := range []int{511, 512, 513} {
		q := &jobs.TerminalRequest{Action: "run", ID: id, Cmd: "true"}
		call := devCall{Tool: "terminal", Workspace: scope.prefix("r"), ID: rand.Text(), Terminal: q}
		body, err := json.Marshal(keeperRequest{Root: "r", Recovery: scope, Deadline: deadline, Call: call})
		if err != nil || len(body) > size {
			t.Fatal("cannot construct boundary request", len(body), err)
		}
		q.Cmd += strings.Repeat(" ", size-len(body))
		res, err := k.execute(ctx, "r", call)
		if err != nil {
			t.Fatalf("request size %d: %v", size, err)
		}
		for res.Terminal.CommandState == "running" {
			time.Sleep(5 * time.Millisecond)
			res, err = k.execute(ctx, "r", devCall{Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "status", ID: id}})
			if err != nil {
				t.Fatal(err)
			}
		}
		if res.Terminal.Command != call.ID || res.Terminal.CommandCode == nil || *res.Terminal.CommandCode != 0 || !res.Terminal.Ready {
			t.Fatal("command failed at request size", size, res.Terminal)
		}
	}
}

func TestReconnectBeforeFirstKeeperLaunch(t *testing.T) {
	for _, stage := range []string{"reconnect", "close", "switch", "offline-close", "rejected"} {
		t.Run(stage, func(t *testing.T) { checkFirstKeeperLaunch(t, stage) })
	}
}

func checkFirstKeeperLaunch(t *testing.T, stage string) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	path := t.TempDir()
	roots := workspace.Specs{"r": path}
	reg := newRegistry("")
	s := &hubSession{ctx: ctx}
	s.recovery.Store(&recovery{Host: "edge", Key: rand.Text(), Offline: time.Minute})
	reg.byHost["edge"] = s
	reg.peers["edge"] = &peer{ctx: ctx, ready: true}
	connect := func() *projects {
		t.Helper()
		w := newProjects(ctx, nil)
		t.Cleanup(w.close)
		scope := s.nextRecovery(false, "same-build")
		if out := w.replace(ctx, configuration{Grant: rand.Text(), Access: accessExec, Recovery: scope, Roots: roots}); out.Rejected {
			t.Fatal(out)
		}
		s.recovery.Store(scope)
		return w
	}
	first := connect()
	cleanupKeeper(t, *s.recovery.Load())
	if first.dev.keep.active() {
		t.Fatal("initial grant started a keeper")
	}
	first.dev.keep.detach()
	old := connect()
	if old.dev.keep.active() {
		t.Fatal("reconnecting an unused grant started a keeper")
	}
	// Hold an actual Hub start request before the first listen. The old
	// SSH Worker has not seen EOF when the replacement grant arrives.
	server := mcp.NewServer(impl("worker"), nil)
	pending := make(chan devCall, 1)
	mcp.AddTool(server, &mcp.Tool{Name: "develop"}, func(_ context.Context, _ *mcp.CallToolRequest, in workerRequest[devCall]) (*mcp.CallToolResult, devResult, error) {
		pending <- in.Input
		if stage == "rejected" {
			return nil, devResult{Error: jobs.ErrWait.Error()}, nil
		}
		return nil, devResult{}, errors.New("connection lost")
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	client, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s.live = &link{session: client, grant: old.grant, recovery: s.recovery.Load(), workspaces: makeWorkspaces("edge", 1, []string{"r"}, accessExec), workspaceCalls: make(chan struct{}, 1)}
	ref := projectRef{Workspace: s.live.workspaces["r"].Workspace}
	start := devCall{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "echo $$ > late; exec sleep 20", Keep: true}}
	_, err = reg.callDev(ctx, ref, start)
	if stage == "rejected" {
		if !errors.Is(err, jobs.ErrWait) {
			t.Fatal("expected definitive rejection", err)
		}
		for range 2 {
			if connect().dev.keep.active() {
				t.Fatal("rejection forced keeper creation on reconnect")
			}
		}
		return
	}
	if err == nil || len(pending) != 1 {
		t.Fatal("expected a lost reply after dispatch", err)
	}
	var next *projects
	if stage == "offline-close" {
		// The next authenticated transport delivers the close without
		// restoring the old grant or binding a new keeper.
		if err := finishKeeper(ctx, *s.recovery.Load(), "expire"); err != nil {
			t.Fatal(err)
		}
	} else {
		next = connect()
	}
	if stage == "close" || stage == "switch" {
		// Make sure there is a real keeper to retire. Release the delayed
		// request only after its socket has disappeared.
		if err := next.dev.keep.attach(ctx, true); err != nil {
			t.Fatal(err)
		}
		if stage == "close" {
			if out := next.revoke(rand.Text()); out.Rejected || out.StopFailed {
				t.Fatal(out)
			}
		} else {
			scope := s.nextRecovery(true, "same-build")
			if out := next.replace(ctx, configuration{Grant: rand.Text(), Access: accessExec, Recovery: scope, Roots: workspace.Specs{"r": t.TempDir()}}); out.Rejected {
				t.Fatal(out)
			}
		}
		waitKeeperGone(t, &old.dev.keep)
	}
	if out, err := old.dev.dispatch(ctx, old.roots["r"], "r", <-pending); err == nil {
		pid := waitPIDFile(t, path, "late")
		t.Fatalf("stale launch %s pid %s", out.Task.ID, pid)
	} else if !errors.Is(err, errLost) {
		t.Fatal("expected stale epoch rejection", err)
	}
	if _, err := os.Stat(filepath.Join(path, "late")); !os.IsNotExist(err) {
		t.Fatal("stale command ran", err)
	}
	if stage != "reconnect" {
		// Also cover a launch which passed attach before the handoff.
		if err := old.dev.keep.spawn(); !errors.Is(err, errLost) {
			t.Fatal("old worker recreated retired keeper", err)
		}
		return
	}
	start.ID, start.Command.Cmd = rand.Text(), "exec sleep 20"
	job, err := next.dev.dispatch(ctx, next.roots["r"], "r", start)
	if err != nil {
		t.Fatal(err)
	}
	// A further reconnect must take ownership of the already started job.
	current := connect()
	defer current.dev.keep.revoke()
	list, err := current.dev.dispatch(ctx, current.roots["r"], "r", devCall{Tool: "list_tasks"})
	if err != nil || list.Tasks == nil || len(*list.Tasks) != 1 || (*list.Tasks)[0].ID != job.Task.ID {
		t.Fatal("lost retained task", list, err)
	}
	if ids, err := current.dev.keep.running(ctx, true); err != nil || len(ids) != 1 || ids[0] != job.Task.ID {
		t.Fatal("lost upgrade blocker", ids, err)
	}
}

func TestRevokeBeforeOwnerPublished(t *testing.T) {
	ctx := t.Context()
	roots, err := workspace.OpenRoots(workspace.Specs{"r": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer roots.Close()
	scope := recovery{Host: "edge", Key: rand.Text(), Epoch: 1, Offline: time.Minute}
	cleanupKeeper(t, scope)
	var k keeperClient
	if err := k.connect(ctx, scope, roots, testIdentity(t, roots), ctx); err != nil {
		t.Fatal(err)
	}
	if err := jobs.CheckWait(); err != nil {
		t.Fatal(err)
	}
	if err := k.spawn(); err != nil {
		t.Fatal(err)
	}
	// Hold the first successful bind just before attach publishes k.owner.
	c, err := k.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := keeperRequest{Recovery: scope, Control: "bind", Identity: k.identity, Binding: k.binding}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		t.Fatal(err)
	}
	var out keeperReply
	if err := json.NewDecoder(c).Decode(&out); err != nil || out.Error != "" {
		t.Fatal("bind failed", err, out.Error)
	}
	if err := k.revoke(); err != nil {
		t.Fatal(err)
	}
	waitKeeperGone(t, &k)
	if err := k.spawn(); !errors.Is(err, errLost) {
		t.Fatal("late launch after permanent revocation", err)
	}
}

func waitKeeperGone(t *testing.T, k *keeperClient) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := k.dial(t.Context())
		if errors.Is(err, syscall.ECONNREFUSED) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if time.Now().After(end) {
			t.Fatal("keeper listener survived permanent revocation")
		}
	}
}

func TestKeeperBindLostAck(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := recovery{Key: rand.Text(), Host: "edge", Epoch: 2, Offline: time.Minute}
	k := &keeper{ctx: ctx, cancel: cancel, lease: r, dev: newDevelopment(ctx, accessExec)}
	k.arm(0, time.Minute)
	defer func() { k.mu.Lock(); k.expiry.Stop(); k.mu.Unlock() }()
	bind := func(req keeperRequest, lose bool) (net.Conn, chan struct{}, bool) {
		t.Helper()
		c, s := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); defer s.Close(); k.bind(s, req) }()
		if lose {
			c.Close()
			<-done
			return nil, done, false
		}
		var got keeperReply
		c.SetReadDeadline(time.Now().Add(time.Second))
		e := json.NewDecoder(c).Decode(&got)
		if e != nil {
			c.Close()
		}
		return c, done, e == nil
	}
	req := keeperRequest{Binding: rand.Text(), Recovery: r, Control: "bind"}
	late := req
	late.Recovery.Epoch--
	if _, _, ok := bind(late, false); ok {
		t.Fatal("accepted stale worker before first bind")
	}
	bind(req, true)
	if k.epoch != r.Epoch || k.owner != nil {
		t.Fatal("did not consume first bind")
	}
	other := req
	other.Binding = rand.Text()
	if _, _, ok := bind(other, false); ok {
		t.Fatal("accepted unknown Worker at current epoch")
	}
	c, done, ok := bind(req, false)
	if !ok {
		t.Fatal("could not recover lost bind acknowledgement")
	}
	if _, _, ok := bind(req, false); ok {
		t.Fatal("displaced active owner")
	}
	previous := k.ownerCtx
	other.Recovery.Epoch++
	k.data.RLock() // an old data request still preparing a launch
	next, finished, ok := bind(other, false)
	k.data.RUnlock()
	c.Close()
	<-done
	if !ok {
		t.Fatal("failed to advance epoch during a stalled data call")
	}
	if previous.Err() == nil {
		t.Fatal("previous owner can still submit work")
	}
	next.Close()
	<-finished
	if _, _, ok := bind(req, false); ok {
		t.Fatal("accepted stale epoch")
	}
}

func TestTerminalCLIReadLimit(t *testing.T) {
	id := "edge." + rand.Text() + "." + rand.Text()
	for _, v := range []string{"0", "-1", "8193"} {
		if err := terminalCLI(t.Context(), []string{"read", id, "--dir", t.TempDir(), "--limit", v}); !errors.Is(err, jobs.ErrTerminal) {
			t.Fatal("attempted to read invalid size", v, err)
		}
	}
}

type exhaustedListener struct {
	net.Listener
	calls int
}

func (l *exhaustedListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls < 3 {
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: syscall.EMFILE}
	}
	return nil, net.ErrClosed
}

func TestKeeperTransientAccept(t *testing.T) {
	l := new(exhaustedListener)
	k := keeper{ctx: t.Context()}
	k.serve(l)
	if l.calls != 3 {
		t.Fatal("stopped after transient accept error", l.calls)
	}
}

func TestTerminalReceiptIndependentOfFileEdits(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	d := newDevelopment(ctx, accessExec)
	defer d.revoke()
	d.terminals = &jobs.Terminals{Lifetime: d.tasks.Lifetime}
	defer d.terminals.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	d.edits <- struct{}{}
	defer func() { <-d.edits }()
	open := devCall{Workspace: "edge.test", Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "open"}, ID: "first"}
	out, err := d.dispatch(ctx, root, "r", open)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []devCall{open, {Workspace: open.Workspace, Tool: "operation_status", ID: open.ID}} {
		got, e := d.dispatch(ctx, root, "r", q)
		if e != nil || got.Terminal.ID != out.Terminal.ID {
			t.Fatal("receipt not published", got, e)
		}
	}
}

func TestOfflineCloseDeliveredOnReturn(t *testing.T) {
	ctx, base, h := newSessionTest(t)
	root := t.TempDir()
	opts := openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"r": root}, Offline: time.Minute}
	connect := func() context.CancelFunc {
		life, cancel := context.WithCancel(ctx)
		go reverseOnce(life, filepath.Join(base, "one"), h.ingress.Addr().String())
		waitPeer(t, h, "one")
		return cancel
	}
	for _, reopen := range []bool{false, true} {
		info, e := h.open(opts)
		if e != nil {
			t.Fatal(e)
		}
		cut := connect()
		until(t, ctx, h, "one", true)
		link := h.r.get("one")
		cleanupKeeper(t, *link.recovery)
		ref := projectRef{Workspace: link.workspaces["r"].Workspace}
		job, e := h.r.callDev(ctx, ref, devCall{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "echo $$ > pid; exec sleep 20", Keep: true}})
		if e != nil {
			t.Fatal(e)
		}
		pid := waitJobPID(t, root)
		cut()
		until(t, ctx, h, "one", false)
		for end := time.Now().Add(time.Second); h.r.peer("one") != nil; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("peer not detached")
			}
		}
		if _, e = h.r.closeSession(info.ID); e != nil {
			t.Fatal(e)
		}
		if reopen {
			info, e = h.open(opts)
			if e != nil {
				t.Fatal(e)
			}
		}
		requireProcessAlive(t, pid, "before closed session reconnect")
		stop := connect()
		if !waitProcessGone(pid) {
			t.Fatal("closed session still running after reconnect")
		}
		if reopen {
			until(t, ctx, h, "one", true)
			if _, e = h.r.taskLocation(job.Data.Task.ID); e == nil {
				t.Fatal("old job accessible")
			}
			if _, e = h.r.closeSession(info.ID); e != nil {
				t.Fatal(e)
			}
		}
		stop()
		for end := time.Now().Add(time.Second); h.r.peer("one") != nil; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("standby still connected")
			}
		}
		if e = os.Remove(filepath.Join(root, "pid")); e != nil {
			t.Fatal(e)
		}
	}
}

func TestRejectedRestorationRevokesRetainedJob(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing", true: "replaced"}[replace], func(t *testing.T) {
			rejectedRestoration(t, replace)
		})
	}
}
func rejectedRestoration(t *testing.T, replace bool) {
	ctx, base, h := newSessionTest(t)
	path := t.TempDir()
	info, e := h.open(openOptions{Host: "one", Access: accessExec, Roots: workspace.Specs{"r": path}, Offline: time.Minute})
	if e != nil {
		t.Fatal(e)
	}
	life, cut := context.WithCancel(ctx)
	defer cut()
	go reverseOnce(life, filepath.Join(base, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	link := h.r.get("one")
	cleanupKeeper(t, *link.recovery)
	ref := projectRef{Workspace: link.workspaces["r"].Workspace}
	if _, e = h.r.callDev(ctx, ref, devCall{Tool: "exec_command", ID: rand.Text(), Command: &jobs.Command{Cmd: "echo $$ > pid;exec sleep 30", Keep: true}}); e != nil {
		t.Fatal(e)
	}
	pid := waitJobPID(t, path)
	cut()
	until(t, ctx, h, "one", false)
	if e = os.Rename(path, filepath.Join(t.TempDir(), "moved")); e != nil {
		t.Fatal(e)
	}
	if replace {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	requireProcessAlive(t, pid, "before restoring rejected project")
	go reverseOnce(ctx, filepath.Join(base, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	if got, e := h.r.show(info.ID); e != nil || got.State != "failed" || !waitProcessGone(pid) {
		t.Fatal("retained job survived definitive root rejection", got, e)
	}
}

func TestRevokeFallsBackToOwner(t *testing.T) {
	c, s := net.Pipe()
	defer s.Close()
	k := keeperClient{owner: c, recovery: recovery{Key: rand.Text(), Host: "test", Epoch: 1, Offline: time.Second}}
	done := make(chan error, 1)
	go func() { done <- k.revoke() }()
	s.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, e := s.Read(b[:]); e != nil || n != 1 || b[0] != 1 {
		t.Fatal("revoke did not signal permanent close", n, e)
	}
	if e := <-done; e == nil {
		t.Fatal("reported cleanup as confirmed")
	}
}

func TestCloseRequiresConfirmedExit(t *testing.T) {
	ctx := t.Context()
	server := mcp.NewServer(impl("close-ack"), nil)
	mcp.AddTool(server, &mcp.Tool{Name: "develop"}, func(_ context.Context, _ *mcp.CallToolRequest, in workerRequest[devCall]) (*mcp.CallToolResult, devResult, error) {
		s := jobs.TerminalStatus{ID: in.Input.Terminal.ID, Root: in.Root, Shell: "bash", State: in.Input.ID}
		if s.State != "running" {
			s.Code = new(-1)
		}
		return nil, devResult{ID: in.Input.ID, Terminal: &jobs.TerminalReply{TerminalStatus: s}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	client, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	r := newRegistry("")
	l := &link{session: client, recovery: &recovery{Host: "edge", Key: rand.Text()}, workspaces: makeWorkspaces("edge", 1, []string{"app"}, accessExec), cancelCalls: make(chan struct{}, 1)}
	r.peers["edge"] = &peer{ctx: ctx, ready: true}
	r.byHost["edge"] = &hubSession{ctx: ctx, live: l}
	q := jobs.TerminalRequest{Action: "close", ID: l.recovery.prefix("app") + "." + rand.Text()}
	for _, state := range []string{"running", "wait_failed", "exited"} {
		_, err := r.terminal(ctx, terminalParams{Op: state, TerminalRequest: q})
		if state == "exited" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "outcome_unknown op_id="+state) {
			t.Fatalf("%s: %v", state, err)
		}
	}
}

func TestAttachHandoff(t *testing.T) {
	for _, scenario := range []string{"read-error", "shell-exit", "busy-once", "busy-timeout", "lost-unlock"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			master, slave, err := pty.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer master.Close()
			defer slave.Close()
			s := mcp.NewServer(impl("test-handoff"), nil)
			var unlocks, writes atomic.Int32
			expose(s, "terminal", "Test", false, func(_ context.Context, p terminalParams) (devReply, error) {
				r := &jobs.TerminalReply{TerminalStatus: jobs.TerminalStatus{ID: p.ID, State: "running", Shell: "bash"}}
				switch p.Action {
				case "read":
					r.Output = &jobs.Chunk{Encoding: "utf-8"}
					if p.Limit != 1 { // raw mode, waiting for a remote response
						if scenario == "read-error" || scenario == "shell-exit" {
							if _, err := master.WriteString("queued for remote\n"); err != nil {
								return devReply{}, err
							}
							if scenario == "read-error" {
								return devReply{}, errLost
							}
							r.State, r.Code = "exited", new(0)
						} else if _, err := master.Write([]byte{29}); err != nil {
							return devReply{}, err
						}
					}
				case "unlock":
					n := unlocks.Add(1)
					if n == 1 {
						if _, err := master.WriteString("typed during release\n"); err != nil {
							return devReply{}, err
						}
					}
					if scenario == "busy-timeout" || scenario == "busy-once" && n == 1 {
						return devReply{}, workspace.ErrBusy
					}
					if scenario == "lost-unlock" {
						return devReply{}, errUncertain
					}
				case "write":
					writes.Add(1)
				}
				return devReply{Data: devResult{ID: p.Op, Terminal: r}}, nil
			})
			a, b := mcp.NewInMemoryTransports()
			go s.Run(ctx, a)
			c, err := dialMCP(ctx, b)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = attachTerminal(ctx, c, "host.scope.id", slave, slave, slave)
			n := unlocks.Load()
			switch scenario {
			case "read-error":
				if err == nil || !strings.Contains(err.Error(), errLost.Error()) || n != 1 {
					t.Fatal(err, n)
				}
			case "shell-exit":
				if err != nil || n != 0 {
					t.Fatal(err, n)
				}
			case "busy-once":
				if err != nil || n != 2 {
					t.Fatal(err, n)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), "release unconfirmed") || !strings.Contains(err.Error(), "op_id=") ||
					scenario == "busy-timeout" && n < 2 || scenario == "lost-unlock" && n != 1 {
					t.Fatal(err, n)
				}
			}
			if ctx.Err() != nil || writes.Load() != 0 {
				t.Fatal("input forwarded or timeout", writes.Load(), ctx.Err())
			}
			// The caller of attach must see only new local keystrokes.
			if _, err = master.WriteString("local\n"); err != nil {
				t.Fatal(err)
			}
			if n, err := unix.Poll([]unix.PollFd{{Fd: int32(slave.Fd()), Events: unix.POLLIN}}, 500); n != 1 || err != nil {
				t.Fatal(n, err)
			}
			var input [128]byte
			if n, err := slave.Read(input[:]); err != nil || string(input[:n]) != "local\n" {
				t.Fatalf("leaked input %q: %v", input[:n], err)
			}
		})
	}
}
