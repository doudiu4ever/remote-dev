package jobs

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInteractiveTerminals(t *testing.T) {
	var m Terminals
	defer m.Close()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	do := func(q TerminalRequest) TerminalReply {
		t.Helper()
		q.Op = rand.Text()
		out, e := m.Do(t.Context(), root, "host.scope", "app", q)
		if e != nil || !out.Valid(q) {
			t.Fatal(q.Action, out, e)
		}
		return out
	}
	a := do(TerminalRequest{Action: "open", Rows: 25, Cols: 85})
	b := do(TerminalRequest{Action: "open"})
	if !a.Ready || !b.Ready || a.ID == b.ID {
		t.Fatal(a, b)
	}
	wait := func(id string, match func(TerminalReply) bool) TerminalReply {
		t.Helper()
		var last TerminalReply
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(15 * time.Millisecond) {
			last = do(TerminalRequest{Action: "read", ID: id})
			if match(last) {
				return last
			}
		}
		t.Fatalf("timeout %+v, %q", last, last.Output.Content)
		return last
	}
	ready := func(r TerminalReply) bool { return r.Ready && r.CommandState == "exited" }
	do(TerminalRequest{Action: "run", ID: a.ID, Cmd: "mkdir work; cd work; export VALUE=red; stty size; read -rp 'TYPE HERE' word; echo \"word=$word\"; false"})
	wait(a.ID, func(r TerminalReply) bool { return strings.Contains(r.Output.Content, "TYPE HERE") })
	if _, e := m.Do(t.Context(), root, "host.scope", "app", TerminalRequest{Action: "run", ID: a.ID, Cmd: "echo invalid", Op: "another"}); !errors.Is(e, ErrShell) {
		t.Fatal("second command admitted")
	}
	lease := rand.Text()
	do(TerminalRequest{Action: "lock", ID: a.ID, Lease: lease})
	for _, q := range []TerminalRequest{{Action: "write", Input: "bad"}, {Action: "resize", Rows: 40, Cols: 90}, {Action: "close"}, {Action: "lock", Lease: rand.Text()}} {
		q.ID = a.ID
		if _, e := m.Do(t.Context(), root, "host.scope", "app", q); !errors.Is(e, ErrAttached) {
			t.Fatal(q.Action, e)
		}
	}
	do(TerminalRequest{Action: "write", Input: "blue\n", ID: a.ID, Lease: lease})
	reply := wait(a.ID, ready)
	if *reply.CommandCode != 1 || !reply.Attached {
		t.Fatal(reply)
	}
	wait(a.ID, func(r TerminalReply) bool {
		return strings.Contains(r.Output.Content, "word=blue") && strings.Contains(r.Output.Content, "25 85")
	})
	do(TerminalRequest{Action: "unlock", ID: a.ID, Lease: lease})
	do(TerminalRequest{Action: "resize", ID: a.ID, Rows: 33, Cols: 90})
	do(TerminalRequest{Action: "run", ID: a.ID, Cmd: `stty size; test "$VALUE" = red && test "$PWD" = "` + dir + `/work"`})
	if *wait(a.ID, ready).CommandCode != 0 {
		t.Fatal("state lost")
	}
	wait(a.ID, func(r TerminalReply) bool { return strings.Contains(r.Output.Content, "33 90") })
	do(TerminalRequest{Action: "run", ID: b.ID, Cmd: `test -z "$VALUE" && test "$PWD" = "` + dir + `"`})
	if *wait(b.ID, ready).CommandCode != 0 {
		t.Fatal("state crossed")
	}
	do(TerminalRequest{Action: "run", ID: b.ID, Cmd: "echo STARTED; sleep 60"})
	wait(b.ID, func(r TerminalReply) bool { return strings.Contains(r.Output.Content, "STARTED") })
	do(TerminalRequest{Action: "write", ID: b.ID, Base64: true, Input: "Aw=="})
	if *wait(b.ID, ready).CommandCode == 0 {
		t.Fatal("interrupt ignored")
	}
	do(TerminalRequest{Action: "close", ID: a.ID})
	if len(m.Running()) != 1 {
		t.Fatal(m.List())
	}
	sh := do(TerminalRequest{Action: "open", Shell: "sh"})
	if sh.Ready || sh.Shell != "sh" {
		t.Fatal(sh)
	}
	if _, e := m.Do(t.Context(), root, "host.scope", "app", TerminalRequest{ID: sh.ID, Action: "run", Cmd: "false", Op: "x"}); !errors.Is(e, ErrShell) {
		t.Fatal(e)
	}
	do(TerminalRequest{Action: "write", Input: "echo shell-$((2+3))\n", ID: sh.ID})
	wait(sh.ID, func(r TerminalReply) bool { return strings.Contains(r.Output.Content, "shell-5") })
}

// A prompt between pasted lines cannot admit a new scripted command.
func TestPastedInputThenManagedRun(t *testing.T) {
	var m Terminals
	defer m.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var id string
	do := func(action, input, cmd string) TerminalReply {
		t.Helper()
		q := TerminalRequest{ID: id, Action: action, Input: input, Cmd: cmd, Op: rand.Text()}
		res, err := m.Do(t.Context(), root, "h.k", "app", q)
		if err != nil {
			t.Fatal(action, err)
		}
		return res
	}
	id = do("open", "", "").ID
	wait := func(want string, ready bool) {
		t.Helper()
		var last TerminalReply
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			last = do("read", "", "")
			if last.Ready == ready && strings.Contains(last.Output.Content, want) {
				return
			}
		}
		t.Fatalf("missing %q, ready=%v: %q", want, last.Ready, last.Output.Content)
	}
	do("write", "true\nread -rp 'waiting-'$((1+3)) value\n", "")
	wait("waiting-4", false)
	reject := func() {
		if _, e := m.Do(t.Context(), root, "h.k", "app", TerminalRequest{ID: id, Action: "run", Op: rand.Text(), Cmd: "false"}); !errors.Is(e, ErrShell) {
			t.Fatal("admitted while busy", e)
		}
	}
	reject()
	do("write", "reply\n", "")
	wait("reply", true)
	do("write", "true\nprintf 'partial=%s' ", "")
	time.Sleep(60 * time.Millisecond)
	reject()
	do("write", "123\n", "")
	wait("partial=123", true)
	do("run", "", "test \"$value\" = reply && echo success")
	wait("success", true)
	if s := do("status", "", ""); s.CommandCode == nil || *s.CommandCode != 0 {
		t.Fatal(s)
	}
}

func TestTerminalCloseWaitsForBackgroundGroup(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// The job ignores hangup and cannot finish naturally within the
	// five-second keeper deadline. Release it even if an assertion fails
	// or the kernel cannot safely signal a process by pidfd.
	if err := unix.Mkfifo(filepath.Join(dir, "release"), 0600); err != nil {
		t.Fatal(err)
	}
	release, err := root.OpenFile("release", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer release.Close()
	var m Terminals
	defer func() {
		release.WriteString("\n")
		if err := m.Close(); err != nil {
			t.Error("terminal cleanup", err)
		}
	}()
	call := func(q TerminalRequest) TerminalReply {
		t.Helper()
		out, err := m.Do(t.Context(), root, "h.k", "app", q)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	id := call(TerminalRequest{Action: "open"}).ID
	call(TerminalRequest{Action: "run", ID: id, Op: rand.Text(), Cmd: "(trap '' HUP; echo $BASHPID > child; IFS= read -r -t 30 <> release) &"})
	var pid string
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		b, _ := root.ReadFile("child")
		if pid = strings.TrimSpace(string(b)); pid != "" {
			break
		}
	}
	if pid == "" {
		t.Fatal("background process never started")
	}
	exe := "/proc/" + pid + "/exe"
	if _, err := os.Stat(exe); err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(pid)
	if err != nil {
		t.Fatal(err)
	}
	fd, probe := unix.PidfdOpen(child, 0)
	if probe == nil {
		probe = unix.PidfdSendSignal(fd, 0, nil, 0)
		unix.Close(fd)
	}
	if probe != nil && !errors.Is(probe, unix.ENOSYS) && !errors.Is(probe, unix.EPERM) && !errors.Is(probe, unix.EACCES) {
		t.Fatal("pidfd probe", probe)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := m.Do(ctx, root, "h.k", "app", TerminalRequest{Action: "close", ID: id})
	_, statErr := os.Stat(exe)
	if probe != nil {
		if !errors.Is(err, ErrStop) || ctx.Err() != context.DeadlineExceeded || statErr != nil {
			t.Fatal("unconfirmed cleanup without pidfd", err, ctx.Err(), statErr)
		}
		return
	}
	if err != nil || ctx.Err() != nil || !os.IsNotExist(statErr) || s.State != "exited" {
		t.Fatal("background group not reaped before deadline", err, ctx.Err(), statErr, s)
	}
}

func TestNestedBashUsesOnlyRawInput(t *testing.T) {
	var m Terminals
	defer m.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var id string
	call := func(action, cmd, input string) TerminalReply {
		t.Helper()
		out, err := m.Do(t.Context(), root, "h.k", "app", TerminalRequest{ID: id, Op: rand.Text(), Action: action, Cmd: cmd, Input: input})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	id = call("open", "", "").ID
	for i, redirect := range []string{"", " 3>&- 4>&- 5>&-"} {
		cmd := call("run", "PS1='child"+strconv.Itoa(i)+"$ ' bash --norc -i"+redirect, "")
		wait := func(marker string, ready bool) {
			t.Helper()
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				s := call("read", "", "")
				if s.Command != cmd.Command || s.CommandState == "unknown" {
					t.Fatal("child took ownership", s)
				}
				if strings.Contains(s.Output.Content, marker) && s.Ready == ready {
					return
				}
			}
			t.Fatalf("missing %q", marker)
		}
		wait("child"+strconv.Itoa(i)+"$ ", false)
		call("write", "", "echo child-$((10+"+strconv.Itoa(i)+")); exit 9\n")
		wait("child-"+strconv.Itoa(10+i), true)
		if code := call("status", "", "").CommandCode; code == nil || *code != 9 {
			t.Fatal("wrong exit code", code)
		}
	}
}

func TestStoppedCommandDoesNotInheritRawStatus(t *testing.T) {
	var m Terminals
	defer m.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var id string
	do := func(action, cmd, input string) TerminalReply {
		t.Helper()
		result, err := m.Do(t.Context(), root, "h.k", "app", TerminalRequest{ID: id, Op: rand.Text(), Action: action, Cmd: cmd, Input: input})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	id = do("open", "", "").ID
	wait := func(check func(r TerminalReply) bool) {
		t.Helper()
		var last TerminalReply
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			last = do("read", "", "")
			if check(last) {
				return
			}
		}
		t.Fatalf("last=%+v output=%q", last, last.Output.Content)
	}
	cmd := do("run", "echo started; sleep 30", "")
	wait(func(r TerminalReply) bool { return strings.Contains(r.Output.Content, "started") })
	do("write", "", "\x1a")
	wait(func(r TerminalReply) bool { return r.CommandState == "unknown" })
	do("write", "", "jobs\n")
	wait(func(r TerminalReply) bool { return r.Ready })
	got := do("status", "", "")
	if got.Command != cmd.Command || got.CommandCode != nil || got.CommandState != "unknown" {
		t.Fatal(got)
	}
	do("run", "false", "")
	wait(func(r TerminalReply) bool { return r.Ready && r.CommandCode != nil && *r.CommandCode == 1 })
}

func TestPreviousStatusAcrossInputModes(t *testing.T) {
	var m Terminals
	defer m.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var id string
	call := func(action, cmd, input string) TerminalReply {
		t.Helper()
		out, e := m.Do(t.Context(), root, "h.k", "app", TerminalRequest{Action: action, Cmd: cmd, Input: input, ID: id, Op: rand.Text()})
		if e != nil {
			t.Fatal(action, e)
		}
		return out
	}
	id = call("open", "", "").ID
	wait := func(marker string, code int) {
		t.Helper()
		var last TerminalReply
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			last = call("read", "", "")
			if last.Ready && last.CommandCode != nil && *last.CommandCode == code && strings.Contains(last.Output.Content, marker) {
				return
			}
		}
		t.Fatalf("wanted %q and code %d, got %+v, %q", marker, code, last, last.Output.Content)
	}
	call("run", "false", "")
	wait("", 1)
	call("run", "echo managed=$?; (exit 7)", "")
	wait("managed=1", 7)
	call("write", "", "echo raw=$?; (exit 8)\n")
	wait("raw=7", 7)
	call("run", "echo again=$?", "")
	wait("again=8", 0)
	call("run", "false | true; return ${PIPESTATUS[0]}", "")
	wait("", 1)
	call("run", "true | (exit 6); return ${PIPESTATUS[1]}", "")
	wait("", 6)
	call("write", "", "false | true; echo raw-pipe=\"${PIPESTATUS[*]}\"\n")
	wait("raw-pipe=1 0", 6)
	call("run", "true", "")
	wait("", 0)
	call("write", "", "trap 'echo unexpected >> traps' ERR; set -e; echo ready=$?; false && echo unused\n")
	wait("ready=0", 0)
	call("run", "echo prior=$?; set +e; trap - ERR", "")
	wait("prior=1", 0)
	call("run", "trap 'echo unexpected >> traps' ERR; set -e; false && echo unused", "")
	wait("prior=1", 1)
	call("write", "", "echo after=$?; set +e; trap - ERR\n")
	wait("after=1", 1)
	if _, err := root.Stat("traps"); !os.IsNotExist(err) {
		t.Fatalf("restoring $? fired the ERR trap, stat = %v", err)
	}
	// Bash 4.4 returns 1 for this source error, newer versions return 2.
	native := exec.Command("/bin/bash", "--norc", "-c", "builtin source /dev/stdin")
	native.Stdin = strings.NewReader("true &&")
	if err := native.Run(); err == nil || native.ProcessState == nil || native.ProcessState.ExitCode() < 1 {
		t.Fatalf("expected a native Bash syntax error: %v", err)
	}
	call("run", "touch unexpected &&", "")
	wait("after=1", native.ProcessState.ExitCode())
	if _, err := root.Stat("unexpected"); !os.IsNotExist(err) {
		t.Fatal("unfinished command executed")
	}
	call("run", "cat > here <<'END'\ntext\n", "")
	wait("after=1", 0)
	if got, err := root.ReadFile("here"); err != nil || string(got) != "text\n" {
		t.Fatalf("unexpected here-document content: %q, %v", got, err)
	}
	call("run", "trap 'echo once >> traps' ERR; false", "")
	wait("after=1", 1)
	if got, err := root.ReadFile("traps"); err != nil || string(got) != "once\n" {
		t.Fatalf("trap did not fire exactly once: %q %v", got, err)
	}
	call("run", "trap - ERR; exec > results.txt; echo payload", "")
	wait("after=1", 0)
	if got, err := root.ReadFile("results.txt"); err != nil || string(got) != "payload\n" {
		t.Fatalf("redirected stdout: %q %v", got, err)
	}
	if got := call("read", "", "").Output.Content; !strings.HasSuffix(got, "remote-dev$ ") {
		t.Fatalf("missing prompt: %q", got)
	}
	call("run", "set -e; false; touch unreachable", "")
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if last := call("status", "", ""); last.State == "exited" && last.Code != nil && *last.Code == 1 {
			if _, err := root.Stat("unreachable"); !os.IsNotExist(err) {
				t.Fatal("errexit was suppressed")
			}
			return
		}
	}
	t.Fatal("expected real failure to exit the shell")
}

func TestManagedForegroundResuspendAndInterrupt(t *testing.T) {
	var m Terminals
	defer m.Close()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var id string
	call := func(action, cmd, input string) TerminalReply {
		t.Helper()
		out, e := m.Do(t.Context(), r, "h.k", "app", TerminalRequest{Action: action, ID: id, Op: rand.Text(), Cmd: cmd, Input: input})
		if e != nil {
			t.Fatal(action, e)
		}
		return out
	}
	id = call("open", "", "").ID
	term := m.all[0]
	wait := func(check func() bool) {
		t.Helper()
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if check() {
				return
			}
		}
		t.Fatalf("timeout %+v, %q", call("status", "", ""), call("read", "", "").Output.Content)
	}
	for _, first := range []string{"sleep 20", "true | sleep 20"} {
		for i, cmd := range []string{first, "fg", "fg"} {
			run := call("run", cmd, "")
			wait(func() bool {
				raw, _ := term.master.SyscallConn()
				group := 0
				raw.Control(func(fd uintptr) { group, _ = unix.IoctlGetInt(int(fd), unix.TIOCGPGRP) })
				return group > 0 && group != term.cmd.Process.Pid
			})
			key := "\x1a"
			if i == 2 {
				key = "\x03"
			}
			call("write", "", key)
			wait(func() bool { return call("status", "", "").Ready })
			got := call("status", "", "")
			if got.Command != run.Command || i < 2 && got.CommandState != "unknown" || i == 2 && (got.CommandCode == nil || *got.CommandCode != 130) {
				t.Fatal(i, got)
			}
			if i == 0 {
				call("run", "(exit 148)", "")
				wait(func() bool { return call("status", "", "").Ready })
				if code := call("status", "", "").CommandCode; code == nil || *code != 148 {
					t.Fatal("unrelated stopped job changed result", code)
				}
			}
		}
	}
	// No terminal key is involved in either suspension.
	call("write", "", "bash -c 'kill -STOP $$; kill -STOP $$; exit 6'\n")
	wait(func() bool { return call("status", "", "").Ready })
	for i := range 2 {
		call("run", "fg", "")
		wait(func() bool { return call("status", "", "").Ready })
		state := call("status", "", "")
		if i == 0 && state.CommandState != "unknown" || i == 1 && (state.CommandCode == nil || *state.CommandCode != 6) {
			t.Fatal("self-stopping job", i, state)
		}
	}
}

func TestPromptWaitsForCollectedOutput(t *testing.T) {
	var m Terminals
	defer m.Close()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	do := func(q TerminalRequest) TerminalReply {
		t.Helper()
		res, err := m.Do(t.Context(), r, "h.k", "app", q)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	id := do(TerminalRequest{Action: "open"}).ID
	term := m.all[0]
	term.output.Lock()
	held := true
	defer func() {
		if held {
			term.output.Unlock()
		}
	}()
	do(TerminalRequest{Action: "run", ID: id, Op: rand.Text(), Cmd: "printf end-of-command; touch complete"})
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, e := r.Stat("complete"); e == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("script never ran")
		}
	}
	if s := term.snapshot(); s.CommandState != "running" || s.Ready {
		t.Fatal("completed before collection", s)
	}
	term.output.Unlock()
	held = false
	for end := time.Now().Add(2 * time.Second); !term.snapshot().Ready; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("prompt missing")
		}
	}
	if got := do(TerminalRequest{Action: "read", ID: id}); !strings.Contains(got.Output.Content, "end-of-command") {
		t.Fatal(got)
	}
}

func TestPrefilledHistoryCannotExecuteThroughRun(t *testing.T) {
	var m Terminals
	defer m.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	id := ""
	do := func(action, input, cmd string) (TerminalReply, error) {
		return m.Do(t.Context(), root, "h.k", "app", TerminalRequest{Action: action, ID: id, Op: rand.Text(), Input: input, Cmd: cmd})
	}
	open, err := do("open", "", "")
	if err != nil || !open.Ready {
		t.Fatal(err)
	}
	id = open.ID
	send := func(data string) {
		t.Helper()
		if _, err := do("write", data, ""); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			s, err := do("status", "", "")
			if err != nil {
				t.Fatal(err)
			}
			if s.Ready {
				return
			}
		}
		t.Fatal("no prompt")
	}
	send("echo one\n")
	send("echo two >> history; true\n")
	send("\x10\x10\x0f")
	if out, err := do("run", "", "touch unexpected"); err != ErrShell {
		t.Fatal("accepted prefilled line", err, out)
	}
	if b, e := root.ReadFile("history"); e != nil || string(b) != "two\n" {
		t.Fatal("replayed history", e, string(b))
	}
	if _, e := root.Stat("unexpected"); !os.IsNotExist(e) {
		t.Fatal("submitted managed script")
	}
	send("\x03")
	if _, err = do("run", "", "true"); err != nil {
		t.Fatal("stuck after clearing history", err)
	}
}

// Fill the history with exited records so opening a new shell must
// evict a record even while a read of the oldest log is blocked.
func TestTerminalReadDoesNotBlockOtherShells(t *testing.T) {
	var m Terminals
	defer m.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	do := func(q TerminalRequest) (TerminalReply, error) {
		return m.Do(t.Context(), root, "h.k", "app", q)
	}
	for i := 0; i < retained-1; i++ {
		record, err := do(TerminalRequest{Action: "open", Shell: "sh"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = do(TerminalRequest{Action: "close", ID: record.ID}); err != nil {
			t.Fatal(err)
		}
	}
	first := m.all[0]
	other, err := do(TerminalRequest{Action: "open"})
	if err != nil {
		t.Fatal(err)
	}
	first.log.mu.Lock()
	locked := true
	defer func() {
		if locked {
			first.log.mu.Unlock()
		}
	}()
	read := make(chan error, 1)
	go func() {
		out, e := do(TerminalRequest{Action: "read", ID: first.status.ID})
		if e == nil && (out.Output == nil || out.Output.Failed) {
			e = ErrMissing
		}
		read <- e
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.mu.RLock()
		pinned := first.readers > 0
		m.mu.RUnlock()
		if pinned {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("reader not pinned")
		}
		time.Sleep(time.Millisecond)
	}
	complete := make(chan error, 1)
	go func() {
		_, e := do(TerminalRequest{Action: "open"})
		if e == nil {
			_, e = do(TerminalRequest{Action: "write", ID: other.ID, Input: "echo interactive\n"})
		}
		complete <- e
	}()
	select {
	case err := <-complete:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked by another terminal's log")
	}
	first.log.mu.Unlock()
	locked = false
	if err := <-read; err != nil {
		t.Fatal(err)
	}
	if m.records()[0] != first {
		t.Fatal("evicted a pinned log")
	}
}

func TestTerminalReplyConsistency(t *testing.T) {
	for _, tc := range []struct {
		s     TerminalStatus
		valid bool
	}{
		{TerminalStatus{State: "running", Shell: "sh"}, true},
		{TerminalStatus{State: "running", Shell: "sh", Command: "a", CommandState: "exited", CommandCode: new(1)}, false},
		{TerminalStatus{State: "running", Shell: "bash", Command: "a", CommandState: "running"}, true},
		{TerminalStatus{State: "running", Shell: "bash", Command: "a", CommandState: "running", Ready: true}, false},
		{TerminalStatus{State: "exited", Shell: "bash", Code: new(-1), Command: "a", CommandState: "running"}, false},
		{TerminalStatus{State: "exited", Shell: "bash", Code: new(-1), Command: "a", CommandState: "unknown"}, true},
		{TerminalStatus{State: "exited", Shell: "bash", Code: new(-2)}, false},
		{TerminalStatus{State: "exited", Shell: "sh", Code: new(255)}, true},
		{TerminalStatus{State: "exited", Shell: "sh", Code: new(256)}, false},
		{TerminalStatus{State: "exited", Shell: "sh", Code: new(0), Attached: true}, false},
		{TerminalStatus{State: "wait_failed", Shell: "bash", Code: new(0)}, false},
		{TerminalStatus{State: "wait_failed", Shell: "bash", Code: new(-1)}, true},
	} {
		if (TerminalReply{TerminalStatus: tc.s}).Valid(TerminalRequest{Action: "status"}) != tc.valid {
			t.Fatalf("wrong validation: %+v", tc.s)
		}
	}
}

func TestLateBashCheckCannotRunRejectedScript(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var m Terminals
	defer m.Close()
	call := func(req TerminalRequest) TerminalReply {
		t.Helper()
		out, err := m.Do(t.Context(), root, "h.k", "app", req)
		if err != nil {
			t.Fatal(req.Action, err)
		}
		return out
	}
	open := call(TerminalRequest{Action: "open"})
	if !open.Ready {
		t.Fatal("no prompt")
	}
	shell := m.records()[0]
	if err := shell.cmd.Process.Signal(unix.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		fields, e := sessionStat(shell.cmd.Process.Pid)
		if e == nil && fields[0] == "T" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Bash did not stop", e)
		}
	}
	req := TerminalRequest{Action: "run", ID: open.ID, Op: rand.Text(), Cmd: "touch unexpected"}
	if _, err = m.Do(t.Context(), root, "h.k", "app", req); err != ErrShell {
		t.Fatal("expected preflight timeout", err)
	}
	if err := shell.cmd.Process.Signal(unix.SIGCONT); err != nil {
		t.Fatal(err)
	}
	select {
	case checked := <-shell.check:
		if checked != "accept "+req.Op {
			t.Fatal("unexpected check", checked)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing delayed preflight")
	}
	call(TerminalRequest{ID: open.ID, Action: "write", Base64: true, Input: "HQ=="})
	call(TerminalRequest{ID: open.ID, Action: "write", Input: "\necho ok > continued\n"})
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if b, _ := root.ReadFile("continued"); string(b) == "ok\n" && shell.snapshot().Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("raw input did not reach a new prompt")
		}
	}
	if _, err = root.Stat("unexpected"); !os.IsNotExist(err) {
		t.Fatal("rejected script executed", err)
	}
	call(TerminalRequest{Action: "run", ID: open.ID, Op: rand.Text(), Cmd: "true"})
}
