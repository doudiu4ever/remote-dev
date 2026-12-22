package jobs

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestLogHeadAndTail(t *testing.T) {
	l, e := newLog()
	if e != nil {
		t.Fatal(e)
	}
	defer l.file.Close()
	if _, e = os.Stat(l.file.Name()); !os.IsNotExist(e) {
		t.Fatal("log file exposed")
	}
	input := "head" + strings.Repeat("X", logSize+175) + "tail"
	l.Write([]byte(input))
	for _, q := range []struct {
		offset  int64
		tail, n int
		want    string
	}{
		{0, 0, 4, "head"}, {0, 4, 0, "tail"}, {half - 2, 0, 10, "XX"}, {half, 0, 4, "XXXX"},
	} {
		c := l.read(q.offset, q.tail, q.n)
		if c.Content != q.want || !c.Truncated || c.Next != c.Offset+int64(len(q.want)) || c.Size != int64(len(input)) || c.Failed || q.offset == half && c.Offset != int64(len(input)-half) {
			t.Fatal(c)
		}
	}
	l.Write([]byte{0xff})
	if c := l.read(0, 1, 0); c.Encoding != "base64" || c.Content != base64.StdEncoding.EncodeToString([]byte{255}) {
		t.Fatal(c)
	}
}

func TestProcessLifecycle(t *testing.T) {
	r, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	var m Manager
	defer m.Close()
	run := func(c Command) string {
		out, err := m.Start(t.Context(), r, "wk", "api", c)
		if err != nil {
			t.Fatal(err)
		}
		return out.ID
	}
	for _, bad := range []Command{{Cmd: "pwd", Cwd: ".."}, {Cmd: "pwd", Env: map[string]string{"bad-name": "x"}}, {Cmd: "pwd", Timeout: -1}} {
		if _, err := m.Start(t.Context(), r, "wk", "api", bad); err == nil {
			t.Fatal(bad)
		}
	}
	id := run(Command{Cmd: "printf %s \"$MSG\"; printf err >&2; exit 7", Env: map[string]string{"MSG": "ok"}})
	timed := run(Command{Cmd: "sleep 30", Timeout: 70})
	stopped := run(Command{Cmd: "sleep 30 & wait"})
	if _, err := m.Query(Query{ID: stopped}, "cancel_task"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for len(m.Running()) > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	for task, want := range map[string]string{id: "exited", timed: "timed_out", stopped: "cancelled"} {
		s, e := m.Query(Query{ID: task}, "task_status")
		if e != nil || s.State != want || s.Code == nil || s.StopFailed {
			t.Fatal(s, e)
		}
		if task == id && (*s.Code != 7 || s.Stdout.Content != "ok" || s.Stderr.Content != "err") {
			t.Fatal(s)
		}
	}
	run(Command{Cmd: "sleep 30"})
	m.Close()
	if len(m.List()) != 0 {
		t.Fatal("stale tasks")
	}
}

func TestShellCommandOperand(t *testing.T) {
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var m Manager
	defer m.Close()
	for _, prefix := range []string{"-", "+"} {
		out, err := m.Start(t.Context(), r, "wk", "api", Command{
			Cmd: prefix + "probe || printf fallback", Env: map[string]string{"PATH": dir},
		})
		if err != nil {
			t.Fatal(err)
		}
		<-m.tasks[len(m.tasks)-1].done
		got, err := m.Query(Query{ID: out.ID}, "task_status")
		if err != nil || got.Code == nil || *got.Code != 0 || got.Stdout == nil || got.Stdout.Content != "fallback" {
			t.Fatal("shell parsed command as options", prefix, got, err)
		}
	}
}

func TestGroupDrainKeepsLeaderResultPrivate(t *testing.T) {
	for _, reason := range []string{"cancelled", "timed_out"} {
		job := task{phase: taskDraining, status: Status{
			ID: "job", Root: "api", Started: 1, State: reason, Code: new(-1), Signal: syscall.SIGKILL.String(),
		}}
		for _, state := range []groupState{groupStopping, groupSurvived} {
			s := job.groupStatus(state)
			if s.State != "running" || !s.Valid() || s.StopFailed != (state == groupSurvived) || job.phase != taskDraining {
				t.Fatal("reported completion while group still alive", s)
			}
		}
		got := job.groupStatus(groupGone)
		if job.phase != taskFinished || got.State != reason || !got.Valid() || got != job.get() {
			t.Fatal("lost leader result", got)
		}
	}
}

func TestGroupExitSharesCloseDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		job := task{phase: taskDraining, status: Status{State: "cancelled"}}
		err := waitGroupExit(ctx, func() Status {
			if time.Since(start) < 600*time.Millisecond {
				return job.groupStatus(groupStopping)
			}
			return job.groupStatus(groupGone)
		})
		if err != nil || job.phase != taskFinished {
			t.Fatal("rejected a group that finished in time", err)
		}
		other := task{phase: taskDraining, status: Status{State: "exited"}}
		before := time.Now()
		err = waitGroupExit(ctx, func() Status { return other.groupStatus(groupSurvived) })
		if err != ErrStop || time.Since(before) != 0 {
			t.Fatal("confirmed failure should not wait", err)
		}
		err = waitGroupExit(ctx, func() Status { return other.groupStatus(groupStopping) })
		if err != ErrStop || time.Since(start) != time.Second || other.phase != taskDraining {
			t.Fatal("pending group did not use the remaining time", err)
		}
	})
}

func TestCloseTimeoutPreservesLogs(t *testing.T) {
	// The stop request was delivered but the process has not exited yet.
	log, err := newLog()
	if err != nil {
		t.Fatal(err)
	}
	defer log.file.Close()
	if _, err = log.Write([]byte("keep")); err != nil {
		t.Fatal(err)
	}
	job := &task{status: Status{ID: "active", State: "running"}, stopReason: "cancelled", done: make(chan struct{}), out: log}
	m := Manager{tasks: []*task{job}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := m.CloseContext(ctx); err != ErrStop {
		t.Fatal(err)
	}
	out, err := m.Query(Query{ID: job.status.ID}, "task_logs")
	if err != nil || out.State != "running" || out.Stdout == nil || out.Stdout.Content != "keep" {
		t.Fatal(out, err)
	}
}

func TestNonzeroExitWithIncompleteOutput(t *testing.T) {
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var m Manager
	defer m.Close()
	task, err := m.Start(t.Context(), r, "wk", "api", Command{Cmd: "while [ ! -f go ]; do sleep 0.01; done; echo failed >&2; exit 7", Timeout: 5000})
	if err != nil {
		t.Fatal(err)
	}
	// Keep a second writer open like a detached descendant would, without
	// leaving any process outside the task's group.
	job := m.tasks[0]
	w, err := os.OpenFile(fmt.Sprintf("/proc/%d/fd/2", job.cmd.Process.Pid), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := r.WriteFile("go", nil, 0600); err != nil {
		t.Fatal(err)
	}
	<-job.done
	out, err := m.Query(Query{ID: task.ID}, "task_status")
	if err != nil || out.Code == nil || *out.Code != 7 || !out.OutputIncomplete || !out.Stderr.Failed || out.Stderr.Content != "failed\n" || out.Stdout.Failed {
		t.Fatal(out, err)
	}
}

func TestStopAfterNaturalExit(t *testing.T) {
	for _, reason := range []string{"cancelled", "timed_out"} {
		t.Run(reason, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", "exit 7")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			out, err := newLog()
			if err != nil {
				t.Fatal(err)
			}
			defer out.file.Close()
			job := &task{cmd: cmd, done: make(chan struct{}), status: Status{State: "running"}, out: out, err: out}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if err := waitLeader(cmd.Process.Pid); err != nil {
				cmd.Wait()
				t.Fatal(err)
			}
			err = job.stop(reason)
			job.wait(t.Context(), 0)
			got := job.get()
			if err != nil || got.State != "exited" || got.Code == nil || *got.Code != 7 {
				t.Fatal(got, err)
			}
		})
	}
}

func TestSlowLogDoesNotBlockOtherTasks(t *testing.T) {
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var m Manager
	defer m.Close()
	a, err := m.Start(t.Context(), r, "wk", "api", Command{Cmd: "printf one"})
	if err != nil {
		t.Fatal(err)
	}
	first := m.tasks[0]
	<-first.done
	b, err := m.Start(t.Context(), r, "wk", "api", Command{Cmd: "exec sleep 20"})
	if err != nil {
		t.Fatal(err)
	}
	first.out.mu.Lock()
	locked := true
	defer func() {
		if locked {
			first.out.mu.Unlock()
		}
	}()
	read := make(chan Output, 1)
	go func() {
		out, _ := m.Query(Query{ID: a.ID}, "task_logs")
		read <- out
	}()
	for start := time.Now(); ; {
		if m.mu.TryLock() {
			pinned := first.readers > 0
			m.mu.Unlock()
			if pinned {
				break
			}
		}
		if time.Since(start) > time.Second {
			t.Fatal("global lock held on log read")
		}
		time.Sleep(time.Millisecond)
	}
	// Cancelling the task with a blocked log must leave the cancellation
	// slot available for the next request.
	for _, id := range []string{a.ID, b.ID} {
		cancelled := make(chan Output, 1)
		go func() {
			out, _ := m.Query(Query{ID: id}, "cancel_task")
			cancelled <- out
		}()
		select {
		case out := <-cancelled:
			if out.ID != id || !out.ValidFor("cancel_task", nil) {
				t.Fatalf("unexpected cancellation acknowledgement: %+v", out)
			}
		case <-time.After(time.Second):
			t.Fatal("cancel blocked by log")
		}
	}
	first.out.mu.Unlock()
	locked = false
	if got := <-read; got.Stdout == nil || got.Stdout.Content != "one" {
		t.Fatal(got)
	}
}
