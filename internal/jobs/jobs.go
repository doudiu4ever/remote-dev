// Package jobs owns process groups and bounded logs for a single grant.
// A CLI invocation or Agent connection may disappear while a command runs.
package jobs

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const maxRunning = 8
const preview = 960
const retained = 32
const MaxWait = 60000

var ErrInvalid = errors.New("invalid command, environment, timing or log range")
var ErrStart = errors.New("cannot start command in the selected directory")
var ErrWait = errors.New("cannot monitor command process group on this Worker")
var ErrStop = errors.New("cannot stop command group; check the remote processes and retry cancellation")
var ErrMissing = errors.New("task unknown or expired")
var ErrFull = errors.New("too many running tasks")
var variable = regexp.MustCompile("^[a-zA-Z_][a-zA-Z_0-9]*$")

type Command struct {
	Keep    bool              `json:"keep,omitempty"`
	Cmd     string            `json:"cmd"`
	Cwd     string            `json:"cwd,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Timeout int64             `json:"timeout_ms,omitempty"`
	Yield   *int              `json:"yield_time_ms,omitempty"`
}
type Status struct {
	Keep             bool   `json:"keep,omitempty"`
	ID               string `json:"task_id"`
	Root             string `json:"root"`
	State            string `json:"state"`
	Started          int64  `json:"started_ms"`
	Code             *int   `json:"exit_code,omitempty"`
	Signal           string `json:"signal,omitempty"`
	OutputIncomplete bool   `json:"output_incomplete,omitempty"`
	StopFailed       bool   `json:"stop_failed,omitempty"`
}
type Output struct {
	Status
	Stdout *Chunk `json:"stdout,omitempty"`
	Stderr *Chunk `json:"stderr,omitempty"`
}
type Query struct {
	ID     string `json:"task_id"`
	Stream string `json:"stream,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Tail   int    `json:"tail,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Yield  int    `json:"yield_time_ms,omitempty"`
}

// Only the first phase may signal a PID. The leader can be reaped while
// other members of its original group are still exiting.
type taskPhase uint8

const (
	taskActive taskPhase = iota
	taskReaping
	taskDraining
	taskFinished
)

type task struct {
	mu         sync.Mutex
	status     Status // leader result, exposed only once the whole task finishes
	cmd        *exec.Cmd
	done       chan struct{} // leader and output collected, group may still be draining
	out, err   *Log
	stopReason string
	phase      taskPhase
	readers    int // protected by Manager.mu, pins logs during a query
}

// The containing workspace grant protects Close against concurrent API calls.
type Manager struct {
	// Lifetime ends on grant revocation or Worker disconnect, independently
	// of the individual CLI or MCP request. Set before publishing the grant.
	Lifetime context.Context
	mu       sync.Mutex
	tasks    []*task
	starting int
}

// Queries, capacity checks and workspace changes all use this view.
func (t *task) get() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.phase == taskDraining {
		return t.groupStatus(inspectGroup(t.cmd.Process.Pid))
	}
	return t.status
}

// Called with the task locked after collecting the leader. Keep its result
// private until no living member remains. A pending signal can still drain.
func (t *task) groupStatus(group groupState) Status {
	if group == groupGone {
		t.phase = taskFinished
		return t.status
	}
	return Status{Keep: t.status.Keep, ID: t.status.ID, Root: t.status.Root, State: "running",
		Started: t.status.Started, StopFailed: t.status.StopFailed || group == groupSurvived}
}

func (m *Manager) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t.get())
	}
	return out
}
func (m *Manager) Running() []string {
	var ids []string
	for _, s := range m.List() {
		if s.State == "running" {
			ids = append(ids, s.ID)
		}
	}
	return ids
}
func (t *task) stop(why string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.phase == taskActive && t.stopReason == "" {
		pid := t.cmd.Process.Pid
		groupErr := syscall.Kill(-pid, syscall.SIGKILL)
		// The direct child can leave its original group, or only some
		// members may be signalable. It cannot be reaped under this lock.
		// Never send a group signal to a new group it joined.
		childErr := syscall.Kill(pid, syscall.SIGKILL)
		t.status.StopFailed = (groupErr != nil && groupErr != syscall.ESRCH) ||
			(childErr != nil && childErr != syscall.ESRCH)
		if t.status.StopFailed {
			return ErrStop
		}
		if childErr == nil {
			t.stopReason = why
		}
	}
	return nil
}
func (t *task) release() {
	t.out.file.Close()
	t.err.file.Close()
}
func (m *Manager) Close() error {
	return m.CloseContext(context.Background())
}

// CloseContext keeps task records and logs if a command is still in the
// kernel when a workspace replacement times out.
func (m *Manager) CloseContext(ctx context.Context) error {
	if err := m.StopContext(ctx); err != nil {
		return err
	}
	m.DiscardLogs()
	return nil
}

// StopContext leaves logs in place until the other grant resources have
// stopped successfully as well. The caller excludes new starts.
func (m *Manager) StopContext(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var stopErr error
	for _, t := range m.tasks {
		if err := t.stop("cancelled"); err != nil {
			stopErr = err
		}
	}
	if stopErr != nil {
		return stopErr // leave all handles available for inspection and retry
	}
	for _, t := range m.tasks {
		select {
		case <-ctx.Done():
			return ErrStop
		case <-t.done:
		}
		if err := waitGroupExit(ctx, t.get); err != nil {
			return err
		}
	}
	return nil
}

// The leader has been collected. Give members with a pending SIGKILL the
// remainder of the same deadline. Only observe the group after reaping.
func waitGroupExit(ctx context.Context, status func() Status) error {
	for s := status(); s.State == "running"; s = status() {
		if s.StopFailed {
			return ErrStop
		}
		select {
		case <-ctx.Done():
			return ErrStop
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

// DiscardLogs is only for an irrevocably closed grant after Close failed.
// A surviving command's copy goroutines can drain the pipes without storing
// more output once the files have closed.
func (m *Manager) DiscardLogs() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseLogs()
}

func (m *Manager) releaseLogs() {
	for _, t := range m.tasks {
		t.release()
	}
	m.tasks = nil
}

func (m *Manager) Start(ctx context.Context, root *os.Root, workspace, alias string, c Command) (Output, error) {
	var zero Output
	if strings.TrimSpace(c.Cmd) == "" || strings.IndexByte(c.Cmd, 0) >= 0 || c.Timeout < 0 || c.Timeout > int64((1<<63-1)/time.Millisecond) || c.Yield != nil && (*c.Yield < 0 || *c.Yield > MaxWait) {
		return zero, ErrInvalid
	}
	if c.Cwd == "" {
		c.Cwd = "."
	}
	if slices.Contains(strings.Split(c.Cwd, "/"), "..") {
		return zero, ErrInvalid
	}
	d, err := root.OpenFile(c.Cwd, unix.O_DIRECTORY|unix.O_PATH, 0)
	if err != nil {
		return zero, ErrStart
	}
	defer d.Close()
	cmd := exec.Command("/bin/sh", "-c", "--", c.Cmd)
	// chdir is performed before the child closes descriptors. The path remains
	// pinned even when another process changes a parent directory.
	cmd.Dir = "/proc/self/fd/" + strconv.Itoa(int(d.Fd()))
	cmd.Env = slices.DeleteFunc(os.Environ(), func(e string) bool { return strings.HasPrefix(e, "PWD=") })
	for key, val := range c.Env {
		if !variable.MatchString(key) || strings.IndexByte(val, 0) >= 0 {
			return zero, ErrInvalid
		}
		cmd.Env = append(cmd.Env, key+"="+val)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = time.Second
	if err := CheckWait(); err != nil {
		return zero, err
	}
	stdout, err := newLog()
	if err != nil {
		return zero, ErrStart
	}
	stderr, err := newLog()
	if err != nil {
		stdout.file.Close()
		return zero, ErrStart
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	t := &task{cmd: cmd, out: stdout, err: stderr, done: make(chan struct{}), status: Status{
		Keep: c.Keep, ID: workspace + "." + rand.Text(), Root: alias, Started: time.Now().UnixMilli(), State: "running",
	}}
	m.mu.Lock()
	active := m.starting
	for _, current := range m.tasks {
		if current.get().State == "running" {
			active++
		}
	}
	if active >= maxRunning {
		m.mu.Unlock()
		t.release()
		return zero, ErrFull
	}
	m.starting++
	m.mu.Unlock()

	// Child setup can wait on the filesystem. Reserve capacity but keep
	// cancellation and status of existing tasks available during Start.
	// The copy goroutines can start before Start returns. Keep new log
	// writes behind eviction so a full history never exceeds its budget.
	stdout.mu.Lock()
	stderr.mu.Lock()
	started := ctx.Err() == nil && (m.Lifetime == nil || m.Lifetime.Err() == nil) && cmd.Start() == nil
	m.mu.Lock()
	m.starting--
	if !started {
		m.mu.Unlock()
		stderr.mu.Unlock()
		stdout.mu.Unlock()
		t.release()
		return zero, ErrStart
	}
	var evicted *task
	if len(m.tasks) == retained {
		// Select after startup, since a query can pin a log in the meantime.
		// Of 32 records, at most 8 are running and at most 5 Worker calls
		// can hold reader references.
		oldest := slices.IndexFunc(m.tasks, func(current *task) bool {
			return current.readers == 0 && current.get().State != "running"
		})
		evicted = m.tasks[oldest]
		m.tasks = slices.Delete(m.tasks, oldest, oldest+1)
	}
	m.tasks = append(m.tasks, t)
	t.readers++
	m.mu.Unlock()
	defer m.unpin(t)
	go t.wait(m.Lifetime, time.Duration(c.Timeout)*time.Millisecond)
	if evicted != nil {
		evicted.release()
	}
	stderr.mu.Unlock()
	stdout.mu.Unlock()
	return t.output(), nil
}

// CheckWait checks waitid before starting a child that must be reaped.
// Our own PID is never a child, so a permitted call returns ECHILD.
func CheckWait() error {
	if WaitLeader(os.Getpid()) != unix.ECHILD {
		return ErrWait
	}
	return nil
}

// WaitLeader waits for a child to exit without reaping it. The caller can
// signal its group on success and must still call FinishWait to collect it.
func WaitLeader(pid int) error {
	return waitChild(pid, unix.WNOWAIT)
}

func waitChild(pid, flags int) error {
	var info unix.Siginfo
	for {
		if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|flags, nil); err != unix.EINTR {
			return err
		}
	}
}

// Reap waits for a started child when the caller needs no exit status.
func Reap(cmd *exec.Cmd) {
	FinishWait(cmd, WaitLeader(cmd.Process.Pid))
}

// FinishWait collects a child after WaitLeader. When exit was observed
// with waitid(WNOWAIT) but Go's final wait was denied,
// collect the same child without blocking. Keep the original wait error
// and missing process state so callers cannot report an invented result.
// The bool confirms both the initial exit observation and collection.
func FinishWait(cmd *exec.Cmd, observed error) (bool, error) {
	err := cmd.Wait()
	collected := cmd.ProcessState != nil
	if observed == nil && !collected && !errors.Is(err, syscall.ECHILD) {
		collected = waitChild(cmd.Process.Pid, unix.WNOHANG) == nil
	}
	return observed == nil && collected, err
}

type groupState uint8

const (
	groupGone groupState = iota
	groupStopping
	groupSurvived
)

// A successful group signal may have reached only the leader. Once the
// leader has been reaped use signal zero (a permission/existence check)
// only. Never send a real signal to a potentially reused process group.
func inspectGroup(pgid int) groupState {
	err := syscall.Kill(-pgid, 0)
	if err == syscall.ESRCH {
		return groupGone
	}
	if group, e := syscall.Getpgid(pgid); e == nil && group == pgid {
		return groupGone // a new leader already owns this number
	}
	// A signalable zombie can mask a live member with different credentials.
	// Only inspect the surviving group's state, and ignore unreaped zombies.
	entries, e := os.ReadDir("/proc")
	if e != nil {
		return groupSurvived
	}
	visible := false
	state := groupGone
	for _, entry := range entries {
		pid, e := strconv.Atoi(entry.Name())
		if e != nil {
			continue
		}
		if group, e := syscall.Getpgid(pid); e != nil || group != pgid {
			continue
		}
		stat, e := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return groupSurvived
		}
		// Field 2 (comm) can itself contain spaces or parentheses.
		record := string(stat)
		fields := strings.Fields(record[strings.LastIndexByte(record, ')')+1:])
		if len(fields) < 3 || fields[2] != strconv.Itoa(pgid) {
			continue
		}
		visible = true
		// A zombie main thread can still have live siblings. Field 20
		// (num_threads) is index 17 after removing pid and comm.
		if (fields[0] == "Z" || fields[0] == "X") && len(fields) > 17 && fields[17] == "1" {
			continue
		}
		// Field 31 holds pending signals. A task waiting in the kernel
		// can have SIGKILL pending long after the group leader exits.
		if len(fields) <= 28 {
			return groupSurvived
		}
		pending, e := strconv.ParseUint(fields[28], 10, 64)
		if e != nil || pending&(1<<(syscall.SIGKILL-1)) == 0 {
			return groupSurvived
		}
		state = groupStopping
	}
	if !visible && err == syscall.EPERM && syscall.Kill(-pgid, 0) == syscall.EPERM {
		return groupSurvived
	}
	return state
}

func (t *task) wait(lifetime context.Context, timeout time.Duration) {
	defer close(t.done)
	if lifetime != nil {
		// Workspace shutdown can be waiting on a blocked filesystem call.
		// Only take the individual task lock to stop the group.
		unregister := context.AfterFunc(lifetime, func() { t.stop("cancelled") })
		defer unregister()
	}
	if timeout > 0 {
		timer := time.AfterFunc(timeout, func() { t.stop("timed_out") })
		defer timer.Stop()
	}
	// Wait without reaping. Signal the remaining members while the leader's
	// PID still belongs to this job. No signal is sent once Wait reaps it.
	pid := t.cmd.Process.Pid
	waitErr := WaitLeader(pid)
	t.mu.Lock()
	defer t.mu.Unlock()
	if waitErr == nil {
		if e := syscall.Kill(-pid, syscall.SIGKILL); e != nil && e != syscall.ESRCH {
			t.status.StopFailed = true
		}
		// Once the leader exited there is no more signalling to do. Pipe
		// draining may still take time, so keep status reads available.
		t.phase = taskReaping
		t.mu.Unlock()
	}
	_, err := FinishWait(t.cmd, waitErr)
	group := groupGone
	if waitErr == nil {
		group = inspectGroup(pid)
		if group != groupGone && !t.status.StopFailed {
			// Group delivery and exit are asynchronous. Allow a brief
			// drain outside the lock before reporting a surviving member.
			time.Sleep(50 * time.Millisecond)
			group = inspectGroup(pid)
		}
		t.mu.Lock()
	}
	t.phase = taskFinished
	if group != groupGone {
		t.phase = taskDraining
	}
	t.status.StopFailed = t.status.StopFailed || group == groupSurvived
	t.recordExit(waitErr, err)
}

func (t *task) recordExit(waitErr, err error) {
	t.status.State = "exited"
	if waitErr != nil || t.cmd.ProcessState == nil {
		t.status.State = "wait_failed"
	}
	if t.cmd.ProcessState != nil {
		code := t.cmd.ProcessState.ExitCode()
		t.status.Code = &code
		if st := t.cmd.ProcessState.Sys().(syscall.WaitStatus); st.Signaled() {
			t.status.Signal = st.Signal().String()
			// Signalling an already-exited, unreaped leader can succeed.
			if waitErr == nil && !t.status.StopFailed && t.stopReason != "" && st.Signal() == syscall.SIGKILL {
				t.status.State = t.stopReason
			}
		}
	}
	var exit *exec.ExitError
	// Wait joins both copy goroutines, so their stream flags are final.
	t.status.OutputIncomplete = t.out.failed || t.err.failed || err != nil && !errors.As(err, &exit)
}
func (t *task) output() Output {
	s := t.get()
	a, b := t.out.read(0, 0, preview), t.err.read(0, 0, preview)
	return Output{Status: s, Stdout: &a, Stderr: &b}
}
func (m *Manager) unpin(t *task) {
	m.mu.Lock()
	t.readers--
	m.mu.Unlock()
}

func (m *Manager) Query(q Query, op string) (Output, error) {
	if q.Yield < 0 || q.Yield > MaxWait || q.Offset < 0 || q.Tail < 0 || q.Tail > maxChunk || q.Limit < 0 || q.Limit > maxChunk ||
		(q.Stream != "" && q.Stream != "stdout" && q.Stream != "stderr") || q.Tail > 0 && (q.Offset != 0 || q.Limit != 0) {
		return Output{}, ErrInvalid
	}
	m.mu.Lock()
	for _, t := range m.tasks {
		if t.status.ID != q.ID {
			continue
		}
		t.readers++
		m.mu.Unlock()
		defer m.unpin(t)
		switch op {
		case "cancel_task":
			if err := t.stop("cancelled"); err != nil {
				return Output{}, err
			}
			// Keep the dedicated cancellation slot independent of log I/O.
			return Output{Status: t.get()}, nil
		case "task_logs":
			if q.Limit == 0 {
				q.Limit = maxChunk
			}
			log := t.out
			if q.Stream == "stderr" {
				log = t.err
			}
			out := Output{Status: t.get()}
			chunk := log.read(q.Offset, q.Tail, q.Limit)
			if q.Stream == "stderr" {
				out.Stderr = &chunk
			} else {
				out.Stdout = &chunk
			}
			return out, nil
		}
		return t.output(), nil
	}
	m.mu.Unlock()
	return Output{}, ErrMissing
}

func (s Status) Valid() bool {
	if s.Started <= 0 {
		return false
	}
	switch s.State {
	case "running":
		return s.Code == nil && s.Signal == "" && !s.OutputIncomplete
	case "wait_failed":
		if s.Code == nil {
			return s.Signal == ""
		}
	case "timed_out", "cancelled":
		return s.Code != nil && *s.Code == -1 && s.Signal == syscall.SIGKILL.String()
	case "exited":
		if s.Code == nil {
			return false
		}
	default:
		return false
	}
	return *s.Code >= -1 && *s.Code <= 255 && (*s.Code == -1) == (s.Signal != "")
}

func (o Output) ValidFor(op string, q *Query) bool {
	if !o.Status.Valid() {
		return false
	}
	if op == "cancel_task" {
		return o.Stdout == nil && o.Stderr == nil
	}
	if op != "task_logs" {
		return o.Stdout.valid(0, 0, preview) && o.Stderr.valid(0, 0, preview)
	}
	if q == nil {
		return false
	}
	switch q.Stream {
	case "stderr":
		return o.Stdout == nil && o.Stderr.valid(q.Offset, q.Tail, q.Limit)
	case "", "stdout":
		return o.Stderr == nil && o.Stdout.valid(q.Offset, q.Tail, q.Limit)
	}
	return false
}
