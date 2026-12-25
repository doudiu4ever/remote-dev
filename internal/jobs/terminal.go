package jobs

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

var ErrTerminal = errors.New("invalid terminal operation, size, input or range")
var ErrPreparing = errors.New("terminal input busy preparing a script")
var ErrAttached = errors.New("terminal input is exclusively attached")
var ErrShell = errors.New("command status requires an idle managed Bash prompt; read status or use direct input")
var ErrInput = errors.New("outcome_unknown: terminal input may be partial; inspect output before continuing")

type TerminalRequest struct {
	Action string `json:"action"`
	ID     string `json:"terminal_id,omitempty"`
	Cwd    string `json:"cwd,omitempty"`
	Shell  string `json:"shell,omitempty"`
	Cmd    string `json:"cmd,omitempty"`
	Input  string `json:"input,omitempty"`
	Base64 bool   `json:"base64,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Rows   int    `json:"rows,omitempty"`
	Cols   int    `json:"cols,omitempty"`
	Lease  string `json:"lease,omitempty"`
	Op     string `json:"-"`
}

type TerminalStatus struct {
	ID           string `json:"terminal_id"`
	Root         string `json:"root"`
	Shell        string `json:"shell"`
	State        string `json:"state"`
	Ready        bool   `json:"ready"`
	Attached     bool   `json:"attached"`
	Code         *int   `json:"exit_code,omitempty"`
	Command      string `json:"command_id,omitempty"`
	CommandState string `json:"command_state,omitempty"`
	CommandCode  *int   `json:"command_exit_code,omitempty"`
}
type TerminalReply struct {
	TerminalStatus
	Output *Chunk `json:"output,omitempty"`
}

func (r TerminalReply) Valid(q TerminalRequest) bool {
	switch r.Shell {
	case "sh":
		if r.Ready || r.CommandState != "" {
			return false
		}
	case "bash":
	default:
		return false
	}
	switch r.State {
	case "running":
		if r.Code != nil || r.Ready && r.CommandState == "running" {
			return false
		}
	case "exited", "wait_failed":
		// A signal or a failed wait reports -1. Any pending command
		// becomes unknown and the exclusive input lease is gone.
		if r.Ready || r.Attached || r.CommandState == "running" || r.Code == nil ||
			*r.Code < -1 || *r.Code > 255 || r.State == "wait_failed" && *r.Code != -1 {
			return false
		}
	default:
		return false
	}
	if r.CommandCode != nil && (*r.CommandCode < 0 || *r.CommandCode > 255) {
		return false
	}
	switch r.CommandState {
	case "":
		if r.Command != "" || r.CommandCode != nil {
			return false
		}
	case "exited":
		if r.Command == "" || r.CommandCode == nil {
			return false
		}
	case "running", "unknown":
		if r.Command == "" || r.CommandCode != nil {
			return false
		}
	default:
		return false
	}
	if q.Action == "close" && r.State != "exited" {
		return false
	}
	if q.Action == "read" {
		return r.Output.valid(q.Offset, 0, q.Limit)
	}
	return r.Output == nil
}

type terminal struct {
	preparing                       bool // reserve input, but allow cancellation during script I/O
	readers                         int  // protected by Terminals.mu, pins the log against eviction
	check                           chan string
	output                          sync.Mutex // PTY reads and their log writes, including a prompt flush
	mu                              sync.Mutex
	status                          TerminalStatus
	lease                           string
	until                           time.Time
	cmd                             *exec.Cmd
	master, script, notify, control *os.File
	log                             *Log
	stopped                         bool // read after done, independent of exit status availability
	done                            chan struct{}
	ready                           chan struct{}
}
type Terminals struct {
	Lifetime context.Context
	mu       sync.RWMutex
	all      []*terminal
	starting int
}

func (t *terminal) snapshot() TerminalStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.status
	s.Ready = s.Ready && !t.preparing
	s.Attached = t.lease != "" && time.Now().Before(t.until)
	return s
}
func (t *terminal) running() bool {
	select {
	case <-t.done:
		return false
	default:
		return true
	}
}

func (m *Terminals) records() []*terminal {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.all)
}

func (m *Terminals) List() []TerminalStatus {
	out := []TerminalStatus{}
	for _, t := range m.records() {
		out = append(out, t.snapshot())
	}
	return out
}
func (m *Terminals) Running() []string {
	var ids []string
	for _, t := range m.records() {
		if t.running() {
			ids = append(ids, t.status.ID)
		}
	}
	return ids
}
func (m *Terminals) Detach() {
	for _, t := range m.records() {
		t.mu.Lock()
		t.lease = ""
		t.mu.Unlock()
	}
}

// StopContext stops work without destroying records until replacement commits.
func (m *Terminals) StopContext(ctx context.Context) error {
	all := m.records()
	for _, t := range all {
		t.stop()
	}
	for _, t := range all {
		select {
		case <-t.done:
			if !t.stopped {
				return ErrStop
			}
		case <-ctx.Done():
			return ErrStop
		}
	}
	return nil
}

func (m *Terminals) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := m.StopContext(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.all {
		t.log.file.Close()
	}
	m.all = nil
	return nil
}
func (q TerminalRequest) Valid() bool {
	if q.Rows < 0 || q.Rows > 65535 || q.Cols < 0 || q.Cols > 65535 || (q.Rows == 0) != (q.Cols == 0) || q.Offset < 0 || q.Limit < 0 || q.Limit > maxChunk {
		return false
	}
	if len(q.Lease) > 64 || q.Action != "open" && (q.Shell != "" || q.Cwd != "") ||
		q.Action != "run" && q.Cmd != "" || q.Action != "write" && (q.Input != "" || q.Base64) ||
		q.Action != "read" && (q.Offset != 0 || q.Limit != 0) || q.Action != "open" && q.Action != "resize" && q.Rows != 0 {
		return false
	}
	switch q.Action {
	case "open":
		return q.ID == "" && (q.Shell == "" || q.Shell == "bash" || q.Shell == "sh") && q.Lease == ""
	case "run":
		return strings.TrimSpace(q.Cmd) != "" && !strings.ContainsRune(q.Cmd, 0)
	case "write":
		return q.Input != "" && len(q.Input) <= 16384
	case "resize":
		return q.Rows > 0
	case "lock", "unlock":
		return len(q.Lease) >= 20
	case "read", "status", "close":
		return true
	}
	return false
}
func (m *Terminals) Do(ctx context.Context, root *os.Root, prefix, alias string, q TerminalRequest) (TerminalReply, error) {
	var out TerminalReply
	if !q.Valid() {
		return out, ErrTerminal
	}
	if q.Action == "open" {
		m.mu.Lock()
		active := m.starting
		for _, t := range m.all {
			if t.running() {
				active++
			}
		}
		if active >= maxRunning {
			m.mu.Unlock()
			return out, ErrFull
		}
		m.starting++
		m.mu.Unlock()
		t, err := startTerminal(ctx, m.Lifetime, root, prefix, alias, q)
		m.mu.Lock()
		m.starting--
		if err != nil {
			m.mu.Unlock()
			return out, err
		}
		var evicted *terminal
		if len(m.all) == retained {
			// At most 8 of the 32 records are running and at most 5
			// concurrent keeper operations can pin a terminal.
			i := slices.IndexFunc(m.all, func(old *terminal) bool {
				return old.readers == 0 && !old.running()
			})
			evicted = m.all[i]
			m.all = slices.Delete(m.all, i, i+1)
		}
		m.all = append(m.all, t)
		m.mu.Unlock()
		if evicted != nil {
			evicted.log.file.Close()
		}
		out.TerminalStatus = t.snapshot()
		return out, nil
	}
	t := m.pin(q.ID, alias)
	if t == nil {
		return out, ErrMissing
	}
	defer m.unpin(t)
	if err := t.action(ctx, q); err != nil {
		return out, err
	}
	out.TerminalStatus = t.snapshot()
	if q.Action == "read" {
		if q.Limit == 0 {
			q.Limit = maxChunk
		}
		chunk := t.log.read(q.Offset, 0, q.Limit)
		out.Output = &chunk
	}
	return out, nil
}

func (m *Terminals) pin(id, alias string) *terminal {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.all {
		if id == t.status.ID && t.status.Root == alias {
			t.readers++
			return t
		}
	}
	return nil
}

func (m *Terminals) unpin(t *terminal) {
	m.mu.Lock()
	t.readers--
	m.mu.Unlock()
}

func startTerminal(ctx, lifetime context.Context, root *os.Root, prefix, alias string, q TerminalRequest) (*terminal, error) {
	if q.Cwd == "" {
		q.Cwd = "."
	}
	if slices.Contains(strings.Split(q.Cwd, "/"), "..") {
		return nil, ErrInvalid
	}
	dir, err := root.OpenFile(q.Cwd, unix.O_DIRECTORY|unix.O_PATH, 0)
	if err != nil {
		return nil, ErrStart
	}
	defer dir.Close()
	if q.Rows == 0 {
		q.Rows = 24
		q.Cols = 80
	}
	if q.Shell == "" {
		q.Shell = "bash"
		if _, e := os.Stat("/bin/bash"); os.IsNotExist(e) {
			q.Shell = "sh"
		}
	}
	if err := CheckWait(); err != nil {
		return nil, err
	}
	stream, err := newLog()
	if err != nil {
		return nil, ErrStart
	}
	t := &terminal{check: make(chan string, 1), log: stream, done: make(chan struct{}), ready: make(chan struct{}), status: TerminalStatus{ID: prefix + "." + rand.Text(), Root: alias, Shell: q.Shell, State: "running"}}
	started := false
	defer func() {
		if !started {
			stream.file.Close()
			if t.script != nil {
				t.script.Close()
			}
			if t.control != nil {
				t.control.Close()
			}
			if t.notify != nil {
				t.notify.Close()
			}
		}
	}()
	cmd := exec.Command("/bin/sh", "-i")
	if q.Shell == "bash" {
		cmd = exec.Command("/bin/bash", "--noprofile", "--rcfile", "/proc/self/fd/4", "-i")
		reader, writer, e := os.Pipe()
		if e != nil {
			return nil, ErrStart
		}
		defer writer.Close()
		t.notify = reader
		file, e := newLog()
		if e != nil {
			return nil, ErrStart
		}
		t.script = file.file
		// Bash reopens the unlinked file via /proc/self/fd/4. A
		// restrictive umask may have removed even owner read access.
		if err := t.script.Chmod(0600); err != nil {
			return nil, ErrStart
		}
		// Importing PROMPT_COMMAND from the environment can leave Bash
		// 5.2 without PIPESTATUS. Install it after Bash initializes its
		// variables. The first run reuses fd 4 only after the first prompt.
		rc := "PROMPT_COMMAND='" + strings.ReplaceAll(bashPrompt, "'", "'\\''") + "'\n"
		if _, err := t.script.WriteAt([]byte(rc), 0); err != nil {
			return nil, ErrStart
		}
		requests, control, e := os.Pipe()
		if e != nil {
			return nil, ErrStart
		}
		defer requests.Close()
		t.control = control
		cmd.ExtraFiles = []*os.File{writer, t.script, requests}
	}
	cmd.Dir = "/proc/self/fd/" + strconv.Itoa(int(dir.Fd()))
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		k, _, _ := strings.Cut(v, "=")
		return k == "PWD" || strings.HasPrefix(k, "__rd_") || k == "PROMPT_COMMAND" || k == "ENV" || k == "BASH_ENV"
	})
	cmd.Env = append(cmd.Env, "TERM=xterm-256color", "HISTFILE=/dev/null", "PS1=remote-dev$ ")
	if q.Shell == "bash" {
		cmd.Env = append(cmd.Env, "PS1=", "HISTCONTROL=ignorespace")
	}
	if ctx.Err() != nil || lifetime != nil && lifetime.Err() != nil {
		return nil, ErrStart
	}
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(q.Rows), Cols: uint16(q.Cols)})
	if err != nil {
		return nil, ErrStart
	}
	fd, dupErr := unix.FcntlInt(master.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	master.Close()
	if dupErr != nil || unix.SetNonblock(fd, true) != nil {
		if dupErr == nil {
			unix.Close(fd)
		}
		cmd.Process.Kill()
		Reap(cmd)
		return nil, ErrStart
	}
	t.cmd, t.master = cmd, os.NewFile(uintptr(fd), "terminal")
	started = true
	if t.notify != nil {
		go t.prompts()
	}
	go t.wait(lifetime)
	if q.Shell == "bash" {
		select {
		case <-t.ready:
		case <-t.done:
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
	}
	return t, nil
}

// At the prompt Bash waits on fd 5 for a request. Only a managed request
// confirmed on the control pipe installs the execution shortcut. Let Bash
// evaluate the source command so $? is preserved across both input modes.
// Guard the two dispatch commands with && so neither repeats ERR/errexit.
// Invoke source via builtin: testing source directly would suppress genuine
// script failures too. Keep the script as an independent, unmodified input.
// The PTY carries one reserved key, never the script or its identifier.
const bashPrompt = `__rd_code=$?
builtin export -n PROMPT_COMMAND PS1
if [[ -n ${__rd_request-} ]]; then
    builtin unalias __rd_run 2>/dev/null || :
    builtin bind -r '\C-]'
fi
builtin printf 'remote-dev$ ' >&2
builtin jobs -sp >&3
builtin printf '%s:%s\n' "${__rd_id-}" "$__rd_code" >&3
__rd_id=
while :; do
    IFS= builtin read -ru5 __rd_request || exit
    [[ "$__rd_request" == :* ]] || break
done
if [[ -n "$__rd_request" ]]; then
    __rd_check() {
        builtin bind -r '\C-]'
        if [[ -n "$READLINE_LINE" ]]; then
            builtin printf 'reject %s\n' "$__rd_request" >&3
        else
            builtin printf 'accept %s\n' "$__rd_request" >&3
            if IFS= builtin read -ru5 __rd_confirm && [[ "$__rd_confirm" == ":$__rd_request" ]]; then
                builtin alias __rd_run='__rd_begin && :; builtin source /proc/self/fd/4 && :'
                builtin bind '"\C-]": " __rd_run\C-m"'
                return
            fi
        fi
        __rd_request=
    }
    __rd_begin() { __rd_id=$__rd_request; return "$__rd_code"; }
    builtin bind -x '"\C-]": __rd_check'
fi`

// A paste can leave complete or partial lines queued when Bash finishes
// the first line. Inspect the slave while Bash is parked on fd 5. Canonical
// TIOCINQ hides partial lines, so briefly expose them without consuming any.
func (t *terminal) inputPending() bool {
	raw, err := t.master.SyscallConn()
	if err != nil {
		return true
	}
	var n int
	if raw.Control(func(fd uintptr) { n, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN) }) != nil || err != nil {
		return true
	}
	slave, err := unix.Open("/dev/pts/"+strconv.Itoa(n), unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return true
	}
	defer unix.Close(slave)
	old, err := unix.IoctlGetTermios(slave, unix.TCGETS)
	if err != nil {
		return true
	}
	if old.Lflag&unix.ICANON != 0 {
		mode := *old
		mode.Lflag &^= unix.ICANON
		if unix.IoctlSetTermios(slave, unix.TCSETS, &mode) != nil {
			return true
		}
		defer unix.IoctlSetTermios(slave, unix.TCSETS, old)
	}
	count, err := unix.IoctlGetInt(slave, unix.TIOCINQ)
	return err != nil || count != 0
}

// Bash reports stopped process groups before each prompt. If fg resumes
// a job and it stops again the group number is unchanged, but the stopped
// process has been scheduled and switched out again. Unavailable counters
// cannot certify a normal exit with a stop signal's status.
func stoppedSwitches(group int) string {
	if count := switchCount(group); count != "" {
		return count
	}
	// Pipeline leaders may have exited before another member was
	// suspended. Inspect a stopped member of the same process group.
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if g, e := unix.Getpgid(pid); e == nil && g == group {
			if count := switchCount(pid); count != "" {
				return count
			}
		}
	}
	return ""
}

func switchCount(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return ""
	}
	var result string
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "State:") && !strings.HasPrefix(strings.TrimSpace(line[6:]), "T") {
			return ""
		}
		if strings.HasPrefix(line, "voluntary_ctxt_switches:") || strings.HasPrefix(line, "nonvoluntary_ctxt_switches:") {
			result += line
		}
	}
	if result == "" {
		return ""
	}
	return strconv.Itoa(pid) + "/" + result
}

func (t *terminal) prompts() {
	scan := bufio.NewScanner(t.notify)
	first := true
	var previous, stopped map[int]string
	for scan.Scan() {
		if strings.HasPrefix(scan.Text(), "accept ") || strings.HasPrefix(scan.Text(), "reject ") {
			select {
			case t.check <- scan.Text():
			default:
			}
			continue
		}
		id, v, ok := strings.Cut(scan.Text(), ":")
		if !ok {
			if pid, err := strconv.Atoi(id); err == nil && pid > 0 {
				if stopped == nil {
					stopped = make(map[int]string)
				}
				stopped[pid] = stoppedSwitches(pid)
			}
			continue
		}
		code, err := strconv.Atoi(v)
		if err != nil || code < 0 || code > 255 {
			continue
		}
		switch unix.Signal(code - 128) {
		case 0, unix.SIGSTOP, unix.SIGTSTP, unix.SIGTTIN, unix.SIGTTOU:
			for pid, count := range stopped {
				if count == "" || previous[pid] != count {
					id = ""
					break
				}
			}
		}
		previous, stopped = stopped, nil
		// Bash writes its final output before the separate notification.
		// Flush queued bytes and wait for any in-flight log write first.
		t.collect(false)
		t.mu.Lock()
		if t.status.State == "running" {
			if t.status.CommandState == "running" {
				t.status.CommandState = "unknown"
				if id == t.status.Command {
					t.status.CommandState = "exited"
					t.status.CommandCode = &code
				}
			}
			t.status.Ready = !t.inputPending()
			if !t.status.Ready {
				t.control.WriteString("\n") // continue reading pasted input
			}
		}
		if first {
			close(t.ready)
			first = false
		}
		t.mu.Unlock()
	}
}

// A policy may deny getsid while still allowing /proc. Field 6 is the
// session ID. The process name in field 2 can contain spaces and ')'.
func sessionStat(pid int) ([]string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil, err
	}
	record := string(data)
	fields := strings.Fields(record[strings.LastIndexByte(record, ')')+1:])
	if len(fields) <= 17 {
		return nil, ErrWait
	}
	return fields, nil
}

// Job-control shells put foreground and background commands into other
// process groups. Pin the leader until a fresh scan confirms no visible
// member is alive. A process can fork between enumeration and SIGKILL.
// Detached sessions are outside this contract.
func sessionStopped(sid int) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	stopped := true
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == sid {
			continue
		}
		session, lookup := unix.Getsid(pid)
		if lookup == unix.ESRCH || lookup == nil && session != sid {
			continue
		}
		fields, err := sessionStat(pid)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			stopped = false
			continue
		}
		if fields[3] != strconv.Itoa(sid) || (fields[0] == "X" || fields[0] == "Z") && fields[17] == "1" {
			continue
		}
		stopped = false
		if fd, err := unix.PidfdOpen(pid, 0); err == nil {
			// Recheck membership after pinning, even when getsid is denied.
			if current, err := sessionStat(pid); err == nil && current[3] == strconv.Itoa(sid) {
				unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			}
			unix.Close(fd)
		}
		// Without a pidfd the numeric PID may be reused after Getsid.
		// Keep reporting the session as running until exit is confirmed.
	}
	return stopped
}
func (t *terminal) stop() {
	// os.Process pins the process while signaling and rejects calls after
	// Wait. Never wait for a data operation holding t.mu before canceling.
	t.cmd.Process.Kill()
}
func (t *terminal) wait(lifetime context.Context) {
	// Closing the file may have to wait for a pending WriteAt, even after
	// the shell and all of its session members have already exited.
	if t.script != nil {
		defer t.script.Close()
	}
	defer close(t.done)
	if lifetime != nil {
		unwatch := context.AfterFunc(lifetime, t.stop)
		defer unwatch()
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		t.collect(true)
	}()
	e := WaitLeader(t.cmd.Process.Pid)
	if e == nil {
		// A member can fork and disappear (or turn into a zombie)
		// between ReadDir and stat. Require an independent clean scan.
		clearScans := 0
		for delay := 10 * time.Millisecond; clearScans < 2; {
			if sessionStopped(t.cmd.Process.Pid) {
				clearScans++
				continue
			}
			clearScans = 0
			time.Sleep(delay)
			delay = min(500*time.Millisecond, delay*2)
		}
	}
	t.stopped, _ = FinishWait(t.cmd, e)
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.master.Close()
		<-drained
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.master.Close()
	if t.script != nil {
		t.notify.Close()
		t.control.Close()
	}
	code := -1
	t.status.State = "exited"
	if t.cmd.ProcessState == nil || e != nil {
		t.status.State = "wait_failed"
	} else {
		code = t.cmd.ProcessState.ExitCode()
	}
	t.status.Code = &code
	t.status.Ready = false
	t.lease = ""
	if t.status.CommandState == "running" {
		t.status.CommandState = "unknown"
	}
}

// The master is nonblocking. The background reader sleeps in the Go
// poller without holding output. Prompt notifications use the same reader
// to drain already queued output, without waiting on future background work.
func (t *terminal) collect(wait bool) {
	raw, err := t.master.SyscallConn()
	var buf [8192]byte
	var readErr error
	read := func(fd uintptr) bool {
		t.output.Lock()
		defer t.output.Unlock()
		// Yield even for continuous output from a background process.
		for count := 0; count < logSize; {
			n, e := unix.Read(int(fd), buf[:])
			if e == unix.EINTR {
				continue
			}
			if e == unix.EAGAIN {
				return false
			}
			if e != nil || n == 0 {
				readErr = e
				if n == 0 && e == nil {
					readErr = unix.EIO
				}
				return true
			}
			t.log.Write(buf[:n])
			count += n
		}
		return true
	}
	if wait {
		for err == nil && readErr == nil {
			err = raw.Read(read)
		}
	} else if err == nil {
		err = raw.Control(func(fd uintptr) { read(fd) })
	}
	if err != nil && !errors.Is(err, os.ErrClosed) || readErr != nil && readErr != unix.EIO {
		t.log.mu.Lock()
		t.log.failed = true
		t.log.mu.Unlock()
	}
}

func (t *terminal) action(ctx context.Context, q TerminalRequest) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	// The old owner may have lost control while waiting for this lock.
	if ctx.Err() != nil {
		return ErrMissing
	}
	if time.Now().After(t.until) {
		t.lease = ""
	}
	if q.Lease != "" && q.Lease == t.lease {
		t.until = time.Now().Add(15 * time.Second)
	}
	if q.Action == "status" || q.Action == "read" {
		if q.Lease != "" && q.Lease != t.lease && t.status.State == "running" {
			return ErrAttached
		}
		return nil
	}
	if t.status.State != "running" {
		return ErrMissing
	}
	if t.lease != "" && t.lease != q.Lease || q.Lease != "" && q.Lease != t.lease && q.Action != "lock" {
		return ErrAttached
	}
	if t.preparing && (q.Action == "run" || q.Action == "write" || q.Action == "lock") {
		return ErrPreparing
	}
	switch q.Action {
	case "lock":
		t.lease = q.Lease
		t.until = time.Now().Add(15 * time.Second)
		return nil
	case "unlock":
		t.lease = ""
		return nil
	case "resize":
		raw, err := t.master.SyscallConn()
		if err != nil {
			return err
		}
		if e := raw.Control(func(fd uintptr) {
			err = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(q.Rows), Col: uint16(q.Cols)})
		}); e != nil {
			return e
		}
		return err
	case "close":
		if err := t.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return ErrStop
		}
		t.mu.Unlock()
		select {
		case <-t.done:
		case <-ctx.Done():
		}
		t.mu.Lock()
		if t.status.State != "exited" {
			return ErrStop
		}
		return nil
	}
	data := []byte(q.Input)
	var request string
	if q.Action == "run" {
		if !t.status.Ready || t.script == nil || q.Op == "" {
			return ErrShell
		}
		t.preparing = true
		t.mu.Unlock()
		err := t.script.Truncate(0)
		if err == nil {
			_, err = t.script.WriteAt([]byte(q.Cmd), 0)
		}
		t.mu.Lock()
		t.preparing = false
		if t.status.State != "running" {
			return ErrMissing
		}
		if err != nil || ctx.Err() != nil {
			return ErrStart
		}
		if !t.status.Ready || q.Lease != t.lease || q.Lease != "" && !time.Now().Before(t.until) {
			return ErrShell
		}
		request = q.Op
		select {
		case <-t.check:
		default:
		}
		data = []byte{29}
	} else if q.Base64 {
		var err error
		data, err = base64.StdEncoding.Strict().DecodeString(q.Input)
		if err != nil || len(data) == 0 {
			return ErrTerminal
		}
	}
	if ctx.Err() != nil || t.master.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
		return ErrInput
	}
	if t.status.Ready {
		t.status.Ready = false
		if _, err := t.control.WriteString(request + "\n"); err != nil {
			return ErrInput
		}
		if request != "" {
			// A delayed check must never arm a rejected script. A colon
			// marks a decision, so the prompt can skip it if the check
			// itself was interrupted or rejected a history entry.
			defer func() {
				if request != "" {
					t.control.WriteString(":\n")
				}
			}()
		}
		// Give readline a chance to set its terminal mode before the first key.
		raw, err := t.master.SyscallConn()
		for end := time.Now().Add(50 * time.Millisecond); err == nil && time.Now().Before(end); {
			var mode *unix.Termios
			if raw.Control(func(fd uintptr) { mode, _ = unix.IoctlGetTermios(int(fd), unix.TCGETS) }) != nil || mode == nil || mode.Lflag&unix.ICANON == 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
	if _, err := t.master.Write(data); err != nil {
		return ErrInput
	}
	if request != "" {
		// Readline may have prefilled a history entry (Ctrl+O) that
		// TIOCINQ cannot see. Only the checking key has been sent so far.
		select {
		case checked := <-t.check:
			if checked == "reject "+request {
				// The rejection is sent inside a Readline binding. An
				// immediate Ctrl+C can otherwise interrupt the binding
				// instead of clearing the prefilled line. Give Bash a
				// bounded chance to sleep waiting for input again.
				for end := time.Now().Add(50 * time.Millisecond); ctx.Err() == nil && time.Now().Before(end); {
					fields, err := sessionStat(t.cmd.Process.Pid)
					if err != nil || fields[0] == "S" {
						break
					}
					time.Sleep(time.Millisecond)
				}
				return ErrShell
			}
			if checked != "accept "+request {
				return ErrShell
			}
		case <-ctx.Done():
			return ErrShell
		case <-time.After(time.Second):
			return ErrShell
		}
		if ctx.Err() != nil {
			return ErrShell
		}
		if _, err := t.master.Write(data); err != nil {
			return ErrInput
		}
		if ctx.Err() != nil {
			return ErrShell
		}
		if _, err := t.control.WriteString(":" + request + "\n"); err != nil {
			return ErrInput
		}
		t.status.Command = request
		request = ""
		t.status.CommandState = "running"
		t.status.CommandCode = nil
	}
	return nil
}
