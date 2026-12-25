package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

func terminalCLI(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) {
			return jobs.ErrTerminal
		}
	}
	var q terminalParams
	q.Action, args = args[0], args[1:]
	fs := flag.NewFlagSet("terminal "+q.Action, flag.ContinueOnError)
	dir := fs.String("dir", os.Getenv("REMOTE_DEV_DIR"), "Hub private directory")
	if q.Action == "list" || q.Action == "open" {
		fs.StringVar(&q.Host, "host", "", "device")
	} else {
		if len(args) == 0 || !validTaskID(args[0]) {
			return jobs.ErrMissing
		}
		q.ID, args = args[0], args[1:]
	}
	var root, sessionID string
	var wait time.Duration
	switch q.Action {
	case "open":
		fs.StringVar(&root, "root", "", "project")
		fs.StringVar(&q.Cwd, "cwd", ".", "relative directory")
		fs.StringVar(&q.Shell, "shell", "", "bash or sh")
		fallthrough
	case "resize":
		fs.IntVar(&q.Rows, "rows", 0, "rows")
		fs.IntVar(&q.Cols, "cols", 0, "columns")
	case "read":
		fs.Int64Var(&q.Offset, "offset", 0, "byte offset")
		fs.IntVar(&q.Limit, "limit", 8192, "maximum bytes")
	case "write":
		fs.BoolVar(&q.Base64, "base64", false, "input is base64")
	case "run":
		fs.DurationVar(&wait, "yield-time", 10*time.Second, "wait for command")
	case "attach":
		fs.Func("session", "administrator takeover of the specific session terminal", func(id string) error {
			if !tokenPattern.MatchString(id) {
				return jobs.ErrTerminal
			}
			sessionID = id
			return nil
		})
	case "status", "list", "close":
	default:
		return jobs.ErrTerminal
	}
	if !q.readOnly() && q.Action != "attach" {
		fs.StringVar(&q.Op, "op-id", rand.Text(), "unique operation ID")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if wait < 0 || wait > 60*time.Second || *dir == "" || q.Action == "read" && (q.Limit < 1 || q.Limit > 8192) {
		return jobs.ErrTerminal
	}
	q.Yield = int(wait.Milliseconds())
	if q.Action == "run" || q.Action == "write" {
		if fs.NArg() != 1 {
			return jobs.ErrTerminal
		}
		if q.Action == "run" {
			q.Cmd = fs.Arg(0)
		} else {
			q.Input = fs.Arg(0)
		}
	} else if fs.NArg() != 0 {
		return jobs.ErrTerminal
	}
	var conn net.Conn
	var err error
	if sessionID != "" {
		conn, err = dialLocalSocket(ctx, *dir, adminName)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err = exchangeAdmin(ctx, conn, adminRequest{Operation: "takeover", ID: sessionID, TerminalID: q.ID}); err != nil {
			return err
		}
		if err = conn.SetDeadline(time.Time{}); err != nil {
			return err
		}
	} else {
		conn, err = localConn(ctx, *dir)
		if err != nil {
			return err
		}
		defer conn.Close()
	}
	c, err := dialMCP(ctx, stream(conn))
	if err != nil {
		return err
	}
	defer c.Close()
	if q.Action == "attach" {
		return attachTerminal(ctx, c, q.ID, os.Stdin, os.Stdout, os.Stderr)
	}
	if q.Action == "open" {
		w, e := invoke[handleInfo](ctx, c, "open_workspace", cliRoot{q.Host, root})
		if e != nil {
			return e
		}
		q.Workspace = w.Workspace
	}
	var out devReply
	if q.readOnly() {
		out, err = invokeWithin[devReply](ctx, c, "terminal", q, 2*toolTimeout)
	} else {
		out, err = invokeChange(ctx, c, "terminal", q, 2*toolTimeout+wait)
	}
	if err == nil {
		return emitDevelopment(out, q.Op)
	}
	if err != nil && q.Op != "" {
		return fmt.Errorf("op_id=%s %w", q.Op, err)
	}
	return err
}

func attachedCall(ctx context.Context, c *mcp.ClientSession, in terminalParams) (*jobs.TerminalReply, error) {
	readOnly := in.readOnly()
	if readOnly {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	} else {
		in.Op = rand.Text()
	}
	for delay := 40 * time.Millisecond; ; delay = min(400*time.Millisecond, 2*delay) {
		var out devReply
		var err error
		if readOnly {
			out, err = invokeWithin[devReply](ctx, c, "terminal", in, toolTimeout)
		} else {
			out, err = invokeChange(ctx, c, "terminal", in, 2*toolTimeout)
			if err == nil && out.Data.Terminal == nil {
				err = errUncertain
			}
			if err != nil {
				err = fmt.Errorf("op_id=%s %w", in.Op, err)
			}
		}
		// Only retry explicit busy rejections of reads and lease release.
		// Never replay input or a change with an uncertain outcome.
		var rejected *toolRejection
		if (readOnly || in.Action == "unlock") && errors.As(err, &rejected) && rejected.Error() == workspace.ErrBusy.Error() {
			select {
			case <-ctx.Done():
				return nil, err
			case <-time.After(delay):
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		if out.Data.Terminal == nil {
			return nil, errLost
		}
		return out.Data.Terminal, nil
	}
}

// Historical terminal queries must never elicit new keystrokes on stdin.
// Only forward control sequences from the live part of the byte stream.
type attachDisplay struct {
	historyEnd int64
	partial    []byte
}

func (d *attachDisplay) render(offset int64, data []byte) []byte {
	if offset >= d.historyEnd {
		return data
	}
	n := min(int64(len(data)), d.historyEnd-offset)
	history := append(d.partial, data[:n]...)
	d.partial = nil
	if offset+n < d.historyEnd {
		// A log chunk can end partway through a UTF-8 character.
		for i := len(history) - 1; i >= 0 && i >= len(history)-utf8.UTFMax; i-- {
			if utf8.RuneStart(history[i]) {
				if !utf8.FullRune(history[i:]) {
					d.partial = history[i:]
					history = history[:i]
				}
				break
			}
		}
	}
	plain := bytes.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, history)
	return append(plain, data[n:]...)
}

// The application stays alive after detach, so it cannot restore the local
// emulator. Leave mouse, focus, bracketed paste, application keyboard and
// alternate screen modes, restore normal attributes and show the cursor.
const restoreDisplay = "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l" +
	"\x1b[?2004l\x1b[?1l\x1b>\x1b[?1049l\x1b[0m\x1b[?25h"

// Use bounded reads and a renewable exclusive input lease. The remote PTY
// and owner survive loss of this CLI. Ctrl-] detaches without closing it.
func attachTerminal(ctx context.Context, c *mcp.ClientSession, id string, stdin, stdout, stderr *os.File) (result error) {
	ctx, cancel := signal.NotifyContext(ctx, syscall.SIGHUP, syscall.SIGPIPE)
	defer cancel()
	fd := int(stdin.Fd())
	if !term.IsTerminal(fd) || !term.IsTerminal(int(stdout.Fd())) {
		return errors.New("attach requires an interactive terminal")
	}
	// Network calls (including release) can leave unforwarded keystrokes
	// queued. Discard them before handing the terminal back to the local shell.
	defer func() {
		for {
			err := unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				result = errors.Join(result, fmt.Errorf("could not clear local terminal input: %w", err))
			}
			return
		}
	}()
	lease := rand.Text()
	call := func(ctx context.Context, q jobs.TerminalRequest) (*jobs.TerminalReply, error) {
		q.ID = id
		q.Lease = lease
		in := terminalParams{TerminalRequest: q}
		return attachedCall(ctx, c, in)
	}
	if _, err := call(ctx, jobs.TerminalRequest{Action: "lock"}); err != nil {
		return err
	}
	ended := false
	defer func() {
		if ended {
			return // the shell already dropped the lease
		}
		release, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := call(release, jobs.TerminalRequest{Action: "unlock"}); err != nil {
			result = errors.Join(result, fmt.Errorf("terminal input release unconfirmed (lease expires 15s after last renewal): %w", err))
		}
	}()
	initial, err := call(ctx, jobs.TerminalRequest{Action: "read", Limit: 1})
	if err != nil {
		return err
	}
	if initial.Output == nil || initial.Output.Failed {
		return errors.New("terminal log unavailable")
	}
	ended = initial.State != "running"
	display := attachDisplay{historyEnd: initial.Output.Size}
	resize := func() error {
		cols, rows, e := term.GetSize(fd)
		if e != nil {
			return e
		}
		if cols < 1 || rows < 1 {
			return nil
		}
		_, e = call(ctx, jobs.TerminalRequest{Action: "resize", Rows: rows, Cols: cols})
		return e
	}
	win := make(chan os.Signal, 1)
	signal.Notify(win, syscall.SIGWINCH)
	defer signal.Stop(win)
	if !ended {
		if err := resize(); err != nil {
			return err
		}
	}
	fmt.Fprintln(stderr, "Attached. Ctrl-] detaches.")
	saved, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer func() {
		if err := term.Restore(fd, saved); err != nil {
			result = errors.Join(result, fmt.Errorf("could not restore local terminal: %w", err))
		}
		stdout.WriteString(restoreDisplay)
	}()
	// Keep attachment latency independent of the total retained history.
	// Earlier bytes are still available through terminal read.
	pos := max(0, display.historyEnd-8192)
	if pos > 0 {
		fmt.Fprint(stderr, "[showing recent history only, use terminal read for earlier output]\r\n")
	}
	var buf [4096]byte
	for ctx.Err() == nil {
		select {
		case <-win:
			if ended {
				continue
			}
			if err := resize(); err != nil {
				return err
			}
		default:
		}
		reply, e := call(ctx, jobs.TerminalRequest{Action: "read", Offset: pos})
		if e != nil {
			return e
		}
		chunk := reply.Output
		if chunk == nil || chunk.Failed {
			return errors.New("terminal log unavailable")
		}
		if chunk.Offset != pos {
			display.partial = nil
			fmt.Fprint(stderr, "\r\n[terminal output truncated]\r\n")
		}
		data := []byte(chunk.Content)
		if chunk.Encoding == "base64" {
			data, e = base64.StdEncoding.DecodeString(chunk.Content)
			if e != nil {
				return e
			}
		}
		if _, e = stdout.Write(display.render(chunk.Offset, data)); e != nil {
			return e
		}
		pos = chunk.Next
		ended = reply.State != "running"
		if pos < display.historyEnd || ended && pos < chunk.Size {
			continue // catch up before polling the keyboard, even across a log gap
		}
		pause := 35
		if pos < chunk.Size {
			pause = 0
		} else if ended {
			return nil
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(fds, pause)
		if e == unix.EINTR || n == 0 && e == nil {
			continue
		}
		if e != nil {
			return e
		}
		n, e = unix.Read(fd, buf[:])
		if e == unix.EINTR {
			continue
		}
		if e != nil || n == 0 {
			return e
		}
		cut := bytes.IndexByte(buf[:n], 29)
		if cut >= 0 {
			n = cut
		}
		if n > 0 {
			_, e = call(ctx, jobs.TerminalRequest{Action: "write", Input: base64.StdEncoding.EncodeToString(buf[:n]), Base64: true})
			if e != nil {
				return e
			}
		}
		if cut >= 0 {
			return nil
		}
	}
	return ctx.Err()
}
