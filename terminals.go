package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

func (l *link) taskMatches(w handleInfo, s jobs.Status) bool {
	if !s.Keep {
		return strings.HasPrefix(s.ID, w.Workspace+".")
	}
	return l.recovery != nil && strings.HasPrefix(s.ID, l.recovery.prefix(w.Root)+".")
}

// Translate only task IDs, never file handles. Recheck the current route
// in callDev and check the full ID again at the destination.
func (r *registry) taskLocation(id string) (projectRef, error) {
	if !validTaskID(id) {
		return projectRef{}, jobs.ErrMissing
	}
	host, _, _ := strings.Cut(id, ".")
	l := r.get(host)
	if l != nil {
		key := id[:strings.LastIndexByte(id, '.')]
		for _, w := range l.workspaces {
			if key == w.Workspace || l.recovery != nil && key == l.recovery.prefix(w.Root) {
				return projectRef{w.Workspace, host}, nil
			}
		}
	}
	return projectRef{}, errLost
}

type terminalParams struct {
	Host      string `json:"host,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	Op        string `json:"op_id,omitempty"`
	Yield     int    `json:"yield_time_ms,omitempty"`
	jobs.TerminalRequest
}

func (q terminalParams) readOnly() bool {
	return q.Action == "list" || q.Action == "status" || q.Action == "read"
}

func (r *registry) terminalTool(s *mcp.Server) {
	expose(s, "terminal", "Manage persistent PTYs in an exec session. action=open with workspace, optional cwd, rows/cols and shell (bash or sh). action=list with host. Otherwise use terminal_id: run cmd at ready Bash prompt (optional yield_time_ms, inspect command_state and command_exit_code); status, read by byte offset/limit, write input (optional base64, Ctrl+C is U+0003), resize rows/cols, close. Fresh op_id for each change. Output merges stdout/stderr. Never replay uncertain input. CLI attach owns input while attached.", false, r.terminal)
}

func (r *registry) terminal(ctx context.Context, in terminalParams) (devReply, error) {
	var zero devReply
	if in.Yield < 0 || in.Yield > jobs.MaxWait || in.Yield != 0 && in.Action != "run" ||
		in.readOnly() && in.Op != "" || !in.readOnly() && !operationID.MatchString(in.Op) {
		return zero, jobs.ErrTerminal
	}
	var loc projectRef
	switch in.Action {
	case "list":
		if in.ID != "" || in.Workspace != "" || in.TerminalRequest != (jobs.TerminalRequest{Action: "list"}) {
			return zero, jobs.ErrTerminal
		}
		l := r.get(in.Host)
		if l == nil || l.access != accessExec {
			return zero, workspace.ErrAccess
		}
		for _, w := range l.workspaces {
			loc = projectRef{w.Workspace, in.Host}
			break
		}
	case "open":
		if !in.Valid() {
			return zero, jobs.ErrTerminal
		}
		loc = projectRef{in.Workspace, in.Host}
	default:
		if !in.Valid() {
			return zero, jobs.ErrTerminal
		}
		ref, err := r.taskLocation(in.ID)
		if err != nil {
			return zero, err
		}
		if in.Host != "" && in.Host != ref.Host || in.Workspace != "" && in.Workspace != ref.Workspace {
			return zero, workspace.ErrAccess
		}
		loc = ref
	}
	out, err := r.callDev(ctx, loc, devCall{Tool: "terminal", Terminal: &in.TerminalRequest, ID: in.Op})
	if err != nil || in.Yield == 0 {
		return out, err
	}
	defer r.usingProject(ctx, loc)()
	window := time.Duration(in.Yield) * time.Millisecond
	deadline := time.Now().Add(window)
	wait, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for delay := min(40*time.Millisecond, window/2); out.Data.Terminal.CommandState == "running"; delay = min(40*time.Millisecond, delay*2) {
		pause := min(delay, max(min(10*time.Millisecond, window/2), time.Until(deadline)/2))
		select {
		case <-wait.Done():
			if _, w, e := r.resolve(workspace.Location{Workspace: loc.Workspace}); e != nil || w != out.handleInfo {
				return zero, fmt.Errorf("op_id=%s %w", in.Op, errUncertain)
			}
			return out, nil
		case <-time.After(pause):
			if wait.Err() != nil {
				continue
			}
		}
		next, e := r.callDev(wait, loc, devCall{Tool: "terminal", Terminal: &jobs.TerminalRequest{Action: "status", ID: in.ID}})
		if wait.Err() != nil {
			continue
		}
		if errors.Is(e, workspace.ErrBusy) {
			continue
		}
		if e != nil || next.Data.Terminal.Command != in.Op {
			return zero, fmt.Errorf("op_id=%s %w", in.Op, errUncertain)
		}
		out = next
		out.Data.ID = in.Op
	}
	return out, nil
}

func validTerminalResult(l *link, w handleInfo, c devCall, d devResult) bool {
	q := c.Terminal
	if q == nil || l.recovery == nil {
		return false
	}
	valid := func(s jobs.TerminalStatus) bool {
		_, ok := l.workspaces[s.Root]
		return ok && validTaskID(s.ID) && strings.HasPrefix(s.ID, l.recovery.prefix(s.Root)+".") && (jobs.TerminalReply{TerminalStatus: s}).Valid(jobs.TerminalRequest{})
	}
	if q.Action == "list" {
		if d.Terminals == nil {
			return false
		}
		for _, s := range *d.Terminals {
			if !valid(s) {
				return false
			}
		}
		return true
	}
	t := d.Terminal
	return t != nil && valid(t.TerminalStatus) && t.Root == w.Root && (q.Action == "open" || q.ID == t.ID) &&
		(q.Action != "run" || t.Command == c.ID) && t.Valid(*q)
}

func (d *development) terminalCall(ctx context.Context, root *os.Root, alias string, c devCall) (devResult, error) {
	if d.terminals == nil {
		return d.keep.execute(ctx, alias, c)
	}
	q := *c.Terminal
	q.Op = c.ID
	r, e := d.terminals.Do(ctx, root, c.Workspace, alias, q)
	if e != nil {
		return devResult{}, e
	}
	return devResult{ID: c.ID, Terminal: &r}, nil
}
