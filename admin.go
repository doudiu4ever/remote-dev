package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"remote-dev/internal/workspace"
)

// Management is available only on the private, local admin socket. The MCP
// interface cannot open or close routes or change SSH options.
const adminName = "admin.sock"

type adminRequest struct {
	Operation string `json:"operation"`
	ID        string `json:"id,omitempty"`

	All  bool        `json:"all,omitempty"`
	Open openOptions `json:"open,omitempty"`
}

type adminResponse struct {
	Session  *sessionInfo  `json:"session,omitempty"`
	Sessions []sessionInfo `json:"sessions,omitempty"`
	Error    string        `json:"error,omitempty"`
}

func (h *hub) manage(c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	d := json.NewDecoder(io.LimitReader(c, 8192))
	d.DisallowUnknownFields()
	var in adminRequest
	var out adminResponse
	var data sessionInfo
	err := d.Decode(&in)
	if err == nil {
		switch in.Operation {
		case "open":
			data, err = h.open(in.Open)
		case "show":
			data, err = h.r.show(in.ID)
		case "close":
			data, err = h.r.closeSession(in.ID)
		case "list":
			out.Sessions = h.r.sessions(in.All)
		default:
			err = errors.New("unsupported session operation")
		}
	}
	if err != nil {
		out.Error = err.Error()
	} else if in.Operation != "list" {
		out.Session = &data
	}
	return json.NewEncoder(c).Encode(out)
}

func admin(ctx context.Context, dir string, req adminRequest) (adminResponse, error) {
	var out adminResponse
	if err := checkDir(dir); err != nil {
		return out, err
	}
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", filepath.Join(dir, adminName))
	if err != nil {
		return out, fmt.Errorf("connect to Hub admin socket: %w", err)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := c.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return out, err
	}
	if workspace.EncodedSize(req) > 8192 {
		return out, errors.New("session request exceeds 8192 bytes")
	}
	if err = json.NewEncoder(c).Encode(req); err != nil {
		return out, err
	}
	if err = json.NewDecoder(c).Decode(&out); err != nil {
		return out, err
	}
	if out.Error != "" {
		return out, errors.New(out.Error)
	}
	return out, nil
}

func sessionCLI(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Println(usage)
		return nil
	}
	op := args[0]
	args = args[1:]
	fs := flag.NewFlagSet("session "+op, flag.ContinueOnError)
	req := adminRequest{Operation: op}
	var roots rootFlags
	var dir string
	var timeout time.Duration
	fs.StringVar(&dir, "dir", os.Getenv("REMOTE_DEV_DIR"), "Hub private directory (REMOTE_DEV_DIR)")
	switch op {
	case "open":
		roots.register(fs)
		fs.StringVar(&req.Open.Host, "host", "", "unique host name")
		fs.StringVar(&req.Open.SSH, "ssh", "", "OpenSSH alias")
		fs.StringVar(&req.Open.Worker, "worker", "", "absolute remote path to remote-dev")
		fs.BoolVar(&req.Open.Reverse, "reverse", false, "allow the enrolled device to connect")
	case "list":
		fs.BoolVar(&req.All, "all", false, "include up to 64 ended sessions")
	case "show", "close", "wait":
		if len(args) > 0 && tokenPattern.MatchString(args[0]) {
			req.ID = args[0]
			args = args[1:]
		}
		if op == "wait" {
			req.Operation = "show"
			fs.DurationVar(&timeout, "timeout", 15*time.Second, "maximum wait for online status")
		}
	default:
		return errors.New(usage)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if roots.err != nil {
		return roots.err
	}
	req.Open.Roots = roots.specs
	if dir == "" {
		return errors.New("pass --dir or set REMOTE_DEV_DIR")
	}
	if op != "open" && op != "list" {
		if req.ID == "" && fs.NArg() == 1 {
			req.ID = fs.Arg(0)
		} else if fs.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		if !tokenPattern.MatchString(req.ID) {
			return errors.New("a session ID from session list is required")
		}
	} else if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if op == "wait" {
		if timeout <= 0 {
			return errors.New("timeout must be positive")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	for {
		out, err := admin(ctx, dir, req)
		if err != nil {
			return err
		}
		if op == "list" {
			if out.Sessions == nil {
				out.Sessions = []sessionInfo{}
			}
			return enc.Encode(out.Sessions)
		}
		if out.Session == nil {
			return errors.New("empty Hub response")
		}
		if op != "wait" || out.Session.State == "online" {
			return enc.Encode(out.Session)
		}
		if out.Session.Ended != nil {
			return fmt.Errorf("session ended: %s", out.Session.State)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for session %s: %w", req.ID, ctx.Err())
		case <-time.After(150 * time.Millisecond):
		}
	}
}
