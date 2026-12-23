package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

// The CLI owns one input operation. Interrupts must also work while opening a
// FIFO or waiting on a terminal that cannot be unblocked by closing a file.
func readInput(ctx context.Context, name string, limit int) ([]byte, error) {
	type input struct {
		b   []byte
		err error
	}
	done := make(chan input, 1)
	go func() {
		b, err := readLocal(name, limit)
		done <- input{b, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case in := <-done:
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return in.b, in.err
	}
}

func readLocal(name string, limit int) ([]byte, error) {
	src := os.Stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		src = f
	}
	b, err := io.ReadAll(io.LimitReader(src, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, workspace.ErrLargeEdit
	}
	if !utf8.Valid(b) {
		return nil, workspace.ErrEdit
	}
	return b, nil
}

func invokeChange(ctx context.Context, c *mcp.ClientSession, name string, in any, wait time.Duration) (devReply, error) {
	out, err := invokeWithin[devReply](ctx, c, name, in, wait)
	var rejected *toolRejection
	if err != nil && !errors.As(err, &rejected) && !errors.Is(err, workspace.ErrTooLarge) {
		return devReply{}, errors.New("outcome_unknown; lost gateway response, verify before retrying")
	}
	return out, err
}

func sendMutation(ctx context.Context, c *mcp.ClientSession, name string, in mutationRequest) (devReply, error) {
	if err := ctx.Err(); err != nil {
		return devReply{}, err
	}
	if workspace.EncodedSize(in) < maxFrame-2048 {
		return invokeChange(ctx, c, name, in, 2*toolTimeout)
	}
	// Upload bytes are carried as base64, never embedded in HTML.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(in.Mutation); err != nil {
		return devReply{}, workspace.ErrEdit
	}
	payload := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(payload) > uploadLimit {
		return devReply{}, workspace.ErrLargeEdit
	}
	sum := digest(payload)
	for offset := 0; offset < len(payload); {
		end := min(offset+partSize, len(payload))
		p := editPart{Tool: name, Size: len(payload), Hash: sum, Offset: offset, Data: base64.StdEncoding.EncodeToString(payload[offset:end])}
		out, e := invokeChange(ctx, c, "upload_edit", uploadRequest{in.operation, p}, 2*toolTimeout)
		if e != nil {
			return devReply{}, e
		}
		if end == len(payload) {
			if !workspace.ValidMutationResult(name, &in.Mutation, out.Data.Edit) {
				return devReply{}, errors.New("outcome_unknown; invalid upload result")
			}
			return out, nil
		}
		if out.Data.Next != end {
			return devReply{}, errors.New("upload offset mismatch")
		}
		offset = end
	}
	return devReply{}, workspace.ErrEdit
}

func developmentCLI(ctx context.Context, op string, args []string) error {
	for _, arg := range args {
		if !utf8.ValidString(arg) {
			return errors.New("expected UTF-8 arguments")
		}
	}
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	dir := fs.String("dir", os.Getenv("REMOTE_DEV_DIR"), "Hub private directory")
	var host, alias, id, file, name string
	var hashes *string
	var m workspace.Mutation
	var cmd jobs.Command
	var q jobs.Query
	var yield, timeout time.Duration
	if op == "task" {
		if len(args) < 1 {
			return errors.New(usage)
		}
		name, args = args[0], args[1:]
		if name == "list" {
			fs.StringVar(&host, "host", "", "online host")
		} else {
			if len(args) == 0 || !validTaskID(args[0]) {
				return jobs.ErrMissing
			}
			q.ID, args = args[0], args[1:]
			switch name {
			case "status":
				fs.DurationVar(&yield, "yield-time", 0, "wait for completion, up to 60s")
			case "logs":
				fs.Int64Var(&q.Offset, "offset", 0, "byte offset")
				fs.IntVar(&q.Limit, "limit", 0, "bytes up to 8192")
				fs.IntVar(&q.Tail, "tail", 0, "last N bytes up to 8192")
				fs.StringVar(&q.Stream, "stream", "stdout", "stdout or stderr")
			case "cancel":
			default:
				return errors.New(usage)
			}
		}
	} else {
		fs.StringVar(&host, "host", "", "online host")
		fs.StringVar(&alias, "root", "", "project alias")
		fs.Func("op-id", "operation ID, defaults to a fresh random value", func(value string) error {
			if !operationID.MatchString(value) {
				return errors.New("invalid operation ID")
			}
			id = value
			return nil
		})
		switch op {
		case "exec":
			fs.BoolVar(&cmd.Keep, "keep", false, "keep command across temporary network outages")
			fs.StringVar(&cmd.Cwd, "cwd", ".", "project-relative working directory")
			fs.DurationVar(&yield, "yield-time", 10*time.Second, "wait for completion, up to 60s")
			fs.DurationVar(&timeout, "timeout", 0, "maximum runtime, zero unlimited")
			cmd.Env = map[string]string{}
			fs.Func("env", "NAME=value (repeatable)", func(arg string) error {
				k, v, ok := strings.Cut(arg, "=")
				if !ok {
					return jobs.ErrInvalid
				}
				cmd.Env[k] = v
				return nil
			})
		case "write", "edit", "patch":
			fs.StringVar(&file, "file", "-", "local UTF-8 input file, default stdin")
			if op == "patch" {
				fs.Func("hashes", "JSON object mapping relative paths to SHA-256", func(value string) error {
					hashes = &value
					return nil
				})
			}
			if op != "patch" {
				fs.StringVar(&m.Path, "path", "", "project-relative path")
			}
			if op == "write" {
				fs.Func("base-hash", "SHA-256 required for replacement", func(value string) error {
					if !workspace.IsHash(value) {
						return errors.New("invalid base hash")
					}
					m.BaseHash = workspace.BaseHash(value)
					return nil
				})
			}
		case "receipt":
		default:
			return errors.New(usage)
		}
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "logs" {
		valid := true
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "tail" && q.Tail <= 0 || f.Name == "limit" && q.Limit <= 0 ||
				q.Tail > 0 && (f.Name == "offset" || f.Name == "limit") {
				valid = false
			}
		})
		if !valid {
			return jobs.ErrInvalid
		}
	}
	if hashes != nil && (decodeJSON([]byte(*hashes), &m.Hashes) != nil || m.Hashes == nil) {
		return errors.New("--hashes must be a JSON object")
	}
	if *dir == "" || op == "exec" && fs.NArg() != 1 || op != "exec" && fs.NArg() != 0 ||
		(op == "write" || op == "edit") && m.Path == "" ||
		(op != "task" && (!validName.MatchString(host) || !validName.MatchString(alias))) ||
		yield < 0 || yield > 60*time.Second || timeout < 0 || timeout > 0 && timeout < time.Millisecond {
		return errors.New(usage)
	}
	if op == "receipt" && id == "" {
		return errors.New("--op-id required")
	}
	if id == "" {
		id = rand.Text()
	}
	conn, err := localConn(ctx, *dir)
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := dialMCP(ctx, stream(conn))
	if err != nil {
		return err
	}
	defer c.Close()
	var out devReply
	wait := 2*toolTimeout + yield
	if op == "task" {
		q.Yield = int(yield.Milliseconds())
		tool := map[string]string{"list": "list_tasks", "status": "task_status", "logs": "task_logs", "cancel": "cancel_task"}[name]
		var in any = q
		if name == "list" {
			in = target{Host: host}
		}
		if name == "cancel" {
			out, err = invokeChange(ctx, c, tool, in, wait)
		} else {
			out, err = invokeWithin[devReply](ctx, c, tool, in, wait)
		}
	} else {
		w, e := invoke[handleInfo](ctx, c, "open_workspace", openRoot{host, alias})
		if e != nil {
			return e
		}
		ref := operation{projectRef{w.Workspace, host}, id}
		switch op {
		case "exec":
			ms := int(yield.Milliseconds())
			cmd.Cmd = fs.Arg(0)
			cmd.Yield = &ms
			cmd.Timeout = timeout.Milliseconds()
			out, err = invokeChange(ctx, c, "exec_command", commandRequest{ref, cmd}, wait)
		case "receipt":
			out, err = invoke[devReply](ctx, c, "operation_status", ref)
		default:
			name = map[string]string{"write": "write_file", "edit": "edit_file", "patch": "apply_patch"}[op]
			if !allowed(w.Access, name) {
				return workspace.ErrAccess
			}
			limit := workspace.MaxEdit
			if op == "edit" {
				limit = uploadLimit // old and new text share the JSON input
			}
			b, e := readInput(ctx, file, limit)
			if e != nil {
				return e
			}
			switch op {
			case "write":
				text := string(b)
				m.Content = &text
			case "patch":
				m.Patch = string(b)
			case "edit":
				if decodeJSON(b, &m.Edits) != nil {
					return workspace.ErrEdit
				}
			}
			out, err = sendMutation(ctx, c, name, mutationRequest{ref, m})
		}
	}
	if err != nil {
		if op != "task" {
			return errors.New("op_id=" + id + " " + err.Error())
		}
		if name == "cancel" {
			return errors.New("task_id=" + q.ID + " " + err.Error())
		}
		return err
	}
	if op == "task" || op == "receipt" {
		id = ""
	}
	if err := emitDevelopment(out, id); err != nil {
		if name == "cancel" {
			return fmt.Errorf("result output failed for task_id=%s (%w), check task status", q.ID, err)
		}
		return err
	}
	if edit := out.Data.Edit; edit != nil && edit.Failure != "" {
		return errors.New("partial edit; inspect per-file states")
	}
	return nil
}

func emitDevelopment(out devReply, id string) error {
	// A closed output pipe must not exit the CLI before it can tell the
	// caller which receipt to inspect for an already accepted operation.
	brokenPipe := make(chan os.Signal, 1)
	signal.Notify(brokenPipe, syscall.SIGPIPE)
	defer signal.Stop(brokenPipe)
	err := json.NewEncoder(os.Stdout).Encode(out)
	if err != nil && id != "" {
		return fmt.Errorf("result output failed for op_id=%s (%w), do not repeat, reuse the same --dir or REMOTE_DEV_DIR with remote-dev receipt --host %s --root %s --op-id %s", id, err, out.Host, out.Root, id)
	}
	return err
}
