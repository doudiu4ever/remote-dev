package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"remote-dev/internal/checkpoint"
	"remote-dev/internal/workspace"
)

func gitCLI(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) {
			return errors.New("Git arguments must be valid UTF-8")
		}
	}
	q := checkpoint.Request{Action: args[0]}
	fs := flag.NewFlagSet("git "+q.Action, flag.ContinueOnError)
	dir := fs.String("dir", os.Getenv("REMOTE_DEV_DIR"), "Hub directory")
	host := fs.String("host", "", "target host")
	root := fs.String("root", "", "authorized root")
	workspaceID := fs.String("workspace", "", "require the previously selected workspace handle")
	fs.StringVar(&q.Repo, "repo", "", "repository relative to root")
	fs.StringVar(&q.ID, "checkpoint", "", "checkpoint ID")
	fs.StringVar(&q.Name, "name", "", "checkpoint label")
	fs.StringVar(&q.Path, "path", "", "single file relative to repository")
	fs.StringVar(&q.Cursor, "cursor", "", "next_cursor from a previous page")
	fs.StringVar(&q.Plan, "plan", "", "approved preview digest")
	fs.BoolVar(&q.Confirm, "confirm", false, "confirmed by user")
	out := fs.String("out", "", "new file for complete review materials")
	state := fs.String("state", "", "required state for review")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	// An empty shell substitution must never silently widen the scope
	// or turn off an explicitly requested binding.
	var missing string
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" && f.Name != "name" {
			missing = f.Name
		}
	})
	if missing != "" {
		return fmt.Errorf("empty --%s argument", missing)
	}
	review := q.Action == "review-mcp" || q.Action == "export"
	if *dir == "" || !validName.MatchString(*host) || !validName.MatchString(*root) || fs.NArg() != 0 ||
		(q.Action == "export") != (*out != "") || (!review && (*state != "" || !q.Valid())) ||
		(review && (q != (checkpoint.Request{Action: q.Action, Repo: q.Repo}) || !(checkpoint.Request{Action: "status", Repo: q.Repo}).Valid())) {
		return errors.New(usage)
	}
	var conn net.Conn
	var err error
	if review && *workspaceID != "" {
		conn, err = dialLocalSocket(ctx, *dir, adminName)
		if err == nil {
			err = exchangeReview(ctx, conn, *host, *workspaceID)
			if err != nil {
				conn.Close()
			}
		}
	} else {
		conn, err = localConn(ctx, *dir)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := dialMCP(ctx, stream(conn))
	if err != nil {
		return err
	}
	defer c.Close()
	w, err := invoke[handleInfo](ctx, c, "open_workspace", cliRoot{*host, *root})
	if err != nil {
		return err
	}
	if *workspaceID != "" && w.Workspace != *workspaceID {
		return errors.New("workspace changed; verify target and reopen project")
	}
	if w.Host != *host || w.Root != *root || w.Access != accessExec {
		return workspace.ErrAccess
	}
	if review {
		target := reviewTarget{c, w, q.Repo, *state}
		current, e := target.current(ctx)
		if e != nil {
			return e
		}
		target.state = current.State
		if q.Action == "export" {
			return target.export(ctx, *out)
		}
		server, e := target.server(ctx)
		if e != nil {
			return e
		}
		return server.Run(ctx, &mcp.StdioTransport{})
	}
	reply, err := gitInvoke(ctx, c, w, q)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(reply)
}

func gitInvoke(ctx context.Context, c *mcp.ClientSession, w handleInfo, q checkpoint.Request) (gitReply, error) {
	name := gitToolName(q.Action)
	in := q
	if name != "checkpoint" {
		in.Action = ""
	}
	reply, err := invoke[gitReply](ctx, c, name, gitInput{projectRef{w.Workspace, w.Host}, in})
	var reject *toolRejection
	if errors.As(err, &reject) {
		return gitReply{}, err
	}
	if err != nil || reply.handleInfo != w || !reply.Data.ValidFor(q) {
		if q.Mutating() {
			return gitReply{}, errors.New("outcome_unknown; inspect state before retrying")
		}
		return gitReply{}, errors.New("incomplete Git response")
	}
	return reply, nil
}

// The reviewer receives only this stdio connection, never the development
// socket or the CLI environment. A separate process sandbox must also deny
// local shell access to the Hub account.
type reviewTarget struct {
	c           *mcp.ClientSession
	w           handleInfo
	repo, state string
}

func (t reviewTarget) current(ctx context.Context) (checkpoint.Result, error) {
	out, err := gitInvoke(ctx, t.c, t.w, checkpoint.Request{Action: "status", Repo: t.repo})
	if err != nil {
		return checkpoint.Result{}, err
	}
	if !out.Data.Available || t.state != "" && out.Data.State != t.state {
		return checkpoint.Result{}, errors.New("review state unavailable or changed; restart review")
	}
	return out.Data, nil
}

func (t reviewTarget) server(ctx context.Context) (*mcp.Server, error) {
	s := mcp.NewServer(impl("remote-dev-review"), nil)
	tools, err := t.c.ListTools(ctx, nil)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, tool := range tools.Tools {
		switch tool.Name {
		case "list_dir", "read_file", "search_code", "project_instructions", "git_status", "show_changes":
		default:
			continue
		}
		schema, ok := tool.InputSchema.(map[string]any)
		if !ok {
			return nil, errors.New("invalid review tool schema")
		}
		props, ok := schema["properties"].(map[string]any)
		if !ok {
			return nil, errors.New("missing review tool properties")
		}
		for _, key := range []string{"host", "workspace", "repo"} {
			delete(props, key)
		}
		var required []string
		if fields, ok := schema["required"].([]any); ok {
			for _, field := range fields {
				if k, ok := field.(string); ok && k != "workspace" && k != "host" {
					required = append(required, k)
				}
			}
		}
		delete(schema, "required")
		if len(required) > 0 {
			schema["required"] = required
		}
		tool.Description = "Read-only review of the selected remote project. " + tool.Description
		count++
		s.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]json.RawMessage
			if len(req.Params.Arguments) != 0 && json.Unmarshal(req.Params.Arguments, &args) != nil {
				return nil, workspace.ErrAccess
			}
			if args == nil {
				args = map[string]json.RawMessage{}
			}
			for k := range args {
				if _, ok := props[k]; !ok {
					return nil, workspace.ErrAccess
				}
			}
			args["workspace"], _ = json.Marshal(t.w.Workspace)
			args["host"], _ = json.Marshal(t.w.Host)
			if t.repo != "" && (tool.Name == "git_status" || tool.Name == "show_changes") {
				args["repo"], _ = json.Marshal(t.repo)
			}
			if _, err := t.current(ctx); err != nil {
				return nil, err
			}
			result, err := callWithinFrame(ctx, t.c, tool.Name, args)
			if err != nil {
				return nil, err
			}
			if !result.IsError && (tool.Name == "git_status" || tool.Name == "show_changes") {
				var reply gitReply
				raw, e := json.Marshal(result.StructuredContent)
				if e != nil || json.Unmarshal(raw, &reply) != nil || reply.handleInfo != t.w || reply.Data.State != t.state || !reply.Data.Available {
					return nil, errors.New("Git reply does not match the selected review state")
				}
			}
			if _, err = t.current(ctx); err != nil {
				return nil, err
			}
			return result, nil
		})
	}
	if count != 6 {
		return nil, errors.New("incomplete set of read-only tools")
	}
	return s, nil
}

func (t reviewTarget) collect(ctx context.Context, action string) ([]byte, error) {
	var buf bytes.Buffer
	q := checkpoint.Request{Action: action, Repo: t.repo}
	var digest string
	for {
		reply, err := gitInvoke(ctx, t.c, t.w, q)
		if err != nil {
			return nil, err
		}
		x := reply.Data
		if digest == "" {
			digest = x.Digest
		}
		if x.State != t.state || x.Digest != digest {
			return nil, errors.New("review changed while gathering materials")
		}
		data := []byte(x.Text)
		if x.Base64 {
			data, err = base64.StdEncoding.DecodeString(x.Text)
			if err != nil {
				return nil, err
			}
		}
		buf.Write(data)
		if buf.Len() > x.Bytes || len(data) == 0 && x.Next != "" {
			return nil, errors.New("invalid review page")
		}
		if x.Next == "" {
			if buf.Len() != x.Bytes || fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())) != digest {
				return nil, errors.New("incomplete review materials")
			}
			return buf.Bytes(), nil
		}
		q.Cursor = x.Next
	}
}

func inspectSubmodules(status []byte) (bool, error) {
	var found bool
	for line := range bytes.SplitSeq(status, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var change struct {
			Kind    string `json:"kind"`
			Mode    string `json:"mode"`
			OldMode string `json:"old_mode"`
		}
		if err := json.Unmarshal(line, &change); err != nil || change.Kind == "" {
			return false, errors.New("invalid Git status entry")
		}
		if strings.HasPrefix(change.Kind, "submodule_") || change.Mode == "160000" || change.OldMode == "160000" {
			found = true
		}
	}
	return found, nil
}

func (t reviewTarget) export(ctx context.Context, path string) error {
	status, err := t.collect(ctx, "status")
	if err != nil {
		return err
	}
	modules, err := inspectSubmodules(status)
	if err != nil {
		return err
	}
	changes, err := t.collect(ctx, "changes")
	if err != nil {
		return err
	}
	current, err := t.current(ctx)
	if err != nil {
		return err
	}
	header, err := json.Marshal(map[string]string{"host": t.w.Host, "root": t.w.Root, "repo": t.repo, "head": current.Head, "state": t.state, "branch": current.Branch})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".remote-dev-review-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	for _, b := range [][]byte{header, []byte("\n## Status (JSON lines)\n"), status, changes} {
		if _, err = f.Write(b); err != nil {
			return err
		}
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if _, err = t.current(ctx); err != nil {
		return err
	}
	// Never publish an incomplete report or replace an existing file.
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"state": t.state, "file": path, "inspect_submodules": modules})
}
