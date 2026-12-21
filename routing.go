package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/release"
	"remote-dev/internal/workspace"
)

const maxFrame = 64 << 10

var version = "0.5.0"

const toolTimeout = 8 * time.Second

func impl(name string) *mcp.Implementation { return &mcp.Implementation{Name: name, Version: version} }

func tool(name, desc string) *mcp.Tool {
	return &mcp.Tool{Name: name, Description: desc, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
}

// IOTransport closes reader and writer separately. Only the reader owns the stream.
type borrowedWriter struct{ io.Writer }

func (borrowedWriter) Close() error { return nil }

func stream(c io.ReadWriteCloser) mcp.Transport {
	return &mcp.IOTransport{Reader: c, Writer: borrowedWriter{c}, MaxLineLength: maxFrame}
}

type empty struct{}

type challenge struct {
	Nonce string `json:"nonce"`
}

type reply struct {
	Nonce    string `json:"nonce"`
	Instance string `json:"instance"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
	Hash     string `json:"hash"`
	Trial    bool   `json:"trial"`
}

var tokenPattern = regexp.MustCompile("^[A-Za-z0-9]{20,64}$")
var platformPattern = regexp.MustCompile("^[a-z0-9_]{1,24}$")

// The probe deliberately exposes no caller-selected path, executable, address or port.
func worker(ctx context.Context, t mcp.Transport, remote *workerRuntime) error {
	s := mcp.NewServer(impl("remote-dev-worker"), nil)
	id := rand.Text()
	var probed atomic.Bool
	mcp.AddTool(s, tool("echo_probe", "Verify one worker instance."),
		func(_ context.Context, _ *mcp.CallToolRequest, in challenge) (*mcp.CallToolResult, reply, error) {
			if !tokenPattern.MatchString(in.Nonce) {
				return nil, reply{}, errors.New("invalid challenge")
			}
			probed.Store(true)
			return nil, reply{in.Nonce, id, runtime.GOOS, runtime.GOARCH, version, runningDigest(), remote != nil && remote.trial}, nil
		})
	w := &projects{pages: workspace.NewPageStore()}
	defer w.close()
	mcp.AddTool(s, &mcp.Tool{Name: "configure", Description: "Replace the authorized projects."}, w.configure)
	slots := make(chan struct{}, 4)
	workerTool(s, w, slots, "read_file", new(workspace.Reader).ReadFile)
	workerTool(s, w, slots, "list_dir", w.pages.ListDir)
	workerTool(s, w, slots, "search_code", w.pages.Search)
	if remote != nil {
		remote.register(s)
	}
	err := s.Run(ctx, t)
	if !probed.Load() && ctx.Err() == nil {
		return errors.New("connection ended before the initial probe")
	}
	return err
}

type configuration struct {
	Grant string          `json:"grant"`
	Roots workspace.Specs `json:"roots,omitempty"`
}

type configured struct {
	Grant    string   `json:"grant"`
	Roots    []string `json:"roots"`
	Rejected bool     `json:"rejected"`
}

type projects struct {
	mu    sync.RWMutex
	roots workspace.Directories
	grant string
	pages *workspace.PageStore
}

func (w *projects) close() { w.mu.Lock(); defer w.mu.Unlock(); w.roots.Close(); w.pages.Close() }

func (w *projects) configure(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
	roots, err := workspace.OpenRoots(in.Roots)
	if err != nil {
		return nil, configured{Rejected: true, Roots: []string{}}, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pages.Reset()
	w.roots.Close()
	w.roots, w.grant = roots, in.Grant
	return nil, configured{in.Grant, workspace.SortedNames(roots), false}, nil
}

func dialMCP(ctx context.Context, t mcp.Transport) (*mcp.ClientSession, error) {
	c := mcp.NewClient(impl("remote-dev-client"), nil)
	handshake, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	return c.Connect(handshake, t, nil)
}

func invoke[T any](ctx context.Context, c *mcp.ClientSession, tool string, params any) (T, error) {
	var out T
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	if workspace.EncodedSize(params) > maxFrame-1024 {
		return out, workspace.ErrTooLarge
	}
	res, err := c.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: params})
	if err != nil {
		return out, err
	}
	if res.IsError {
		if tool != "echo_probe" && len(res.Content) == 1 {
			if t, ok := res.Content[0].(*mcp.TextContent); ok {
				return out, errors.New(t.Text)
			}
		}
		return out, fmt.Errorf("MCP tool %s rejected the request", tool)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(b, &out)
	return out, err
}

func check(ctx context.Context, c *mcp.ClientSession) (reply, error) {
	nonce := rand.Text()
	out, err := invoke[reply](ctx, c, "echo_probe", challenge{nonce})
	if err != nil {
		return reply{}, err
	}
	if err := release.CheckVersion(out.Version); err != nil {
		return reply{}, err
	}
	if len(out.Hash) != 64 {
		return reply{}, errors.New("invalid worker digest")
	}
	if out.Nonce != nonce || !tokenPattern.MatchString(out.Instance) || !platformPattern.MatchString(out.Arch) || !platformPattern.MatchString(out.OS) {
		return reply{}, errors.New("bad probe response")
	}
	return out, nil
}

type target struct {
	Host string `json:"host" jsonschema:"Exact online host name from list_hosts"`
}

type status struct {
	Host       string `json:"host"`
	Route      string `json:"route"`
	Generation uint64 `json:"generation"`
	Instance   string `json:"instance"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
}

type hostPage struct {
	Cursor string `json:"cursor,omitempty" jsonschema:"Pass next_cursor to continue after the last host"`
}

type inventory struct {
	Hosts      []status `json:"hosts"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

func allHosts(ctx context.Context, c *mcp.ClientSession) (inventory, error) {
	out := inventory{Hosts: []status{}}
	var page hostPage
	for {
		resp, err := invoke[inventory](ctx, c, "list_hosts", page)
		if err != nil {
			return inventory{}, err
		}
		out.Hosts = append(out.Hosts, resp.Hosts...)
		if resp.NextCursor == "" {
			return out, nil
		}
		if resp.NextCursor <= page.Cursor {
			return inventory{}, errors.New("invalid inventory cursor")
		}
		page.Cursor = resp.NextCursor
	}
}

type link struct {
	grant string
	status
	session        *mcp.ClientSession
	workspaces     map[string]handleInfo
	workspaceCalls chan struct{}
}

func (l *link) probe(ctx context.Context) error {
	p, err := check(ctx, l.session)
	if err != nil {
		return err
	}
	if p.Instance != l.Instance || p.OS != l.OS || p.Arch != l.Arch {
		return errors.New("worker identity changed")
	}
	return nil
}

func (r *registry) gateway() *mcp.Server {
	s := mcp.NewServer(impl("remote-dev-gateway"), nil)
	mcp.AddTool(s, tool("list_hosts", "List authenticated online development targets in name order. Repeat with next_cursor as cursor while present."),
		func(_ context.Context, _ *mcp.CallToolRequest, page hostPage) (*mcp.CallToolResult, inventory, error) {
			out := r.list()
			for len(out.Hosts) > 0 && out.Hosts[0].Host <= page.Cursor {
				out.Hosts = out.Hosts[1:]
			}
			// Leave space for both MCP's JSON result and its text representation.
			const pageSize = 64
			if len(out.Hosts) > pageSize {
				out.Hosts = out.Hosts[:pageSize]
				out.NextCursor = out.Hosts[pageSize-1].Host
			}
			return nil, out, nil
		})
	mcp.AddTool(s, tool("probe", "Verify an MCP round trip to the specified target. Returns its platform and connection generation."),
		func(ctx context.Context, _ *mcp.CallToolRequest, in target) (*mcp.CallToolResult, status, error) {
			l := r.get(in.Host)
			if l == nil {
				return nil, status{}, errors.New("unknown or offline host")
			}
			if l.probe(ctx) != nil || r.get(in.Host) != l {
				return nil, status{}, errors.New("target disconnected or response invalid, request was not replayed")
			}
			return nil, l.status, nil
		})
	r.workspaceTools(s)
	return s
}
