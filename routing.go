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
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxFrame = 64 << 10
const version = "0.3.0"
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
}

var tokenPattern = regexp.MustCompile("^[A-Za-z0-9]{20,64}$")
var platformPattern = regexp.MustCompile("^[a-z0-9_]{1,24}$")

// The probe deliberately exposes no caller-selected path, executable, address or port.
func worker(ctx context.Context, t mcp.Transport) error {
	s := mcp.NewServer(impl("remote-dev-worker"), nil)
	id := rand.Text()
	var probed atomic.Bool
	mcp.AddTool(s, tool("echo_probe", "Return an opaque challenge, a per-start identifier and the Go platform."),
		func(_ context.Context, _ *mcp.CallToolRequest, in challenge) (*mcp.CallToolResult, reply, error) {
			if !tokenPattern.MatchString(in.Nonce) {
				return nil, reply{}, errors.New("invalid challenge")
			}
			probed.Store(true)
			return nil, reply{in.Nonce, id, runtime.GOOS, runtime.GOARCH}, nil
		})
	err := s.Run(ctx, t)
	if !probed.Load() && ctx.Err() == nil {
		return errors.New("connection ended before the initial probe; check host authorization and session status")
	}
	return err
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
	res, err := c.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: params})
	if err != nil {
		return out, err
	}
	if res.IsError {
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
type inventory struct {
	Hosts []status `json:"hosts"`
}
type link struct {
	status
	session *mcp.ClientSession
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
	mcp.AddTool(s, tool("list_hosts", "List authenticated online development targets, sorted by host name."),
		func(context.Context, *mcp.CallToolRequest, empty) (*mcp.CallToolResult, inventory, error) {
			return nil, r.list(), nil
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
	return s
}
