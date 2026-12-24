package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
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

var version = "0.8.0"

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

// The MCP server may wait for a blocked handler after the SSH pipe closes.
// End the grant's lifetime as soon as the input stream ends.
type workerInput struct {
	io.ReadCloser
	disconnected context.CancelCauseFunc
}

func (r workerInput) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err != nil {
		r.disconnected(err)
	}
	return n, err
}

type workerOutput struct {
	borrowedWriter
	disconnected context.CancelCauseFunc
}

func (w workerOutput) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err != nil {
		w.disconnected(err)
	}
	return n, err
}

func stdioWorker(ctx context.Context, in io.ReadCloser, out io.Writer) error {
	ctx, disconnect := context.WithCancelCause(ctx)
	defer disconnect(nil)
	err := worker(ctx, &mcp.IOTransport{
		Reader: workerInput{in, disconnect}, Writer: workerOutput{borrowedWriter{out}, disconnect}, MaxLineLength: maxFrame,
	}, nil)
	if errors.Is(err, context.Canceled) {
		if errors.Is(context.Cause(ctx), io.EOF) {
			return nil
		}
		return context.Cause(ctx)
	}
	return err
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
	// SSH may keep both pipes open after the Hub has abandoned this route.
	// Allow three maximum heartbeat intervals plus a probe timeout.
	const sshIdle = 54 * time.Second
	var expiry *time.Timer
	ctx, cancel := context.WithCancel(ctx)
	if remote == nil {
		expiry = time.AfterFunc(sshIdle, cancel)
		defer expiry.Stop()
	}
	mcp.AddTool(s, tool("echo_probe", "Verify one worker instance."),
		func(_ context.Context, _ *mcp.CallToolRequest, in challenge) (*mcp.CallToolResult, reply, error) {
			if !tokenPattern.MatchString(in.Nonce) {
				return nil, reply{}, errors.New("invalid challenge")
			}
			probed.Store(true)
			if expiry != nil {
				expiry.Reset(sshIdle)
			}
			return nil, reply{in.Nonce, id, runtime.GOOS, runtime.GOARCH, version, runningDigest(), remote != nil && remote.trial}, nil
		})
	w := newProjects(ctx, remote)
	defer func() {
		// Let disconnected calls release their old roots in the background.
		// Management and update handlers have already returned from Run.
		if w.draining.Load() && remote != nil && remote.cleanup != nil {
			remote.cleanup.Go(w.close)
		} else {
			w.close()
		}
	}()
	defer cancel() // stop command groups before trying to acquire the workspace lock
	mcp.AddTool(s, &mcp.Tool{Name: "configure", Description: "Replace the authorized projects."}, w.configure)
	workerTool(s, w, "read_file", new(workspace.Reader).ReadFile)
	workerTool(s, w, "list_dir", w.pages.ListDir)
	workerTool(s, w, "search_code", w.pages.Search)
	workerTool(s, w, "project_instructions", workspace.Instructions)
	registerGitWorker(s, w)
	registerWorkerDevelopment(s, w)
	mcp.AddTool(s, &mcp.Tool{Name: "revoke_keeper", Description: "Stop a previously closed recovery scope on this device."},
		func(ctx context.Context, _ *mcp.CallToolRequest, prev recovery) (*mcp.CallToolResult, ack, error) {
			err := finishKeeper(ctx, prev, "expire")
			return nil, ack{OK: err == nil}, err
		})
	mcp.AddTool(s, &mcp.Tool{Name: "retire_keeper", Description: "Release inactive records of the previous build after upgrade."},
		func(ctx context.Context, _ *mcp.CallToolRequest, prev recovery) (*mcp.CallToolResult, ack, error) {
			err := retireKeeper(ctx, prev)
			return nil, ack{OK: err == nil}, err
		})
	mcp.AddTool(s, tool("retained_jobs", "Check running terminals and retained commands before changing build."),
		func(ctx context.Context, _ *mcp.CallToolRequest, in retainedCheck) (*mcp.CallToolResult, retainedIDs, error) {
			ctx, cancel := context.WithTimeout(ctx, toolTimeout*3/4)
			defer cancel()
			if in.Snapshot {
				if !w.mu.TryRLock() {
					return nil, retainedIDs{}, workspace.ErrBusy
				}
				defer w.mu.RUnlock()
			} else {
				if !tryExclusive(ctx, &w.mu) {
					return nil, retainedIDs{}, workspace.ErrBusy
				}
				defer w.mu.Unlock()
			}
			if w.dev == nil || w.grant != in.Grant || w.dev.access != accessExec {
				return nil, retainedIDs{}, workspace.ErrAccess
			}
			if in.Snapshot {
				ids, err := w.dev.keep.running(ctx, false)
				return nil, retainedIDs{IDs: append([]string{}, ids...)}, err
			}
			// A timed-out MCP call may still arrive after this check. Fence
			// its generation while holding the same lock used by develop.
			w.dev.minStart.Store(max(w.dev.minStart.Load(), in.Generation))
			if !w.dev.keep.active() {
				return nil, retainedIDs{IDs: []string{}}, nil
			}
			v, e := w.dev.keep.call(ctx, keeperRequest{Control: "running", MinStart: w.dev.minStart.Load()})
			return nil, retainedIDs{IDs: append([]string{}, v.Running...)}, e
		})
	if remote != nil {
		remote.register(s)
	}
	var err error
	if remote == nil {
		// Do not wait for a blocked stdio transport before reaping jobs.
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx, t) }()
		select {
		case err = <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	} else {
		err = s.Run(ctx, t)
	}
	if !probed.Load() && ctx.Err() == nil {
		return errors.New("connection ended before the initial probe")
	}
	return err
}

type configuration struct {
	Recovery *recovery       `json:"recovery,omitempty"`
	Revoke   bool            `json:"revoke,omitempty"`
	Access   string          `json:"access,omitempty"`
	Force    bool            `json:"force,omitempty"`
	Grant    string          `json:"grant"`
	Roots    workspace.Specs `json:"roots,omitempty"`
}

type configured struct {
	StopFailed      bool     `json:"stop_failed,omitempty"`
	NeedsSupervisor bool     `json:"needs_supervisor,omitempty"`
	Access          string   `json:"access,omitempty"`
	Running         []string `json:"running,omitempty"`
	Grant           string   `json:"grant"`
	Roots           []string `json:"roots"`
	Rejected        bool     `json:"rejected"`
	Retryable       bool     `json:"retryable,omitempty"`
}

type projectSlots struct {
	regular, cancellation chan struct{}
}

func newProjectSlots() projectSlots {
	return projectSlots{make(chan struct{}, 4), make(chan struct{}, 1)}
}

type projects struct {
	slots           projectSlots
	reverse         bool
	draining        atomic.Bool
	lifetime        context.Context
	validating      *atomic.Bool
	closed          bool
	needsSupervisor bool
	dev             *development
	mu              sync.RWMutex
	roots           workspace.Directories
	grant           string
	pages           *workspace.PageStore
}

func newProjects(ctx context.Context, remote *workerRuntime) *projects {
	w := &projects{lifetime: ctx, pages: workspace.NewPageStore()}
	if remote != nil {
		w.reverse = true
		w.slots = remote.slots
		w.needsSupervisor = remote.needsSupervisor
		w.validating = remote.validating
	}
	if w.slots.regular == nil {
		w.slots = newProjectSlots()
	}
	if w.validating == nil {
		w.validating = new(atomic.Bool)
	}
	return w
}

func (w *projects) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.dev != nil {
		w.dev.keep.detach()
	}
	if err := w.revokeLocked(); err != nil {
		log.Print(err)
	}
	w.pages.Close()
}

func (w *projects) revokeLocked() error {
	var err error
	if w.dev != nil {
		err = w.dev.revoke()
		w.dev = nil
	}
	w.roots.Close()
	w.roots, w.grant = nil, ""
	return err
}

// The reverse transport stays on standby. Invalidate the grant before
// waiting for readers, then drain it even if the caller stopped waiting.
func (w *projects) revoke(grant string) configured {
	w.mu.RLock()
	var keeperErr error
	if w.dev != nil {
		w.dev.cancel()
		keeperErr = w.dev.keep.revoke()
	}
	w.mu.RUnlock()
	// A disconnected project call can hold its read lock until a syscall
	// returns. Let Run finish and leave the old roots to projects.close.
	// Only loss of the transport ends this wait, not a cancelled RPC.
	if !tryExclusive(w.lifetime, &w.mu) {
		return configured{Rejected: true, StopFailed: true, Roots: []string{}}
	}
	defer w.mu.Unlock()
	if w.closed {
		return configured{Rejected: true, Retryable: true, Roots: []string{}}
	}
	err := w.revokeLocked()
	w.pages.Reset()
	return configured{Grant: grant, Roots: []string{}, Access: accessRead, StopFailed: err != nil || keeperErr != nil}
}

// Directory lookup can block in the kernel. Leave time for a definite
// rejection before the Hub drops a connection with an ambiguous grant.
// Only the caller can publish handles. A late lookup closes its own result.
func (w *projects) validateRoots(ctx context.Context, specs workspace.Specs, identify bool) (roots workspace.Directories, identity string, retryable bool) {
	if len(specs) == 0 {
		return workspace.Directories{}, digest(nil), false
	}
	if !w.validating.CompareAndSwap(false, true) {
		return nil, "", true
	}
	type result struct {
		roots    workspace.Directories
		identity string
		err      error
	}
	ready := make(chan result)
	go func() {
		roots, err := workspace.OpenRoots(specs)
		var id string
		if err == nil && identify {
			id, err = rootIdentity(roots)
			if err != nil {
				roots.Close()
				roots = nil
				err = workspace.ErrBusy
			}
		}
		w.validating.Store(false)
		select {
		case ready <- result{roots, id, err}:
		case <-ctx.Done():
			roots.Close()
		}
	}()
	select {
	case <-ctx.Done():
		return nil, "", true
	case out := <-ready:
		if ctx.Err() != nil {
			out.roots.Close()
			return nil, "", true
		}
		return out.roots, out.identity, errors.Is(out.err, context.DeadlineExceeded) || errors.Is(out.err, workspace.ErrBusy)
	}
}

func (w *projects) configure(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
	if in.Access == "" {
		in.Access = accessRead
	}
	if in.Grant == "" || (in.Access != accessRead && in.Access != accessWrite && in.Access != accessExec) {
		return nil, configured{Rejected: true, Roots: []string{}}, nil
	}
	if in.Revoke {
		if !in.Force || in.Access != accessRead || len(in.Roots) != 0 {
			return nil, configured{Rejected: true, Roots: []string{}}, nil
		}
		return nil, w.revoke(in.Grant), nil
	}
	if in.Access == accessExec && w.needsSupervisor {
		return nil, configured{Rejected: true, NeedsSupervisor: true, Roots: []string{}}, nil
	}
	return nil, w.replace(ctx, in), nil
}

// Only ordinary replacements are blocked by a running task. Caller holds
// at least the workspace read lock.
func (w *projects) blockers(ctx context.Context, final bool) ([]string, error) {
	if w.dev == nil {
		return nil, nil
	}
	kept, err := w.dev.keep.running(ctx, final)
	return append(w.dev.tasks.Running(), kept...), err
}

// Do not queue writers behind a stalled reader. Cancellation and revoke
// must still be able to take the read lock.
func tryExclusive(ctx context.Context, mu *sync.RWMutex) bool {
	for ctx.Err() == nil {
		if mu.TryLock() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	return false
}

func (w *projects) replace(ctx context.Context, in configuration) configured {
	rejection := configured{Rejected: true, Roots: []string{}}
	ctx, cancel := context.WithTimeout(ctx, toolTimeout*3/4)
	defer cancel()
	// Reject a known conflict before opening a potentially slow directory.
	if !in.Force {
		w.mu.RLock()
		var err error
		rejection.Running, err = w.blockers(ctx, false)
		rejection.Retryable = err != nil
		w.mu.RUnlock()
		if rejection.Retryable || len(rejection.Running) != 0 {
			return rejection
		}
	}
	roots, identity, retryable := w.validateRoots(ctx, in.Roots, in.Recovery != nil)
	if roots == nil {
		rejection.Retryable = retryable
		return rejection
	}
	// Keep reads and cancellation available until exclusive access is
	// possible. Only a successful switch transfers ownership of roots.
	defer func() { roots.Close() }()
	for !w.mu.TryLock() {
		if !in.Force && w.mu.TryRLock() {
			var err error
			rejection.Running, err = w.blockers(ctx, false)
			rejection.Retryable = err != nil
			w.mu.RUnlock()
			if rejection.Retryable || len(rejection.Running) != 0 {
				return rejection
			}
		}
		select {
		case <-ctx.Done():
			rejection.Retryable = true
			return rejection
		case <-time.After(20 * time.Millisecond):
		}
	}
	defer w.mu.Unlock()
	if w.closed || ctx.Err() != nil {
		rejection.Retryable = true
		return rejection
	}
	// A lost first bind reply leaves an idle keeper without a local
	// owner. Recover that same binding before checking and stopping the
	// old grant. Never start a keeper just to replace a project.
	if w.dev != nil && w.dev.keep.Key != "" && !w.dev.keep.active() {
		if err := w.dev.keep.attach(ctx, false); err != nil {
			rejection.Retryable = true
			return rejection
		}
	}
	// A command may have started during validation or lock acquisition.
	if !in.Force {
		if ids, err := w.blockers(ctx, true); len(ids) != 0 || err != nil {
			rejection.Retryable = err != nil
			rejection.Running = ids
			return rejection
		}
	}
	next := newDevelopment(w.lifetime, in.Access)
	if in.Recovery != nil {
		if in.Access != accessExec || !in.Recovery.valid() {
			next.cancel()
			return rejection
		}
		if err := next.keep.connect(ctx, *in.Recovery, roots, identity, w.lifetime); err != nil {
			next.keep.detach()
			next.cancel()
			rejection.Retryable = !errors.Is(err, errRootRejected)
			return rejection
		}
	}
	if w.dev != nil {
		if err := w.dev.stop(ctx); err != nil {
			next.keep.detach()
			next.cancel()
			rejection.StopFailed = true
			return rejection
		}
		w.dev.release()
	}
	w.pages.Reset()
	w.roots.Close()
	w.roots, w.grant, roots = roots, in.Grant, nil
	w.dev = next
	return configured{Grant: in.Grant, Roots: workspace.SortedNames(w.roots), Access: in.Access}
}

func dialMCP(ctx context.Context, t mcp.Transport) (*mcp.ClientSession, error) {
	c := mcp.NewClient(impl("remote-dev-client"), nil)
	handshake, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	return c.Connect(handshake, t, nil)
}

func invoke[T any](ctx context.Context, c *mcp.ClientSession, tool string, params any) (T, error) {
	return invokeWithin[T](ctx, c, tool, params, toolTimeout)
}

// A tool rejection is a confirmed response, distinct from a lost RPC reply.
type toolRejection struct{ error }

// Apply the transport budget after adding any fixed routing fields.
func callWithinFrame(ctx context.Context, c *mcp.ClientSession, tool string, params any) (*mcp.CallToolResult, error) {
	if workspace.EncodedSize(params) > maxFrame-1024 {
		return nil, workspace.ErrTooLarge
	}
	return c.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: params})
}

func invokeWithin[T any](ctx context.Context, c *mcp.ClientSession, tool string, params any, wait time.Duration) (T, error) {
	var out T
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	res, err := callWithinFrame(ctx, c, tool, params)
	if err != nil {
		return out, err
	}
	if res.IsError {
		if tool != "echo_probe" && len(res.Content) == 1 {
			if t, ok := res.Content[0].(*mcp.TextContent); ok {
				return out, &toolRejection{errors.New(t.Text)}
			}
		}
		return out, &toolRejection{fmt.Errorf("MCP tool %s rejected the request", tool)}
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
	recovery        *recovery
	upgrading       atomic.Bool
	starts          atomic.Int32
	startGeneration atomic.Uint64
	access          string
	grant           string
	status
	session        *mcp.ClientSession
	workspaces     map[string]handleInfo
	workspaceCalls chan struct{}
	cancelCalls    chan struct{}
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
	r.guideTool(s)
	r.gitTools(s)
	r.developmentTools(s)
	return s
}
