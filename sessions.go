package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"path"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/workspace"
)

const (
	directRoute  = "direct-ssh"
	reverseRoute = "reverse-mtls"
	historyLimit = 64
)

type openOptions struct {
	Host    string          `json:"host"`
	SSH     string          `json:"ssh,omitempty"`
	Worker  string          `json:"worker,omitempty"`
	Reverse bool            `json:"reverse,omitempty"`
	Roots   workspace.Specs `json:"roots,omitempty"`
}

type sessionInfo struct {
	ID         string     `json:"id"`
	Host       string     `json:"host"`
	Route      string     `json:"route"`
	State      string     `json:"state"`
	Opened     time.Time  `json:"opened_at"`
	Ended      *time.Time `json:"ended_at,omitempty"`
	Generation uint64     `json:"generation,omitempty"`
	OS         string     `json:"os,omitempty"`
	Arch       string     `json:"arch,omitempty"`
}

// A session stays bound to its host across transport failures.
// Closing it revokes that binding. Reopening always creates a new ID.
type hubSession struct {
	info     sessionInfo
	ctx      context.Context
	stop     context.CancelFunc
	attached chan struct{}
	live     *link
	sshRoots []string
}

type registry struct {
	mu       sync.RWMutex
	seq      uint64
	byHost   map[string]*hubSession
	history  []sessionInfo
	enrolled map[string]bool
}

func newRegistry(allowed pins) *registry {
	r := &registry{byHost: make(map[string]*hubSession), enrolled: make(map[string]bool)}
	for _, name := range allowed {
		r.enrolled[name] = true
	}
	return r
}

var validWorkerPath = regexp.MustCompile("^(/[a-zA-Z0-9._-]+)*/remote-dev$")

func (h *hub) open(o openOptions) (sessionInfo, error) {
	var zero sessionInfo
	if !validName.MatchString(o.Host) || o.Host == "hub" {
		return zero, errors.New("invalid host name")
	}
	if o.Reverse == (o.SSH != "") {
		return zero, errors.New("choose exactly one of --ssh ALIAS and --reverse")
	}
	r := h.r
	info := sessionInfo{ID: rand.Text(), Host: o.Host, Route: directRoute, State: "connecting", Opened: time.Now()}
	if err := o.Roots.Validate(); err != nil {
		return zero, err
	}
	if o.Reverse {
		if len(o.Roots) > 0 {
			return zero, errors.New("supply --root on the reverse Worker")
		}
		if !r.enrolled[o.Host] || o.Worker != "" {
			return zero, errors.New("reverse requires an enrolled host, an enabled listener and no --worker")
		}
		info.Route, info.State = reverseRoute, "waiting"
	} else {
		if !validAlias.MatchString(o.SSH) || r.enrolled[o.Host] {
			return zero, errors.New("invalid SSH alias or host reserved for reverse access")
		}
		if o.Worker != "" && (!validWorkerPath.MatchString(o.Worker) || path.Clean(o.Worker) != o.Worker) {
			return zero, errors.New("--worker must be an absolute path ending in /remote-dev without shell syntax")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if h.ctx.Err() != nil {
		return zero, errors.New("hub is stopping")
	}
	if prev := r.byHost[o.Host]; prev != nil {
		return zero, fmt.Errorf("host already has session %s", prev.info.ID)
	}
	ctx, stop := context.WithCancel(h.ctx)
	s := &hubSession{info: info, ctx: ctx, stop: stop, sshRoots: workspace.SortedNames(o.Roots)}
	r.byHost[o.Host] = s
	if !o.Reverse {
		h.wg.Go(func() { h.dialSSH(s, o) })
	}
	return info, nil
}

func (h *hub) dialSSH(s *hubSession, o openOptions) {
	delay := time.Second
	for s.ctx.Err() == nil {
		t := sshTransport(s.ctx, h.sshConfig, o.SSH, o.Worker, o.Roots)
		err := h.r.attach(o.Host, s, t)
		if s.ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("SSH host=%s: %q", o.Host, err.Error())
		}
		// Only retry after a successful first connection.
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(30*time.Second, 2*delay)
	}
}

func (r *registry) finishLocked(s *hubSession, state string) sessionInfo {
	delete(r.byHost, s.info.Host)
	now := time.Now()
	s.info.State = state
	s.info.Ended = &now
	s.stop()
	r.history = append(r.history, s.info)
	if len(r.history) > historyLimit {
		r.history = r.history[1:]
	}
	log.Printf("session %s host=%s id=%s", state, s.info.Host, s.info.ID)
	return s.info
}

func (r *registry) shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.byHost {
		r.finishLocked(s, "closed")
	}
}

func (r *registry) sessions(all bool) []sessionInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]sessionInfo, 0, len(r.byHost))
	for _, s := range r.byHost {
		out = append(out, s.info)
	}
	if all {
		out = append(out, r.history...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Opened.Before(out[j].Opened) })
	return out
}

// Look up by immutable ID, even when a host name has since been reused.
func (r *registry) lookupLocked(id string) (sessionInfo, *hubSession, error) {
	for _, s := range r.byHost {
		if s.info.ID == id {
			return s.info, s, nil
		}
	}
	for _, info := range r.history {
		if info.ID == id {
			return info, nil, nil
		}
	}
	return sessionInfo{}, nil, errors.New("unknown session id")
}

func (r *registry) show(id string) (sessionInfo, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	info, _, err := r.lookupLocked(id)
	return info, err
}

func (r *registry) closeSession(id string) (sessionInfo, error) {
	r.mu.Lock()
	info, s, err := r.lookupLocked(id)
	if s == nil {
		r.mu.Unlock()
		return info, err
	}
	// Revoke first, then wait for the worker outside the registry lock.
	done := s.attached
	info = r.finishLocked(s, "closed")
	r.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return sessionInfo{}, errors.New("access revoked, transport shutdown pending")
		}
	}
	return info, nil
}

func (r *registry) get(name string) *link {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.byHost[name]
	if s == nil || s.ctx.Err() != nil {
		return nil
	}
	return s.live
}
func (r *registry) list() inventory {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := inventory{Hosts: make([]status, 0, len(r.byHost))}
	for _, s := range r.byHost {
		if s.ctx.Err() == nil && s.live != nil {
			out.Hosts = append(out.Hosts, s.live.status)
		}
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Host < out.Hosts[j].Host })
	return out
}

// ClientSession.Close waits for outstanding RPCs. Retain the underlying
// connection so we can interrupt a stuck pipe or socket write before that wait.
type workerTransport struct {
	mcp.Transport
	conn mcp.Connection
}

func (t *workerTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, err := t.Transport.Connect(ctx)
	t.conn = c
	return c, err
}

// expected is set by the SSH dialer. A reverse connection needs both a
// verified certificate and an explicit, still-active reverse session.
func (r *registry) attach(name string, expected *hubSession, t mcp.Transport) error {
	r.mu.Lock()
	s := r.byHost[name]
	if s == nil || s.ctx.Err() != nil || expected != nil && expected != s || expected == nil && s.info.Route != reverseRoute {
		r.mu.Unlock()
		return errors.New("no active authorization for this route")
	}
	if s.attached != nil {
		r.mu.Unlock()
		return fmt.Errorf("duplicate host %s", name)
	}
	s.attached = make(chan struct{})
	s.info.State = "connecting"
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		close(s.attached)
		s.attached = nil
		if r.byHost[name] != s {
			return
		}
		s.live = nil
		switch {
		case s.info.Route == directRoute && s.info.Generation == 0:
			r.finishLocked(s, "failed")
		case s.info.Route == directRoute:
			s.info.State = "retrying"
		default:
			s.info.State = "waiting"
		}
	}()
	transport := &workerTransport{Transport: t}
	cs, err := dialMCP(s.ctx, transport)
	if err != nil {
		return err
	}
	defer cs.Close()
	defer transport.conn.Close()
	stop := context.AfterFunc(s.ctx, func() { transport.conn.Close() })
	defer stop()
	p, err := check(s.ctx, cs)
	if err != nil {
		return err
	}
	if s.info.Route == directRoute && !slices.Equal(s.sshRoots, p.Roots) {
		return errors.New("SSH worker project aliases differ from the authorized set")
	}
	r.mu.Lock()
	if r.byHost[name] != s || s.ctx.Err() != nil {
		r.mu.Unlock()
		return errors.New("session ended during handshake")
	}
	r.seq++
	gen := r.seq
	s.info.State, s.info.Generation, s.info.OS, s.info.Arch = "online", gen, p.OS, p.Arch
	live := &link{
		status:  status{name, s.info.Route, gen, p.Instance, p.OS, p.Arch},
		session: cs, workspaces: makeWorkspaces(name, gen, p.Roots),
		workspaceCalls: make(chan struct{}, 4),
	}
	s.live = live
	r.mu.Unlock()
	log.Printf("online host=%s generation=%d", name, gen)
	return live.wait(s.ctx)
}

// MCP 2026-07-28 removed ping. Probe the exact Worker connection we published,
// so a late timeout can never close a replacement route. attach owns Close.
func (l *link) wait(ctx context.Context) error {
	done := make(chan error, 1)
	go func() { done <- l.session.Wait() }()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-ticker.C:
			err := l.heartbeat(ctx)
			if err == nil {
				failures = 0
				continue
			}
			failures++
			if failures == 2 && ctx.Err() == nil {
				return fmt.Errorf("worker %s missed two heartbeats: %w", l.Host, err)
			}
		}
	}
}

// The SDK checks the context before writing, but a write already in progress
// can outlive it. At most two probes can be stuck before attach closes the wire.
func (l *link) heartbeat(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- l.probe(ctx) }()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
