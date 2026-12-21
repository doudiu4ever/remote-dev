package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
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
	Host  string          `json:"host"`
	Roots workspace.Specs `json:"roots,omitempty"`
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

type hubSession struct {
	info  sessionInfo
	ctx   context.Context
	stop  context.CancelFunc
	live  *link
	roots workspace.Specs
	// Copy only under the registry lock, for session-bound SSH commands.
	password []byte
	expiry   *time.Timer
}

// A peer lives for one physical connection. An immutable link is published to
// the gateway only after the Worker has applied the current authorization.
type peer struct {
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	close      func()
	base       *link
	ready      bool
	syncFailed bool
	hash       string
	version    string
}

type registry struct {
	mu      sync.RWMutex
	seq     uint64
	dir     string
	devices map[string]device
	peers   map[string]*peer
	trials  map[string]build
	byHost  map[string]*hubSession
	history []sessionInfo
}

func newRegistry(dir string) *registry {
	return &registry{trials: map[string]build{}, dir: dir, byHost: map[string]*hubSession{}, devices: map[string]device{}, peers: map[string]*peer{}}
}

func (r *registry) hasSession(host string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.byHost[host] != nil
}

func (r *registry) onlineLocked(name string) bool {
	p := r.peers[name]
	return p != nil && p.ready && p.ctx.Err() == nil && !r.devices[name].expired()
}

func (r *registry) peer(name string) *peer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.peers[name]
}

func (h *hub) reserve(d device, roots workspace.Specs) (*hubSession, error) {
	if roots == nil {
		roots = d.Roots
	}
	if err := roots.Validate(); err != nil {
		return nil, err
	}
	if !validHost(d.Host) || !d.active() {
		return nil, errors.New("device not registered")
	}
	r := h.r
	r.mu.Lock()
	defer r.mu.Unlock()
	if d.Route == reverseRoute {
		current := r.devices[d.Host]
		if !current.active() || current.ID != d.ID {
			return nil, errors.New("registration changed")
		}
		if current.expired() && (current.NextPin == "" || time.Now().Unix() >= current.NextExpires) {
			return nil, errUntrusted
		}
	}
	if h.ctx.Err() != nil {
		return nil, errors.New("hub is stopping")
	}
	if r.byHost[d.Host] != nil {
		return nil, errors.New("device already has an active session")
	}
	ctx, stop := context.WithCancel(h.ctx)
	s := &hubSession{ctx: ctx, stop: stop, roots: roots, info: sessionInfo{ID: rand.Text(), Opened: time.Now(), Host: d.Host, Route: d.Route, State: "waiting"}}
	if d.Route == directRoute {
		s.info.State = "connecting"
	}
	r.byHost[d.Host] = s
	r.expireWaitingLocked(s)
	return s, nil
}

func (h *hub) open(o openOptions) (sessionInfo, error) {
	d := h.r.snapshot(o.Host)
	if d.Route != reverseRoute || h.ingress == nil {
		return sessionInfo{}, errors.New("reverse device unavailable")
	}
	s, err := h.reserve(d, o.Roots)
	if err != nil {
		return sessionInfo{}, err
	}
	id := s.info.ID
	h.r.mu.RLock()
	p, roots := h.r.peers[o.Host], s.roots
	h.r.mu.RUnlock()
	if p != nil {
		if err = h.r.configure(p, s, roots, true); err != nil {
			h.r.closeSession(id)
			return sessionInfo{}, err
		}
	}
	return h.r.show(id)
}

func (r *registry) change(host string, roots workspace.Specs) (sessionInfo, error) {
	if err := roots.Validate(); err != nil {
		return sessionInfo{}, err
	}
	r.mu.RLock()
	s, p := r.byHost[host], r.peers[host]
	// A trial may have configured a grant that is still awaiting readiness.
	online := s != nil && s.live != nil && r.onlineLocked(host)
	r.mu.RUnlock()
	if !online {
		return sessionInfo{}, errors.New("need an active connected session")
	}
	if err := r.configure(p, s, roots, false); err != nil {
		return sessionInfo{}, err
	}
	return r.show(s.info.ID)
}

var errRootRejected = errors.New("worker rejected project directories")
var errGrantSuperseded = errors.New("session authorization changed")

// Serialize grant changes per transport, without holding the registry lock
// over an RPC. A late response cannot publish a superseded session.
func (r *registry) configure(p *peer, s *hubSession, roots workspace.Specs, initial bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := p.base.Host
	r.mu.RLock()
	stale := r.peers[name] != p
	superseded := r.byHost[name] != s
	duplicate := initial && s != nil && s.live != nil
	r.mu.RUnlock()
	if stale {
		return errors.New("connection changed")
	}
	if superseded {
		return errGrantSuperseded
	}
	if duplicate {
		return nil
	}
	live, err := prepareGrant(p, roots)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peers[name] != p || p.ctx.Err() != nil || r.devices[name].expired() {
		return errors.New("connection changed or expired")
	}
	if r.byHost[name] != s {
		return errGrantSuperseded
	}
	if s == nil {
		return nil
	}
	r.publishLocked(s, roots, live)
	return nil
}

// Serialize with the standby reset issued by closeSession. If close won
// the race, the candidate can become ready without restoring any grant.
func (r *registry) prepareTrial(p *peer, s *hubSession, roots workspace.Specs) (*link, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name := p.base.Host
	r.mu.RLock()
	current := r.peers[name] == p && r.byHost[name] == s && s.ctx.Err() == nil
	r.mu.RUnlock()
	if !current {
		return nil, nil
	}
	return prepareGrant(p, roots)
}

func prepareGrant(p *peer, roots workspace.Specs) (*link, error) {
	grant := rand.Text()
	out, err := control[configured](p, "configure", configuration{grant, roots})
	if out.Rejected {
		return nil, errRootRejected
	}
	if err != nil || out.Grant != grant || !slices.Equal(out.Roots, workspace.SortedNames(roots)) {
		// A rejected directory leaves the previous grant intact. On transport
		// ambiguity drop the peer rather than publishing an uncertain grant.
		p.cancel()
		return nil, errors.New("worker could not apply project authorization")
	}
	return &link{status: p.base.status, session: p.base.session, workspaceCalls: p.base.workspaceCalls, grant: grant}, nil
}

func (r *registry) publishLocked(s *hubSession, roots workspace.Specs, live *link) {
	r.seq++
	live.Generation = r.seq
	live.workspaces = makeWorkspaces(live.Host, r.seq, workspace.SortedNames(roots))
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	s.live, s.roots = live, roots
	s.info.State, s.info.Generation, s.info.OS, s.info.Arch = "online", r.seq, live.OS, live.Arch
	if !r.peers[live.Host].ready {
		s.info.State = "connecting"
	}
}

// A disconnected authorization is recoverable only while at least one
// registered certificate can still reconnect. Recheck the same session at
// expiry in case the device came back or completed a renewal in the meantime.
func (r *registry) expireWaitingLocked(s *hubSession) {
	name := s.info.Host
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	d := r.devices[name]
	if r.byHost[name] != s || r.peers[name] != nil || d.Route != reverseRoute {
		return
	}
	end := d.Expires
	if d.NextPin != "" {
		end = max(end, d.NextExpires)
	}
	left := time.Until(time.Unix(end, 0))
	if left <= 0 {
		r.finishLocked(s, "expired")
		return
	}
	s.expiry = time.AfterFunc(left, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.expireWaitingLocked(s)
	})
}

func (r *registry) finishLocked(s *hubSession, state string) sessionInfo {
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	delete(r.byHost, s.info.Host)
	now := time.Now()
	s.info.Ended = &now
	s.info.State = state
	s.live = nil
	s.stop()
	clear(s.password)
	s.password = nil
	r.history = append(r.history, s.info)
	if len(r.history) > historyLimit {
		r.history = r.history[1:]
	}
	return s.info
}

func (r *registry) shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.byHost {
		r.finishLocked(s, "closed")
	}
	for _, p := range r.peers {
		p.cancel()
	}
}

// A canceled peer can still be in the registry until detach runs. Report
// the same availability as the gateway without changing the saved history.
func (r *registry) sessionViewLocked(s *hubSession) sessionInfo {
	info := s.info
	if info.State == "online" && r.liveLocked(info.Host) == nil {
		info.State = "waiting"
		if info.Route == directRoute {
			info.State = "retrying"
		}
	}
	return info
}

func (r *registry) sessions(all bool) []sessionInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]sessionInfo, 0, len(r.byHost))
	for _, s := range r.byHost {
		out = append(out, r.sessionViewLocked(s))
	}
	if all {
		out = append(out, r.history...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Opened.Before(out[j].Opened) })
	return out
}

func (r *registry) lookupLocked(id string) (sessionInfo, *hubSession, error) {
	for _, s := range r.byHost {
		if s.info.ID == id {
			return r.sessionViewLocked(s), s, nil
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
	p := r.peers[info.Host]
	info = r.finishLocked(s, "closed")
	if p != nil && info.Route == directRoute {
		delete(r.peers, info.Host)
		p.cancel()
	}
	r.mu.Unlock()
	if p != nil && info.Route == reverseRoute {
		// Access is already revoked at the gateway. Release the old handles too.
		go r.configure(p, nil, nil, false)
	}
	return info, nil
}

func (r *registry) get(name string) *link {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.liveLocked(name)
}

func (r *registry) liveLocked(name string) *link {
	if s := r.byHost[name]; s != nil && s.ctx.Err() == nil && r.onlineLocked(name) {
		return s.live
	}
	return nil
}

func (r *registry) list() inventory {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := inventory{Hosts: make([]status, 0, len(r.byHost))}
	for name := range r.byHost {
		if live := r.liveLocked(name); live != nil {
			out.Hosts = append(out.Hosts, live.status)
		}
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Host < out.Hosts[j].Host })
	return out
}

type workerTransport struct {
	mcp.Transport
	conn mcp.Connection
}

func (t *workerTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	c, e := t.Transport.Connect(ctx)
	t.conn = c
	return c, e
}

// A blocked MCP write must not prevent revocation, even before the
// steady-state heartbeat loop is running.
func control[T any](p *peer, op string, in any) (T, error) {
	timer := time.AfterFunc(toolTimeout+time.Second, p.cancel)
	defer timer.Stop()
	return invoke[T](p.ctx, p.base.session, op, in)
}

// The parent owns the connection lifetime. The request may abort setup but
// can finish once the connection is successfully handed to the session.
func connectPeer(parent, request context.Context, d device, t mcp.Transport) (*peer, reply, error) {
	ctx, cancel := context.WithCancel(parent)
	stopRequest := context.AfterFunc(request, cancel)
	defer stopRequest()
	transport := &workerTransport{Transport: t}
	cs, err := dialMCP(ctx, transport)
	if err != nil {
		cancel()
		return nil, reply{}, err
	}
	stop := context.AfterFunc(ctx, func() { transport.conn.Close() })
	closePeer := func() {
		if stop() {
			transport.conn.Close()
		}
		cancel()
		cs.Close()
	}
	v, err := check(ctx, cs)
	if err != nil {
		closePeer()
		return nil, reply{}, err
	}
	p := &peer{ctx: ctx, cancel: cancel, close: closePeer, hash: v.Hash, version: v.Version,
		base: &link{status: status{d.Host, d.Route, 0, v.Instance, v.OS, v.Arch}, session: cs, workspaceCalls: make(chan struct{}, 4)}}
	return p, v, nil
}

func (r *registry) detach(p *peer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := p.base.Host
	if r.peers[name] != p {
		return false
	}
	delete(r.peers, name)
	if s := r.byHost[name]; s != nil {
		s.live = nil
		s.info.State = "waiting"
		if s.info.Route == directRoute {
			s.info.State = "retrying"
		} else {
			r.expireWaitingLocked(s)
		}
	}
	return true
}

func (h *hub) attach(parent context.Context, d device, expected *hubSession, t mcp.Transport, release func()) error {
	p, v, err := connectPeer(parent, parent, d, t)
	if err != nil {
		return err
	}
	defer p.close()
	name := d.Host
	r := h.r
	r.mu.Lock()
	s := r.byHost[name]
	current := r.devices[name]
	got := build{v.Hash, v.Version}
	if r.peers[name] != nil || p.ctx.Err() != nil || expected != nil && s != expected ||
		expected == nil && (!current.accepts(d.Pin) || v.Trial && r.trials[name] != got) {
		r.mu.Unlock()
		return errors.New("duplicate or unauthorized connection or unexpected build")
	}
	r.peers[name] = p
	var roots workspace.Specs
	if s != nil {
		roots = s.roots
	}
	r.mu.Unlock()
	// The registry now enforces one authenticated connection per device.
	// Standby connections must not consume the listener's handshake budget.
	if release != nil {
		release()
	}
	defer r.detach(p)
	var candidate *link
	if s != nil {
		if v.Trial {
			// A failed restoration must leave both the prior authorization and
			// committed entry point intact. Publish only after explicit confirmation.
			candidate, err = r.prepareTrial(p, s, roots)
			if err != nil {
				return err
			}
		} else if err := r.configure(p, s, roots, true); err != nil {
			if expected != nil || !(errors.Is(err, errRootRejected) || errors.Is(err, errGrantSuperseded)) {
				return err
			}
			// A session closed or replaced during restore no longer owns
			// this connection. Only finish an unchanged, rejected session.
			r.mu.Lock()
			if r.byHost[name] == s {
				r.finishLocked(s, "failed")
			}
			r.mu.Unlock()
		}
	}
	var confirmed readiness
	if expected == nil {
		r.mu.Lock()
		current = r.devices[name]
		if r.peers[name] != p || !current.accepts(d.Pin) || v.Trial && (r.trials[name] != got || current.Arch != v.Arch) {
			r.mu.Unlock()
			return errors.New("device or upgrade no longer active")
		}
		// Before allowing a rename, durably prepare the exact candidate while
		// retaining the last confirmed version as the published value.
		if v.Trial {
			current.PendingBuild = &got
			if err := r.saveLocked(current); err != nil {
				r.mu.Unlock()
				return err
			}
		}
		r.mu.Unlock()
		confirmed, err = control[readiness](p, "ready", readyRequest{Build: got, Sync: current.PendingBuild != nil})
		if err != nil || !confirmed.OK {
			return errors.New("Worker did not confirm readiness")
		}
	}
	r.mu.Lock()
	if expected == nil {
		p.syncFailed = confirmed.SyncFailed
		current = r.devices[name]
		if r.peers[name] != p || !current.active() || current.expired() || p.ctx.Err() != nil {
			r.mu.Unlock()
			return errors.New("registration changed or expired during setup")
		}
		if err := r.confirmBuildLocked(current, v, confirmed.SyncFailed); err != nil {
			r.mu.Unlock()
			return err
		}
		h.wg.Go(func() { h.maintain(p) })
	}
	if candidate != nil && r.byHost[name] == s && r.peers[name] == p && p.ctx.Err() == nil {
		r.publishLocked(s, roots, candidate)
	}
	p.ready = true
	if current := r.byHost[name]; r.peers[name] == p && current != nil && current.live != nil {
		current.info.State = "online"
	}
	r.mu.Unlock()
	log.Printf("connected host=%s route=%s", name, d.Route)
	return p.base.wait(p.ctx, heartbeatInterval(h.ca.Life))
}

// After a prepared transition either known executable can reconnect. A full
// disk during final bookkeeping must not lock out a previously recorded build.
// The next database write or authenticated reconnect clears the pending record.
func (r *registry) confirmBuildLocked(d device, v reply, syncFailed bool) error {
	unchanged := d.Arch == v.Arch && d.Version == v.Version && d.Build == v.Hash
	if unchanged && d.PendingBuild == nil {
		return nil
	}
	known := d.PendingBuild != nil && (unchanged || *d.PendingBuild == (build{v.Hash, v.Version}))
	d.Arch, d.Version, d.Build = v.Arch, v.Version, v.Hash
	// A visible upgrade with an unconfirmed directory sync needs another
	// sync on reconnect, including after a Hub restart.
	if !syncFailed {
		d.PendingBuild = nil
	}
	if err := r.saveLocked(d); err != nil {
		if !known {
			return err
		}
		log.Printf("confirmed host=%s, deferring upgrade record cleanup: %v", d.Host, err)
		r.devices[d.Host] = d
	}
	return nil
}

// Scale both sides of a reverse connection to the issued lifetime so
// silent transport loss cannot consume the entire renewal window.
func heartbeatInterval(life time.Duration) time.Duration {
	if life <= 0 {
		return 15 * time.Second
	}
	return min(15*time.Second, max(time.Second, life/24))
}

// MCP 2026-07-28 removed ping. Probe the exact Worker connection we published,
// so a late timeout can never close a replacement route. attach owns Close.
func (l *link) wait(ctx context.Context, interval time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- l.session.Wait() }()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-ticker.C:
			err := l.heartbeat(ctx, min(interval, toolTimeout))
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
func (l *link) heartbeat(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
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
