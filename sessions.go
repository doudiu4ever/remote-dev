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
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

const (
	directRoute  = "direct-ssh"
	reverseRoute = "reverse-mtls"
	historyLimit = 64
)

const (
	accessRead  = "read"
	accessWrite = "write"
	accessExec  = "exec"
)

type openOptions struct {
	Offline time.Duration   `json:"offline,omitempty"`
	Access  string          `json:"access,omitempty"`
	Host    string          `json:"host"`
	Roots   workspace.Specs `json:"roots,omitempty"`
}

type sessionInfo struct {
	Offline    string     `json:"offline,omitempty"`
	Access     string     `json:"access"`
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
	recovery atomic.Pointer[recovery]
	epoch    atomic.Uint64
	info     sessionInfo
	ctx      context.Context
	stop     context.CancelFunc
	live     *link
	roots    workspace.Specs
	// Copy only under the registry lock, for session-bound SSH commands.
	password []byte
	expiry   *time.Timer
}

// A peer lives for one physical connection. An immutable link is published to
// the gateway only after the Worker has applied the current authorization.
type peer struct {
	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	close         func()
	base          *link
	ready         bool
	revokePending bool   // protected by registry.mu, consumed under peer.mu
	revoking      bool   // revokePendingLocked owns an in-flight RPC under peer.mu
	execSession   string // published execution grant awaiting cleanup, protected by registry.mu
	syncFailed    bool
	hash          string
	version       string
}

type closedScope struct {
	id    string
	lease *recovery
}

type registry struct {
	closedScopes map[string]closedScope // device ID, memory only
	retiring     sync.WaitGroup
	stopping     bool
	mu           sync.RWMutex
	seq          uint64
	dir          string
	devices      map[string]device
	peers        map[string]*peer
	trials       map[string]build
	byHost       map[string]*hubSession
	history      []sessionInfo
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
	return h.reserveAccess(d, roots, accessRead, 0)
}

func (h *hub) reserveAccess(d device, roots workspace.Specs, access string, offline time.Duration) (*hubSession, error) {
	if access == "" {
		access = accessRead
	}
	if access != accessRead && access != accessWrite && access != accessExec {
		return nil, errors.New("invalid session access")
	}
	if offline != 0 && (access != accessExec || offline < time.Second) {
		return nil, errors.New("offline retention needs --exec and at least 1s")
	}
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
	if r.stopping || h.ctx.Err() != nil {
		return nil, errors.New("hub is stopping")
	}
	if r.byHost[d.Host] != nil {
		return nil, errors.New("device already has an active session")
	}
	ctx, stop := context.WithCancel(h.ctx)
	s := &hubSession{ctx: ctx, stop: stop, roots: roots, info: sessionInfo{Access: access, ID: rand.Text(), Opened: time.Now(), Host: d.Host, Route: d.Route, State: "waiting"}}
	if access == accessExec {
		if offline == 0 {
			offline = 30 * time.Minute
		}
		s.info.Offline = offline.String()
		s.recovery.Store(&recovery{Host: d.Host, Key: rand.Text(), Offline: offline})
	}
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
	s, err := h.reserveAccess(d, o.Roots, o.Access, o.Offline)
	if err != nil {
		return sessionInfo{}, err
	}
	id := s.info.ID
	h.r.mu.RLock()
	p, roots := h.r.peers[o.Host], s.roots
	h.r.mu.RUnlock()
	if p != nil {
		if err = h.r.setGrant(p, s, roots, openGrant); err != nil {
			h.r.closeSession(id)
			return sessionInfo{}, err
		}
	}
	return h.r.show(id)
}

func (r *registry) change(host string, roots workspace.Specs) (sessionInfo, error) {
	return r.changeRoots(host, roots, false)
}

func (r *registry) changeRoots(host string, roots workspace.Specs, force bool) (sessionInfo, error) {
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
	action := replaceRoots
	if force {
		action = forceReplaceRoots
	}
	if err := r.setGrant(p, s, roots, action); err != nil {
		return sessionInfo{}, err
	}
	return r.show(s.info.ID)
}

var errRootRejected = errors.New("worker rejected project directories")
var errRootBusy = errors.New("worker rejected project directories while busy or timed out; retry")
var errSupervisor = errors.New("execution requires restarting the upgraded reverse supervisor under a reaping init (not as PID 1)")
var errGrantSuperseded = errors.New("session authorization changed")

type grantAction uint8

const (
	replaceRoots grantAction = iota
	forceReplaceRoots
	openGrant
)

func (r *registry) resetPeer(p *peer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return r.revokePendingLocked(p)
}

func (p *peer) reportUnconfirmed(id string) {
	if id == "" {
		return
	}
	message := "reverse command termination unconfirmed. If commands were running, check the remote processes."
	if p.base.Route == directRoute {
		message = sshCleanupNotice
	}
	log.Printf("host=%s session=%s %s", p.base.Host, id, message)
}

func (r *registry) confirmClosed(deviceID, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id != "" && r.closedScopes[deviceID].id == id {
		delete(r.closedScopes, deviceID)
	}
}

// Run on the authenticated device, before publishing any new grant. A
// closed scope has a unique key and can only be stopped, never rebound.
func (r *registry) deliverClosed(p *peer, deviceID string) error {
	r.mu.RLock()
	scope, ok := r.closedScopes[deviceID]
	r.mu.RUnlock()
	if !ok {
		return nil
	}
	out, err := control[ack](p, "revoke_keeper", scope.lease)
	if err != nil || !out.OK {
		p.reportUnconfirmed(scope.id)
		p.cancel()
		return errors.New("could not confirm previous keeper revocation")
	}
	r.confirmClosed(deviceID, scope.id)
	return nil
}

// Caller holds p.mu across the reset and any subsequent grant.
func (r *registry) revokePendingLocked(p *peer) error {
	name := p.base.Host
	// A new session may have reserved this host before the asynchronous
	// reset runs. Whichever request gets the peer first must revoke the
	// closed session before attempting any replacement grant.
	r.mu.Lock()
	if r.peers[name] != p {
		r.mu.Unlock()
		return nil
	}
	deviceID := r.devices[name].ID
	revoke := p.revokePending
	p.revokePending = false
	id := p.execSession
	if revoke {
		// This RPC owns the report even if detach races the response.
		p.revoking = true
		defer func() {
			r.mu.Lock()
			p.revoking = false
			r.mu.Unlock()
		}()
		p.execSession = ""
	}
	r.mu.Unlock()
	if !revoke {
		return r.deliverClosed(p, deviceID)
	}
	_, err := prepareGrant(p, configuration{Access: accessRead, Force: true, Revoke: true})
	if errors.Is(err, jobs.ErrStop) {
		log.Printf("host=%s session=%s %v", name, id, jobs.ErrStop)
		return nil
	}
	if err != nil {
		p.reportUnconfirmed(id)
		return err
	}
	r.confirmClosed(deviceID, id)
	return r.deliverClosed(p, deviceID)
}

// Serialize grant changes per transport without holding the registry lock
// over an RPC. A late response cannot publish a superseded session.
func (r *registry) setGrant(p *peer, s *hubSession, roots workspace.Specs, action grantAction) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := r.revokePendingLocked(p); err != nil {
		return err
	}
	name := p.base.Host
	r.mu.RLock()
	stale := r.peers[name] != p
	superseded := r.byHost[name] != s
	duplicate := action == openGrant && s.live != nil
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
	live, err := prepareGrant(p, configuration{Recovery: s.nextRecovery(action != openGrant, p.hash), Roots: roots, Access: s.info.Access, Force: action == openGrant || action == forceReplaceRoots})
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
	return prepareGrant(p, configuration{Recovery: s.nextRecovery(true, p.hash), Roots: roots, Access: s.info.Access, Force: true})
}

func prepareGrant(p *peer, req configuration) (*link, error) {
	req.Grant = rand.Text()
	out, err := control[configured](p, "configure", req)
	if out.Rejected {
		if out.StopFailed {
			return nil, jobs.ErrStop
		}
		if out.NeedsSupervisor {
			return nil, errSupervisor
		}
		if len(out.Running) > 0 {
			for _, id := range out.Running {
				if !validTaskID(id) {
					return nil, errRootRejected
				}
			}
			if out.Retryable {
				return nil, fmt.Errorf("%w; known running tasks %v", errRootBusy, out.Running)
			}
			return nil, fmt.Errorf("running tasks %v; cancel or use --force", out.Running)
		}
		// Only a definitive directory rejection ends automatic reconnect.
		if out.Retryable {
			return nil, errRootBusy
		}
		return nil, errRootRejected
	}
	if err != nil || out.Access != req.Access || out.Grant != req.Grant || !slices.Equal(out.Roots, workspace.SortedNames(req.Roots)) {
		// A rejected directory leaves the previous grant intact. On transport
		// ambiguity drop the peer rather than publishing an uncertain grant.
		p.cancel()
		return nil, errors.New("worker could not apply project authorization")
	}
	if out.StopFailed {
		return nil, jobs.ErrStop
	}
	return &link{recovery: req.Recovery, access: req.Access, status: p.base.status, session: p.base.session, workspaceCalls: p.base.workspaceCalls, cancelCalls: p.base.cancelCalls, grant: req.Grant}, nil
}

func (r *registry) publishLocked(s *hubSession, roots workspace.Specs, live *link) {
	r.seq++
	live.Generation = r.seq
	prev := s.recovery.Swap(live.recovery)
	if prev != nil && prev.Epoch != 0 && live.recovery != nil && prev.buildHash != live.recovery.buildHash {
		// Both SSH handoff and reverse trial publish after commit. An
		// unsuccessful candidate must leave the previous records intact.
		p := r.peers[live.Host]
		r.retiring.Go(func() {
			out, err := invoke[ack](p.ctx, p.base.session, "retire_keeper", prev)
			if err != nil || !out.OK {
				log.Printf("host=%s previous keeper cleanup unconfirmed, offline limit applies", live.Host)
			}
		})
	}
	live.workspaces = makeWorkspaces(live.Host, r.seq, workspace.SortedNames(roots), live.access)
	if s.expiry != nil {
		s.expiry.Stop()
		s.expiry = nil
	}
	s.live, s.roots = live, roots
	s.info.State, s.info.Generation, s.info.OS, s.info.Arch = "online", r.seq, live.OS, live.Arch
	p := r.peers[live.Host]
	if live.access == accessExec {
		p.execSession = s.info.ID
	}
	if !p.ready {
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
	// At most one published scope per device can await delivery because
	// the next authenticated grant must first confirm the previous one.
	d := r.devices[s.info.Host]
	if lease := s.recovery.Load(); !r.stopping && d.active() && lease != nil && lease.Epoch != 0 {
		if r.closedScopes == nil {
			r.closedScopes = make(map[string]closedScope)
		}
		r.closedScopes[d.ID] = closedScope{s.info.ID, lease}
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

// Remove access first, then use the still authenticated transport to revoke
// the remote grant before terminating SSH. If unreachable, the keeper's
// offline deadline bounds the remaining lifetime.
func (r *registry) retireLocked(name string) {
	p := r.peers[name]
	if p == nil {
		return
	}
	delete(r.peers, name)
	deviceID := r.devices[name].ID
	id := p.execSession
	if (id == "" && !p.revoking) || p.ctx.Err() != nil {
		p.cancel()
		return
	}
	p.execSession = ""
	var stop context.CancelFunc
	if s := r.byHost[name]; s != nil && s.info.ID == id && s.info.Route == directRoute {
		stop = s.stop
		s.stop = func() {}
	}
	r.retiring.Go(func() {
		defer p.cancel()
		if stop != nil {
			defer stop()
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if id == "" {
			return // The previous revocation finished before we acquired p.mu.
		}
		if _, err := prepareGrant(p, configuration{Revoke: true, Force: true, Access: accessRead}); err != nil {
			p.reportUnconfirmed(id)
		} else {
			r.confirmClosed(deviceID, id)
		}
	})
}

func (r *registry) shutdown() {
	r.mu.Lock()
	r.stopping = true
	for name := range r.peers {
		r.retireLocked(name)
	}
	for _, s := range r.byHost {
		r.finishLocked(s, "closed")
	}
	r.mu.Unlock()
	r.retiring.Wait()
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
	if p != nil && info.Route == directRoute {
		r.retireLocked(info.Host)
	}
	info = r.finishLocked(s, "closed")
	if p != nil && info.Route == reverseRoute {
		p.revokePending = true
	}
	r.mu.Unlock()
	if p != nil && info.Route == reverseRoute {
		// Access is already revoked at the gateway. Release the old handles too.
		go r.resetPeer(p)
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
		base: &link{status: status{d.Host, d.Route, 0, v.Instance, v.OS, v.Arch}, session: cs, workspaceCalls: make(chan struct{}, 4), cancelCalls: make(chan struct{}, 1)}}
	return p, v, nil
}

func (r *registry) detach(p *peer) bool {
	r.mu.Lock()
	// A dropped connection or a device removal can precede the reset.
	// Use the grant on this transport even if a new session already exists.
	defer p.reportUnconfirmed(p.execSession)
	p.execSession = ""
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
	if r.stopping || r.peers[name] != nil || p.ctx.Err() != nil || expected != nil && s != expected ||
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
	if err = r.resetPeer(p); err != nil {
		return err
	}
	var candidate *link
	if s != nil {
		if v.Trial {
			// A failed restoration must leave both the prior authorization and
			// committed entry point intact. Publish only after explicit confirmation.
			candidate, err = r.prepareTrial(p, s, roots)
			if err != nil {
				return err
			}
		} else if err := r.setGrant(p, s, roots, openGrant); err != nil {
			if expected != nil || !(errors.Is(err, errRootRejected) || errors.Is(err, errGrantSuperseded) || errors.Is(err, errSupervisor)) {
				return err
			}
			// A session closed or replaced during restore no longer owns
			// this connection. Only finish an unchanged, rejected session.
			r.mu.Lock()
			if r.byHost[name] == s {
				r.finishLocked(s, "failed")
			}
			r.mu.Unlock()
			// Restoration itself may have closed an execution scope.
			// Deliver that revocation before leaving this peer in standby.
			if err := r.resetPeer(p); err != nil {
				return err
			}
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
