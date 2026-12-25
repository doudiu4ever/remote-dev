package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"sort"
	"strings"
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
	SessionID    string `json:"session_id,omitempty"`
	Generation   uint64 `json:"generation,omitempty"`
	Conversation string
	Idle         time.Duration
	Shared       bool
	Offline      time.Duration   `json:"offline,omitempty"`
	Access       string          `json:"access,omitempty"`
	Host         string          `json:"host"`
	Roots        workspace.Specs `json:"roots,omitempty"`
}

type sessionInfo struct {
	Conversation string          `json:"conversation,omitempty"`
	LastActivity time.Time       `json:"last_activity"`
	Idle         string          `json:"idle,omitempty"`
	Projects     workspace.Specs `json:"projects,omitempty"`
	Offline      string          `json:"offline,omitempty"`
	Access       string          `json:"access"`
	ID           string          `json:"id"`
	Host         string          `json:"host"`
	Route        string          `json:"route"`
	State        string          `json:"state"`
	Opened       time.Time       `json:"opened_at"`
	Ended        *time.Time      `json:"ended_at,omitempty"`
	Generation   uint64          `json:"generation,omitempty"`
	OS           string          `json:"os,omitempty"`
	Arch         string          `json:"arch,omitempty"`
}

type hubSession struct {
	dispatched        map[*time.Time]callActivity // live RPC start stamps, under idleRegistry.mu
	changing          *openOptions                // pending change, protected by registry.mu
	grantMu           sync.Mutex                  // serialize changes and revocation for this scope only
	confirmedRequests int                         // activity established before any nested status polling
	joiningSSH        bool                        // a join that has never received a grant is not a reconnect candidate
	requests          int                         // protected by idleRegistry.mu
	idle              time.Duration
	offline           time.Duration
	timer             *time.Timer
	idleRegistry      *registry
	last              atomic.Pointer[time.Time]
	recovery          atomic.Pointer[recovery]
	epoch             atomic.Uint64
	info              sessionInfo
	ctx               context.Context
	stop              context.CancelFunc
	live              *link
	pins              context.Context // fixed review and takeover connections, under registry.mu
	cancelPins        context.CancelFunc
	roots             workspace.Specs
	// Copy only under the registry lock, for session-bound SSH commands.
	password []byte
	expiry   *time.Timer
}

// A peer lives for one physical connection. An immutable link is published to
// the gateway only after the Worker has applied the current authorization.
type peer struct {
	drain          sync.Mutex                // one pending-revocation dispatcher per transport
	wakeRevoke     chan struct{}             // guarded by registry.mu while a dispatcher owns drain
	initialCleanup chan struct{}             // offline SSH revocations sent during restoration
	retirement     chan struct{}             // set under registry.mu when revocation takes ownership
	retiringLeases map[string]*recovery      // outstanding snapshot, updated under registry.mu until handoff
	closing        map[string]liveRevocation // queued and in-flight, guarded by registry.mu
	delivering     map[string]chan struct{}  // previous leases being revoked, guarded by registry.mu
	renewal        sync.Mutex                // certificate renewal does not wait for per-project I/O
	mu             sync.RWMutex
	ctx            context.Context
	cancel         context.CancelFunc
	close          func()
	base           *link
	confirmed      bool // running build acknowledged, may renew during restoration
	ready          bool
	pending        []*hubSession
	revoking       bool
	legacy         bool
	execSessions   map[string]bool
	syncFailed     bool
	hash           string
	version        string
}

type liveRevocation struct {
	roots, replacement workspace.Specs
	done               chan struct{}
}

// Called under registry.mu. A close can race a roots change already sent
// to the Worker, so fence both sets until that scope finishes revoking.
func (p *peer) enqueueRevokeLocked(s *hubSession) {
	if p.closing == nil {
		p.closing = make(map[string]liveRevocation)
	}
	pending := liveRevocation{roots: s.roots, done: make(chan struct{})}
	if s.changing != nil {
		pending.replacement = s.changing.Roots
	}
	p.closing[s.info.ID] = pending
	p.pending = append(p.pending, s)
}

func (p *peer) overlappingCloseLocked(roots workspace.Specs) <-chan struct{} {
	for _, item := range p.closing {
		if overlaps(roots, item.roots) || overlaps(roots, item.replacement) {
			return item.done
		}
	}
	return nil
}

type closedScope struct {
	roots workspace.Specs
	id    string
	lease *recovery
}

type registry struct {
	// Views are read by the gateway only, and resolve every handle through the owner.
	source       *registry
	owner        string
	pinnedLink   *link
	others       map[string]*hubSession
	closedScopes map[string]closedScope // device ID / session ID, memory only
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
	return &registry{others: map[string]*hubSession{}, trials: map[string]build{}, dir: dir, byHost: map[string]*hubSession{}, devices: map[string]device{}, peers: map[string]*peer{}}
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
	return h.reserveFor(d, openOptions{Host: d.Host, Roots: roots, Access: access, Offline: offline})
}
func (o openOptions) validateBinding() error {
	if o.Idle < 0 || o.Conversation != "" && !buildPattern.MatchString(o.Conversation) {
		return errors.New("invalid conversation or idle duration")
	}
	return nil
}

func (h *hub) reserveFor(d device, o openOptions) (*hubSession, error) {
	return h.reserveSession(d, o, false)
}

func (h *hub) reserveSession(d device, o openOptions, joiningSSH bool) (*hubSession, error) {
	roots, access, offline := o.Roots, o.Access, o.Offline
	if err := o.validateBinding(); err != nil {
		return nil, err
	}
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
	leader := r.byHost[d.Host]
	if joiningSSH && (leader == nil || !r.onlineLocked(d.Host) || r.devices[d.Host].ID != d.ID) {
		return nil, errors.New("wait for SSH reconnect")
	}
	if r.memberLocked(d.Host, o.Conversation) != nil {
		return nil, errors.New("device already has an active session")
	}
	if err := r.conflictLocked(d.Host, nil, roots, o.Shared); err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(h.ctx)
	if leader != nil {
		stop()
		ctx, stop = leader.ctx, leader.stop
	}
	s := &hubSession{joiningSSH: joiningSSH, idle: o.Idle, ctx: ctx, stop: stop, roots: roots, info: sessionInfo{Access: access, ID: rand.Text(), Opened: time.Now(), Host: d.Host, Route: d.Route, State: "waiting"}}
	s.info.Conversation = o.Conversation
	s.touch()
	if o.Idle > 0 {
		s.info.Idle = o.Idle.String()
	}
	if access == accessExec {
		if offline == 0 {
			offline = 30 * time.Minute
		}
		s.offline = offline
		s.info.Offline = offline.String()
		s.recovery.Store(&recovery{Host: d.Host, Key: rand.Text(), Offline: offline})
	}
	if d.Route == directRoute {
		s.info.State = "connecting"
	}
	if leader == nil {
		r.byHost[d.Host] = s
	} else {
		r.others[s.info.ID] = s
	}
	if s.idle > 0 {
		s.idleRegistry = r
		s.timer = time.AfterFunc(s.idle, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.expireIdleLocked(s)
		})
	}
	r.expireWaitingLocked(s)
	return s, nil
}

func (h *hub) openReverse(ctx context.Context, o openOptions) (sessionInfo, error) {
	d := h.r.snapshot(o.Host)
	if d.Route != reverseRoute || h.ingress == nil {
		return sessionInfo{}, errors.New("reverse device unavailable")
	}
	return h.join(ctx, d, o)
}
func (h *hub) join(ctx context.Context, d device, o openOptions) (sessionInfo, error) {
	if err := ctx.Err(); err != nil {
		return sessionInfo{}, err
	}
	s, err := h.reserveSession(d, o, d.Route == directRoute)
	if err != nil {
		return sessionInfo{}, err
	}
	release := s.inUse()
	if release == nil {
		return sessionInfo{}, errSessionExpired
	}
	defer release()
	id := s.info.ID
	h.r.mu.RLock()
	p, roots := h.r.peers[o.Host], s.roots
	h.r.mu.RUnlock()
	if p == nil && d.Route == directRoute {
		h.r.closeSession(id)
		return sessionInfo{}, errors.New("wait for SSH reconnect")
	}
	if p != nil {
		if err = h.r.setGrant(ctx, p, s, roots, openGrant); err != nil {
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
	return r.changeSession(context.Background(), openOptions{Host: host, Roots: roots}, force, false)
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
	p.mu.RLock()
	defer p.mu.RUnlock()
	return r.drainRevocations(p)
}

// The caller holds p.mu for the entire live-to-keeper handoff.
func (r *registry) drainRevocations(p *peer) error {
	deviceID, err := r.revokePending(p)
	if err != nil || deviceID == "" {
		return err
	}
	// Offline leases have their own per-scope delivery state. A slow
	// keeper must leave the dispatcher free for new live revocations.
	return r.deliverClosed(p, deviceID)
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

func (r *registry) confirmClosed(p *peer, deviceID, id string) {
	r.mu.Lock()
	// Registration removal can already have deleted the closedScopes
	// entry. The retiring peer still needs this acknowledgement.
	delete(p.retiringLeases, id)
	defer r.mu.Unlock()
	delete(r.closedScopes, deviceID+"/"+id)
}

func (p *peer) waitInitialCleanup() {
	if p.initialCleanup != nil {
		<-p.initialCleanup
	}
}

// Existing grants already passed the sharing check. A fresh or changed
// grant cannot bypass an outstanding close by reconnecting first.
func (r *registry) pendingOverlapLocked(deviceID string, roots workspace.Specs) bool {
	for key, prior := range r.closedScopes {
		if strings.HasPrefix(key, deviceID+"/") && overlaps(roots, prior.roots) {
			return true
		}
	}
	return false
}

// An offline close revokes only that conversation, even after multiple closes.
func (r *registry) deliverClosed(p *peer, deviceID string) error {
	return r.deliverClosedFor(p.ctx, p, deviceID, nil)
}

const parallelRevocations = 4

func (r *registry) deliverClosedFor(ctx context.Context, p *peer, deviceID string, roots workspace.Specs) error {
	r.mu.Lock()
	if p.retirement != nil {
		r.mu.Unlock()
		return errGrantSuperseded
	}
	var pending []closedScope
	var waiting []<-chan struct{}
	for key, scope := range r.closedScopes {
		if !strings.HasPrefix(key, deviceID+"/") || roots != nil && !overlaps(roots, scope.roots) {
			continue
		}
		if _, live := p.closing[scope.id]; live {
			continue
		}
		if done := p.delivering[scope.id]; done != nil {
			if roots != nil {
				waiting = append(waiting, done)
			}
			continue
		}
		if p.delivering == nil {
			p.delivering = make(map[string]chan struct{})
		}
		p.delivering[scope.id] = make(chan struct{})
		pending = append(pending, scope)
	}
	r.mu.Unlock()
	var failed atomic.Bool
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallelRevocations)
	for _, scope := range pending {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			out, err := control[ack](p, "revoke_keeper", scope.lease)
			if err != nil || !out.OK {
				p.reportUnconfirmed(scope.id)
				var rejected *toolRejection
				if err != nil && !errors.As(err, &rejected) {
					failed.Store(true)
					p.cancel()
				}
			} else {
				r.confirmClosed(p, deviceID, scope.id)
			}
			r.mu.Lock()
			close(p.delivering[scope.id])
			delete(p.delivering, scope.id)
			r.mu.Unlock()
		})
	}
	wg.Wait()
	for _, done := range waiting {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		case <-p.ctx.Done():
			return p.ctx.Err()
		}
	}
	if failed.Load() {
		return errors.New("could not confirm previous keeper revocation")
	}
	return nil
}

// One dispatcher drains the live queue. Additional closes wake it
// while RPCs are still running, so a slow reader cannot delay other stops.
func (r *registry) revokePending(p *peer) (string, error) {
	p.drain.Lock()
	defer p.drain.Unlock()
	name := p.base.Host
	type result struct {
		id   string
		exec bool
		err  error
	}
	done := make(chan result, parallelRevocations)
	wake := make(chan struct{}, 1)
	var failure error
	var deviceID string
	active := 0
	for {
		r.mu.Lock()
		current := r.peers[name] == p
		if current {
			deviceID = r.devices[name].ID
			for active < parallelRevocations && len(p.pending) != 0 {
				s := p.pending[0]
				id := s.info.ID
				p.pending[0] = nil
				p.pending = p.pending[1:]
				exec := p.execSessions[id]
				delete(p.execSessions, id)
				active++
				go func() {
					s.grantMu.Lock()
					defer s.grantMu.Unlock()
					_, err := prepareGrant(p, configuration{Scope: id, Access: accessRead, Force: true, Revoke: true})
					done <- result{id, exec, err}
				}()
			}
		}
		p.revoking = active > 0
		if active == 0 {
			p.wakeRevoke = nil
			r.mu.Unlock()
			if !current {
				return "", failure
			}
			return deviceID, failure
		}
		p.wakeRevoke = wake
		r.mu.Unlock()
		select {
		case <-wake:
		case res := <-done:
			active--
			if res.err != nil {
				if res.exec {
					p.reportUnconfirmed(res.id)
				}
				if errors.Is(res.err, jobs.ErrStop) {
					log.Printf("host=%s session=%s %v", name, res.id, res.err)
				} else if failure == nil {
					failure = res.err
				}
			} else if res.exec {
				// An empty child on a new transport cannot confirm an old lease.
				r.confirmClosed(p, deviceID, res.id)
			}
			r.mu.Lock()
			if pending, ok := p.closing[res.id]; ok {
				delete(p.closing, res.id)
				close(pending.done)
			}
			r.mu.Unlock()
		}
	}
}

// Serialize grant changes per scope without holding the registry lock
// over an RPC. A late response cannot publish a superseded session.
func (r *registry) setGrant(ctx context.Context, p *peer, s *hubSession, roots workspace.Specs, action grantAction) error {
	return r.setAccess(ctx, p, s, roots, action, "", 0, false)
}
func (r *registry) setAccess(ctx context.Context, p *peer, s *hubSession, roots workspace.Specs, action grantAction, access string, offline time.Duration, accessOnly bool) error {
	// Live closes have their own dispatcher. Wait only for overlapping
	// directories, without holding a transport lock needed by retirement.
	for len(roots) != 0 {
		r.mu.RLock()
		done := p.overlappingCloseLocked(roots)
		r.mu.RUnlock()
		if done == nil {
			break
		}
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		case <-p.ctx.Done():
			return p.ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.RLock()
	r.mu.RLock()
	deviceID := r.devices[p.base.Host].ID
	retry := len(roots) != 0 && r.peers[p.base.Host] == p && r.pendingOverlapLocked(deviceID, roots)
	r.mu.RUnlock()
	if retry {
		// Transfer the read lock to the cleanup. Retirement still waits
		// for its acknowledgements if the requester stops waiting.
		done := make(chan error, 1)
		go func() {
			defer p.mu.RUnlock()
			done <- r.deliverClosedFor(ctx, p, deviceID, roots)
		}()
		select {
		case err := <-done:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
		// applyGrant rechecks the peer, membership and conflicting closes.
		p.mu.RLock()
	}
	defer p.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.applyGrant(ctx, p, s, roots, action, access, offline, accessOnly)
}

// The transport read lock excludes retirement and detach. Independent
// revocations and directory checks may proceed while this scope is busy.
func (r *registry) applyGrant(ctx context.Context, p *peer, s *hubSession, roots workspace.Specs, action grantAction, access string, offline time.Duration, accessOnly bool) error {
	s.grantMu.Lock()
	defer s.grantMu.Unlock()
	name := p.base.Host
	r.mu.RLock()
	stale := r.peers[name] != p
	superseded := !r.activeLocked(s)
	if change := s.changing; action != openGrant && change != nil && (s.info.Generation != change.Generation || s.info.Conversation != change.Conversation) {
		r.mu.RUnlock()
		return errStaleApproval
	}
	if access == "" {
		access = s.info.Access
	}
	if offline == 0 {
		offline = s.offline
	}
	duplicate := action == openGrant && s.live != nil
	blocked := (action != openGrant || s.info.Generation == 0) && (p.overlappingCloseLocked(roots) != nil || r.pendingOverlapLocked(r.devices[name].ID, roots))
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
	if blocked {
		return fmt.Errorf("%w: prior project revocation not confirmed", errRootBusy)
	}
	var lease *recovery
	if access == accessExec {
		lease = s.nextRecovery(action != openGrant, p.hash)
		if lease == nil && action != openGrant {
			if offline == 0 {
				offline = 30 * time.Minute
			}
			lease = &recovery{Host: name, Key: rand.Text(), Epoch: s.epoch.Add(1), Offline: offline, buildHash: p.hash}
		}
	}
	// Before dispatch the administrator can still withdraw the change.
	// Once sent, reconcile the result even if the admin socket closes.
	if err := ctx.Err(); err != nil {
		return err
	}
	live, err := prepareGrant(p, configuration{AccessOnly: accessOnly, Scope: s.info.ID, Recovery: lease, Roots: roots, Access: access, Force: action == openGrant || action == forceReplaceRoots})
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peers[name] != p || p.ctx.Err() != nil {
		return errors.New("connection changed or expired")
	}
	if r.devices[name].expired() {
		// The Worker already committed. A late renewal must never expose
		// the Hub's previous grant on this now-divergent connection.
		p.cancel()
		return errors.New("connection changed or expired")
	}
	if !r.activeLocked(s) {
		return errGrantSuperseded
	}
	r.publishLocked(s, roots, live)
	return nil
}

// Commit only a fully prepared trial. Limit concurrent directory checks
// to the Worker's validation capacity and serialize the group with resets.
func (r *registry) prepareTrial(p *peer, group []*hubSession, roots map[*hubSession]workspace.Specs) (map[*hubSession]*link, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	candidates := make(map[*hubSession]*link)
	results := restoreGroup(group, func(s *hubSession) (*link, error) {
		r.mu.RLock()
		current := r.peers[p.base.Host] == p && r.activeLocked(s) && s.ctx.Err() == nil
		blocked := s.info.Generation == 0 && r.pendingOverlapLocked(r.devices[p.base.Host].ID, roots[s])
		r.mu.RUnlock()
		if !current {
			return nil, nil
		}
		if blocked {
			return nil, errRootBusy
		}
		return prepareGrant(p, configuration{Scope: s.info.ID, Recovery: s.nextRecovery(true, p.hash), Roots: roots[s], Access: s.info.Access, Force: true})
	})
	for i, result := range results {
		if result.err != nil {
			return nil, result.err
		}
		if result.live != nil {
			candidates[group[i]] = result.live
		}
	}
	return candidates, nil
}

func prepareGrant(p *peer, req configuration) (*link, error) {
	if p.legacy {
		return nil, errOldWorker
	}
	req.Grant = rand.Text()
	if req.Scope != "" {
		req.Grant = req.Scope + "." + req.Grant
	}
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
	live.activity = s
	s.joiningSSH = false
	s.releasePinsLocked()
	s.live, s.roots = live, roots
	s.info.Access = live.access
	s.info.Offline = ""
	if live.recovery != nil {
		s.info.Offline = live.recovery.Offline.String()
	}
	p := r.peers[live.Host]
	if p.execSessions == nil {
		p.execSessions = make(map[string]bool)
	}
	delete(p.execSessions, s.info.ID)
	s.info.State, s.info.Generation, s.info.OS, s.info.Arch = "online", r.seq, live.OS, live.Arch
	if live.access == accessExec {
		p.execSessions[s.info.ID] = true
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
	if !r.activeLocked(s) || r.peers[name] != nil || d.Route != reverseRoute {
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
	if s.timer != nil {
		s.timer.Stop()
	}
	d := r.devices[s.info.Host]
	if lease := s.recovery.Load(); !r.stopping && d.active() && lease != nil && lease.Epoch != 0 {
		if r.closedScopes == nil {
			r.closedScopes = make(map[string]closedScope)
		}
		r.closedScopes[d.ID+"/"+s.info.ID] = closedScope{id: s.info.ID, lease: lease, roots: s.roots}
	}
	if r.byHost[s.info.Host] == s {
		delete(r.byHost, s.info.Host)
		for key, next := range r.others {
			if next.info.Host == s.info.Host {
				delete(r.others, key)
				r.byHost[s.info.Host] = next
				next.password, s.password = s.password, nil
				break
			}
		}
	} else {
		delete(r.others, s.info.ID)
	}
	s.info.LastActivity = s.activity()
	s.info.Projects = maps.Clone(s.roots)
	now := time.Now()
	s.info.Ended = &now
	s.releasePinsLocked()
	s.info.State = state
	s.live = nil
	if r.byHost[s.info.Host] == nil {
		s.stop()
	}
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
	r.retireDeviceLocked(name, r.devices[name].ID)
}
func (r *registry) retireDeviceLocked(name, deviceID string) {
	p := r.peers[name]
	if p == nil {
		return
	}
	delete(r.peers, name)
	ids := p.execSessions
	p.execSessions = nil
	// A busy project may still own a keeper from the last transport,
	// before it has a grant on the replacement. Include prior closes too.
	pending := make(map[string]*recovery)
	live := make(map[string]*hubSession)
	for _, s := range p.pending {
		live[s.info.ID] = s
	}
	for _, s := range r.membersLocked(name) {
		live[s.info.ID] = s
		if lease := s.recovery.Load(); lease != nil && lease.Epoch != 0 && !ids[s.info.ID] {
			pending[s.info.ID] = lease
		}
	}
	for key, scope := range r.closedScopes {
		if strings.HasPrefix(key, deviceID+"/") && !ids[scope.id] {
			pending[scope.id] = scope.lease
		}
	}
	if p.ctx.Err() != nil {
		for id := range ids {
			p.reportUnconfirmed(id)
		}
		for id := range pending {
			p.reportUnconfirmed(id)
		}
		return
	}
	if len(ids) == 0 && len(pending) == 0 && !p.revoking {
		p.cancel()
		return
	}
	var stop context.CancelFunc
	if s := r.byHost[name]; s != nil && s.info.Route == directRoute {
		stop = s.stop
		for _, member := range r.membersLocked(name) {
			member.stop = func() {}
		}
	}
	p.retirement = make(chan struct{})
	p.retiringLeases = pending
	delivering := maps.Clone(p.delivering)
	r.retiring.Go(func() {
		defer close(p.retirement)
		defer p.cancel()
		if stop != nil {
			defer stop()
		}
		slots := make(chan struct{}, parallelRevocations)
		var draining sync.WaitGroup
		dispatch := func(id string, lease *recovery) {
			slots <- struct{}{}
			draining.Go(func() {
				defer func() { <-slots }()
				var err error
				if lease != nil {
					var out ack
					out, err = control[ack](p, "revoke_keeper", lease)
					if err == nil && !out.OK {
						p.reportUnconfirmed(id)
						return
					}
				} else {
					// A concurrent change of this grant must settle first.
					if s := live[id]; s != nil {
						s.grantMu.Lock()
						defer s.grantMu.Unlock()
					}
					_, err = prepareGrant(p, configuration{Scope: id, Revoke: true, Force: true, Access: accessRead})
				}
				if err != nil {
					p.reportUnconfirmed(id)
					return
				}
				r.confirmClosed(p, deviceID, id)
			})
		}
		// The registry no longer admits new grants on this peer. Send
		// independent live revocations before waiting on existing cleanup.
		for id := range ids {
			dispatch(id, nil)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		// The initial cleanup need not hold the transport read lock.
		// Retirement stopped new deliveries under registry.mu. Wait for
		// outstanding replies, then retry only unconfirmed leases.
		for _, done := range delivering {
			<-done
		}
		r.mu.Lock()
		p.retiringLeases = nil
		r.mu.Unlock()
		for id, lease := range pending {
			dispatch(id, lease)
		}
		draining.Wait()
	})
}

func (r *registry) shutdown() {
	r.mu.Lock()
	r.stopping = true
	for name := range r.peers {
		r.retireLocked(name)
	}
	for _, s := range r.others {
		r.finishLocked(s, "closed")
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
	info.LastActivity = s.activity()
	info.Projects = s.roots
	if info.State == "online" && (s.live == nil || !r.onlineLocked(info.Host)) {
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
	for _, s := range r.others {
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
	if s := r.others[id]; s != nil {
		return r.sessionViewLocked(s), s, nil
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
	r.closeLocked(s)
	info = s.info
	r.mu.Unlock()
	return info, nil
}

func (r *registry) closeLocked(s *hubSession) {
	r.closeWithStateLocked(s, "closed")
}

func (r *registry) closeWithStateLocked(s *hubSession, state string) {
	p := r.peers[s.info.Host]
	lastSSH := s.info.Route == directRoute && len(r.membersLocked(s.info.Host)) == 1
	if lastSSH {
		r.retireLocked(s.info.Host)
	}
	r.finishLocked(s, state)
	if p != nil && !lastSSH && !p.legacy {
		p.enqueueRevokeLocked(s)
		if p.wakeRevoke != nil {
			select {
			case p.wakeRevoke <- struct{}{}:
			default:
			}
		} else {
			go r.resetPeer(p)
		}
	}
}

func (r *registry) get(name string) *link {
	base, _ := r.view()
	base.mu.RLock()
	defer base.mu.RUnlock()
	return r.getLocked(name)
}

func (r *registry) getLocked(name string) *link {
	base, owner := r.view()
	if s := base.memberLocked(name, owner); s != nil && base.onlineLocked(name) && s.live != nil {
		if r.pinnedLink != nil && s.live != r.pinnedLink {
			return nil
		}
		return s.live
	}
	return nil
}
func (r *registry) list() inventory {
	base, owner := r.view()
	base.mu.RLock()
	defer base.mu.RUnlock()
	out := inventory{Hosts: []status{}}
	for name := range base.byHost {
		if s := base.memberLocked(name, owner); s != nil && base.onlineLocked(name) && s.live != nil && (r.pinnedLink == nil || s.live == r.pinnedLink) {
			out.Hosts = append(out.Hosts, s.live.status)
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
	p := &peer{legacy: !v.Scoped, ctx: ctx, cancel: cancel, close: closePeer, hash: v.Hash, version: v.Version,
		base: &link{status: status{d.Host, d.Route, 0, v.Instance, v.OS, v.Arch}, session: cs, workspaceCalls: make(chan struct{}, 4), cancelCalls: make(chan struct{}, 1)}}
	return p, v, nil
}

// Start backoff when the individual refusal arrives, not after all
// directories finish. Retries share the initial validation capacity and
// may overlap other scopes, but never a revoke or administrative change.
func (h *hub) restoreGrants(p *peer, group []*hubSession, roots map[*hubSession]workspace.Specs, prepare func(*hubSession) (*link, error)) []restoration {
	slots := make(chan struct{}, projectValidations)
	return restoreGroup(group, func(s *hubSession) (*link, error) {
		slots <- struct{}{}
		defer func() { <-slots }()
		p.mu.RLock()
		defer p.mu.RUnlock()
		live, err := prepare(s)
		if errors.Is(err, errRootBusy) {
			h.r.mu.RLock()
			retry := s.info.Route != directRoute || s.info.Generation != 0
			h.r.mu.RUnlock()
			if retry {
				h.wg.Go(func() { h.retryGrant(p, s, roots[s], slots) })
			}
		}
		return live, err
	})
}

func restorationFailure(s *hubSession) string {
	if s.info.Route == directRoute {
		return "roots_rejected"
	}
	return "failed"
}

func (h *hub) retryGrant(p *peer, s *hubSession, roots workspace.Specs, slots chan struct{}) {
	r := h.r
	for delay := time.Second; ; delay = min(30*time.Second, delay*2) {
		select {
		case <-p.ctx.Done():
			return
		case <-time.After(delay):
		}
		select {
		case <-p.ctx.Done():
			return
		case slots <- struct{}{}:
		}
		p.mu.RLock()
		r.mu.RLock()
		deviceID := r.devices[s.info.Host].ID
		retryCleanup := s.info.Generation == 0 && r.activeLocked(s) && r.peers[s.info.Host] == p && r.pendingOverlapLocked(deviceID, roots)
		r.mu.RUnlock()
		if retryCleanup {
			_ = r.deliverClosedFor(p.ctx, p, deviceID, roots)
		}
		err := r.applyGrant(p.ctx, p, s, roots, openGrant, "", 0, false)
		if errors.Is(err, errRootRejected) || errors.Is(err, errSupervisor) || errors.Is(err, errOldWorker) {
			r.mu.Lock()
			if r.peers[s.info.Host] == p && r.activeLocked(s) && s.live == nil {
				r.closeWithStateLocked(s, restorationFailure(s))
			}
			r.mu.Unlock()
		}
		p.mu.RUnlock()
		<-slots
		if !errors.Is(err, errRootBusy) {
			return
		}
	}
}

func (r *registry) detach(p *peer) bool {
	// Settle in-flight retries (including definitive refusals) before
	// allowing a new transport. Retirement itself may need the peer lock.
	p.mu.Lock()
	r.mu.Lock()
	p.mu.Unlock()
	// A dropped connection or a device removal can precede the reset.
	// Use the grant on this transport even if a new session already exists.
	for id := range p.execSessions {
		defer p.reportUnconfirmed(id)
	}
	p.execSessions = nil
	name := p.base.Host
	if r.peers[name] != p {
		// Removal can race an early setup failure before the heartbeat
		// loop owns teardown. Do not close its transport during revocation.
		done := p.retirement
		r.mu.Unlock()
		if done != nil {
			<-done
		}
		return false
	}
	defer r.mu.Unlock()
	delete(r.peers, name)
	for _, s := range r.membersLocked(name) {
		s.releasePinsLocked()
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

type restoration struct {
	live *link
	err  error
}

// Keep the Worker's validation slots occupied while there is work. A
// slow directory must not hold up the next scope once a slot is free.
func restoreGroup(group []*hubSession, prepare func(*hubSession) (*link, error)) []restoration {
	results := make([]restoration, len(group))
	var pending sync.WaitGroup
	indices := make(chan int)
	for range min(len(group), projectValidations) {
		pending.Go(func() {
			for i := range indices {
				results[i].live, results[i].err = prepare(group[i])
			}
		})
	}
	for i := range group {
		indices <- i
	}
	close(indices)
	pending.Wait()
	return results
}

// A transport failure can coincide with final directory refusals. Retire
// all rejected scopes before attempting cleanup or returning any error.
// Upgrades and first-time SSH opens still require complete success.
func (r *registry) settleRestoration(p *peer, deviceID string, group []*hubSession, results []restoration) error {
	ssh := p.base.Route == directRoute
	var failure error
	var rejected, lastSSH bool
	r.mu.Lock()
	for i, s := range group {
		err := results[i].err
		if err == nil {
			continue
		}
		reconnecting := !ssh || s.info.Generation != 0
		if reconnecting && errors.Is(err, errRootBusy) {
			continue
		}
		final := errors.Is(err, errRootRejected) || !ssh && (errors.Is(err, errGrantSuperseded) || errors.Is(err, errSupervisor) || errors.Is(err, errOldWorker))
		if !reconnecting || !final {
			if failure == nil {
				failure = err
			}
			continue
		}
		rejected = true
		if !r.activeLocked(s) || ssh && r.peers[s.info.Host] != p {
			continue
		}
		if ssh && len(r.membersLocked(s.info.Host)) == 1 {
			// Keep the SSH candidate alive for the last revocation.
			lastSSH = true
			defer s.stop()
			defer p.waitInitialCleanup()
			s.stop = func() {}
		}
		r.finishLocked(s, restorationFailure(s))
	}
	if rejected && failure == nil && !lastSSH && !r.stopping && r.peers[p.base.Host] == p && r.byHost[p.base.Host] != nil {
		// A surviving grant can be published immediately. The closed
		// records still fence overlapping opens until acknowledgment.
		r.retiring.Go(func() { _ = r.resetPeer(p) })
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	if rejected {
		var cleanup error
		switch {
		case lastSSH:
			// A close during restoration may still be queued or
			// delivering a lease outside the initial cleanup batch.
			// Wait for current dispatchers and drain any remaining work.
			p.mu.Lock()
			cleanup = r.drainRevocations(p)
			p.mu.Unlock()
		case ssh:
			cleanup = r.deliverClosed(p, deviceID)
		default:
			cleanup = r.resetPeer(p)
		}
		if failure == nil {
			failure = cleanup
		}
		if ssh && len(group) == 1 && failure == nil {
			failure = errRootRejected
		}
	}
	return failure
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
	members := r.membersLocked(name)
	rootsBySession := make(map[*hubSession]workspace.Specs)
	for _, m := range members {
		rootsBySession[m] = m.roots
	}
	r.mu.Unlock()
	// The registry now enforces one authenticated connection per device.
	// Standby connections must not consume the listener's handshake budget.
	if release != nil {
		release()
	}
	defer r.detach(p)
	// A healthy Worker can hit its read deadline during the very first
	// directory lookup. Probe this connection through setup and steady state.
	disconnected := make(chan error, 1)
	go func() {
		err := p.base.wait(p.ctx, heartbeatInterval(h.ca.Life))
		p.cancel()
		disconnected <- err
	}()
	// No grant from a prior transport is live here. Old keepers can take
	// seconds to drain, so do not serialize renewal or surviving grants
	// behind them. Closed records remain until the Worker acknowledges.
	if v.Trial {
		if err = r.resetPeer(p); err != nil {
			return err
		}
	} else {
		h.wg.Go(func() { _ = r.deliverClosed(p, d.ID) })
	}
	var candidates map[*hubSession]*link
	if v.Trial {
		candidates, err = r.prepareTrial(p, members, rootsBySession)
		if err != nil {
			return err
		}
	}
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
		confirmed, err := control[readiness](p, "ready", readyRequest{Build: got, Sync: current.PendingBuild != nil})
		if err != nil || !confirmed.OK {
			return errors.New("Worker did not confirm readiness")
		}
		r.mu.Lock()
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
		// The Worker has confirmed the build. Keep the certificate alive
		// while restoring independent projects, before publishing routes.
		p.confirmed = true
		h.wg.Go(func() { h.maintain(p) })
		r.mu.Unlock()
	}
	if !v.Trial {
		prepare := func(m *hubSession) (*link, error) {
			return nil, r.applyGrant(p.ctx, p, m, rootsBySession[m], openGrant, "", 0, false)
		}
		if expected != nil {
			for _, result := range restoreGroup(members, prepare) {
				if result.err != nil {
					return result.err
				}
			}
		} else {
			restored := h.restoreGrants(p, members, rootsBySession, prepare)
			if err = r.settleRestoration(p, d.ID, members, restored); err != nil {
				return err
			}
		}
	}
	r.mu.Lock()
	if r.peers[name] != p || p.ctx.Err() != nil || r.devices[name].expired() {
		r.mu.Unlock()
		return errors.New("connection changed before readiness")
	}
	for s, candidate := range candidates {
		if candidate != nil && r.activeLocked(s) {
			r.publishLocked(s, rootsBySession[s], candidate)
		}
	}
	p.ready = true
	for _, current := range r.membersLocked(name) {
		if current.live != nil {
			current.info.State = "online"
		}
	}
	r.mu.Unlock()
	log.Printf("connected host=%s route=%s", name, d.Route)
	return <-disconnected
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
