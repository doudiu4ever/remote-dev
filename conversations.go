package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/workspace"
)

var errStaleApproval = errors.New("session changed; review session show and confirm scope again")
var errSessionExpired = errors.New("session expired before request admission")
var errOldWorker = errors.New("Worker lacks independent authorization support; run device upgrade before opening a project")

// Each plugin connection presents a private random value on a separate local
// socket. The administrator sees and approves only its SHA-256 identifier.
// The public ID returned by session list is insufficient for data-plane access.
const dialogSocket = "chat.sock"

func (h *hub) dialog(c net.Conn) error {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var secret [32]byte
	if _, err := io.ReadFull(c, secret[:]); err != nil {
		return err
	}
	c.SetReadDeadline(time.Time{})
	view := h.r.forOwner(digest(secret[:]))
	clear(secret[:])
	return view.gateway().Run(h.ctx, stream(c))
}
func (r *registry) forOwner(owner string) *registry { return &registry{source: r, owner: owner} }
func (r *registry) view() (*registry, string) {
	if r.source != nil {
		return r.source, r.owner
	}
	return r, ""
}

// byHost holds one representative for transport and retry bookkeeping.
// All members share the transport lifetime. Only the last close cancels it.
func (r *registry) membersLocked(host string) []*hubSession {
	var out []*hubSession
	if s := r.byHost[host]; s != nil {
		out = append(out, s)
	}
	for _, s := range r.others {
		if s.info.Host == host {
			out = append(out, s)
		}
	}
	return out
}
func (r *registry) memberLocked(host, owner string) *hubSession {
	if s := r.byHost[host]; s != nil && s.info.Conversation == owner {
		return s
	}
	for _, s := range r.others {
		if s.info.Host == host && s.info.Conversation == owner {
			return s
		}
	}
	return nil
}
func (r *registry) activeLocked(s *hubSession) bool {
	return r.byHost[s.info.Host] == s || r.others[s.info.ID] == s
}
func (r *registry) finishAllLocked(host, state string) {
	for _, s := range r.membersLocked(host) {
		r.finishLocked(s, state)
	}
}

type requestKind uint8

const (
	pendingRequest requestKind = iota
	cancelRequest
	confirmedRequest
)

// A valid workspace prefix alone cannot establish task or terminal ownership.
func (s *hubSession) hold() func() {
	release, _ := s.admit(context.Background(), pendingRequest)
	return release
}

// A bind can transfer the same live link between resolution and admission.
// Verify the caller's view even for grants without an idle deadline.
func (r *registry) admitLink(ctx context.Context, host string, l *link, kind requestKind) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, _ := r.view()
	base.mu.Lock()
	defer base.mu.Unlock()
	if r.getLocked(host) != l {
		return nil, errSessionExpired
	}
	return l.activity.admitLocked(ctx, kind)
}

func (s *hubSession) admit(ctx context.Context, kind requestKind) (func(), error) {
	if s != nil && s.idle != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.idleRegistry.mu.Lock()
		defer s.idleRegistry.mu.Unlock()
	}
	return s.admitLocked(ctx, kind)
}

func (s *hubSession) admitLocked(ctx context.Context, kind requestKind) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil {
		return func() {}, nil
	}
	if s.idle == 0 {
		if kind == confirmedRequest {
			s.touch()
			return s.touch, nil
		}
		return func() {}, nil
	}
	r := s.idleRegistry
	if !r.activeLocked(s) || !s.eligibleLocked(kind) {
		return nil, errSessionExpired
	}
	if kind == confirmedRequest {
		s.confirmedRequests++
		s.touch()
	}
	s.requests++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if kind == confirmedRequest {
			s.confirmedRequests--
			s.touch()
		}
		s.requests--
		if s.requests == 0 {
			r.expireIdleLocked(s)
		}
	}, nil
}

// Re-evaluate in-flight calls against the latest confirmed activity. A
// request dispatched during a grace period gains protection if another
// call renews the deadline. Without renewal it cannot pass on that grace.
func (s *hubSession) eligibleLocked(kind requestKind) bool {
	last := s.activity()
	if s.confirmedRequests > 0 || time.Since(last) < s.idle {
		return true
	}
	for started, activity := range s.dispatched {
		// Let the user stop work while a read awaits confirmation.
		// Overlapping failed reads must not keep one another alive.
		if activity == lookupCall {
			if kind == cancelRequest {
				return true
			}
			continue
		}
		if started.Sub(last) < s.idle {
			return true
		}
	}
	return false
}

func (s *hubSession) protectCall(activity callActivity) func() {
	if s.idle == 0 {
		return func() {}
	}
	r := s.idleRegistry
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.dispatched == nil {
		s.dispatched = make(map[*time.Time]callActivity)
	}
	started := time.Now()
	s.dispatched[&started] = activity
	return func() {
		r.mu.Lock()
		delete(s.dispatched, &started)
		r.mu.Unlock()
	}
}

// The last completing request starts the next idle interval. A timer
// cannot revoke a session in the middle of an admitted operation.
func (s *hubSession) inUse() func() {
	release, _ := s.admit(context.Background(), confirmedRequest)
	return release
}

// Keep the monotonic reading for elapsed time. Session reports still
// serialize the corresponding wall clock time.
func (s *hubSession) touch() {
	now := time.Now()
	for last := s.last.Load(); last == nil || now.After(*last); last = s.last.Load() {
		if s.last.CompareAndSwap(last, &now) {
			return
		}
	}
}
func (s *hubSession) activity() time.Time {
	if last := s.last.Load(); last != nil {
		return *last
	}
	return s.info.Opened
}
func (r *registry) expireIdleLocked(s *hubSession) {
	if !r.activeLocked(s) {
		return
	}
	if s.requests > 0 {
		// The last release re-evaluates the original deadline, including
		// when the Worker rejects an expired task after the timer fired.
		return
	}
	if remain := s.idle - time.Since(s.activity()); remain > 0 {
		s.timer.Reset(remain)
		return
	}
	r.closeLocked(s)
}
func (r *registry) conflictLocked(host string, self *hubSession, roots workspace.Specs, shared bool) error {
	if shared {
		return nil
	}
	var conflicts []string
	for _, s := range r.membersLocked(host) {
		if s == self {
			continue
		}
		if s.info.Access != accessRead && overlaps(roots, s.roots) {
			conflicts = append(conflicts, fmt.Sprintf("%s (%s, %s)", s.info.ID, s.info.Access, s.info.State))
		} else if c := s.changing; c != nil && c.Access != accessRead && overlaps(roots, c.Roots) {
			conflicts = append(conflicts, fmt.Sprintf("%s (pending %s)", s.info.ID, c.Access))
		}
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("other writable sessions %s; review possible conflicts, then retry with --allow-shared", strings.Join(conflicts, ", "))
	}
	return nil
}
func overlaps(a, b workspace.Specs) bool {
	for _, x := range a {
		for _, y := range b {
			mx, my := filepath.Clean(x)+"/", filepath.Clean(y)+"/"
			if x == "/" || y == "/" || strings.HasPrefix(mx, my) || strings.HasPrefix(my, mx) {
				return true
			}
		}
	}
	return false
}
func (r *registry) changeSession(ctx context.Context, o openOptions, force, accessOnly bool) (sessionInfo, error) {
	r.mu.Lock()
	if err := ctx.Err(); err != nil {
		r.mu.Unlock()
		return sessionInfo{}, err
	}
	s, p := r.memberLocked(o.Host, o.Conversation), r.peers[o.Host]
	if s == nil || s.live == nil || !r.onlineLocked(o.Host) {
		r.mu.Unlock()
		return sessionInfo{}, errors.New("need an active connected session in this conversation")
	}
	if s.changing != nil {
		r.mu.Unlock()
		return sessionInfo{}, workspace.ErrBusy
	}
	if (o.SessionID != "" || o.Generation != 0) && (o.SessionID != s.info.ID || o.Generation != s.info.Generation) {
		r.mu.Unlock()
		return sessionInfo{}, errStaleApproval
	}
	if accessOnly {
		o.Roots = s.roots
		if o.Access != accessRead && o.Access != accessWrite && o.Access != accessExec {
			r.mu.Unlock()
			return sessionInfo{}, errors.New("expected --access read, write or exec")
		}
		if o.Access == s.info.Access {
			info := r.sessionViewLocked(s)
			r.mu.Unlock()
			return info, nil
		}
	} else {
		o.Access = s.info.Access
	}
	// A pure downgrade cannot introduce a new writer or project.
	downgrade := accessOnly && (o.Access == accessRead || s.info.Access == accessExec)
	if !downgrade {
		if err := r.conflictLocked(o.Host, s, o.Roots, o.Shared); err != nil {
			r.mu.Unlock()
			return sessionInfo{}, err
		}
	}
	// Reserve the reviewed scope before releasing the registry lock.
	// Other dialogues can still change unrelated projects during the RPC.
	o.Generation = s.info.Generation
	s.changing = &o
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		s.changing = nil
		r.mu.Unlock()
	}()
	// A change can wait behind an overlapping revocation. Keep the
	// request alive but renew the grant only after a successful change.
	release, err := s.admit(ctx, pendingRequest)
	if err != nil {
		return sessionInfo{}, err
	}
	defer release()
	if err := o.Roots.Validate(); err != nil {
		return sessionInfo{}, err
	}
	action := replaceRoots
	if force {
		action = forceReplaceRoots
	}
	if err := r.setAccess(ctx, p, s, o.Roots, action, o.Access, o.Offline, accessOnly); err != nil {
		return sessionInfo{}, err
	}
	s.touch()
	return r.show(s.info.ID)
}

// Explicit administrative recovery after losing a plugin process. A new
// conversation cannot enumerate or adopt sessions over the MCP connection.
func (r *registry) rebind(ctx context.Context, id, from string, generation uint64, owner string) (sessionInfo, error) {
	if !buildPattern.MatchString(owner) {
		return sessionInfo{}, errors.New("need a new conversation ID")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, s, err := r.lookupLocked(id)
	if err != nil || s == nil || s.info.Conversation == "" {
		return sessionInfo{}, errors.New("need an active conversation session")
	}
	if s.info.Conversation != from || s.info.Generation != generation {
		return sessionInfo{}, errStaleApproval
	}
	if s.changing != nil {
		return sessionInfo{}, workspace.ErrBusy
	}
	if r.memberLocked(s.info.Host, owner) != nil {
		return sessionInfo{}, errors.New("conversation already bound")
	}
	// An unconfirmed lookup can delay removal past the idle deadline.
	if s.idle > 0 && !s.eligibleLocked(pendingRequest) {
		return sessionInfo{}, errSessionExpired
	}
	if err := ctx.Err(); err != nil {
		return sessionInfo{}, err
	}
	s.releasePinsLocked()
	s.info.Conversation = owner
	s.touch()
	return r.sessionViewLocked(s), nil
}

func (r *registry) currentLinks(host string) ([]*link, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*link
	var unavailable error
	for _, s := range r.membersLocked(host) {
		if s.live == nil {
			unavailable = errors.New("wait for all sessions to reconnect before upgrading")
			continue
		}
		out = append(out, s.live)
	}
	return out, unavailable
}
func (r *registry) liveLink(host string, l *link) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.onlineLocked(host) {
		return false
	}
	for _, s := range r.membersLocked(host) {
		if s.live == l {
			return true
		}
	}
	return false
}

func (h *hub) serveDialogs(ctx context.Context) {
	h.serve(ctx, h.dialogs, 64, func(c net.Conn, _ func()) error { return h.dialog(c) })
}

// A fixed administrative connection must end with this particular grant,
// even if the owner session survives or another session keeps the peer alive.
func (r *registry) pinLocked(s *hubSession) (*registry, context.Context) {
	if s.pins == nil {
		s.pins, s.cancelPins = context.WithCancel(r.peers[s.info.Host].ctx)
	}
	view := r.forOwner(s.info.Conversation)
	view.pinnedLink = s.live
	return view, s.pins
}

func (s *hubSession) releasePinsLocked() {
	if s.cancelPins != nil {
		s.cancelPins()
		s.pins, s.cancelPins = nil, nil
	}
}

// Include the interval before the client initializes MCP.
func watchPinned(parent, grant context.Context, c net.Conn) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(grant, func() {
		cancel()
		c.Close()
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

// Resolve only a verified, exact live workspace for the trusted local
// review/export CLI. The downstream reviewer still receives reviewTarget's
// six fixed, read-only tools and never gets a management connection.
func (h *hub) openReview(ctx context.Context, req adminRequest, c net.Conn) error {
	r := h.r
	var view *registry
	var grant context.Context
	r.mu.Lock()
	for _, s := range r.membersLocked(req.Open.Host) {
		if s.live == nil || s.info.Access != accessExec || !r.onlineLocked(s.info.Host) {
			continue
		}
		for _, w := range s.live.workspaces {
			if w.Workspace == req.ID {
				view, grant = r.pinLocked(s)
			}
		}
	}
	r.mu.Unlock()
	if view == nil {
		return json.NewEncoder(c).Encode(adminResponse{Error: "require the original live exec workspace"})
	}
	ctx, release := watchPinned(ctx, grant, c)
	defer release()
	if e := json.NewEncoder(c).Encode(adminResponse{}); e != nil {
		return e
	}
	server := view.gateway()
	server.RemoveTools("checkpoint", "terminal", "write_file", "edit_file", "apply_patch", "upload_edit", "exec_command", "cancel_task", "operation_status", "task_status", "task_logs", "list_tasks")
	return server.Run(ctx, stream(c))
}
func exchangeReview(ctx context.Context, c net.Conn, host, id string) error {
	_, e := exchangeAdmin(ctx, c, adminRequest{Operation: "review", ID: id, Open: openOptions{Host: host}})
	if e != nil {
		return e
	}
	return c.SetDeadline(time.Time{})
}

// The local operator can explicitly attach to one terminal in a named
// conversation session. Do not expose the owner's general gateway.
func (h *hub) openTakeover(ctx context.Context, req adminRequest, c net.Conn) error {
	refuse := func() error {
		return json.NewEncoder(c).Encode(adminResponse{Error: "require a live exec session and its exact terminal ID"})
	}
	r := h.r
	r.mu.Lock()
	_, s, err := r.lookupLocked(req.ID)
	if err != nil || s == nil || s.live == nil || s.info.Access != accessExec || !r.onlineLocked(s.info.Host) {
		r.mu.Unlock()
		return refuse()
	}
	view, grant := r.pinLocked(s)
	r.mu.Unlock()
	ctx, release := watchPinned(ctx, grant, c)
	defer release()
	if _, err = view.taskLocation(req.TerminalID); err != nil {
		return refuse()
	}
	server := mcp.NewServer(impl("remote-dev-terminal"), nil)
	expose(server, "terminal", "Attach to the selected terminal.", false, func(ctx context.Context, q terminalParams) (devReply, error) {
		if q.ID == req.TerminalID {
			switch q.Action {
			case "lock", "unlock", "read", "write", "resize", "status":
				return view.terminal(ctx, q)
			}
		}
		return devReply{}, workspace.ErrAccess
	})
	if err = json.NewEncoder(c).Encode(adminResponse{}); err != nil {
		return err
	}
	return server.Run(ctx, stream(c))
}
