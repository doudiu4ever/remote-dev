package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"remote-dev/internal/jobs"
	"remote-dev/internal/workspace"
)

// A recovery key stays between Hub and Worker. It changes on grant replacement,
// unlike the per-connection grant and workspace handles which rotate on redial.
type recovery struct {
	Host      string
	Key       string
	Offline   time.Duration
	Epoch     uint64
	buildHash string // Hub-only, compare the last published build after a lost upgrade reply
}

func (s *hubSession) nextRecovery(replace bool, buildHash string) *recovery {
	prev := s.recovery.Load()
	if prev == nil {
		return nil
	}
	next := *prev
	if replace || prev.Epoch != 0 && prev.buildHash != buildHash {
		next.Key = rand.Text()
	}
	next.buildHash = buildHash
	next.Epoch = s.epoch.Add(1)
	return &next
}
func (r recovery) valid() bool {
	return validHost(r.Host) && tokenPattern.MatchString(r.Key) && r.Offline >= time.Second && r.Epoch != 0
}
func (r recovery) prefix(alias string) string {
	return r.Host + ".k" + digest([]byte(r.Key + "/" + alias))[:26]
}
func (r recovery) address() string       { return "@remote-dev-" + digest([]byte("keeper/"+r.Key)) }
func (r recovery) launchAddress() string { return "@remote-dev-" + digest([]byte("launch/"+r.Key)) }

var errLost = errors.New("task or terminal unavailable or expired; check remote state, do not replay")
var errUncertain = errors.New("outcome_unknown: keeper response unavailable; verify before retrying")

// The abstract Linux socket leaves no stale path after an abrupt exit. Check
// kernel peer credentials in both directions before sending session data.
func sameUser(conn net.Conn) bool {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	return raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) == nil && cred != nil && cred.Uid == uint32(os.Geteuid())
}

type keeperInit struct {
	Recovery recovery
	Names    []string
}
type keeperRequest struct {
	MinStart uint64
	Recovery recovery
	Control  string
	Root     string
	Call     devCall
	Identity string
	Binding  string
	Deadline time.Time
}
type keeperReply struct {
	Result  devResult
	Running []string
	Error   string
}

// Compare the pinned directories themselves before giving a new Worker
// access to a keeper. A path can point to another project after an outage.
func rootIdentity(roots workspace.Directories) (string, error) {
	var b strings.Builder
	for _, name := range workspace.SortedNames(roots) {
		fi, e := roots[name].Stat(".")
		if e != nil {
			return "", e
		}
		st := fi.Sys().(*syscall.Stat_t)
		b.WriteString(name + ":" + strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(st.Ino, 10) + ";")
	}
	return digest([]byte(b.String())), nil
}

type keeperClient struct {
	recovery
	roots             workspace.Directories
	identity, binding string
	starting          bool
	mu                sync.Mutex
	owner             net.Conn
	launcher          *net.UnixListener
	closed            bool
	unwatch           func() bool
}

func (k *keeperClient) connect(ctx context.Context, r recovery, roots workspace.Directories, identity string, lifetime context.Context) error {
	k.recovery, k.roots = r, roots
	k.identity, k.binding = identity, rand.Text()
	// Only a Worker with a published grant can receive a start. Take the
	// right to create a keeper away from its predecessor before looking
	// for an existing keeper, even if no start was acknowledged.
	addr := &net.UnixAddr{Name: r.launchAddress(), Net: "unix"}
	l, err := net.ListenUnix("unix", addr)
	if errors.Is(err, syscall.EADDRINUSE) {
		if err = releaseLauncher(ctx, r, "handoff"); err != nil {
			return err
		}
		l, err = net.ListenUnix("unix", addr)
	}
	if err != nil {
		return errLost
	}
	k.mu.Lock()
	k.launcher = l
	k.unwatch = context.AfterFunc(lifetime, k.detach)
	k.mu.Unlock()
	go k.serveLauncher(l)
	return k.attach(ctx, false)
}

// This socket belongs to the Worker, independent of keeper lifetime. Once
// detached the Worker never acquires it again, even after the new grant
// closes. Only the holder of the scope key can request the handoff.
func (k *keeperClient) serveLauncher(l *net.UnixListener) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		c.SetDeadline(time.Now().Add(time.Second))
		var req keeperRequest
		if sameUser(c) && json.NewDecoder(io.LimitReader(c, 4096)).Decode(&req) == nil && k.canRelease(req) {
			// Leave an existing owner connected until the keeper itself
			// transfers control. Do not start its offline timer early.
			k.mu.Lock()
			k.closeLauncherLocked()
			k.mu.Unlock()
			json.NewEncoder(c).Encode(ack{OK: true})
			c.Close()
			return
		}
		c.Close()
	}
}

func (k *keeperClient) canRelease(req keeperRequest) bool {
	if req.Recovery.Key != k.Key {
		return false
	}
	switch req.Control {
	case "expire":
		return true // permanent close applies to all epochs of the key
	case "handoff":
		return req.Recovery.Epoch > k.Epoch
	case "retire":
		return req.Recovery.Epoch == k.Epoch
	}
	return false
}

func releaseLauncher(ctx context.Context, r recovery, control string) error {
	c, err := dialKeeper(ctx, r.launchAddress())
	if errors.Is(err, syscall.ECONNREFUSED) {
		return nil
	}
	if err != nil {
		return errLost
	}
	defer c.Close()
	var out ack
	if json.NewEncoder(c).Encode(keeperRequest{Control: control, Recovery: r}) != nil ||
		json.NewDecoder(c).Decode(&out) != nil || !out.OK {
		return errLost
	}
	return nil
}

func (k *keeperClient) detach() { k.closeOwner(false) }

func (k *keeperClient) closeLauncherLocked() {
	k.closed = true
	if k.launcher != nil {
		k.launcher.Close()
		k.launcher = nil
	}
}

func (k *keeperClient) closeOwner(discard bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closeLauncherLocked()
	if k.unwatch != nil {
		k.unwatch()
	}
	if k.owner != nil {
		if discard {
			k.owner.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			k.owner.Write([]byte{1}) // irreversible close, never start the offline timer
		}
		k.owner.Close()
		k.owner = nil
	}
}

// Start only on first use. Pass the bound socket and already authorized
// directories by descriptor. No key, command or path in argv or environment.
func (k *keeperClient) spawn() error {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: k.address(), Net: "unix"})
	if err != nil {
		return err
	}
	defer l.Close()
	listener, err := l.File()
	if err != nil {
		return err
	}
	defer listener.Close()
	names := workspace.SortedNames(k.roots)
	cmd := exec.Command("/proc/self/exe", "keeper")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = []*os.File{listener}
	for _, name := range names {
		f, e := k.roots[name].OpenFile(".", unix.O_PATH|unix.O_DIRECTORY, 0)
		if e != nil {
			return e
		}
		defer f.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	}
	// A permanent close can have found no listener while this launch
	// was still starting. Once bound, the address is visible to expire.
	k.mu.Lock()
	closed := k.closed
	k.mu.Unlock()
	if closed {
		return errLost
	}
	data, _ := json.Marshal(keeperInit{k.recovery, names})
	cmd.Stdin = bytes.NewReader(data)
	if err = cmd.Start(); err != nil {
		return err
	}
	go jobs.Reap(cmd)
	return nil
}

func (k *keeperClient) dial(ctx context.Context) (net.Conn, error) {
	return dialKeeper(ctx, k.address())
}

func dialKeeper(ctx context.Context, address string) (net.Conn, error) {
	c, e := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", address)
	if e != nil {
		return nil, e
	}
	if !sameUser(c) {
		c.Close()
		return nil, errLost
	}
	deadline := time.Now().Add(6 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	return c, nil
}

func (k *keeperClient) attach(ctx context.Context, create bool) error {
	k.mu.Lock()
	if k.closed || ctx.Err() != nil {
		k.mu.Unlock()
		return errLost
	}
	if k.owner != nil {
		k.mu.Unlock()
		return nil
	}
	if k.starting {
		k.mu.Unlock()
		return workspace.ErrBusy
	}
	k.starting = true
	k.mu.Unlock()
	defer func() { k.mu.Lock(); k.starting = false; k.mu.Unlock() }()
	c, e := k.dial(ctx)
	if errors.Is(e, syscall.ECONNREFUSED) {
		if !create {
			return nil
		}
		if err := jobs.CheckWait(); err != nil {
			return err
		}
		if err := k.spawn(); err != nil {
			if errors.Is(err, errLost) {
				return errLost
			}
			return jobs.ErrStart
		}
		c, e = k.dial(ctx)
	}
	if e != nil {
		return errLost
	}
	var reply keeperReply
	if json.NewEncoder(c).Encode(keeperRequest{Recovery: k.recovery, Control: "bind", Identity: k.identity, Binding: k.binding}) != nil ||
		json.NewDecoder(c).Decode(&reply) != nil {
		c.Close()
		return errLost
	}
	if reply.Error != "" {
		c.Close()
		if reply.Error == errRootRejected.Error() {
			return errRootRejected
		}
		return errLost
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || ctx.Err() != nil {
		c.Close()
		return errLost
	}
	c.SetDeadline(time.Time{})
	k.owner = c
	go func() {
		var b [1]byte
		c.Read(b[:])
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.owner == c {
			k.owner = nil
			c.Close()
		}
	}()
	return nil
}

func (k *keeperClient) active() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.owner != nil
}

func (k *keeperClient) call(ctx context.Context, req keeperRequest) (keeperReply, error) {
	var out keeperReply
	if !k.active() {
		return out, errLost
	}
	c, e := k.dial(ctx)
	if e != nil {
		return out, errLost
	}
	defer c.Close()
	if req.Control == "" {
		// Each data call has its own connection. Closing it propagates
		// cancellation independently of the shared owner and its jobs.
		unwatch := context.AfterFunc(ctx, func() { c.Close() })
		defer unwatch()
	}
	req.Recovery = k.recovery
	req.Deadline, _ = ctx.Deadline()
	if json.NewEncoder(c).Encode(req) != nil || json.NewDecoder(io.LimitReader(c, 2*maxFrame)).Decode(&out) != nil {
		return out, errUncertain
	}
	if out.Error != "" {
		return out, safeDevError(errors.New(out.Error))
	}
	return out, nil
}

func (k *keeperClient) running(ctx context.Context, exclusive bool) ([]string, error) {
	if !k.active() {
		return nil, nil
	}
	control := "snapshot"
	if exclusive {
		control = "running"
	}
	out, e := k.call(ctx, keeperRequest{Control: control})
	return out.Running, e
}

// Revoke before waiting on unrelated readers or local job cleanup. The
// keeper must also stop after a failed cleanup, unlike a rejected switch.
func (k *keeperClient) revoke() error {
	k.mu.Lock()
	k.closeLauncherLocked()
	active := k.owner != nil
	k.mu.Unlock()
	if !active {
		k.detach()
		if k.Key == "" {
			return nil // no recovery scope on a read or write grant
		}
		// A bind may still be in flight, or its acknowledgement lost.
		// A permanent revoke applies to the entire closed scope.
		return finishKeeper(context.Background(), k.recovery, "expire")
	}
	// The owner remains a path to permanent cancellation if the keeper
	// cannot accept a new socket. Still report a missing acknowledgement.
	defer k.closeOwner(true)
	_, err := k.call(context.Background(), keeperRequest{Control: "revoke"})
	return err
}
func (k *keeperClient) stop(ctx context.Context) error {
	if !k.active() {
		return nil
	}
	if _, err := k.call(ctx, keeperRequest{Control: "stop"}); err != nil || ctx.Err() != nil {
		return jobs.ErrStop
	}
	return nil
}

func (k *keeperClient) execute(ctx context.Context, alias string, c devCall) (devResult, error) {
	if c.Tool == "exec_command" || c.Terminal != nil && c.Terminal.Action == "open" {
		if err := k.attach(ctx, true); err != nil {
			return devResult{}, err
		}
	}
	c.Workspace = k.prefix(alias)
	out, e := k.call(ctx, keeperRequest{Root: alias, Call: c})
	return out.Result, e
}

// A committed upgrade cannot reattach the previous build's keeper. Only
// release inactive records, authenticated by the old key and exact epoch.
func retireKeeper(ctx context.Context, prev recovery) error {
	if err := finishKeeper(ctx, prev, "retire"); err != nil {
		return err
	}
	return releaseLauncher(ctx, prev, "retire")
}
func finishKeeper(ctx context.Context, prev recovery, control string) error {
	if !prev.valid() {
		return errLost
	}
	var releaseErr error
	if control == "expire" {
		// Still try to stop existing jobs if the Worker did not acknowledge.
		releaseErr = releaseLauncher(ctx, prev, control)
	}
	k := keeperClient{recovery: prev}
	c, err := k.dial(ctx)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return releaseErr // never started or already gone
	}
	if err != nil {
		return errLost
	}
	defer c.Close()
	var out keeperReply
	if json.NewEncoder(c).Encode(keeperRequest{Recovery: prev, Control: control}) != nil ||
		json.NewDecoder(c).Decode(&out) != nil || out.Error != "" {
		return errLost
	}
	return releaseErr
}

// One process per active recovery scope. A dedicated control connection
// tracks Worker lifetime. Each data call has its own connection so a slow
// filesystem cannot block cancellation or detection of a dropped owner.
type keeper struct {
	mu             sync.Mutex   // only protects ownership, never held over a data call
	data           sync.RWMutex // drain every request before a switch, upgrade or shutdown
	handoff        sync.RWMutex // serialize ownership transfer and task cancellation
	calls, cancels chan struct{}
	ownerCtx       context.Context
	drop           context.CancelFunc
	epoch          uint64
	lease          recovery
	identity       string
	binding        string
	owner          net.Conn
	expiry         *time.Timer
	cancel         context.CancelFunc
	ctx            context.Context
	roots          workspace.Directories
	dev            *development
	terms          jobs.Terminals
}

func serveKeeper(parent context.Context) error {
	var init keeperInit
	if json.NewDecoder(io.LimitReader(os.Stdin, maxFrame)).Decode(&init) != nil || !init.Recovery.valid() {
		return errLost
	}
	f := os.NewFile(3, "listener")
	l, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer l.Close()
	roots := workspace.Directories{}
	defer roots.Close()
	for i, name := range init.Names {
		fd := 4 + i
		root, err := os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
		unix.Close(fd)
		if err != nil {
			return err
		}
		roots[name] = root
	}
	identity, err := rootIdentity(roots)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	k := &keeper{lease: init.Recovery, identity: identity, ctx: ctx, cancel: cancel, roots: roots, dev: newDevelopment(ctx, accessExec)}
	k.calls, k.cancels = make(chan struct{}, 4), make(chan struct{}, 1)
	k.dev.terminals = &k.terms
	k.terms.Lifetime = k.dev.tasks.Lifetime
	k.arm(0, toolTimeout)
	context.AfterFunc(ctx, func() { l.Close() })
	k.serve(l)
	cancel()
	k.mu.Lock()
	if k.owner != nil {
		k.owner.Close()
	}
	k.mu.Unlock()
	// Lifetime cancellation already stops every job, including starts that
	// complete late. Keep the reaper alive while pending calls drain.
	k.data.Lock()
	defer k.data.Unlock()
	return errors.Join(k.terms.Close(), k.dev.revoke())
}

func (k *keeper) serve(l net.Listener) {
	const initial = 10 * time.Millisecond
	delay := initial
	for k.ctx.Err() == nil {
		c, err := l.Accept()
		if err != nil {
			// A temporarily exhausted descriptor table should not cancel
			// unrelated jobs. A closed listener still stops immediately.
			var netErr net.Error
			if !(errors.As(err, &netErr) && netErr.Temporary()) && !errors.Is(err, syscall.EMFILE) && !errors.Is(err, syscall.ENFILE) && !errors.Is(err, syscall.ENOBUFS) && !errors.Is(err, syscall.ENOMEM) {
				return
			}
			select {
			case <-k.ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(delay*2, time.Second)
			continue
		}
		delay = initial
		if !sameUser(c) {
			c.Close()
			continue
		}
		go k.handle(c)
	}
}

func (k *keeper) arm(epoch uint64, after time.Duration) {
	k.expiry = time.AfterFunc(after, func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.epoch == epoch && k.owner == nil {
			k.cancel()
		}
	})
}

func (k *keeper) bind(c net.Conn, req keeperRequest) {
	if err := k.takeOwnership(c, req); err != nil {
		if err == errRootRejected {
			json.NewEncoder(c).Encode(keeperReply{Error: err.Error()})
		}
		return
	}

	var b [1]byte
	if json.NewEncoder(c).Encode(keeperReply{}) == nil {
		c.SetDeadline(time.Time{})
		c.Read(b[:])
	}
	k.mu.Lock()
	if k.owner == c {
		k.drop()
		k.owner = nil
		if b[0] == 1 {
			k.cancel()
		} else {
			k.arm(k.epoch, k.lease.Offline)
		}
	}
	k.mu.Unlock()
}

// Rebinding the same recovery scope does not change roots or discard jobs.
// A stalled directory lookup or log read can outlive the old connection.
// Cancel that owner's context before acknowledging the new one. Launchers
// check it after preparation and immediately before starting a process.
func (k *keeper) takeOwnership(c net.Conn, req keeperRequest) error {
	ctx, cancel := context.WithTimeout(k.ctx, 5*time.Second)
	defer cancel()
	if !tryExclusive(ctx, &k.handoff) {
		return workspace.ErrBusy
	}
	defer k.handoff.Unlock()
	if !k.data.TryRLock() {
		return workspace.ErrBusy
	}
	defer k.data.RUnlock()
	k.mu.Lock()
	// A reconnect can win ListenUnix while an old Worker wins the first
	// dial. Never accept an epoch older than the one that bound the socket.
	if req.Recovery.Epoch < k.lease.Epoch {
		k.mu.Unlock()
		return errLost
	}
	// If our acknowledgement was lost before the first command was sent,
	// only the same Worker may retry an unowned epoch. Never displace a
	// live owner or a newer connection with a duplicate bind.
	retrying := req.Recovery.Epoch == k.epoch && k.owner == nil && req.Binding == k.binding
	if k.dev.tasks.Lifetime.Err() != nil || !tokenPattern.MatchString(req.Binding) || req.Recovery.Epoch <= k.epoch && !retrying {
		k.mu.Unlock()
		return errLost
	}
	if req.Identity != k.identity {
		k.mu.Unlock()
		return errRootRejected
	}
	if k.owner != nil {
		k.drop()
		k.owner.Close()
	}
	k.expiry.Stop()
	k.owner = c
	k.ownerCtx, k.drop = context.WithCancel(k.dev.tasks.Lifetime)
	if k.epoch != req.Recovery.Epoch {
		k.dev.minStart.Store(0) // each authenticated Worker has its own grant
	}
	k.epoch = req.Recovery.Epoch
	k.binding = req.Binding
	k.mu.Unlock()
	// Serialize with terminal actions at each terminal's input lock.
	k.terms.Detach()
	return nil
}

func (k *keeper) stop(ctx context.Context) error {
	if !tryExclusive(ctx, &k.data) {
		return jobs.ErrStop
	}
	defer k.data.Unlock()
	if k.dev.tasks.StopContext(ctx) != nil || k.terms.StopContext(ctx) != nil || ctx.Err() != nil {
		return jobs.ErrStop
	}
	return nil
}

func (k *keeper) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(toolTimeout))
	var req keeperRequest
	if json.NewDecoder(io.LimitReader(c, 2*maxFrame)).Decode(&req) != nil || req.Recovery.Key != k.lease.Key {
		return
	}
	if req.Control == "bind" {
		k.bind(c, req)
		return
	}
	if req.Control == "expire" {
		// A session close invalidates every epoch of this key, including
		// a newer bind whose reply was lost during the disconnection.
		k.dev.cancel()
		defer k.cancel()
		ctx, finish := context.WithTimeout(context.Background(), 5*time.Second)
		defer finish()
		var out keeperReply
		if k.stop(ctx) != nil {
			out.Error = jobs.ErrStop.Error()
		}
		json.NewEncoder(c).Encode(out)
		return
	}
	if req.Control == "retire" {
		ctx, cancel := context.WithTimeout(k.ctx, 5*time.Second)
		defer cancel()
		if !tryExclusive(ctx, &k.data) {
			return
		}
		defer k.data.Unlock()
		if len(k.terms.Running()) != 0 || len(k.dev.tasks.Running()) != 0 {
			return
		}
		k.mu.Lock()
		match := k.epoch == req.Recovery.Epoch
		if match {
			k.dev.cancel()
		}
		k.mu.Unlock()
		if match {
			json.NewEncoder(c).Encode(keeperReply{})
			k.cancel()
		}
		return
	}

	k.mu.Lock()
	if k.owner == nil || k.ownerCtx.Err() != nil || req.Recovery.Epoch != k.epoch {
		k.mu.Unlock()
		return
	}
	parent := k.ownerCtx
	if req.Control == "revoke" {
		// Signal all jobs now, before waiting for pending requests to drain.
		k.dev.cancel()
		defer k.cancel() // let the bounded response go out before exiting
		parent = context.Background()
	}
	k.mu.Unlock()
	end := time.Now().Add(5 * time.Second)
	if !req.Deadline.IsZero() && req.Deadline.Before(end) {
		end = req.Deadline
	}
	ctx, cancel := context.WithDeadline(parent, end)
	defer cancel()
	var out keeperReply
	var err error
	switch req.Control {
	case "revoke", "stop":
		err = k.stop(ctx)
	case "snapshot", "running":
		// An ordinary preflight can reject a switch based on a snapshot
		// while a launch is stalled. Only an exclusive check can authorize
		// the switch or advance the upgrade generation.
		if req.Control == "snapshot" {
			if !k.data.TryRLock() {
				err = workspace.ErrBusy
				break
			}
			defer k.data.RUnlock()
		} else {
			if !tryExclusive(ctx, &k.data) {
				err = workspace.ErrBusy
				break
			}
			defer k.data.Unlock()
		}
		if ctx.Err() != nil {
			return
		}
		if req.Control == "running" {
			k.dev.minStart.Store(max(k.dev.minStart.Load(), req.MinStart))
		}
		out.Running = append(k.dev.tasks.Running(), k.terms.Running()...)
	case "":
		// A Worker can abandon the socket before a blocked dispatch returns.
		// Keep the same bounds here, including the separate cancellation slot.
		slots := k.calls
		if req.Call.cancellation() {
			slots = k.cancels
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			err = workspace.ErrBusy
		}
		if err != nil || !k.data.TryRLock() {
			err = workspace.ErrBusy
			break
		}
		defer k.data.RUnlock()
		if req.Call.Tool == "cancel_task" {
			// Task cancellation has no per-terminal lock or launch check.
			if !k.handoff.TryRLock() {
				err = workspace.ErrBusy
				break
			}
			defer k.handoff.RUnlock()
		}
		root := k.roots[req.Root]
		if ctx.Err() != nil || root == nil || req.Call.Workspace != k.lease.prefix(req.Root) {
			return
		}
		// Decode can leave the encoder's trailing newline on the socket.
		// Wait for EOF or a read error before cancelling this one call.
		go func() {
			_, _ = io.Copy(io.Discard, c)
			cancel()
		}()
		out.Result, err = k.dev.dispatch(ctx, root, req.Root, req.Call)
	default:
		return
	}
	if err != nil {
		out.Result = devResult{}
		out.Error = safeDevError(err).Error()
	}
	json.NewEncoder(c).Encode(out)
}
