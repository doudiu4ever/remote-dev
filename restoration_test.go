package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"remote-dev/internal/workspace"
)

func restorationServer(trial bool) *mcp.Server {
	server := mcp.NewServer(impl("remote-dev-worker"), nil)
	id := rand.Text()
	mcp.AddTool(server, tool("echo_probe", "probe"), func(_ context.Context, _ *mcp.CallToolRequest, in challenge) (*mcp.CallToolResult, reply, error) {
		return nil, reply{true, in.Nonce, id, "linux", runtime.GOARCH, version, runningDigest(), trial}, nil
	})
	return server
}

func TestTrialGroupValidation(t *testing.T) {
	for _, reject := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		server := restorationServer(true)
		// No request in the first batch can complete until all have arrived.
		var entered, concurrent, peak atomic.Int32
		gate := make(chan struct{})
		mcp.AddTool(server, tool("configure", "trial"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
			count := concurrent.Add(1)
			defer concurrent.Add(-1)
			for seen := peak.Load(); count > seen && !peak.CompareAndSwap(seen, count); seen = peak.Load() {
			}
			index := entered.Add(1)
			if index == projectValidations {
				close(gate)
			}
			select {
			case <-ctx.Done():
				return nil, configured{}, ctx.Err()
			case <-gate:
			}
			if reject && index == projectValidations+1 {
				return nil, configured{Rejected: true, Roots: []string{}}, nil
			}
			return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
		})
		a, b := mcp.NewInMemoryTransports()
		go server.Run(ctx, a)
		d := device{Host: "edge", Route: reverseRoute}
		p, _, err := connectPeer(ctx, ctx, d, b)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		r := newRegistry("")
		r.peers[d.Host] = p
		var group []*hubSession
		for range projectValidations + 1 {
			s := &hubSession{ctx: ctx, info: sessionInfo{Host: d.Host, ID: rand.Text(), Access: accessRead}}
			r.others[s.info.ID] = s
			group = append(group, s)
		}
		candidates, err := r.prepareTrial(p, group, nil)
		p.close()
		cancel()
		if peak.Load() != projectValidations || entered.Load() != int32(len(group)) {
			t.Fatal("trial did not use bounded parallelism", peak.Load(), entered.Load(), err)
		}
		if reject && (!errors.Is(err, errRootRejected) || len(candidates) != 0) ||
			!reject && (err != nil || len(candidates) != len(group)) {
			t.Fatal("partial or failed trial", err, len(candidates))
		}
	}
}

func waitForMarker(ctx context.Context, path string) error {
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// A test process stands in for ssh, using the same command transport and
// handshake. Markers let the parent remove a device during configuration.
func TestSSHCandidateCleanup(t *testing.T) {
	if dir := os.Getenv("RD_TEST_CANDIDATE"); dir != "" {
		server := restorationServer(false)
		mark := func(name string) { _ = os.WriteFile(filepath.Join(dir, name), nil, 0600) }
		if os.Getenv("RD_TEST_REJECT") == "" {
			mark("handshake")
			if err := waitForMarker(t.Context(), filepath.Join(dir, "handshake-release")); err != nil {
				t.Fatal(err)
			}
		}
		mcp.AddTool(server, tool("configure", "restore"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
			if in.Roots["closed"] != "" {
				mark("configured-closed")
				return nil, configured{Rejected: true, Roots: []string{}}, nil
			}
			if in.Recovery != nil {
				mark("restored")
			} else if os.Getenv("RD_TEST_REJECT") != "" {
				if err := waitForMarker(ctx, filepath.Join(dir, "cleaning")); err != nil {
					return nil, configured{}, err
				}
				mark("rejected")
				return nil, configured{Rejected: true, Roots: []string{}}, nil
			} else {
				mark("checking")
				if err := waitForMarker(ctx, filepath.Join(dir, "release")); err != nil {
					return nil, configured{}, err
				}
			}
			return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
		})
		mcp.AddTool(server, tool("revoke_keeper", "cleanup"), func(ctx context.Context, _ *mcp.CallToolRequest, in recovery) (*mcp.CallToolResult, ack, error) {
			mark("cleaning")
			if err := waitForMarker(ctx, filepath.Join(dir, "release")); err != nil {
				return nil, ack{}, err
			}
			mark("revoked-" + in.Key)
			return nil, ack{OK: true}, nil
		})
		_ = server.Run(t.Context(), &mcp.StdioTransport{})
		return
	}
	t.Run("remove", func(t *testing.T) { checkSSHCandidate(t, false) })
	t.Run("invalid-project", func(t *testing.T) { checkSSHCandidate(t, true) })
}

func checkSSHCandidate(t *testing.T, reject bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	dir := t.TempDir()
	h := &hub{ctx: ctx, r: newRegistry(dir)}
	defer func() {
		cancel()
		h.r.shutdown()
		h.wg.Wait()
	}()
	d, err := newSSH("edge", sshSettings{Alias: "example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Arch, d.Build, d.Version = runtime.GOARCH, runningDigest(), version
	h.r.devices[d.Host] = d
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("RD_TEST_CANDIDATE", dir)
	t.Setenv("RD_TEST_EXECUTABLE", exe)
	t.Setenv("RD_TEST_REJECT", "")
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexec \"$RD_TEST_EXECUTABLE\" -test.run '^TestSSHCandidateCleanup$'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	s, err := h.reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var closing *hubSession
	var keys, markers []string
	if reject {
		t.Setenv("RD_TEST_REJECT", "1")
		h.r.closedScopes = make(map[string]closedScope)
		for range 2 {
			key, id := rand.Text(), rand.Text()
			keys = append(keys, key)
			h.r.closedScopes[d.ID+"/"+id] = closedScope{id: id, lease: &recovery{Host: d.Host, Key: key, Epoch: 1, Offline: time.Minute}}
		}
		markers = []string{"rejected"}
	} else {
		other, err := h.reserveFor(d, openOptions{Conversation: digest([]byte("other")), Access: accessExec})
		if err != nil {
			t.Fatal(err)
		}
		s.info.Generation, other.info.Generation = 1, 2
		lease := other.nextRecovery(false, d.Build)
		other.recovery.Store(lease)
		keys = append(keys, lease.Key)
		closing, err = h.reserveFor(d, openOptions{Conversation: digest([]byte("closing")), Roots: workspace.Specs{"closed": "/removed"}})
		if err != nil {
			t.Fatal(err)
		}
		markers = []string{"restored", "checking"}
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.startSSH(ctx, d, nil, s, nil, false)
		done <- err
	}()
	if closing != nil {
		if err = waitForMarker(ctx, filepath.Join(dir, "handshake")); err != nil {
			t.Fatal(err)
		}
		if _, err = h.r.closeSession(closing.info.ID); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "handshake-release"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range markers {
		if err = waitForMarker(ctx, filepath.Join(dir, name)); err != nil {
			t.Fatal(name, err)
		}
	}
	if h.r.peer(d.Host) == nil || h.r.get(d.Host) != nil {
		t.Fatal("candidate must be tracked but unavailable")
	}
	if !reject {
		if err = h.modify(d.Host, "remove", nil); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		t.Fatal("candidate closed before cleanup", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err = os.WriteFile(filepath.Join(dir, "release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || reject && !errors.Is(err, errRootRejected) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, e := os.Stat(filepath.Join(dir, "configured-closed")); !os.IsNotExist(e) {
		t.Fatal("configured closed SSH project", e)
	}
	for _, key := range keys {
		if _, err := os.Stat(filepath.Join(dir, "revoked-"+key)); err != nil {
			t.Fatal("missed keeper revocation", err)
		}
	}
	if h.r.peer(d.Host) != nil || len(h.r.closedScopes) != 0 {
		t.Fatal("failed candidate or unconfirmed cleanup retained")
	}
}

func TestRestoreReusesFirstFreeSlot(t *testing.T) {
	var group []*hubSession
	for range projectValidations + 1 {
		group = append(group, &hubSession{})
	}
	started := make(chan *hubSession, len(group))
	proceed := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		restoreGroup(group, func(s *hubSession) (*link, error) {
			started <- s
			<-proceed
			return nil, nil
		})
	}()
	defer func() { close(proceed); <-done }()
	for range projectValidations {
		select {
		case s := <-started:
			if s == group[projectValidations] {
				t.Fatal("validation exceeded capacity")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("did not fill all available slots")
		}
	}
	select {
	case <-started:
		t.Fatal("validation exceeded capacity")
	case proceed <- struct{}{}:
	}
	select {
	case s := <-started:
		if s != group[projectValidations] {
			t.Fatal("unexpected queued scope")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued scope waited for all siblings")
	}
}

func TestRetryWhileSiblingIsStillChecking(t *testing.T) {
	for _, route := range []string{directRoute, reverseRoute} {
		for _, reject := range []bool{false, true} {
			t.Run(route, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				server := restorationServer(false)
				mcp.AddTool(server, tool("configure", "retry"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
					if reject && !in.Revoke {
						return nil, configured{Rejected: true, Roots: []string{}}, nil
					}
					return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
				})
				a, b := mcp.NewInMemoryTransports()
				go server.Run(ctx, a)
				d := device{Host: "edge", ID: rand.Text(), Route: route, State: "registered", Expires: time.Now().Unix() + 60}
				p, _, err := connectPeer(ctx, ctx, d, b)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				r := newRegistry("")
				h := &hub{r: r, ctx: ctx}
				defer func() { cancel(); r.shutdown(); h.wg.Wait(); p.close() }()
				r.devices[d.Host], r.peers[d.Host] = d, p
				slow, err := h.reserveFor(d, openOptions{})
				if err != nil {
					t.Fatal(err)
				}
				busy, err := h.reserveFor(d, openOptions{Conversation: digest([]byte("busy"))})
				if err != nil {
					t.Fatal(err)
				}
				r.seq, busy.info.Generation = 1, 1
				results := h.restoreGrants(p, []*hubSession{slow, busy}, nil, func(s *hubSession) (*link, error) {
					if s == busy {
						return nil, errRootBusy
					}
					for {
						info, err := r.show(busy.info.ID)
						if err != nil {
							return nil, err
						}
						if reject && info.Ended != nil || !reject && info.Generation > 1 {
							return nil, nil
						}
						select {
						case <-ctx.Done():
							return nil, ctx.Err()
						case <-time.After(10 * time.Millisecond):
						}
					}
				})
				if results[0].err != nil {
					t.Fatal("retry did not finish while sibling was waiting", results[0].err)
				}
				if err = r.settleRestoration(p, d.ID, []*hubSession{slow, busy}, results); err != nil {
					t.Fatal(err)
				}
				info, err := r.show(busy.info.ID)
				if err != nil || reject && (info.State != "roots_rejected" && route == directRoute || info.State != "failed" && route == reverseRoute) {
					t.Fatal(info, err)
				}
			})
		}
	}
}

func TestForcedShutdownDrainsIndependentGrants(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := restorationServer(false)
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	mcp.AddTool(server, tool("configure", "drain"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if !in.Revoke {
			return nil, configured{}, errors.New("expected revoke")
		}
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return nil, configured{}, ctx.Err()
		case <-release:
		}
		return nil, configured{Grant: in.Grant, Roots: []string{}, Access: accessRead}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", Route: reverseRoute, ID: rand.Text(), State: "registered", Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	h := &hub{r: newRegistry(""), ctx: ctx, instance: rand.Text()}
	h.r.devices[d.Host], h.r.peers[d.Host] = d, p
	p.execSessions = map[string]bool{}
	for range 4 {
		s, err := h.reserveFor(d, openOptions{Access: accessExec, Conversation: digest([]byte(rand.Text()))})
		if err != nil {
			t.Fatal(err)
		}
		p.execSessions[s.info.ID] = true
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.handle(ctx, adminRequest{Operation: "shutdown", Force: true, ID: h.instance}, nil)
		done <- err
	}()
	for range 4 {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("revocations not concurrent")
		case err := <-done:
			t.Fatal("shutdown replied before drain", err)
		}
	}
	close(release)
	select {
	case err := <-done:
		if err != nil || p.ctx.Err() == nil {
			t.Fatal("incomplete drain", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestCloseThenReopenWaitsForRelatedKeeper(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	d := h.r.snapshot("one")
	root := t.TempDir()
	prior, err := h.open(openOptions{Host: d.Host, Access: accessExec, Roots: workspace.Specs{"app": root}})
	if err != nil {
		t.Fatal(err)
	}
	h.r.mu.Lock()
	s := h.r.byHost[d.Host]
	s.recovery.Store(s.nextRecovery(false, runningDigest()))
	s.info.Generation = 1
	h.r.mu.Unlock()
	if _, err = h.r.closeSession(prior.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = h.open(openOptions{Host: d.Host, Access: accessExec, Roots: workspace.Specs{"child": filepath.Join(root, "child")}}); err != nil {
		t.Fatal(err)
	}
	owner := digest([]byte("unrelated"))
	if _, err = h.open(openOptions{Host: d.Host, Conversation: owner, Roots: workspace.Specs{"other": t.TempDir()}}); err != nil {
		t.Fatal(err)
	}

	server := restorationServer(false)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	mcp.AddTool(server, tool("ready", "ready"), func(_ context.Context, _ *mcp.CallToolRequest, _ readyRequest) (*mcp.CallToolResult, readiness, error) {
		return nil, readiness{OK: true}, nil
	})
	mcp.AddTool(server, tool("revoke_keeper", "revoke"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return nil, ack{}, ctx.Err()
		case <-release:
			return nil, ack{OK: true}, nil
		}
	})
	mcp.AddTool(server, tool("configure", "configure"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		return nil, configured{Grant: in.Grant, Access: in.Access, Roots: workspace.SortedNames(in.Roots)}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	go h.attach(ctx, d, nil, b, nil)
	waitPeer(t, h, d.Host)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if h.r.get(d.Host) != nil || h.r.forOwner(owner).get(d.Host) == nil {
		t.Fatal("incorrect project isolation during cleanup")
	}
	close(release)
	for h.r.get(d.Host) == nil {
		select {
		case <-ctx.Done():
			t.Fatal("replacement did not recover")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestOverlappingLiveClosures(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := restorationServer(false)
	checking := make(chan struct{})
	started := make(chan string, 3)
	release := make(chan struct{})
	mcp.AddTool(server, tool("configure", "close"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if !in.Revoke {
			close(checking)
		} else {
			scope, _, _ := strings.Cut(in.Grant, ".")
			started <- scope
		}
		select {
		case <-ctx.Done():
			return nil, configured{}, ctx.Err()
		case <-release:
		}
		return nil, configured{Grant: in.Grant, Access: accessRead, Roots: []string{}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", Route: reverseRoute, ID: rand.Text(), State: "registered", Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r := newRegistry("")
	h := &hub{r: r, ctx: ctx}
	r.devices[d.Host], r.peers[d.Host] = d, p
	p.ready = true
	slow, err := h.reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- r.setGrant(t.Context(), p, slow, nil, replaceRoots) }()
	select {
	case <-checking:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var ids []string
	for range 3 {
		s, err := h.reserveFor(d, openOptions{Conversation: digest([]byte(rand.Text()))})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.info.ID)
	}
	for _, id := range ids {
		if _, err = r.closeSession(id); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-started:
			if got != id {
				t.Fatal("wrong session revoked")
			}
		case <-ctx.Done():
			t.Fatal("earlier revoke blocked sibling")
		}
	}
	close(release)
	if err = <-finished; err != nil {
		t.Fatal(err)
	}
	if err = r.resetPeer(p); err != nil {
		t.Fatal(err)
	}
}

func TestDetachWaitsForRetryRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := restorationServer(false)
	checking, release := make(chan struct{}), make(chan struct{})
	mcp.AddTool(server, tool("configure", "retry"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if in.Revoke {
			return nil, configured{Grant: in.Grant, Access: accessRead, Roots: []string{}}, nil
		}
		close(checking)
		select {
		case <-ctx.Done():
			return nil, configured{}, ctx.Err()
		case <-release:
		}
		return nil, configured{Rejected: true, Roots: []string{}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", Route: reverseRoute, ID: rand.Text(), State: "registered", Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r := newRegistry("")
	h := &hub{r: r, ctx: ctx}
	r.devices[d.Host], r.peers[d.Host] = d, p
	s, err := h.reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.info.Generation = 1
	h.wg.Go(func() { h.retryGrant(p, s, nil, make(chan struct{}, 1)) })
	select {
	case <-checking:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	done := make(chan bool, 1)
	go func() { done <- r.detach(p) }()
	select {
	case <-done:
		t.Fatal("detached before retry result")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	h.wg.Wait()
	info, err := r.show(s.info.ID)
	if err != nil || info.State != "failed" || r.hasSession(d.Host) {
		t.Fatal("lost refusal on detach", info, err)
	}
}

func TestLiveRevokeDuringOfflineCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	server := restorationServer(false)
	started, release, revoked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	mcp.AddTool(server, tool("revoke_keeper", "offline"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
		close(started)
		select {
		case <-ctx.Done():
			return nil, ack{}, ctx.Err()
		case <-release:
			return nil, ack{OK: true}, nil
		}
	})
	mcp.AddTool(server, tool("configure", "live"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if !in.Revoke {
			return nil, configured{}, errors.New("expected revoke")
		}
		close(revoked)
		return nil, configured{Access: accessRead, Grant: in.Grant, Roots: []string{}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", ID: rand.Text(), State: "registered", Route: reverseRoute, Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	h := &hub{ctx: ctx, r: newRegistry("")}
	r := h.r
	r.devices[d.Host], r.peers[d.Host] = d, p
	s, err := h.reserveFor(d, openOptions{Access: accessExec})
	if err != nil {
		t.Fatal(err)
	}
	p.execSessions = map[string]bool{s.info.ID: true}
	r.closedScopes = map[string]closedScope{d.ID + "/old": {id: "old", lease: &recovery{Host: d.Host, Key: rand.Text(), Epoch: 1, Offline: time.Minute}}}
	result := make(chan error, 1)
	go func() { result <- r.resetPeer(p) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err = r.closeSession(s.info.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-revoked:
	case <-ctx.Done():
		t.Fatal("live revoke blocked behind offline cleanup")
	}
	close(release)
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if err = r.resetPeer(p); err != nil {
		t.Fatal(err)
	}
}

func TestGrantExpiresBeforeRenewalAcknowledgement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r := newRegistry("")
	d := device{Host: "edge", ID: rand.Text(), State: "registered", Route: reverseRoute, Expires: time.Now().Unix() + 60}
	r.devices[d.Host] = d
	server := restorationServer(false)
	mcp.AddTool(server, tool("configure", "replace"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		r.mu.Lock()
		current := r.devices[d.Host]
		current.Expires = time.Now().Unix()
		current.NextPin, current.NextExpires = "renewing", time.Now().Unix()+90
		r.devices[d.Host] = current
		r.mu.Unlock()
		return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r.peers[d.Host] = p
	p.ready = true
	s, err := (&hub{ctx: ctx, r: r}).reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.live = &link{grant: "old"}
	if err = r.setGrant(t.Context(), p, s, nil, replaceRoots); err == nil {
		t.Fatal("published after expiry")
	}
	r.mu.Lock()
	r.devices[d.Host] = d
	r.mu.Unlock()
	if p.ctx.Err() == nil || r.get(d.Host) != nil {
		t.Fatal("late renewal exposed previous grant")
	}
}

func TestConnectedChangesWaitOnlyForRelatedRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	server := restorationServer(false)
	started, release := make(chan struct{}), make(chan struct{})
	keeperStarted, keeperRelease := make(chan struct{}), make(chan struct{})
	mcp.AddTool(server, tool("configure", "configure"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if in.Revoke {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, configured{}, ctx.Err()
			}
		}
		return nil, configured{Access: in.Access, Grant: in.Grant, Roots: workspace.SortedNames(in.Roots)}, nil
	})
	mcp.AddTool(server, tool("revoke_keeper", "revoke"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
		close(keeperStarted)
		select {
		case <-keeperRelease:
			return nil, ack{OK: true}, nil
		case <-ctx.Done():
			return nil, ack{}, ctx.Err()
		}
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", ID: rand.Text(), Route: reverseRoute, State: "registered", Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r := newRegistry("")
	h := &hub{ctx: ctx, r: r}
	r.devices[d.Host], r.peers[d.Host] = d, p
	p.ready = true
	options := func(path string) openOptions {
		return openOptions{Host: d.Host, Conversation: digest([]byte(rand.Text())), Roots: workspace.Specs{"app": path}}
	}
	old, err := h.join(t.Context(), d, options("/srv/old"))
	if err != nil {
		t.Fatal(err)
	}
	change := options("/srv/other")
	change.Access = accessWrite
	if _, err = h.join(t.Context(), d, change); err != nil {
		t.Fatal(err)
	}
	// The dispatcher will also pick up the offline lease after the live revoke.
	r.closedScopes = map[string]closedScope{d.ID + "/offline": {id: "offline", lease: &recovery{Host: d.Host, Key: rand.Text(), Epoch: 1, Offline: time.Minute}, roots: workspace.Specs{"other": "/srv/offline"}}}
	if _, err = r.closeSession(old.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	change.Access = accessRead
	if _, err = r.changeSession(t.Context(), change, false, true); err != nil {
		t.Fatal("unrelated downgrade", err)
	}
	if _, err = h.join(t.Context(), d, options("/srv/new")); err != nil {
		t.Fatal("unrelated open", err)
	}
	select {
	case <-keeperStarted:
		t.Fatal("unrelated grant retried offline cleanup")
	default:
	}
	related := make(chan error, 1)
	go func() { _, err := h.join(t.Context(), d, options("/srv/old/child")); related <- err }()
	select {
	case err := <-related:
		t.Fatal("did not wait for live revoke", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-keeperStarted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case err := <-related:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("blocked on unrelated keeper")
	}
	go func() { _, err := h.join(t.Context(), d, options("/srv/offline/child")); related <- err }()
	select {
	case err := <-related:
		t.Fatal("did not wait for offline keeper", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(keeperRelease)
	if err = <-related; err != nil {
		t.Fatal(err)
	}
}

// The earlier revocation is still blocked when the operator disconnects.
// Both SSH joins and reverse opens must return their slot before it clears.
func withdrawQueuedJoin(t *testing.T, h *hub, host string, roots workspace.Specs) {
	t.Helper()
	o := openOptions{Host: host, Roots: roots, Conversation: digest([]byte(rand.Text()))}
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		_ = h.manage(server)
	}()
	if err := json.NewEncoder(client).Encode(adminRequest{Operation: "open", Open: o}); err != nil {
		t.Fatal(err)
	}
	reserved := func() bool {
		h.r.mu.RLock()
		defer h.r.mu.RUnlock()
		return h.r.memberLocked(host, o.Conversation) != nil
	}
	deadline := time.After(2 * time.Second)
	for !reserved() {
		select {
		case <-deadline:
			t.Fatal("join did not wait for revocation")
		case <-time.After(time.Millisecond):
		}
	}
	client.Close()
	waitAdminSlots(t, h.operations, 0)
	if reserved() {
		t.Fatal("disconnected administrator retained a pending join")
	}
}

func TestSSHReopenWaitsOnlyForRelatedKeeper(t *testing.T) {
	if dir := os.Getenv("RD_TEST_SSH_REOPEN"); dir != "" {
		server := restorationServer(false)
		mcp.AddTool(server, tool("configure", "configure"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
			return nil, configured{Grant: in.Grant, Access: in.Access, Roots: workspace.SortedNames(in.Roots)}, nil
		})
		mcp.AddTool(server, tool("revoke_keeper", "revoke"), func(ctx context.Context, _ *mcp.CallToolRequest, in recovery) (*mcp.CallToolResult, ack, error) {
			if err := os.WriteFile(filepath.Join(dir, "started-"+in.Key), nil, 0600); err != nil {
				return nil, ack{}, err
			}
			if err := waitForMarker(ctx, filepath.Join(dir, "release-"+in.Key)); err != nil {
				return nil, ack{}, err
			}
			return nil, ack{OK: true}, nil
		})
		_ = server.Run(t.Context(), &mcp.StdioTransport{})
		return
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	h := &hub{ctx: ctx, r: newRegistry(dir), operations: make(chan struct{}, 1)}
	defer func() { cancel(); h.r.shutdown(); h.wg.Wait() }()
	d, err := newSSH("edge", sshSettings{Alias: "example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Arch, d.Build, d.Version = runtime.GOARCH, runningDigest(), version
	h.r.devices[d.Host] = d
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("RD_TEST_SSH_REOPEN", dir)
	t.Setenv("RD_TEST_EXECUTABLE", exe)
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexec \"$RD_TEST_EXECUTABLE\" -test.run '^TestSSHReopenWaitsOnlyForRelatedKeeper$'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	h.r.closedScopes = make(map[string]closedScope)
	for _, name := range []string{"related", "other"} {
		h.r.closedScopes[d.ID+"/"+name] = closedScope{id: name, roots: workspace.Specs{"app": "/srv/" + name}, lease: &recovery{Host: d.Host, Key: name, Epoch: 1, Offline: time.Minute}}
	}
	s, err := h.reserveFor(d, openOptions{Roots: workspace.Specs{"app": "/srv/related/child"}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, e := h.startSSH(ctx, d, nil, s, nil, false); done <- e }()
	for _, name := range []string{"related", "other"} {
		if err = waitForMarker(ctx, filepath.Join(dir, "started-"+name)); err != nil {
			t.Fatal(err)
		}
	}
	if h.r.get(d.Host) != nil {
		t.Fatal("admitted before related cleanup")
	}
	if err = os.WriteFile(filepath.Join(dir, "release-related"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || h.r.get(d.Host) == nil {
			t.Fatal("missing grant", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unrelated keeper blocked admission")
	}
	p := h.r.peer(d.Host)
	withdrawQueuedJoin(t, h, d.Host, workspace.Specs{"other": "/srv/other/child"})
	if err = os.WriteFile(filepath.Join(dir, "release-other"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.initialCleanup:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	h.r.mu.RLock()
	defer h.r.mu.RUnlock()
	if len(h.r.closedScopes) != 0 {
		t.Fatal("missed cleanup")
	}
}

func TestShutdownRevokesLiveGrantsDuringPreviousClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := restorationServer(false)
	started := make(chan string, 2)
	release := make(chan struct{})
	mcp.AddTool(server, tool("configure", "revoke"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if !in.Revoke {
			return nil, configured{}, errors.New("expected revoke")
		}
		id, _, _ := strings.Cut(in.Grant, ".")
		started <- id
		select {
		case <-ctx.Done():
			return nil, configured{}, ctx.Err()
		case <-release:
		}
		return nil, configured{Grant: in.Grant, Roots: []string{}, Access: accessRead}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", ID: rand.Text(), Route: reverseRoute, State: "registered", Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r := newRegistry("")
	h := &hub{ctx: ctx, r: r}
	r.devices[d.Host], r.peers[d.Host] = d, p
	p.execSessions = make(map[string]bool)
	var ids []string
	for range 2 {
		s, err := h.reserveFor(d, openOptions{Access: accessExec, Conversation: digest([]byte(rand.Text()))})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.info.ID)
		p.execSessions[s.info.ID] = true
	}
	if _, err = r.closeSession(ids[0]); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-started:
		if got != ids[0] {
			t.Fatal("wrong close", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	done := make(chan struct{})
	go func() { r.shutdown(); close(done) }()
	select {
	case got := <-started:
		if got != ids[1] {
			t.Fatal("wrong retirement", got)
		}
	case <-ctx.Done():
		t.Fatal("device revocation blocked behind previous close")
	case <-done:
		t.Fatal("transport released during revocation")
	}
	if p.ctx.Err() != nil {
		t.Fatal("disconnected before acknowledgments")
	}
	close(release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if p.ctx.Err() == nil {
		t.Fatal("transport not retired")
	}
}

func TestLastSSHRefusalDrainsConcurrentClose(t *testing.T) {
	for _, block := range []string{"configure", "revoke_keeper"} {
		t.Run(block, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			server := restorationServer(false)
			started, release := make(chan struct{}), make(chan struct{})
			wait := func(op string) {
				if op == block {
					close(started)
					select {
					case <-ctx.Done():
					case <-release:
					}
				}
			}
			mcp.AddTool(server, tool("configure", "revoke"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
				wait("configure")
				return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
			})
			mcp.AddTool(server, tool("revoke_keeper", "cleanup"), func(_ context.Context, _ *mcp.CallToolRequest, in recovery) (*mcp.CallToolResult, ack, error) {
				wait("revoke_keeper")
				return nil, ack{OK: true}, nil
			})
			a, b := mcp.NewInMemoryTransports()
			go server.Run(ctx, a)
			d, err := newSSH("edge", sshSettings{Alias: "example"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			r := newRegistry("")
			h := &hub{r: r, ctx: ctx}
			r.devices[d.Host] = d
			last, err := h.reserveFor(d, openOptions{})
			if err != nil {
				t.Fatal(err)
			}
			closing, err := h.reserveFor(d, openOptions{Access: accessExec, Conversation: digest([]byte("closing"))})
			if err != nil {
				t.Fatal(err)
			}
			last.info.Generation, closing.info.Generation = 1, 2
			closing.recovery.Store(closing.nextRecovery(false, d.Build))
			p, _, err := connectPeer(last.ctx, ctx, d, b)
			if err != nil {
				t.Fatal(err)
			}
			defer p.close()
			r.peers[d.Host] = p
			if _, err = r.closeSession(closing.info.ID); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			done := make(chan error, 1)
			go func() {
				done <- r.settleRestoration(p, d.ID, []*hubSession{closing, last}, []restoration{{}, {err: errRootRejected}})
			}()
			select {
			case <-p.ctx.Done():
				t.Fatal("transport closed with revocation in flight")
			case <-done:
				t.Fatal("settled before revocation")
			case <-time.After(50 * time.Millisecond):
			}
			close(release)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			r.mu.RLock()
			defer r.mu.RUnlock()
			if len(r.closedScopes) != 0 || len(p.closing) != 0 || len(p.delivering) != 0 || last.ctx.Err() == nil {
				t.Fatal("candidate not drained before shutdown")
			}
		})
	}
}

func TestAdminDisconnectWithdrawsQueuedAccess(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	o := openOptions{Host: "one", Roots: workspace.Specs{"app": t.TempDir()}}
	first, err := h.open(o)
	if err != nil {
		t.Fatal(err)
	}
	closed := h.r.get("one").activity
	o.Conversation = digest([]byte("waiting"))
	o.Idle = time.Minute
	waiting, err := h.open(o)
	if err != nil {
		t.Fatal(err)
	}
	current := h.r.forOwner(o.Conversation).get("one")
	closed.grantMu.Lock()
	defer closed.grantMu.Unlock()
	if _, err = h.r.closeSession(first.ID); err != nil {
		t.Fatal(err)
	}
	withdrawQueuedJoin(t, h, o.Host, o.Roots)
	before := current.activity.activity()
	o.SessionID, o.Generation, o.Access = waiting.ID, waiting.Generation, accessWrite
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, e := admin(request, h.r.dir, adminRequest{Operation: "access", Open: o})
		result <- e
	}()
	wait := func(changing bool) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			h.r.mu.RLock()
			active := current.activity.changing != nil
			h.r.mu.RUnlock()
			if active == changing {
				return
			}
			select {
			case <-deadline:
				t.Fatal("unexpected pending change", active)
			case <-time.After(time.Millisecond):
			}
		}
	}
	wait(true)
	cancel()
	if e := <-result; e == nil {
		t.Fatal("administrator did not disconnect")
	}
	wait(false)
	if h.r.forOwner(o.Conversation).get("one") != current || current.access != accessRead {
		t.Fatal("canceled access change committed")
	}
	if !current.activity.activity().Equal(before) {
		t.Fatal("withdrawn access change renewed the old grant")
	}
}

func TestAdminDisconnectAfterConfigureReconcilesAccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, withdraw := context.WithCancel(ctx)
	defer withdraw()
	server := restorationServer(false)
	mcp.AddTool(server, tool("configure", "configure"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		if in.Access == accessWrite {
			withdraw()
		}
		return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "one", ID: rand.Text(), State: "registered", Route: reverseRoute, Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	r := newRegistry("")
	r.devices[d.Host], r.peers[d.Host], p.ready = d, p, true
	h := &hub{ctx: ctx, r: r}
	o := openOptions{Host: d.Host}
	info, err := h.join(t.Context(), d, o)
	if err != nil {
		t.Fatal(err)
	}
	o.SessionID, o.Generation, o.Access = info.ID, info.Generation, accessWrite
	if _, err = h.handle(request, adminRequest{Operation: "access", Open: o}, nil); err != nil {
		t.Fatal(err)
	}
	if l := r.get(d.Host); request.Err() == nil || l == nil || l.access != accessWrite || l.Generation == info.Generation {
		t.Fatal("dispatched change not reconciled")
	}
}

func TestRejectedProjectDoesNotBlockRestoration(t *testing.T) {
	makeServer := func(dir string) *mcp.Server {
		server := restorationServer(false)
		mcp.AddTool(server, tool("configure", "restore"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
			if in.Roots["gone"] != "" {
				return nil, configured{Rejected: true, Roots: []string{}}, nil
			}
			return nil, configured{Grant: in.Grant, Access: in.Access, Roots: workspace.SortedNames(in.Roots)}, nil
		})
		mcp.AddTool(server, tool("ready", "ready"), func(_ context.Context, _ *mcp.CallToolRequest, _ readyRequest) (*mcp.CallToolResult, readiness, error) {
			return nil, readiness{OK: true}, nil
		})
		mcp.AddTool(server, tool("revoke_keeper", "cleanup"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
			if err := os.WriteFile(filepath.Join(dir, "cleaning"), nil, 0600); err != nil {
				return nil, ack{}, err
			}
			if err := waitForMarker(ctx, filepath.Join(dir, "release")); err != nil {
				return nil, ack{}, err
			}
			return nil, ack{OK: true}, nil
		})
		return server
	}
	if dir := os.Getenv("RD_TEST_REJECTED_PROJECT"); dir != "" {
		_ = makeServer(dir).Run(t.Context(), &mcp.StdioTransport{})
		return
	}
	for _, route := range []string{directRoute, reverseRoute} {
		t.Run(route, func(t *testing.T) {
			parent, root := testLab(t)
			ctx, cancel := context.WithTimeout(parent, 7*time.Second)
			r := newRegistry(filepath.Join(root, "hub"))
			h := &hub{r: r, ctx: ctx}
			defer func() { cancel(); r.shutdown(); h.wg.Wait() }()
			if err := r.loadDevices(); err != nil {
				t.Fatal(err)
			}
			d := r.devices["one"]
			if route == directRoute {
				var err error
				d, err = newSSH("edge", sshSettings{Alias: "example"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				d.Arch, d.Build, d.Version = runtime.GOARCH, runningDigest(), version
				r.devices[d.Host] = d
			}
			healthy, err := h.reserveFor(d, openOptions{Roots: workspace.Specs{"good": "/good"}})
			if err != nil {
				t.Fatal(err)
			}
			rejected, err := h.reserveFor(d, openOptions{Conversation: digest([]byte("other")), Roots: workspace.Specs{"gone": "/gone"}, Access: accessExec})
			if err != nil {
				t.Fatal(err)
			}
			healthy.info.Generation, rejected.info.Generation, r.seq = 1, 2, 2
			rejected.recovery.Store(rejected.nextRecovery(false, d.Build))
			done := make(chan error, 1)
			if route == directRoute {
				exe, e := os.Executable()
				if e != nil {
					t.Fatal(e)
				}
				t.Setenv("PATH", root)
				t.Setenv("RD_TEST_EXECUTABLE", exe)
				t.Setenv("RD_TEST_REJECTED_PROJECT", root)
				if e = os.WriteFile(filepath.Join(root, "ssh"), []byte("#!/bin/sh\nexec \"$RD_TEST_EXECUTABLE\" -test.run '^TestRejectedProjectDoesNotBlockRestoration$'\n"), 0700); e != nil {
					t.Fatal(e)
				}
				go func() { _, e := h.startSSH(ctx, d, nil, healthy, nil, false); done <- e }()
			} else {
				a, b := mcp.NewInMemoryTransports()
				go makeServer(root).Run(ctx, a)
				go func() { done <- h.attach(ctx, d, nil, b, nil) }()
			}
			if err = waitForMarker(ctx, filepath.Join(root, "cleaning")); err != nil {
				t.Fatal(err)
			}
			for r.get(d.Host) == nil {
				select {
				case err := <-done:
					t.Fatal("missing restored grant", err)
				case <-ctx.Done():
					t.Fatal("unrelated project blocked on rejected lease")
				case <-time.After(time.Millisecond):
				}
			}
			r.mu.RLock()
			fenced := r.pendingOverlapLocked(d.ID, workspace.Specs{"app": "/gone/sub"})
			r.mu.RUnlock()
			if !fenced {
				t.Fatal("lease was not fenced")
			}
			if err = os.WriteFile(filepath.Join(root, "release"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			for {
				r.mu.RLock()
				pending := len(r.closedScopes)
				r.mu.RUnlock()
				if pending == 0 {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("lease not acknowledged")
				case <-time.After(time.Millisecond):
				}
			}
			cancel()
			if err := <-done; route == directRoute && err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCancelKeeperRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started, release := make(chan struct{}), make(chan struct{})
	server := restorationServer(false)
	var calls atomic.Int32
	mcp.AddTool(server, tool("revoke_keeper", "cleanup"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			return nil, ack{OK: true}, nil
		case <-ctx.Done():
			return nil, ack{}, ctx.Err()
		}
	})
	mcp.AddTool(server, tool("configure", "configure"), func(_ context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
		return nil, configured{Grant: in.Grant, Access: in.Access, Roots: workspace.SortedNames(in.Roots)}, nil
	})
	a, b := mcp.NewInMemoryTransports()
	go server.Run(ctx, a)
	d := device{Host: "edge", ID: rand.Text(), Route: reverseRoute, State: "registered", Expires: time.Now().Unix() + 60}
	p, _, err := connectPeer(ctx, ctx, d, b)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	h := &hub{ctx: ctx, r: newRegistry("")}
	r := h.r
	r.devices[d.Host], r.peers[d.Host], p.ready = d, p, true
	o := openOptions{Host: d.Host, Roots: workspace.Specs{"app": "/srv/project"}}
	if _, err = h.join(ctx, d, o); err != nil {
		t.Fatal(err)
	}
	r.closedScopes = map[string]closedScope{d.ID + "/prior": {id: "prior", roots: o.Roots, lease: &recovery{Host: d.Host, Key: rand.Text(), Epoch: 1, Offline: time.Minute}}}
	request, withdraw := context.WithCancel(ctx)
	defer withdraw()
	o.Access = accessWrite
	done := make(chan error, 1)
	go func() { _, e := r.changeSession(request, o, false, true); done <- e }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	withdraw()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || r.get(d.Host).access != accessRead {
			t.Fatal("grant survived withdrawal", err)
		}
	case <-time.After(time.Second):
		t.Fatal("withdrawal waited for keeper")
	}
	if p.mu.TryLock() {
		p.mu.Unlock()
		t.Fatal("retirement could overtake keeper acknowledgement")
	}
	close(release)
	if _, err = r.changeSession(ctx, o, false, true); err != nil || calls.Load() != 1 || r.get(d.Host).access != accessWrite {
		t.Fatal("cleanup repeated or lost", err, calls.Load())
	}
}

func TestCancelSSHUpgrade(t *testing.T) {
	if dir := os.Getenv("RD_CANCEL_UPGRADE"); dir != "" {
		server := restorationServer(false)
		mcp.AddTool(server, tool("configure", "configure"), func(ctx context.Context, _ *mcp.CallToolRequest, in configuration) (*mcp.CallToolResult, configured, error) {
			id, _, _ := strings.Cut(in.Grant, ".")
			if err := os.WriteFile(filepath.Join(dir, id), nil, 0600); err != nil {
				return nil, configured{}, err
			}
			if err := waitForMarker(ctx, filepath.Join(dir, "release")); err != nil {
				return nil, configured{}, err
			}
			return nil, configured{Grant: in.Grant, Access: in.Access, Roots: []string{}}, nil
		})
		_ = server.Run(t.Context(), &mcp.StdioTransport{})
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	dir := t.TempDir()
	h := &hub{ctx: ctx, r: newRegistry(dir)}
	d, err := newSSH("edge", sshSettings{Alias: "example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Arch, d.Build, d.Version = runtime.GOARCH, runningDigest(), version
	h.r.devices[d.Host] = d
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("RD_CANCEL_UPGRADE", dir)
	t.Setenv("RD_TEST_EXECUTABLE", exe)
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexec \"$RD_TEST_EXECUTABLE\" -test.run '^TestCancelSSHUpgrade$'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	first, err := h.reserveFor(d, openOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := h.reserveFor(d, openOptions{Conversation: digest([]byte("other"))})
	if err != nil {
		t.Fatal(err)
	}
	old := &peer{ctx: ctx, ready: true}
	h.r.peers[d.Host] = old
	request, withdraw := context.WithCancel(ctx)
	defer withdraw()
	done := make(chan error, 1)
	go func() { _, err := h.startSSH(request, d, nil, first, old, false); done <- err }()
	if err = waitForMarker(ctx, filepath.Join(dir, first.info.ID)); err != nil {
		t.Fatal(err)
	}
	withdraw()
	if err = os.WriteFile(filepath.Join(dir, "release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = <-done; !errors.Is(err, context.Canceled) || h.r.peer(d.Host) != old {
		t.Fatal("lost old connection", err)
	}
	if _, err = os.Stat(filepath.Join(dir, next.info.ID)); !os.IsNotExist(err) {
		t.Fatal("checked another project after cancellation", err)
	}
}

func TestRemoveDuringKeeperDelivery(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		h := &hub{r: newRegistry(t.TempDir()), ctx: ctx}
		r := h.r
		d := device{Host: "edge", ID: rand.Text(), State: "registered", Route: reverseRoute, Expires: time.Now().Unix() + 60}
		server := restorationServer(false)
		started, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		mcp.AddTool(server, tool("revoke_keeper", "revoke"), func(ctx context.Context, _ *mcp.CallToolRequest, _ recovery) (*mcp.CallToolResult, ack, error) {
			if calls.Add(1) == 1 {
				close(started)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ack{}, ctx.Err()
				}
				return nil, ack{OK: accepted}, nil
			}
			return nil, ack{OK: true}, nil
		})
		a, b := mcp.NewInMemoryTransports()
		go server.Run(ctx, a)
		p, _, err := connectPeer(ctx, ctx, d, b)
		if err != nil {
			t.Fatal(err)
		}
		defer p.close()
		r.devices[d.Host], r.peers[d.Host] = d, p
		r.closedScopes = map[string]closedScope{d.ID + "/old": {id: "old", lease: &recovery{Host: d.Host, Key: rand.Text(), Epoch: 1, Offline: time.Minute}}}
		done := make(chan error, 1)
		go func() { done <- r.deliverClosed(p, d.ID) }()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err = h.modify(d.Host, "remove", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case <-p.retirement:
			t.Fatal("premature retirement")
		case <-time.After(30 * time.Millisecond):
		}
		close(release)
		if err = <-done; err != nil {
			t.Fatal(err)
		}
		r.retiring.Wait()
		want := int32(1)
		if !accepted {
			want++
		}
		if calls.Load() != want || p.ctx.Err() == nil {
			t.Fatal("incorrect revoke count", accepted, calls.Load())
		}
	}
}

func TestSSHReconnectBuildMismatch(t *testing.T) {
	if dir := os.Getenv("RD_TEST_SSH_RECONNECT"); dir != "" {
		if _, err := os.Stat(filepath.Join(dir, "changed")); err == nil {
			version = "different"
		}
		_ = worker(t.Context(), &mcp.StdioTransport{}, nil)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	dir := t.TempDir()
	h := &hub{ctx: ctx, r: newRegistry(dir)}
	defer func() { cancel(); h.r.shutdown(); h.wg.Wait() }()
	d, err := newSSH("edge", sshSettings{Alias: "example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.Arch, d.Build, d.Version = runtime.GOARCH, runningDigest(), version
	h.r.devices[d.Host] = d

	// The ssh stand-in returns the same host key, but the program behind
	// the registered name can change between the two connections.
	original := t.TempDir()
	if _, err := fixture(ctx, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "known_hosts"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(original, "known_hosts"), h.hostKeys(d)); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RD_TEST_EXECUTABLE", exe)
	t.Setenv("RD_TEST_SSH_RECONNECT", dir)
	t.Setenv("RD_TEST_HOST_KEY", h.hostKeys(d))
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	script := `#!/bin/sh
for arg do
    if [ "$arg" = StrictHostKeyChecking=accept-new ]; then
        cp "$RD_TEST_HOST_KEY" "$RD_TEST_SSH_RECONNECT"/known_hosts/.candidate-*
        exit
    fi
done
exec "$RD_TEST_EXECUTABLE" -test.run '^TestSSHReconnectBuildMismatch$'
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	s, err := h.reserve(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := h.startSSH(ctx, d, nil, s, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.join(ctx, d, openOptions{Host: d.Host, Conversation: digest([]byte("other"))})
	if err != nil {
		t.Fatal(err)
	}
	p := h.r.peer(d.Host)
	if err := os.WriteFile(filepath.Join(dir, "changed"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	// An upgrade probe must not take the old connection down.
	if _, err := h.startSSH(ctx, d, nil, s, p, false); !errors.Is(err, errSSHBuild) || h.r.peer(d.Host) != p || h.r.get(d.Host) == nil {
		t.Fatal("failed candidate disturbed original peer", err)
	}
	p.cancel()
	select {
	case <-ctx.Done():
		t.Fatal("still retrying after build mismatch")
	case <-s.ctx.Done():
	}
	for _, id := range []string{first.ID, second.ID} {
		info, err := h.r.show(id)
		if err != nil || info.Ended == nil || info.State != "build_mismatch" {
			t.Fatal(info, err)
		}
	}
	if h.r.snapshot(d.Host).ID != d.ID || h.r.peer(d.Host) != nil || len(h.r.sessions(false)) != 0 {
		t.Fatal("expected registered, disconnected device without sessions")
	}
}
