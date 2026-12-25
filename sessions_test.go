package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func (h *hub) open(o openOptions) (sessionInfo, error) {
	return h.openReverse(h.ctx, o)
}

// Leave all routes closed until the test uses the real local control socket.
func newSessionTest(t *testing.T) (context.Context, string, *hub) {
	t.Helper()
	ctx, root := testLab(t)
	h, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	return ctx, root, h
}

func TestAdminLifecycle(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "hub")
	for _, file := range []string{adminName, socketName} {
		st, err := os.Stat(filepath.Join(dir, file))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("invalid permissions on %s", file)
		}
	}
	action := func(req adminRequest) adminResponse {
		t.Helper()
		res, err := admin(ctx, dir, req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	request := adminRequest{Operation: "open", Open: openOptions{Host: "one"}}
	first := action(request).Session
	if first.State != "waiting" || first.ID == "" {
		t.Fatal("expected a waiting session with an ID")
	}
	if _, err := admin(ctx, dir, request); err == nil {
		t.Fatal("duplicate session accepted")
	}
	done := make(chan error, 1)
	go func() { done <- reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String()) }()
	until(t, ctx, h, "one", true)
	online := action(adminRequest{Operation: "show", ID: first.ID}).Session
	if online.State != "online" || online.Generation == 0 {
		t.Fatal("no live generation")
	}
	closed := action(adminRequest{Operation: "close", ID: first.ID}).Session
	if closed.State != "closed" || closed.Ended == nil || h.r.get("one") != nil {
		t.Fatal("close did not revoke route")
	}
	standby := h.r.peer("one")
	if standby == nil || h.r.get("one") != nil {
		t.Fatal("expected standby without access")
	}
	select {
	case <-done:
		t.Fatal("worker disconnected after close")
	default:
	}
	second := action(request).Session
	if first.ID == second.ID {
		t.Fatal("session ID reused")
	}
	action(adminRequest{Operation: "close", ID: first.ID})
	active := action(adminRequest{Operation: "list"}).Sessions
	if len(active) != 1 || active[0].ID != second.ID {
		t.Fatal("old ID closed a new session")
	}
	if len(action(adminRequest{Operation: "list", All: true}).Sessions) != 2 {
		t.Fatal("missing history")
	}
}

func TestCloseOnlySelectedSession(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	var selected string
	for _, host := range []string{"one", "two"} {
		info, err := h.open(openOptions{Host: host})
		if err != nil {
			t.Fatal(err)
		}
		if host == "one" {
			selected = info.ID
		}
		go reverseOnce(ctx, filepath.Join(root, host), h.ingress.Addr().String())
		until(t, ctx, h, host, true)
	}
	stable := h.r.get("two")
	if _, err := h.r.closeSession("invalid"); err == nil {
		t.Fatal("accepted unknown session")
	}
	if _, err := h.r.closeSession(selected); err != nil {
		t.Fatal(err)
	}
	if h.r.get("one") != nil || h.r.get("two") != stable {
		t.Fatal("wrong session was disconnected")
	}
	if _, err := check(ctx, stable.session); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentOpenAndHistory(t *testing.T) {
	_, _, h := newSessionTest(t)
	var wins atomic.Int32
	var wg sync.WaitGroup
	opts := openOptions{Host: "one"}
	for range 24 {
		wg.Go(func() {
			if _, err := h.open(opts); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("nonexclusive reservation")
	}
	current := h.r.sessions(false)[0]
	for range historyLimit + 1 {
		if _, err := h.r.closeSession(current.ID); err != nil {
			t.Fatal(err)
		}
		var err error
		current, err = h.open(opts)
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := len(h.r.sessions(true)); n != historyLimit+1 {
		t.Fatalf("history not bounded: %d", n)
	}
}

func TestSessionInput(t *testing.T) {
	_, _, h := newSessionTest(t)
	for _, host := range []string{"missing", "-v", "hub", ""} {
		if _, err := h.open(openOptions{Host: host}); err == nil {
			t.Fatal(host)
		}
	}
	for _, ssh := range []sshSettings{{Alias: "build", IP: "127.0.0.1"}, {Alias: "-o"}, {IP: "127.0.0.1", Port: 22, User: "name", Password: true, Identity: "key"}} {
		if ssh.validate() == nil {
			t.Fatalf("accepted %+v", ssh)
		}
	}
}

func TestSSHIdentityPath(t *testing.T) {
	s := sshSettings{IP: "127.0.0.1", Port: 22, User: "name", Identity: "/keys/dev key $local"}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/keys/%h", "/keys/%a", "/keys/%%", "/${HOME}/key"} {
		s.Identity = path
		if err := s.validate(); err == nil {
			t.Errorf("accepted expandable SSH identity path %q", path)
		}
	}
}

func TestCloseWhileWaitingForReconnect(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	info, err := h.open(openOptions{Host: "one"})
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	go reverseOnce(workerCtx, filepath.Join(root, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	stop()
	until(t, ctx, h, "one", false)
	waiting, err := h.r.show(info.ID)
	if err != nil || waiting.State != "waiting" {
		t.Fatalf("expected session waiting for reconnect: %+v", waiting)
	}
	if _, err := h.r.closeSession(info.ID); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	if h.r.get("one") != nil {
		t.Fatal("unauthorized session restored")
	}
}

func waitPeer(t *testing.T, h *hub, host string) *peer {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		h.r.mu.RLock()
		p := h.r.peers[host]
		ready := p != nil && p.ready
		h.r.mu.RUnlock()
		if ready {
			return p
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("device not ready: " + host)
	return nil
}
