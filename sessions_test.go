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

// Leave all routes closed until the test uses the real local control socket.
func newSessionTest(t *testing.T) (context.Context, string, *hub) {
	t.Helper()
	ctx, root := testLab(t)
	h, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", nil)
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
	attempt := func() error {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		err := reverse(probe, filepath.Join(root, "one"), h.ingress.Addr().String(), nil)
		if probe.Err() != nil {
			t.Fatalf("reverse connection not refused in time: %v", probe.Err())
		}
		return err
	}
	if attempt() == nil {
		t.Fatal("device enrolled without open session")
	}
	request := adminRequest{Operation: "open", Open: openOptions{Host: "one", Reverse: true}}
	first := action(request).Session
	if first.State != "waiting" || first.ID == "" {
		t.Fatal("expected a waiting session with an ID")
	}
	if _, err := admin(ctx, dir, request); err == nil {
		t.Fatal("duplicate session accepted")
	}
	done := make(chan error, 1)
	go func() { done <- reverse(ctx, filepath.Join(root, "one"), h.ingress.Addr().String(), nil) }()
	until(t, ctx, h, "one", true)
	online := action(adminRequest{Operation: "show", ID: first.ID}).Session
	if online.State != "online" || online.Generation == 0 {
		t.Fatal("no live generation")
	}
	closed := action(adminRequest{Operation: "close", ID: first.ID}).Session
	if closed.State != "closed" || closed.Ended == nil || h.r.get("one") != nil {
		t.Fatal("close did not revoke route")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker remained connected")
	}
	if attempt() == nil {
		t.Fatal("closed route was automatically recreated")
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
		info, err := h.open(openOptions{Host: host, Reverse: true})
		if err != nil {
			t.Fatal(err)
		}
		if host == "one" {
			selected = info.ID
		}
		go reverse(ctx, filepath.Join(root, host), h.ingress.Addr().String(), nil)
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
	opts := openOptions{Host: "one", Reverse: true}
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
	for _, o := range []openOptions{
		{Host: "one"}, {Host: "one", SSH: "build"},
		{Host: "one", SSH: "alias", Reverse: true}, {Host: "missing", Reverse: true},
		{Host: "build", SSH: "alias", Worker: "/tmp/../remote-dev"},
		{Host: "build", SSH: "-v"}, {Host: "build", SSH: "alias", Worker: "/tmp/foo; ls/remote-dev"},
	} {
		if _, err := h.open(o); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

func TestCloseWhileWaitingForReconnect(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	info, err := h.open(openOptions{Host: "one", Reverse: true})
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, stop := context.WithCancel(ctx)
	defer stop()
	go reverse(workerCtx, filepath.Join(root, "one"), h.ingress.Addr().String(), nil)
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
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := reverse(attempt, filepath.Join(root, "one"), h.ingress.Addr().String(), nil); err == nil || attempt.Err() != nil {
		t.Fatal("closed session must reject reconnect")
	}
}
