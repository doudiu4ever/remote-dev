package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testLab(t *testing.T) (context.Context, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	root := filepath.Join(t.TempDir(), "k")
	if err := initKeys(root, []string{"one", "two"}); err != nil {
		t.Fatal(err)
	}
	return ctx, root
}
func serveTestHub(t *testing.T, ctx context.Context, root string) *hub {
	t.Helper()
	h, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	for name := range h.r.enrolled {
		if _, err := h.open(openOptions{Host: name, Reverse: true}); err != nil {
			t.Fatal(err)
		}
	}
	return h
}
func until(t *testing.T, ctx context.Context, h *hub, name string, up bool) {
	t.Helper()
	if err := waitFor(ctx, h.r, name, up); err != nil {
		t.Fatal(err)
	}
}
func TestRoutes(t *testing.T) {
	ctx, dir := testLab(t)
	h := serveTestHub(t, ctx, dir)
	addr := h.ingress.Addr().String()
	first, cut := context.WithCancel(ctx)
	defer cut()
	go reverse(first, filepath.Join(dir, "one"), addr)
	go reverse(ctx, filepath.Join(dir, "two"), addr)
	until(t, ctx, h, "one", true)
	until(t, ctx, h, "two", true)
	a, b := h.r.get("one"), h.r.get("two")
	if a.Instance == b.Instance {
		t.Fatal("expected distinct workers")
	}
	dupCtx, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	_ = reverse(dupCtx, filepath.Join(dir, "one"), addr)
	if dupCtx.Err() != nil || a != h.r.get("one") {
		t.Fatal("duplicate did not get refused")
	}
	socket, err := localConn(ctx, filepath.Join(dir, "hub"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialMCP(ctx, stream(socket))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var wg sync.WaitGroup
	for i := range 12 {
		want := []*link{a, b}[i%2]
		wg.Go(func() {
			res, err := invoke[status](ctx, c, "probe", target{want.Host})
			if err != nil || res != want.status {
				t.Errorf("unexpected result %+v, %v", res, err)
			}
		})
	}
	wg.Wait()
	cut()
	until(t, ctx, h, "one", false)
	if _, err := invoke[status](ctx, c, "probe", target{"one"}); err == nil {
		t.Fatal("offline target accepted")
	}
	if _, err := invoke[status](ctx, c, "probe", target{"missing"}); err == nil {
		t.Fatal("unknown target accepted")
	}
	go reverse(ctx, filepath.Join(dir, "one"), addr)
	until(t, ctx, h, "one", true)
	if h.r.get("one").Generation <= a.Generation || h.r.get("two") != b {
		t.Fatal("invalid routing after reconnect")
	}
}

func TestWrongCAUnpinnedAndMissingCert(t *testing.T) {
	ctx, root := testLab(t)
	_, other := testLab(t)
	// Remove one pin without changing the trusted CA.
	path := filepath.Join(root, "hub", "pins.json")
	_, p, err := identity(filepath.Join(root, "hub"), true)
	if err != nil {
		t.Fatal(err)
	}
	for f, n := range p {
		if n == "one" {
			delete(p, f)
		}
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	h := serveTestHub(t, ctx, root)
	addr := h.ingress.Addr().String()
	for _, tc := range []struct {
		name, dir string
		omit      bool
	}{
		{"unpinned", root, false}, {"wrong-ca", other, false}, {"no-client-certificate", root, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, err := identity(filepath.Join(tc.dir, "one"), false)
			if err != nil {
				t.Fatal(err)
			}
			if tc.omit {
				cfg.Certificates = nil
			}
			d := tls.Dialer{Config: cfg}
			bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			c, err := d.DialContext(bounded, "tcp", addr)
			if err == nil {
				defer c.Close()
				if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				var first [1]byte
				n, err := c.Read(first[:])
				if n > 0 || err == nil || os.IsTimeout(err) {
					t.Fatalf("expected rejection before MCP, n=%d err=%v", n, err)
				}
			} else if os.IsTimeout(err) {
				t.Fatal(err)
			}
			if len(h.r.list().Hosts) > 0 {
				t.Fatal("untrusted route registered")
			}
		})
	}
	go reverse(ctx, filepath.Join(root, "two"), addr)
	until(t, ctx, h, "two", true)
}
func TestSafety(t *testing.T) {
	ctx, root := testLab(t)
	if err := initKeys(root, []string{"one"}); err == nil {
		t.Fatal("overwrote credentials")
	}
	for _, input := range []string{"a=-oProxyCommand=foo", "../test=dev", "a=dev app", "hub=dev"} {
		if err := (forwards{}).Set(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if h, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", forwards{"one": "alias"}); err == nil {
		h.close()
		t.Fatal("two routes share a name")
	}
	if err := os.Chmod(filepath.Join(root, "hub"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := identity(filepath.Join(root, "hub"), true); err == nil {
		t.Fatal("accepted public directory")
	}
}
