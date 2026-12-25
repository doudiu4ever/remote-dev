package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/workspace"
)

func testLab(t *testing.T) (context.Context, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	root := t.TempDir()
	if err := initHub(filepath.Join(root, "hub"), defaultLife); err != nil {
		t.Fatal(err)
	}
	h, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	for _, name := range []string{"one", "two"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		inv, err := h.invite(name, "", false, time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := enroll(ctx, dir, inv); err != nil {
			t.Fatal(err)
		}
	}
	return ctx, root
}

func reverseOnce(ctx context.Context, dir, addr string) error {
	w := &workerRuntime{dir: dir}
	if err := loadJSON(filepath.Join(dir, "device.json"), &w.cred); err != nil {
		return err
	}
	w.cred.Address = addr
	return w.dial(ctx)
}

func serveTestHub(t *testing.T, ctx context.Context, root string) *hub {
	t.Helper()
	h, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	for name := range h.r.devices {
		if _, err := h.open(openOptions{Host: name}); err != nil {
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
	go reverseOnce(first, filepath.Join(dir, "one"), addr)
	go reverseOnce(ctx, filepath.Join(dir, "two"), addr)
	until(t, ctx, h, "one", true)
	until(t, ctx, h, "two", true)
	a, b := h.r.get("one"), h.r.get("two")
	if a.Instance == b.Instance {
		t.Fatal("expected distinct workers")
	}
	dupCtx, done := context.WithTimeout(ctx, 2*time.Second)
	defer done()
	_ = reverseOnce(dupCtx, filepath.Join(dir, "one"), addr)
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
	go reverseOnce(ctx, filepath.Join(dir, "one"), addr)
	until(t, ctx, h, "one", true)
	if h.r.get("one").Generation <= a.Generation || h.r.get("two") != b {
		t.Fatal("invalid routing after reconnect")
	}
}

func TestWrongCAUnpinnedAndMissingCert(t *testing.T) {
	ctx, root := testLab(t)
	_, other := testLab(t)
	h := serveTestHub(t, ctx, root)
	if err := h.modify("one", "revoke", nil); err != nil {
		t.Fatal(err)
	}
	addr := h.ingress.Addr().String()
	for _, tc := range []struct {
		name, dir string
		omit      bool
	}{
		{"unpinned", root, false}, {"wrong-ca", other, false}, {"no-client-certificate", root, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cred credentials
			if err := loadJSON(filepath.Join(tc.dir, "one", "device.json"), &cred); err != nil {
				t.Fatal(err)
			}
			cfg, err := cred.config(false)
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
				if n > 0 && first[0] != 0 || os.IsTimeout(err) {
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
	go reverseOnce(ctx, filepath.Join(root, "two"), addr)
	until(t, ctx, h, "two", true)
}

func TestSafety(t *testing.T) {
	ctx, root := testLab(t)
	if err := initHub(filepath.Join(root, "hub"), defaultLife); err == nil {
		t.Fatal("overwrote credentials")
	}
	for _, input := range []string{"-oProxyCommand=foo", "../test", "dev app", "--"} {
		if _, err := newSSH("build", sshSettings{Alias: input}, nil); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if err := os.Chmod(filepath.Join(root, "hub"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := startHub(ctx, filepath.Join(root, "hub"), "off", "", ""); err == nil {
		t.Fatal("accepted public directory")
	}
}

func TestWorkspacesAcrossReconnect(t *testing.T) {
	ctx, dir := testLab(t)
	h := serveTestHub(t, ctx, dir)
	addr := h.ingress.Addr().String()
	mkProject := func(label string) string {
		p := t.TempDir()
		if err := os.WriteFile(filepath.Join(p, "source"), []byte(label), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	start := func(name string, specs workspace.Specs) context.CancelFunc {
		workerCtx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		if h.r.peer(name) == nil {
			go reverseOnce(workerCtx, filepath.Join(dir, name), addr)
		}
		until(t, ctx, h, name, true)
		if _, err := h.r.change(name, specs); err != nil {
			t.Fatal(err)
		}
		return cancel
	}
	cut := start("one", workspace.Specs{"api": mkProject("one"), "web": mkProject("web")})
	start("two", workspace.Specs{"api": mkProject("two")})
	socket, err := localConn(ctx, filepath.Join(dir, "hub"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := dialMCP(ctx, stream(socket))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open := func(host, root string) handleInfo {
		t.Helper()
		w, err := invoke[handleInfo](ctx, c, "open_workspace", openRoot{host, root})
		if err != nil || w.Workspace == "" || w.Root != root || w.Host != host {
			t.Fatalf("open: %+v %v", w, err)
		}
		return w
	}
	read := func(w handleInfo, want string) {
		t.Helper()
		in := workspace.ReadInput{Location: workspace.Location{Host: w.Host, Workspace: w.Workspace, Path: "source"}}
		v, err := invoke[result[workspace.FileChunk]](ctx, c, "read_file", in)
		if want == "" {
			if err == nil || !strings.Contains(err.Error(), "expired workspace") || v.Data.Content != "" {
				t.Errorf("unexpected access: %+v %v", v, err)
			}
		} else if err != nil || v.handleInfo != w || v.Data.Content != want {
			t.Errorf("unexpected file: %+v %v", v, err)
		}
	}
	roots, err := invoke[rootList](ctx, c, "list_roots", target{"one"})
	if err != nil || !slices.Equal(roots.Roots, []string{"api", "web"}) {
		t.Fatal(roots, err)
	}
	if _, err := invoke[handleInfo](ctx, c, "open_workspace", openRoot{"two", "web"}); err == nil {
		t.Fatal("unauthorized alias accepted")
	}
	a, b, web := open("one", "api"), open("two", "api"), open("one", "web")
	for _, client := range []*mcp.ClientSession{c, h.r.get("one").session} {
		tools, err := client.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		checked := 0
		for _, tool := range tools.Tools {
			if tool.Name != "read_file" && tool.Name != "list_dir" && tool.Name != "search_code" {
				continue
			}
			raw, err := json.Marshal(tool.InputSchema)
			if err != nil {
				t.Fatal(err)
			}
			var schema jsonschema.Schema
			if err := json.Unmarshal(raw, &schema); err != nil {
				t.Fatal(err)
			}
			params := &schema
			if client != c {
				params = schema.Properties["input"]
			}
			if params == nil || params.Properties["path"] == nil {
				t.Fatalf("missing path in %s", tool.Name)
			}
			required := slices.Contains(params.Required, "path")
			minLength := params.Properties["path"].MinLength
			if tool.Name == "read_file" {
				if !required || minLength == nil || *minLength != 1 {
					t.Fatal("read_file must require a nonempty path")
				}
			} else if required {
				t.Fatalf("%s must allow default directory", tool.Name)
			}
			checked++
		}
		if checked != 3 {
			t.Fatal("missing workspace tools")
		}
	}
	if _, err := invoke[result[workspace.FileChunk]](ctx, c, "read_file", map[string]any{"workspace": a.Workspace, "path": "source", "start_line": 1, "offset": 0}); err == nil {
		t.Fatal("explicit offset combined with start line")
	}
	if _, err := invoke[result[workspace.FileChunk]](ctx, c, "read_file", map[string]any{"workspace": a.Workspace, "path": "source", "offset": 0}); err != nil {
		t.Fatal("zero offset alone rejected", err)
	}
	for _, field := range []string{"start_line", "end_line", "limit"} {
		if _, err := invoke[result[workspace.FileChunk]](ctx, c, "read_file", map[string]any{"workspace": a.Workspace, "path": "source", field: 0}); err == nil {
			t.Errorf("explicit zero %s accepted", field)
		}
	}
	if _, err := invoke[result[workspace.DirPage]](ctx, c, "list_dir", map[string]any{"workspace": a.Workspace, "limit": 0}); err == nil {
		t.Error("zero page accepted")
	}
	if _, err := invoke[result[workspace.FileChunk]](ctx, c, "read_file", map[string]any{"workspace": a.Workspace, "host": "", "path": "source"}); err == nil {
		t.Fatal("explicit empty host accepted")
	}
	crossed := a
	crossed.Host = "two"
	read(crossed, "")
	var wg sync.WaitGroup
	for w, label := range map[handleInfo]string{a: "one", b: "two", web: "web"} {
		wg.Go(func() { read(w, label) })
	}
	wg.Wait()
	cut()
	until(t, ctx, h, "one", false)
	read(a, "")
	start("one", workspace.Specs{"api": mkProject("new")})
	fresh := open("one", "api")
	if fresh.Workspace == a.Workspace || fresh.Generation <= a.Generation {
		t.Fatal("stale binding")
	}
	read(a, "")
	read(web, "")
	read(fresh, "new")
	if _, err := invoke[handleInfo](ctx, c, "open_workspace", openRoot{"one", "web"}); err == nil {
		t.Fatal("alias survived revocation")
	}
	for _, s := range h.r.sessions(false) {
		if s.Host == "one" {
			if _, err := h.r.closeSession(s.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	read(fresh, "")
	if _, err := h.open(openOptions{Host: "one"}); err != nil {
		t.Fatal(err)
	}
	start("one", nil)
	empty, err := invoke[rootList](ctx, c, "list_roots", target{"one"})
	if err != nil || len(empty.Roots) != 0 {
		t.Fatal("unexpected default roots", err)
	}
	read(fresh, "")
	read(b, "two")
}

func TestRejectedSwitchPreservesGrant(t *testing.T) {
	ctx, dir := testLab(t)
	h := serveTestHub(t, ctx, dir)
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	until(t, ctx, h, "one", true)
	old := h.r.get("one")
	if _, err := h.r.change("one", workspace.Specs{"a": filepath.Join(dir, "missing")}); err == nil || h.r.get("one") != old {
		t.Fatal("bad switch")
	}
}

func TestRootFlagErrors(t *testing.T) {
	for _, cmd := range [][]string{{"device", "add"}, {"session", "roots"}, {"session", "open"}} {
		path := "/should-not-appear"
		err := run(t.Context(), append(cmd, "--root", "api="+path, "--root", "api="+path))
		if err == nil || strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "duplicate root") {
			t.Fatal(err)
		}
	}
}

func TestExplicitZeroLimits(t *testing.T) {
	if err := run(t.Context(), []string{"read", "--start-line", "1", "--offset", "0"}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"read", "--start-line=0"}, {"read", "--end-line=0"}, {"read", "--limit=0"}, {"ls", "--limit=0"}, {"search", "--limit=0"}} {
		if err := run(t.Context(), cmd); err == nil || !strings.Contains(err.Error(), "positive") {
			t.Fatal(cmd, err)
		}
	}
}

func TestGatewayExperimentalCapabilities(t *testing.T) {
	ctx := t.Context()
	a, b := mcp.NewInMemoryTransports()
	go newRegistry("").gateway().Run(ctx, a)
	c, err := dialMCP(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	features := c.InitializeResult().Capabilities.Experimental
	for name, feature := range features {
		if _, ok := feature.(map[string]any); !ok {
			t.Fatalf("MCP capability %q must be an object, got %T", name, feature)
		}
	}
	digest, ok := features["remote-dev/sha256"].(map[string]any)
	if !ok || digest["value"] != runningDigest() {
		t.Fatal("wrong gateway build", digest)
	}
}
