package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"

	"remote-dev/internal/workspace"
)

func TestHubDirectoryThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("actual/sub", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("actual/sub", "link"); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"init", "--dir", "link/../hub"}); err == nil {
		t.Fatal("initialized an ambiguous Hub path")
	}
	for _, path := range []string{"hub", "actual/hub"} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected directory %q after failed init: %v", path, err)
		}
	}
	if err := run(t.Context(), []string{"init", "--dir", "actual/sub/../hub"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("hub", 0700); err != nil {
		t.Fatal(err)
	}
	const ambiguous = "link/../hub"
	if _, err := admin(t.Context(), ambiguous, adminRequest{Operation: "list"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatal("unexpected admin directory result", err)
	}
	if _, err := localConn(t.Context(), ambiguous); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatal("unexpected MCP directory result", err)
	}
}

func TestInvitationParentThroughSymlink(t *testing.T) {
	ctx, dir, h := newSessionTest(t)
	if err := os.MkdirAll(filepath.Join(dir, "actual/sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "actual/invites"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("actual/sub", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	path := dir + "/link/../invites/test.invite"
	if err := adminCLI(ctx, "device", []string{"invite", "new", "--dir", h.r.dir, "--out", path}); err != nil {
		t.Fatal(err)
	}
	var inv invitation
	if err := loadJSON(filepath.Join(dir, "actual/invites/test.invite"), &inv); err != nil || inv.Host != "new" {
		t.Fatal("missing invitation in selected directory", err)
	}
}

func TestInvitationLifecycle(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	for _, tc := range []string{"approve", "reject", "revoke", "expire"} {
		t.Run(tc, func(t *testing.T) {
			inv, e := h.invite(tc, "", true, time.Minute, nil)
			if e != nil {
				t.Fatal(e)
			}
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			c := credentials{Host: tc, Address: inv.Address, Root: inv.Root, Key: key}
			call := func(c credentials, want string) pairReply {
				t.Helper()
				ans, _, err := pairOnce(ctx, c, inv.Secret, rand.Text())
				if err != nil || ans.State != want {
					t.Fatal(ans.State, want, err)
				}
				return ans
			}
			call(c, "pending")
			q := h.r.views(tc, true)
			if len(q) != 1 || q[0].Fingerprint != digest(key.Public().(ed25519.PublicKey)) || q[0].Ticket != "" {
				t.Fatal("pending request not bound to device key")
			}
			other := c
			_, other.Key, _ = ed25519.GenerateKey(rand.Reader)
			call(other, "denied")
			if tc == "expire" {
				h.r.mu.Lock()
				d := h.r.devices[tc]
				d.Deadline = time.Now().UnixMilli() - 1
				h.r.devices[tc] = d
				h.r.mu.Unlock()
				if h.modify(tc, "approve", nil) == nil {
					t.Fatal("expired invite approved")
				}
			} else if err := h.modify(tc, tc, nil); err != nil {
				t.Fatal(err)
			}
			if tc == "approve" {
				call(other, "denied")
				reply := call(c, "registered")
				if _, err := c.verify(reply.Cert); err != nil {
					t.Fatal(err)
				}
			}
			call(c, "denied")
			if err := h.modify(tc, "remove", nil); err != nil || len(h.r.views(tc, false)) > 0 {
				t.Fatal("remove failed", err)
			}
		})
	}
}

func TestHubLockUntilFinalWrite(t *testing.T) {
	ctx, root := testLab(t)
	dir := filepath.Join(root, "hub")
	h, err := startHub(ctx, dir, "off", "", "")
	if err != nil {
		t.Fatal(err)
	}
	release, done := make(chan struct{}), make(chan struct{})
	saved := make(chan error, 1)
	h.wg.Go(func() {
		<-release
		saved <- h.modify("one", "update", workspace.Specs{"last": root})
	})
	go func() {
		h.close()
		close(done)
	}()
	// Hold a final write past listener shutdown, just as a renewal can be
	// in flight when a replacement Hub starts.
	for {
		if _, err := os.Stat(filepath.Join(dir, adminName)); os.IsNotExist(err) {
			break
		}
		select {
		case <-ctx.Done():
			close(release)
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	other, err := startHub(ctx, dir, "off", "", "")
	close(release)
	<-done
	if err == nil {
		other.close()
		t.Fatal("second Hub started with an outdated registry")
	}
	if !strings.Contains(err.Error(), "Hub directory already in use") {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	next, err := startHub(ctx, dir, "off", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	if next.r.snapshot("one").Roots["last"] != root {
		t.Fatal("missing final write")
	}
}

func TestDevicePersistenceAndRenewal(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	addr := h.ingress.Addr().String()
	dir := filepath.Join(root, "one")
	cred := filepath.Join(dir, "device.json")
	var initial credentials
	if err := loadJSON(cred, &initial); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, dir, addr)
	p := waitPeer(t, h, "one")
	if len(h.r.list().Hosts) != 0 {
		t.Fatal("standby peer visible")
	}
	if err := h.rotate(p); err != nil {
		t.Fatal(err)
	}
	var current credentials
	if err := loadJSON(cred, &current); err != nil {
		t.Fatal(err)
	}
	d := h.r.snapshot("one")
	if d.accepts(digest(initial.Cert)) || !d.accepts(digest(current.Cert)) {
		t.Fatal("certificate not replaced")
	}
	a, b := filepath.Join(t.TempDir(), "it's a $(echo data)"), t.TempDir()
	if err := os.Mkdir(a, 0700); err != nil {
		t.Fatal(err)
	}
	if err := h.modify("one", "update", workspace.Specs{"api": a}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"temp": b}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.r.get("one").workspaces["temp"]; !ok {
		t.Fatal("missing override")
	}
	h.close()
	next, err := startHub(ctx, filepath.Join(root, "hub"), "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	addr = next.ingress.Addr().String()
	initial.Address = addr
	stale := workerRuntime{dir: dir, cred: initial}
	if !errors.Is(stale.dial(ctx), errUntrusted) {
		t.Fatal("old certificate accepted")
	}
	go reverseOnce(ctx, dir, addr)
	waitPeer(t, next, "one")
	if len(next.r.sessions(true)) != 0 || next.r.get("one") != nil {
		t.Fatal("restart restored authorization")
	}
	s, err := next.open(openOptions{Host: "one"})
	if err != nil {
		t.Fatal(err)
	}
	old := next.r.get("one")
	if s.State != "online" || old.workspaces["api"].Workspace == "" || len(old.workspaces) != 1 {
		t.Fatal("default roots lost")
	}
	if _, err = next.r.change("one", workspace.Specs{"api": b}); err != nil {
		t.Fatal(err)
	}
	if next.r.get("one").workspaces["api"].Workspace == old.workspaces["api"].Workspace {
		t.Fatal("handle reused")
	}
	if err = next.modify("one", "revoke", nil); err != nil {
		t.Fatal(err)
	}
	if next.r.peer("one") != nil || next.r.get("one") != nil || next.r.snapshot("one").active() {
		t.Fatal("revocation ineffective")
	}
	if err = reverseOnce(ctx, dir, addr); !errors.Is(err, errUntrusted) {
		t.Fatal("revoked certificate accepted", err)
	}
}

func TestDeploymentPathEncoding(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	valid := dir + "/发布 目录/\uFFFD"
	if got, err := deploymentPath(valid); err != nil || got != valid {
		t.Fatal(got, err)
	}
	invalid := dir + "/\xff"
	if err := os.Mkdir(invalid, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(invalid)
	for _, path := range []string{invalid, "relative"} {
		for _, args := range [][]string{
			{"add", "test", "--dir", dir, "--identity", path},
			{"upgrade", "test", "--dir", dir, "--bin-dir", path},
		} {
			if err := adminCLI(t.Context(), "device", args); err == nil || !strings.Contains(err.Error(), "UTF-8") {
				t.Errorf("expected UTF-8 validation error for deployment path %q, got %v", path, err)
			}
		}
	}
}

func TestUpgradeRejectsEmptyReleaseOverride(t *testing.T) {
	// No Hub is running. Reject the empty override before trying to dial.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--bin-dir", ""}, {"--bin-dir="}} {
		args = append([]string{"upgrade", "test", "--dir", dir}, args...)
		err := adminCLI(t.Context(), "device", args)
		if err == nil || !strings.Contains(err.Error(), "--bin-dir must not be empty") {
			t.Errorf("empty release override: %v", err)
		}
	}
}

func TestDeploymentPaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("target/sub", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target/sub", "link"); err != nil {
		t.Fatal(err)
	}
	// Both releases are internally valid. Only the filesystem can select the right one.
	for _, base := range []string{".", "target"} {
		if err := os.MkdirAll(filepath.Join(base, "release/amd64"), 0700); err != nil {
			t.Fatal(err)
		}
		for file, body := range map[string]string{
			"key":                      base,
			"release/VERSION":          base,
			"release/checksums.sha256": digest([]byte(base)) + "  amd64/remote-dev",
			"release/amd64/remote-dev": base,
		} {
			if err := os.WriteFile(filepath.Join(base, file), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, prefix := range []string{"link/../", dir + "/link/../"} {
		key, err := deploymentPath(prefix + "key")
		if err != nil || !filepath.IsAbs(key) {
			t.Fatal(key, err)
		}
		if data, err := os.ReadFile(key); err != nil || string(data) != "target" {
			t.Errorf("identity %q selected %q: %v", key, data, err)
		}
		release, err := deploymentPath(prefix + "release")
		if err != nil || !filepath.IsAbs(release) {
			t.Fatal(release, err)
		}
		h := &hub{binDir: prefix + "release"}
		for _, path := range []string{"", release} {
			pkg, err := h.artifact(path, "amd64")
			if err != nil || pkg.version != "target" || string(pkg.data) != "target" {
				t.Errorf("release %q selected %q: %v", path, pkg.version, err)
			}
		}
	}
}

func TestRefuseCorruptArtifact(t *testing.T) {
	dir := t.TempDir()
	h := &hub{binDir: dir}
	if err := os.Mkdir(filepath.Join(dir, "amd64"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{"VERSION": "0.5.0", "checksums.sha256": digest([]byte("original")) + "  amd64/remote-dev", "amd64/remote-dev": "corrupt"} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.artifact("", "amd64"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, "amd64/remote-dev"), maxBinary+1); err != nil {
		t.Fatal(err)
	}
	if pkg, err := h.artifact("", "amd64"); err == nil || !strings.Contains(err.Error(), "size") || pkg.data != nil {
		t.Errorf("oversized binary loaded %d bytes: %v", len(pkg.data), err)
	}
	if err := os.Mkdir(updates(dir), 0700); err != nil {
		t.Fatal(err)
	}
	w := workerRuntime{dir: dir, ready: true}
	data := base64.StdEncoding.EncodeToString([]byte("corrupt"))
	if _, _, err := w.stage(context.Background(), nil, segment{Hash: digest(nil), Data: data, Last: true}); err == nil {
		t.Fatal("invalid hash accepted")
	}
	if _, err := os.Stat(filepath.Join(updates(dir), "next")); !os.IsNotExist(err) {
		t.Fatal("corrupt package staged")
	}
}

func TestRevokePreemptsAdminOperation(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	if _, err := h.open(openOptions{Host: "one"}); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	h.busy.Store("one", cancel)
	defer h.busy.Delete("one")
	if _, err := h.handle(ctx, adminRequest{Operation: "revoke", Open: openOptions{Host: "one"}}, nil); err != nil {
		t.Fatal(err)
	}
	if op.Err() == nil || h.r.peer("one") != nil || h.r.get("one") != nil || h.r.snapshot("one").active() {
		t.Fatal("busy operation prevented revocation")
	}
}

func TestTrialRequiresExplicitActivationAndConfirmation(t *testing.T) {
	w := &workerRuntime{dir: t.TempDir(), ready: true}
	if err := os.Mkdir(updates(w.dir), 0700); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	data := []byte("#!/bin/sh\necho trial\n")
	pkg := build{digest(data), "trial"}
	_, _, err := w.stage(ctx, nil, segment{Hash: pkg.Hash, Version: pkg.Version, Data: base64.StdEncoding.EncodeToString(data), Last: true})
	if err != nil || w.activated {
		t.Fatal("staging must not activate", err)
	}
	if _, _, err = w.activate(ctx, nil, build{digest(nil), "trial"}); err == nil || w.activated {
		t.Fatal("wrong build activated")
	}
	if _, _, err = w.activate(ctx, nil, pkg); err != nil || !w.activated {
		t.Fatal(err)
	}
	prev := filepath.Join(updates(w.dir), "trial")
	if err = os.WriteFile(prev, data, 0700); err != nil {
		t.Fatal(err)
	}
	candidate := &workerRuntime{dir: w.dir, trial: true}
	if _, _, err = candidate.confirm(ctx, nil, readyRequest{Build: pkg}); err == nil {
		t.Fatal("different running build confirmed")
	}
	if _, err = os.Stat(prev); err != nil {
		t.Fatal("candidate removed before confirmation", err)
	}
	if _, out, err := candidate.confirm(ctx, nil, readyRequest{Build: build{runningDigest(), version}}); err != nil || !out.OK || out.SyncFailed {
		t.Fatal(err)
	}
	if _, err = os.Stat(prev); !os.IsNotExist(err) {
		t.Fatal("candidate was not committed")
	}
}

func TestRejectedTrialKeepsAuthorization(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "one")
	project := filepath.Join(root, "project")
	s, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"tmp": project}})
	if err != nil {
		t.Fatal(err)
	}
	h.r.mu.Lock()
	h.r.trials["one"] = build{runningDigest(), version}
	h.r.mu.Unlock()
	w := &workerRuntime{dir: dir, trial: true}
	if err = loadJSON(filepath.Join(dir, "device.json"), &w.cred); err != nil {
		t.Fatal(err)
	}
	w.cred.Address = h.ingress.Addr().String()
	_ = w.dial(ctx)
	if w.ready || h.r.get("one") != nil || !h.r.hasSession("one") {
		t.Fatal("invalid trial accepted or session lost")
	}
	if err = os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, dir, h.ingress.Addr().String())
	waitPeer(t, h, "one")
	state, err := h.r.show(s.ID)
	if err != nil || state.State != "online" || h.r.get("one").workspaces["tmp"].Workspace == "" {
		t.Fatal("authorization not restored", err)
	}
}

func TestReplacingGrantReleasesPagination(t *testing.T) {
	w := newProjects(t.Context(), nil)
	defer w.close()
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, grant := range []string{"first", "second"} {
		_, out, err := w.configure(t.Context(), nil, configuration{Grant: grant, Roots: workspace.Specs{"api": dir}})
		if err != nil || out.Rejected {
			t.Fatal("configure", err)
		}
		for range 12 {
			page, err := w.pages.ListDir(t.Context(), w.roots["api"], workspace.DirInput{PageOptions: workspace.PageOptions{Limit: 1}})
			if err != nil || page.NextCursor == "" {
				t.Fatal(grant, err)
			}
		}
	}
}

func TestExpiryClosesAccessBeforeNextMaintenance(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	info, err := h.open(openOptions{Host: "one"})
	if err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(root, "one"), h.ingress.Addr().String())
	waitPeer(t, h, "one")
	if h.r.get("one") == nil {
		t.Fatal("missing valid route")
	}
	h.r.mu.Lock()
	d := h.r.devices["one"]
	d.Expires = time.Now().Unix()
	h.r.devices["one"] = d
	h.r.mu.Unlock()
	if h.r.get("one") != nil || len(h.r.list().Hosts) != 0 || d.accepts(d.Pin) {
		t.Fatal("expired certificate still grants access")
	}
	if _, err := h.r.change("one", nil); err == nil {
		t.Fatal("published another expired route")
	}
	shown, err := h.r.show(info.ID)
	list := h.r.sessions(true)
	if err != nil || shown.State == "online" || len(list) != 1 || list[0].State == "online" {
		t.Fatal("expired route reported as ready", shown, list, err)
	}
}

func TestExplicitSSHPortValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"add", "update"} {
		for _, port := range []string{"0", "-1", "65536", "2222"} {
			err := adminCLI(t.Context(), "device", []string{op, "test", "--dir", dir, "--ip", "127.0.0.1", "--port", port, "--user", "user", "--password"})
			want := "SSH port must be"
			if port == "2222" {
				want = "connect to Hub admin socket"
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatal(op, port, err)
			}
		}
	}
}

func TestAdminPromptInterruptedByHub(t *testing.T) {
	// Leave stdin open without sending any input.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()

	for _, reply := range []string{"operation canceled", ""} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if json.NewDecoder(server).Decode(&adminRequest{}) != nil {
				return
			}
			enc := json.NewEncoder(server)
			if enc.Encode(adminResponse{Prompt: "Trust this key? "}) == nil && reply != "" {
				enc.Encode(adminResponse{Error: reply})
			}
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		_, err := exchangeAdmin(ctx, client, adminRequest{Operation: "open"})
		cancel()
		client.Close()
		if reply == "" {
			if !errors.Is(err, io.EOF) {
				t.Errorf("Hub disconnected during prompt: %v", err)
			}
		} else if err == nil || err.Error() != reply {
			t.Errorf("Hub canceled during prompt: %v", err)
		}
	}
}

func TestSSHAuthDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		message  string
		rejected bool
	}{
		{"user@127.0.0.1: Permission denied (publickey,password).\r\n", true},
		{"Authentication failed.\n", true},
		{"Received disconnect from 127.0.0.1 port 22:2: Too many authentication failures\r\nDisconnected from 127.0.0.1 port 22\n", true},
		{"Received disconnect from ::1 port 2222:2: Timeout before authentication\n", false},
		{"profile: Too many authentication failures\n", false},
		{"bash: /home/user/remote-dev: Permission denied\n", false},
		{"profile: Permission denied (os error 13)\n", false},
		{"startup: Authentication failed for another service\n", false},
	} {
		var diagnostic authDiagnostic
		for i := range len(tc.message) {
			diagnostic.Write([]byte{tc.message[i]})
		}
		if diagnostic.denied.Load() != tc.rejected {
			t.Errorf("wrong SSH authentication classification for %q", tc.message)
		}
	}
}

func TestSSHAuthenticationRejection(t *testing.T) {
	// No server or account is used. Exercise the CommandTransport EOF path
	// with a split diagnostic, as from a failed noninteractive login.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nprintf 'Permission de' >&2\nprintf 'nied (publickey,password).\\n' >&2\nexit 255\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	h := &hub{r: newRegistry(dir)}
	for _, settings := range []sshSettings{
		{IP: "127.0.0.1", Port: 22, User: "test", Password: true},
		{IP: "127.0.0.1", Port: 22, User: "test", Identity: "/test/key"},
		{Alias: "test"},
	} {
		d := device{Host: "test", ID: rand.Text(), Route: directRoute, SSH: &settings}
		var pw []byte
		if settings.Password {
			pw = []byte("test")
		}
		if _, err := h.startSSH(t.Context(), d, pw, nil, nil, false); !errors.Is(err, errSSHAuth) {
			t.Errorf("authentication failure treated as transient for %+v: %v", settings, err)
		}
	}
}

func TestRecoverLostEnrollmentReply(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	inv, err := h.invite("recover", "", false, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c := credentials{Host: inv.Host, Root: inv.Root, Key: key, Address: inv.Address}
	attempt := rand.Text()
	first, _, err := pairOnce(ctx, c, inv.Secret, attempt)
	if err != nil || first.State != "registered" {
		t.Fatal("initial registration", err)
	}
	again, _, err := pairOnce(ctx, c, inv.Secret, attempt)
	if err != nil || again.State != "registered" || digest(again.Cert) != digest(first.Cert) {
		t.Fatal("could not recover same certificate", err)
	}
	if reply, _, err := pairOnce(ctx, c, inv.Secret, rand.Text()); err != nil || reply.State != "denied" {
		t.Fatal("new registration accepted")
	}
	c.Cert = again.Cert
	w := &workerRuntime{dir: t.TempDir(), cred: c}
	go w.dial(ctx)
	waitPeer(t, h, inv.Host)
	if reply, _, err := pairOnce(ctx, c, inv.Secret, attempt); err != nil || reply.State != "denied" {
		t.Fatal("recovery still allowed after authentication")
	}
}

// Shift a real certificate's validity window without changing the host clock.
func futureCertificate(t *testing.T, ca authority, raw []byte, start time.Time) []byte {
	t.Helper()
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(ca.Root)
	if err != nil {
		t.Fatal(err)
	}
	leaf.NotBefore = start
	cert, err := x509.CreateCertificate(rand.Reader, leaf, parent, leaf.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestTrialBeforeCertificateValidityRestartsPreviousWorker(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "one")
	var c credentials
	file := filepath.Join(dir, "device.json")
	if err := loadJSON(file, &c); err != nil {
		t.Fatal(err)
	}
	c.Cert = futureCertificate(t, h.ca, c.Cert, time.Now().Add(time.Minute))
	if err := writeJSON(file, c); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(updates(dir), 0700); err != nil {
		t.Fatal(err)
	}
	// Model the old child exiting for activation, then record which executable runs.
	const worker = `#!/bin/sh
set -eu
cd "$3"
echo "$0" >> launches
if [ ! -f activated ]; then
    touch activated
    cp "$0" .remote-dev-updates/next
    exit 42
fi
`
	exe := filepath.Join(dir, "remote-dev")
	if err := os.WriteFile(exe, []byte(worker), 0700); err != nil {
		t.Fatal(err)
	}
	err := supervise(ctx, dir)
	got, readErr := os.ReadFile(filepath.Join(dir, "launches"))
	if err != nil || readErr != nil || string(got) != exe+"\n"+exe+"\n" {
		t.Fatalf("expected the previous Worker to restart, launches %q, errors %v / %v", got, err, readErr)
	}
	if _, err := os.Stat(filepath.Join(updates(dir), "trial")); !os.IsNotExist(err) {
		t.Fatal("unconfirmed trial remains", err)
	}
}

func TestWorkerWaitsForCertificateValidity(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "one")
	var c credentials
	file := filepath.Join(dir, "device.json")
	if err := loadJSON(file, &c); err != nil {
		t.Fatal(err)
	}
	c.Cert = futureCertificate(t, h.ca, c.Cert, time.Now().Add(1800*time.Millisecond))
	c.Address = h.ingress.Addr().String()
	if err := writeJSON(file, c); err != nil {
		t.Fatal(err)
	}
	if _, err := c.verify(c.Cert); !notYetValid(err) {
		t.Fatal("future credential was not rejected", err)
	}
	h.r.mu.Lock()
	d := h.r.devices["one"]
	d.Pin = digest(c.Cert)
	h.r.devices["one"] = d
	h.r.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- serveReverse(ctx, dir) }()
	select {
	case err := <-done:
		t.Fatal("Worker exited before the clock caught up", err)
	case <-time.After(200 * time.Millisecond):
	}
	if h.r.peer("one") != nil {
		t.Fatal("connected with a certificate before its validity window")
	}
	waitPeer(t, h, "one")
}

func TestRenewalPreparationPreservesPeerUntilExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := newRegistry("")
		h := &hub{r: r, ca: authority{Life: 30 * time.Second}} // No signing key.
		p := &peer{ctx: ctx, cancel: cancel, ready: true, base: &link{status: status{Host: "node"}}}
		r.peers["node"] = p
		r.devices["node"] = device{Host: "node", Route: reverseRoute, State: "registered", Expires: time.Now().Unix() + 10}
		go h.maintain(p)
		time.Sleep(9 * time.Second)
		if ctx.Err() != nil {
			t.Fatal("preparation failure disconnected a valid peer")
		}
		time.Sleep(2 * time.Second)
		if ctx.Err() == nil {
			t.Fatal("expired peer still connected")
		}
	})
}

func TestRenewalWriteFailurePreservesSession(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "one")
	if _, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"project": root}}); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, dir, h.ingress.Addr().String())
	p := waitPeer(t, h, "one")
	live := h.r.get("one")
	old := h.r.snapshot("one")
	// Hide the identity directory to fail before replacement even under root.
	if err := os.Rename(dir, dir+".offline"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := h.rotate(p); err == nil {
			t.Fatal("failed write reported success")
		}
		if p.ctx.Err() != nil || h.r.get("one") != live || live == nil || live.probe(ctx) != nil {
			t.Fatal("failed write disrupted an authenticated session")
		}
		var disk map[string]device
		if err := loadJSON(filepath.Join(h.r.dir, "devices.json"), &disk); err != nil {
			t.Fatal(err)
		}
		for _, d := range []device{h.r.snapshot("one"), disk["one"]} {
			if d.Pin != old.Pin || d.Expires != old.Expires || d.NextPin != "" || d.NextExpires != 0 {
				t.Fatal("failed write changed the accepted credentials")
			}
		}
	}
	if err := os.Rename(dir+".offline", dir); err != nil {
		t.Fatal(err)
	}
	if err := h.rotate(p); err != nil {
		t.Fatal(err)
	}
	var installed credentials
	if err := loadJSON(filepath.Join(dir, "device.json"), &installed); err != nil {
		t.Fatal(err)
	}
	if d := h.r.snapshot("one"); d.Pin == old.Pin || d.Pin != digest(installed.Cert) || h.r.get("one") != live {
		t.Fatal("renewal did not recover in place")
	}
}

func TestUnconfirmedRenewalResolvedByReconnect(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	addr := h.ingress.Addr().String()
	dir := filepath.Join(root, "one")
	stop := make(chan error, 1)
	go func() { stop <- reverseOnce(ctx, dir, addr) }()
	p := waitPeer(t, h, "one")
	d := h.r.snapshot("one")
	raw, expires, err := h.ca.issue("one", d.Key)
	if err != nil {
		t.Fatal(err)
	}
	d.NextPin, d.NextExpires = digest(raw), expires
	h.r.mu.Lock()
	err = h.r.saveLocked(d)
	h.r.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// The first response was lost after durable installation on the device.
	var c credentials
	file := filepath.Join(dir, "device.json")
	if err = loadJSON(file, &c); err != nil {
		t.Fatal(err)
	}
	c.Cert = raw
	if err = writeJSON(file, c); err != nil {
		t.Fatal(err)
	}
	if err = h.rotate(p); err == nil || h.r.snapshot("one").NextPin != d.NextPin {
		t.Fatal("unconfirmed certificate overwritten")
	}
	select {
	case <-stop:
	case <-ctx.Done():
		t.Fatal("renewal did not disconnect")
	}
	for h.r.peer("one") != nil {
		select {
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			t.Fatal("old peer not released")
		}
	}
	go reverseOnce(ctx, dir, addr)
	p = waitPeer(t, h, "one")
	current := h.r.snapshot("one")
	if current.Pin != d.NextPin || current.NextPin != "" {
		t.Fatal("unconfirmed certificate not reconciled")
	}
	if err = h.rotate(p); err != nil {
		t.Fatal(err)
	}
}

func TestRejectedReconnectGoesDirectlyToStandby(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "one")
	addr := h.ingress.Addr().String()
	project := t.TempDir()
	session, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"tmp": project}})
	if err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, dir, addr)
	first := waitPeer(t, h, "one")
	if err = os.Remove(project); err != nil {
		t.Fatal(err)
	}
	first.cancel()
	until(t, ctx, h, "one", false)
	go reverseOnce(ctx, dir, addr)
	waitPeer(t, h, "one")
	state, err := h.r.show(session.ID)
	if err != nil || state.State != "failed" || h.r.get("one") != nil {
		t.Fatal("invalid session retained")
	}
}

func TestInvitationPort(t *testing.T) {
	_, _, h := newSessionTest(t)
	for _, port := range []string{"0", "000", "-1", "ssh", "99999"} {
		if _, err := h.invite("invalid", "127.0.0.1:"+port, false, time.Minute, nil); err == nil || h.r.snapshot("invalid").ID != "" {
			t.Fatal("invalid port occupied a name", port)
		}
	}
	if err := validateAddress("[::1]:65535"); err != nil {
		t.Fatal(err)
	}
}

func TestPreparedBuildSurvivesFinalWriteFailure(t *testing.T) {
	dir := t.TempDir()
	r := newRegistry(dir)
	d := device{Host: "loop", Arch: "amd64", Version: "before", PendingBuild: &build{"verified", "after"}}
	if err := r.saveLocked(d); err != nil {
		t.Fatal(err)
	}
	r.dir = filepath.Join(dir, "unavailable")
	v := reply{Arch: "amd64", Version: "after", Hash: "verified"}
	if err := r.confirmBuildLocked(d, v, false); err != nil || r.devices["loop"].Version != "after" {
		t.Fatal("cannot serve confirmed build", err)
	}
	r.dir = dir
	var disk map[string]device
	if err := loadJSON(filepath.Join(dir, "devices.json"), &disk); err != nil {
		t.Fatal(err)
	}
	if disk["loop"].Version != "before" || disk["loop"].PendingBuild == nil {
		t.Fatal("missing prepared version")
	}
	if err := r.confirmBuildLocked(disk["loop"], v, false); err != nil {
		t.Fatal(err)
	}
	if err := loadJSON(filepath.Join(dir, "devices.json"), &disk); err != nil || disk["loop"].Version != "after" || disk["loop"].PendingBuild != nil {
		t.Fatal("not reconciled", err)
	}
}

func TestAbandonedUploadCleanup(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(updates(dir), 0700); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		w := &workerRuntime{dir: dir, ready: true}
		if _, _, err := w.stage(t.Context(), nil, segment{Data: "YQ=="}); err != nil {
			t.Fatal(err)
		}
		w.mu.Lock()
		file := w.upload.f.Name()
		w.mu.Unlock()
		time.Sleep(46 * time.Second)
		synctest.Wait()
		if _, err := os.Stat(file); !os.IsNotExist(err) || w.upload != nil || w.idle != nil {
			t.Fatal("abandoned upload retained")
		}
	})
	dir = updates(dir)
	for _, name := range []string{".upload-5678", "next", "remote-dev", "device.json", ".upload-help"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := clearAbandonedUploads(dir); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 3 || files[0].Name() != ".upload-help" || files[1].Name() != "device.json" || files[2].Name() != "remote-dev" {
		t.Fatal("unexpected stale upload cleanup", err)
	}
}

func TestOnlyCurrentPeerOwnsRetries(t *testing.T) {
	r := newRegistry("")
	p := &peer{base: &link{status: status{Host: "test"}}}
	q := &peer{base: &link{status: status{Host: "test"}}}
	r.peers["test"] = q
	if r.detach(p) || r.peer("test") != q || !r.detach(q) || r.detach(q) {
		t.Fatal("incorrect reconnect owner")
	}
}

func TestEnrollmentCancellationAfterHandshake(t *testing.T) {
	testEnrollmentAfterHandshake(t, 0)
}

func TestEnrollmentBeforeCertificateValidity(t *testing.T) {
	t.Run("wait", func(t *testing.T) { testEnrollmentAfterHandshake(t, 1800*time.Millisecond) })
	t.Run("cancel", func(t *testing.T) { testEnrollmentAfterHandshake(t, time.Hour) })
}

func testEnrollmentAfterHandshake(t *testing.T, delay time.Duration) {
	t.Helper()
	ctx, _, h := newSessionTest(t)
	config, err := h.ca.server()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
	abort, stop := context.WithCancel(ctx)
	defer stop()
	inv, err := h.invite("cancel", listener.Addr().String(), false, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- enroll(abort, dir, inv) }()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	server := tls.Server(conn, config)
	var request pairing
	if err = json.NewDecoder(server).Decode(&request); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "device.json")
	if delay > 0 {
		reply, err := h.pair(request)
		if err != nil || reply.State != "registered" {
			t.Fatal("registration failed", err)
		}
		reply.Cert = futureCertificate(t, h.ca, reply.Cert, time.Now().Add(delay))
		if err = json.NewEncoder(server).Encode(reply); err != nil {
			t.Fatal(err)
		}
		// The response has been delivered. Recovery must not require another request.
		listener.Close()
		select {
		case err := <-done:
			t.Fatal("enrollment ended before the certificate was valid", err)
		case <-time.After(150 * time.Millisecond):
		}
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			t.Fatal("premature identity write", err)
		}
		if delay < time.Minute {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var c credentials
			if err := loadJSON(file, &c); err != nil || !bytes.Equal(c.Cert, reply.Cert) {
				t.Fatal("issued certificate was lost", err)
			}
			if _, err := c.verify(c.Cert); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending TLS read not cancelled")
	}
	if _, err = os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("cancelled enrollment saved a certificate")
	}
}

func TestOnlineRequiresReadinessAndBuildIdentity(t *testing.T) {
	r := newRegistry(t.TempDir())
	d := device{Host: "one", Arch: "amd64", Version: "same", Build: digest(nil)}
	r.devices[d.Host] = d
	p := &peer{ctx: t.Context()}
	r.peers[d.Host] = p
	if r.views(d.Host, false)[0].Online {
		t.Fatal("unverified peer reported online")
	}
	hash := digest([]byte("other"))
	if err := r.confirmBuildLocked(d, reply{Arch: d.Arch, Version: d.Version, Hash: hash}, false); err != nil {
		t.Fatal(err)
	}
	p.ready = true
	view := r.views(d.Host, false)[0]
	if !view.Online || view.Build != hash {
		t.Fatal("same-version update not recognized")
	}
	var disk map[string]device
	if err := loadJSON(filepath.Join(r.dir, "devices.json"), &disk); err != nil || disk["one"].Build != hash {
		t.Fatal("missing confirmed digest", err)
	}
}

func TestInventoryAcrossFrames(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	r := h.r
	const count = 400
	r.mu.Lock()
	for i := range count {
		name := fmt.Sprintf("node-%026d", i)
		st := status{Host: name, Route: reverseRoute, Generation: ^uint64(0), Instance: strings.Repeat("a", 64), OS: strings.Repeat("s", 24), Arch: strings.Repeat("p", 24)}
		r.byHost[name] = &hubSession{info: sessionInfo{Host: name}, ctx: ctx, stop: func() {}, live: &link{status: st}}
		r.peers[name] = &peer{ctx: ctx, ready: true, cancel: func() {}}
	}
	r.mu.Unlock()
	conn, err := localConn(ctx, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mcp, err := dialMCP(ctx, stream(conn))
	if err != nil {
		t.Fatal(err)
	}
	defer mcp.Close()
	out, err := allHosts(ctx, mcp)
	if err != nil || len(out.Hosts) != count {
		t.Fatal("incomplete inventory", len(out.Hosts), err)
	}
	for i, st := range out.Hosts {
		if st.Host != fmt.Sprintf("node-%026d", i) {
			t.Fatal("inventory gap or duplicate", st.Host)
		}
	}
}

func TestRevocationWhenOperationsFull(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	if _, err := h.open(openOptions{Host: "one"}); err != nil {
		t.Fatal(err)
	}
	for range cap(h.operations) {
		h.operations <- struct{}{}
	}
	if _, err := admin(ctx, h.r.dir, adminRequest{Operation: "open", Open: openOptions{Host: "two"}}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatal("slow operation accepted", err)
	}
	if _, err := admin(ctx, h.r.dir, adminRequest{Operation: "revoke", Open: openOptions{Host: "one"}}); err != nil || h.r.hasSession("one") || h.r.snapshot("one").active() {
		t.Fatal("revocation blocked", err)
	}
}

func TestFailedInviteWriteLeavesNameFree(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	req := adminRequest{Operation: "invite", Open: openOptions{Host: "fresh"}, TTL: time.Minute}
	failure := errors.New("sync failed")
	req.saveInvite = func(inv invitation) error { return failure }
	if _, err := admin(ctx, filepath.Join(root, "hub"), req); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	for h.r.snapshot("fresh").ID == "" {
		if _, busy := h.busy.Load("fresh"); !busy {
			break
		}
		select {
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if _, err := h.invite("fresh", "", false, time.Minute, nil); err != nil {
		t.Fatal("write failure left occupied name", err)
	}
}

func TestUpgradeRequiresLivePeer(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "amd64"), 0700); err != nil {
		t.Fatal(err)
	}
	hash := digest([]byte("pkg"))
	for file, data := range map[string]string{"amd64/remote-dev": "pkg", "VERSION": "v", "checksums.sha256": hash + "  amd64/remote-dev"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &hub{r: newRegistry(dir), binDir: dir}
	d := device{Host: "node", Arch: "amd64", Route: reverseRoute, State: "registered", Expires: time.Now().Add(time.Hour).Unix()}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	for _, state := range []string{"disconnected", "expired", "unsynced", "ready"} {
		p := &peer{ctx: t.Context(), ready: true, hash: hash, version: "v"}
		h.r.peers[d.Host], h.r.devices[d.Host] = p, d
		switch state {
		case "disconnected":
			p.ctx = stopped
		case "expired":
			expired := d
			expired.Expires = time.Now().Unix()
			h.r.devices[d.Host] = expired
		case "unsynced":
			p.syncFailed = true
		case "ready":
			server := mcp.NewServer(impl("test"), nil)
			mcp.AddTool(server, &mcp.Tool{Name: "ensure_installed"}, func(_ context.Context, _ *mcp.CallToolRequest, in build) (*mcp.CallToolResult, ack, error) {
				return nil, ack{in.Hash == hash && in.Version == "v"}, nil
			})
			a, b := mcp.NewInMemoryTransports()
			go server.Run(t.Context(), a)
			cs, err := dialMCP(t.Context(), b)
			if err != nil {
				t.Fatal(err)
			}
			defer cs.Close()
			p.base = &link{session: cs}
		}
		start := h.upgrade(t.Context(), d, adminRequest{}, nil)
		wait, done := context.WithTimeout(t.Context(), 20*time.Millisecond)
		finish := h.replacement(wait, d.Host, nil, p.version, p.hash)
		done()
		for _, err := range []error{start, finish} {
			if (err == nil) != (state == "ready") || errors.Is(err, errUpgradeSync) != (state == "unsynced") {
				t.Fatalf("unexpected %s upgrade result: %v", state, err)
			}
		}
	}
	// Only the platform and checksum probes succeed. A missing executable
	// requires a fresh upload, which this SSH stand-in rejects.
	const ssh = `#!/bin/sh
for cmd do :; done
case "$cmd" in
    "uname -sm") echo 'Linux x86_64' ;;
    "/bin/sh -c 'if test -x "*) echo "$INSTALLED_HASH" ;;
    *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("INSTALLED_HASH", "")
	d.Route, d.SSH, d.Build, d.Version = directRoute, &sshSettings{Alias: "node"}, hash, "v"
	h.r.devices[d.Host] = d
	p := h.r.peers[d.Host]
	s := &hubSession{ctx: t.Context(), live: &link{}}
	h.r.byHost[d.Host] = s
	if err := h.upgrade(t.Context(), d, adminRequest{}, nil); err == nil || !strings.Contains(err.Error(), "SSH install failed") {
		t.Fatal("matching process hid missing executable or upload failure", err)
	}
	t.Setenv("INSTALLED_HASH", hash)
	if err := h.upgrade(t.Context(), d, adminRequest{}, nil); err != nil {
		t.Fatal("matching executable and live peer should skip restart", err)
	}
	// During multi-session restoration, the representative can still be
	// waiting for its directory while another grant uses this SSH peer.
	s.live = nil
	if err := h.upgrade(t.Context(), d, adminRequest{}, nil); err != nil {
		t.Fatal("same-build verification depended on the representative's grant", err)
	}
	p.ctx = stopped
	if err := h.upgrade(t.Context(), d, adminRequest{}, nil); err == nil {
		t.Fatal("disconnected SSH peer reported success")
	}
}

func TestSSHUploadProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reported := 0
		stop := errors.New("admin disconnected")
		u := &sshUpload{data: bytes.NewReader(make([]byte, 32)), last: time.Now(), progress: func() error {
			reported++
			if reported == 2 {
				return stop
			}
			return nil
		}}
		buf := make([]byte, 1)
		for i := 0; i < 30; i++ {
			if n, err := u.Read(buf); n != 1 || err != nil || reported != i/15 {
				t.Fatal(i, n, err, reported)
			}
			time.Sleep(time.Second)
		}
		if n, err := u.Read(buf); n != 0 || !errors.Is(err, stop) || u.data.Len() != 2 {
			t.Fatal("continued upload after disconnect", n, err)
		}
	})
}

// Simulate a transfer longer than the admin idle timeout. Use the actual
// client and server over a pipe with four seconds per acknowledged chunk.
func TestLongUpgradeUsesProgress(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "amd64"), 0700); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 2<<20)
	hash := digest(data)
	for file, b := range map[string][]byte{"amd64/remote-dev": data, "checksums.sha256": []byte(hash + "  amd64/remote-dev"), "VERSION": []byte("new")} {
		if err := os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := newRegistry(dir)
		h := &hub{ctx: ctx, r: r, binDir: dir, operations: make(chan struct{}, 1)}
		if err := initHub(filepath.Join(dir, "hub"), defaultLife); err != nil {
			t.Fatal(err)
		}
		if err := loadJSON(filepath.Join(dir, "hub", "authority.json"), &h.ca); err != nil {
			t.Fatal(err)
		}
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		// 64 segments take 256 seconds. The first upload ends in the renewal window.
		d := device{Host: "test", Arch: "amd64", Route: reverseRoute, State: "registered", Key: pub, Pin: "original", Expires: time.Now().Add(270 * time.Second).Unix()}
		r.devices["test"] = d
		server := mcp.NewServer(impl("test"), nil)
		mcp.AddTool(server, &mcp.Tool{Name: "renew"}, func(context.Context, *mcp.CallToolRequest, renewal) (*mcp.CallToolResult, renewalResult, error) {
			return nil, renewalResult{State: renewalUnchanged, NotYetValid: true}, nil
		})
		mcp.AddTool(server, &mcp.Tool{Name: "stage"}, func(context.Context, *mcp.CallToolRequest, segment) (*mcp.CallToolResult, ack, error) {
			time.Sleep(4 * time.Second)
			return nil, ack{true}, nil
		})
		old := build{Hash: digest([]byte("old")), Version: "old"}
		mcp.AddTool(server, &mcp.Tool{Name: "ensure_installed"}, func(_ context.Context, _ *mcp.CallToolRequest, in build) (*mcp.CallToolResult, ack, error) {
			return nil, ack{in == old}, nil
		})
		mcp.AddTool(server, &mcp.Tool{Name: "activate"}, func(context.Context, *mcp.CallToolRequest, build) (*mcp.CallToolResult, ack, error) {
			r.mu.Lock()
			r.peers["test"] = &peer{ctx: ctx, ready: true, hash: hash, version: "new"}
			r.mu.Unlock()
			return nil, ack{true}, nil
		})
		a, b := mcp.NewInMemoryTransports()
		go server.Run(ctx, a)
		cs, err := dialMCP(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()
		peerCtx, stop := context.WithCancel(ctx)
		defer stop()
		p := &peer{ctx: peerCtx, cancel: stop, ready: true, hash: old.Hash, version: old.Version, base: &link{session: cs, status: status{Host: "test"}}}
		r.peers["test"] = p
		err = h.upgrade(ctx, d, adminRequest{progress: func() error { return nil }}, nil)
		if err == nil || !strings.Contains(err.Error(), "not yet valid") || peerCtx.Err() != nil || r.peer("test") != p {
			t.Fatal("deferred renewal must not activate or disconnect", err)
		}
		if got := r.snapshot("test"); got.Pin != d.Pin || got.NextPin != "" || got.NextExpires != 0 || got.Expires != d.Expires {
			t.Fatal("deferred renewal left a candidate or changed the active identity")
		}
		// Once the certificate lifetime is sufficient, try again over the same peer.
		d.Expires = time.Now().Add(time.Hour).Unix()
		r.devices["test"] = d
		client, hubSide := net.Pipe()
		defer client.Close()
		defer hubSide.Close()
		go h.manage(hubSide)
		start := time.Now()
		_, err = exchangeAdmin(ctx, client, adminRequest{Operation: "upgrade", Open: openOptions{Host: "test"}})
		if err != nil || time.Since(start) <= adminIdle {
			t.Fatal("active transfer exceeded fixed timeout", time.Since(start), err)
		}
	})
}

func TestChangeRequiresReadyPeer(t *testing.T) {
	ctx, dir, h := newSessionTest(t)
	if _, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"old": dir}}); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	p := waitPeer(t, h, "one")
	h.r.mu.Lock()
	p.ready = false
	old := h.r.byHost["one"].live
	h.r.mu.Unlock()
	roots := workspace.Specs{"new": t.TempDir()}
	_, err := h.r.change("one", roots)
	h.r.mu.Lock()
	p.ready = true
	h.r.mu.Unlock()
	if err == nil || old == nil || h.r.get("one") != old {
		t.Fatal("changed authorization before readiness", err)
	}
	if _, err = h.r.change("one", roots); err != nil || h.r.get("one") == old {
		t.Fatal("unable to replace grant after readiness", err)
	}
}

func TestCloseDuringReverseRestoreKeepsStandby(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	session, err := h.open(openOptions{Host: "one"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := mcp.NewInMemoryTransports()
	go worker(ctx, a, &workerRuntime{dir: filepath.Join(root, "one")})
	d := h.r.snapshot("one")
	closed := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		done <- h.attach(ctx, d, nil, b, func() {
			// The peer has the old session snapshot but has not restored it.
			_, err := h.r.closeSession(session.ID)
			closed <- err
		})
	}()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case err := <-done:
		t.Fatal("unexpected disconnect", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	p := waitPeer(t, h, "one")
	if h.r.hasSession("one") || h.r.get("one") != nil {
		t.Fatal("restored a closed authorization")
	}
	next, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"new": root}})
	if err != nil || next.State != "online" || h.r.peer("one") != p {
		t.Fatal("standby connection was not reusable", err)
	}
}

func TestTrialCannotRestoreClosedGrant(t *testing.T) {
	ctx, dir, h := newSessionTest(t)
	roots := workspace.Specs{"project": t.TempDir()}
	info, err := h.open(openOptions{Host: "one", Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, filepath.Join(dir, "one"), h.ingress.Addr().String())
	p := waitPeer(t, h, "one")
	h.r.mu.RLock()
	stale := h.r.byHost["one"]
	h.r.mu.RUnlock()
	if _, err = h.r.closeSession(info.ID); err != nil {
		t.Fatal(err)
	}
	if err = h.r.resetPeer(p); err != nil {
		t.Fatal(err)
	}
	if candidate, err := h.r.prepareTrial(p, []*hubSession{stale}, map[*hubSession]workspace.Specs{stale: roots}); err != nil || len(candidate) != 0 {
		t.Fatal("closed authorization sent to candidate", err)
	}
}

func TestWaitingExpiresAfterLastValidCertificate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &hub{ctx: t.Context(), r: newRegistry("")}
		d := device{Host: "one", Route: reverseRoute, State: "registered", ID: "first", Expires: time.Now().Unix() + 3, NextPin: "replacement", NextExpires: time.Now().Unix() + 6}
		h.r.devices[d.Host] = d
		s, err := h.reserve(d, nil)
		if err != nil {
			t.Fatal(err)
		}
		advanceClock(4 * time.Second)
		if !h.r.hasSession("one") {
			t.Fatal("ended while renewal still usable")
		}
		advanceClock(3 * time.Second)
		state, err := h.r.show(s.info.ID)
		if err != nil || h.r.hasSession("one") || state.State != "expired" || state.Ended == nil {
			t.Fatal("expired session still waiting", err)
		}
	})
}

func TestResolvingRenewalShortensWaitingSession(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		h := &hub{ctx: t.Context(), r: newRegistry(dir)}
		d := device{Host: "one", Route: reverseRoute, State: "registered", ID: "first", Expires: time.Now().Unix() + 3, NextPin: "replacement", NextExpires: time.Now().Unix() + 60}
		h.r.devices[d.Host] = d
		s, err := h.reserve(d, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The original certificate won, but no new peer finished attaching.
		d.NextPin, d.NextExpires = "", 0
		h.r.mu.Lock()
		err = h.r.saveLocked(d)
		h.r.mu.Unlock()
		if err != nil || !h.r.hasSession("one") {
			t.Fatal("original certificate still valid", err)
		}
		advanceClock(4 * time.Second)
		info, err := h.r.show(s.info.ID)
		if err != nil || h.r.hasSession("one") || info.State != "expired" || info.Ended == nil {
			t.Fatal("discarded certificate extended the session", err)
		}
	})
}

func TestApprovalBeforeShortDeadline(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	inv, err := h.invite("brief", "", true, 2*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- enroll(ctx, dir, inv) }()
	for h.r.snapshot("brief").State != "pending" {
		select {
		case err := <-done:
			t.Fatal("never pending", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err = h.modify("brief", "approve", nil); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal("approval not retrieved before deadline", err)
	}
}

func TestShortCertificateBackoffAndRotationReadiness(t *testing.T) {
	if wait := reconnectLimit(16*time.Second, 14*time.Second); wait > 4*time.Second {
		t.Fatal("no time left for renewal", wait)
	}
	if wait := reconnectLimit(30*time.Second, time.Hour); wait != 30*time.Second {
		t.Fatal("unexpected long certificate delay", wait)
	}
	_, _, h := newSessionTest(t)
	p := &peer{ctx: t.Context(), base: &link{status: status{Host: "one"}}}
	h.r.mu.Lock()
	h.r.peers["one"] = p
	h.r.mu.Unlock()
	defer h.r.detach(p)
	if h.rotate(p) == nil || h.r.snapshot("one").NextPin != "" {
		t.Fatal("rotated during setup")
	}
}

func TestApprovalCertificateClockRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "hub")
		if err := initHub(dir, defaultLife); err != nil {
			t.Fatal(err)
		}
		var ca authority
		if err := loadJSON(filepath.Join(dir, "authority.json"), &ca); err != nil {
			t.Fatal(err)
		}
		server, err := ca.server()
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := (credentials{Root: ca.Root}).config(true)
		if err != nil {
			t.Fatal(err)
		}
		raw := futureCertificate(t, ca, server.Certificates[0].Certificate[0], time.Now().Add(time.Second))
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		verify := func() *tls.CertificateVerificationError {
			_, err := leaf.Verify(x509.VerifyOptions{Roots: cfg.RootCAs, DNSName: cfg.ServerName})
			return &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{leaf}, Err: err}
		}
		time.Sleep(time.Until(leaf.NotBefore) - time.Nanosecond)
		failure := verify()
		if !notYetValid(failure) || !pendingHubCertificate(cfg, failure) {
			t.Fatal("expected an early but otherwise valid Hub certificate", failure)
		}
		// The clock reaches NotBefore between TLS verification and error handling.
		time.Sleep(time.Nanosecond)
		if !pendingHubCertificate(cfg, failure) {
			t.Fatal("lost the approval when the clock caught up")
		}
		time.Sleep(time.Until(leaf.NotAfter) + time.Nanosecond)
		if pendingHubCertificate(cfg, verify()) {
			t.Fatal("retried an expired Hub certificate")
		}
	})
}

// After a forward clock correction the deadline can be in the past while
// the timer scheduled before the correction has not yet fired.
type delayedTimerContext struct {
	context.Context
	deadline time.Time
}

func (c delayedTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestApprovalPollHubCertificate(t *testing.T) {
	for _, scenario := range []string{"pending", "wrong identity", "future wrong identity", "future untrusted", "before handshake", "lost reply", "expired invitation"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, _, h := newSessionTest(t)
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			listener.SetDeadline(time.Now().Add(8 * time.Second))
			ttl := 8 * time.Second
			if scenario == "expired invitation" {
				ttl = 2 * time.Second
			}
			inv, err := h.invite("approval", listener.Addr().String(), true, ttl, nil)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "expired invitation" {
				// WithDeadline inherits this earlier deadline and its delayed timer.
				ctx = delayedTimerContext{ctx, time.UnixMilli(inv.Deadline).Add(-time.Nanosecond)}
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- enroll(ctx, dir, inv) }()
			// Each poll sees a fresh Hub server certificate, as after restart.
			poll := func(fault bool) pairing {
				t.Helper()
				ca := h.ca
				if fault && scenario == "future untrusted" {
					_, _, other := newSessionTest(t)
					ca = other.ca
				}
				cfg, err := ca.server()
				if err != nil {
					t.Fatal(err)
				}
				cfg.GetConfigForClient = nil
				cfg.NextProtos = []string{enrollment}
				cfg.ClientAuth = tls.NoClientCert
				if fault {
					cert := &cfg.Certificates[0]
					if scenario == "wrong identity" || scenario == "future wrong identity" {
						// A certificate for a device must never identify the Hub.
						pub := cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
						cert.Certificate[0], _, err = ca.issue("other", pub)
						if err != nil {
							t.Fatal(err)
						}
					}
					if scenario != "wrong identity" {
						cert.Certificate[0] = futureCertificate(t, ca, cert.Certificate[0], time.Now().Add(time.Hour))
					}
				}
				raw, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				conn := tls.Server(raw, cfg)
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				var req pairing
				err = json.NewDecoder(conn).Decode(&req)
				if fault {
					if err == nil || !strings.Contains(err.Error(), "bad certificate") {
						t.Fatal("expected TLS certificate rejection", err)
					}
					return req
				}
				if err != nil {
					t.Fatal(err)
				}
				reply, err := h.pair(req)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "lost reply" && reply.State == "pending" {
					return req
				}
				if err := json.NewEncoder(conn).Encode(reply); err != nil {
					t.Fatal(err)
				}
				return req
			}
			var first pairing
			if scenario == "before handshake" {
				conn, err := listener.Accept()
				if err != nil {
					t.Fatal(err)
				}
				// Drop the first ClientHello before any authenticated response.
				conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, err = io.ReadFull(conn, make([]byte, 1))
				conn.Close()
				if err != nil {
					t.Fatal(err)
				}
			} else {
				first = poll(false)
			}
			poll(true)
			file := filepath.Join(dir, "device.json")
			if _, err := os.Stat(file); !os.IsNotExist(err) {
				t.Fatal("premature identity", err)
			}
			if scenario == "expired invitation" {
				listener.Close()
				select {
				case err := <-done:
					if !errors.Is(err, context.DeadlineExceeded) || time.Now().UnixMilli() < inv.Deadline {
						t.Fatal("expected expiration at the original deadline", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("continued polling after invitation expiry")
				}
				return
			}
			if scenario != "pending" && scenario != "lost reply" {
				var badName x509.HostnameError
				select {
				case err := <-done:
					if scenario == "wrong identity" && !errors.As(err, &badName) || scenario != "wrong identity" && !notYetValid(err) {
						t.Fatal("expected certificate rejection", err)
					}
				case <-time.After(time.Second):
					t.Fatal("unexpected certificate retry")
				}
				return
			}
			if err := h.modify("approval", "approve", nil); err != nil {
				t.Fatal(err)
			}
			second := poll(false)
			if !first.Public.Equal(second.Public) || first.Attempt != second.Attempt {
				t.Fatal("lost pending enrollment")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var c credentials
			if err := loadJSON(file, &c); err != nil || digest(c.Cert) != h.r.snapshot("approval").Pin {
				t.Fatal("missing approved identity", err)
			}
		})
	}
}

func TestUpgradeVersionProbeLimits(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(updates(dir), 0700); err != nil {
		t.Fatal(err)
	}
	w := workerRuntime{dir: dir, ready: true}
	defer w.clearUploadLocked()
	stage := func(body string) error {
		data := []byte("#!/bin/sh\n" + body + "\n")
		_, _, err := w.stage(t.Context(), nil, segment{Hash: digest(data), Version: "valid", Data: base64.StdEncoding.EncodeToString(data), Last: true})
		return err
	}
	// Both would otherwise produce the expected version after TrimSpace.
	// The background process inherits stdout after the direct child exits.
	t.Setenv("RD_PROBE_LOCK", filepath.Join(dir, "probe.lock"))
	for _, body := range []string{"printf '%65536s\\n' valid", `exec 3>"$RD_PROBE_LOCK"
flock -x 3 || exit 1
echo locked >&3
sleep 5 & echo valid`} {
		if err := stage(body); err == nil {
			t.Errorf("accepted invalid version probe %q", body)
		}
		if _, err := os.Stat(filepath.Join(updates(dir), "next")); !os.IsNotExist(err) || w.upload != nil || w.staged.Hash != "" {
			t.Fatal("published unsuccessful probe")
		}
	}
	// The lock is inherited by sleep and released when it stops.
	f, err := os.Open(os.Getenv("RD_PROBE_LOCK"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if data, err := io.ReadAll(f); err != nil || string(data) != "locked\n" {
		t.Fatal("test probe did not acquire the lock", err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if err != unix.EWOULDBLOCK || time.Now().After(deadline) {
			t.Fatal("probe left a running child", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := stage("echo valid"); err != nil {
		t.Fatal("could not stage after failed probes", err)
	}
}

func TestExecutableDigestRetriesRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executable")
	read := executableDigest(path)
	if read() != "" {
		t.Fatal("missing executable has a digest")
	}
	data := []byte("running executable")
	if err := os.WriteFile(path, data, 0700); err != nil {
		t.Fatal(err)
	}
	results := make(chan string, 16)
	for range cap(results) {
		go func() { results <- read() }()
	}
	for range cap(results) {
		if <-results != digest(data) {
			t.Fatal("did not recover from failed read")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if read() != digest(data) {
		t.Fatal("lost cached digest")
	}
}
