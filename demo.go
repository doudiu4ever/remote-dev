package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"remote-dev/internal/workspace"
)

// This disposable SSH fixture accepts a single session on loopback. It never
// executes commands. Only the exact production worker request selects the probe.
func fixture(ctx context.Context, dir string) (string, error) {
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		return "", err
	}
	clientPub, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	want, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(clientKey, "remote-dev")
	if err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(dir, "sshkey"), pem.EncodeToMemory(block), 0600); err != nil {
		return "", err
	}
	conf := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() == "tester" && bytes.Equal(want.Marshal(), key.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unrecognized demo key")
	}}
	conf.AddHostKey(hostSigner)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	port := l.Addr().(*net.TCPAddr).Port
	kh := fmt.Sprintf("[127.0.0.1]:%d %s", port, ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))
	if err = os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(kh), 0600); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "ssh.conf")
	cfg := fmt.Sprintf("Host demo-ssh\n  Hostname 127.0.0.1\n  User tester\n  Port %d\n  IdentityFile %q\n  IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile %q\n  GlobalKnownHostsFile /dev/null\n", port, filepath.Join(dir, "sshkey"), filepath.Join(dir, "known_hosts"))
	if err = os.WriteFile(path, []byte(cfg), 0600); err != nil {
		return "", err
	}
	go func() {
		raw, err := l.Accept()
		l.Close()
		if err != nil {
			return
		}
		defer raw.Close()
		end := context.AfterFunc(ctx, func() { raw.Close() })
		defer end()
		c, channels, reqs, err := ssh.NewServerConn(raw, conf)
		if err != nil {
			return
		}
		defer c.Close()
		go ssh.DiscardRequests(reqs)
		incoming, ok := <-channels
		if !ok || incoming.ChannelType() != "session" {
			return
		}
		ch, requests, err := incoming.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for req := range requests {
			var data struct{ Command string }
			if req.Type != "exec" || ssh.Unmarshal(req.Payload, &data) != nil || data.Command != "./remote-dev worker" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			go ssh.DiscardRequests(requests)
			worker(ctx, stream(ch), nil)
			return
		}
	}()
	return path, nil
}

func waitFor(ctx context.Context, r *registry, name string, up bool) error {
	for up && r.get(name) == nil || !up && r.peer(name) != nil {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s online=%t: %w", name, up, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	return nil
}

func demo(parent context.Context) error {
	if _, err := exec.LookPath("ssh"); err != nil {
		return errors.New("demo requires the OpenSSH client on the development machine")
	}
	dir, err := os.MkdirTemp("/tmp", "remote-dev-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, stop := context.WithTimeout(parent, 30*time.Second)
	defer stop()
	keys := filepath.Join(dir, "keys")
	if err := initHub(keys, defaultLife); err != nil {
		return err
	}
	projects := make(map[string]workspace.Specs)
	for _, host := range []string{"build", "edge"} {
		project := filepath.Join(dir, host)
		if err := os.Mkdir(project, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(project, "target.txt"), []byte(host+"\n"), 0600); err != nil {
			return err
		}
		projects[host] = workspace.Specs{"demo": project}
	}
	config, err := fixture(ctx, dir)
	if err != nil {
		return err
	}
	hubDir := keys
	h, err := startHub(ctx, hubDir, "127.0.0.1:0", config, "")
	if err != nil {
		return err
	}
	defer h.close()
	d, err := newSSH("build", sshSettings{Alias: "demo-ssh"}, projects["build"])
	if err != nil {
		return err
	}
	// The fixture starts its Worker directly, bypassing device add.
	// Record the same registration that a second conversation must join.
	h.r.mu.Lock()
	err = h.r.saveLocked(d)
	h.r.mu.Unlock()
	if err != nil {
		return err
	}
	direct, err := h.reserve(d, d.Roots)
	if err != nil {
		return err
	}
	sshCmd := exec.CommandContext(direct.ctx, "ssh", "-F", config, "-oStrictHostKeyChecking=yes", "-oBatchMode=yes", "-T", "demo-ssh", "./remote-dev worker")
	h.wg.Go(func() {
		_ = h.attach(direct.ctx, d, direct, &mcp.CommandTransport{Command: sshCmd, MaxLineLength: maxFrame, TerminateDuration: time.Second}, nil)
	})
	ticket, err := h.invite("edge", "", false, time.Hour, projects["edge"])
	if err != nil {
		return err
	}
	node := filepath.Join(dir, "node")
	if err = os.Mkdir(node, 0700); err != nil {
		return err
	}
	if err = enroll(ctx, node, ticket); err != nil {
		return err
	}
	edge, err := admin(ctx, hubDir, adminRequest{Operation: "open", Open: openOptions{Host: "edge"}})
	if err != nil {
		return err
	}
	startReverse := func() context.CancelFunc {
		child, cancel := context.WithCancel(ctx)
		go serveReverse(child, node)
		return cancel
	}
	cut := startReverse()
	defer cut()
	for _, host := range []string{"build", "edge"} {
		if err := waitFor(ctx, h.r, host, true); err != nil {
			return err
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// Use a separate process as the Agent would, through the actual stdio adapter.
	cmd := exec.CommandContext(ctx, exe, "mcp", "-dir", hubDir, "--cli-session")
	cmd.Stderr = os.Stderr
	session, err := dialMCP(ctx, &mcp.CommandTransport{Command: cmd, TerminateDuration: time.Second})
	if err != nil {
		return err
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		return err
	}
	if len(tools.Tools) != 23 {
		return errors.New("unexpected gateway surface")
	}
	inv, err := invoke[inventory](ctx, session, "list_hosts", empty{})
	if err != nil {
		return err
	}
	if len(inv.Hosts) != 2 {
		return errors.New("expected two hosts")
	}
	seen := map[string]status{}
	var old workspace.ReadInput
	for _, host := range []string{"build", "edge"} {
		v, err := invoke[status](ctx, session, "probe", target{host})
		if err != nil {
			return err
		}
		if v.Host != host || v.Route != map[string]string{"build": "direct-ssh", "edge": "reverse-mtls"}[host] {
			return errors.New("route mismatch")
		}
		w, err := invoke[handleInfo](ctx, session, "open_workspace", openRoot{host, "demo"})
		if err != nil {
			return err
		}
		in := workspace.ReadInput{Location: workspace.Location{Workspace: w.Workspace, Path: "target.txt"}}
		file, err := invoke[result[workspace.FileChunk]](ctx, session, "read_file", in)
		if err != nil || file.Host != host || file.Generation != v.Generation || file.Data.Content != host+"\n" {
			return fmt.Errorf("workspace read failed for %s: %v", host, err)
		}
		if host == "edge" {
			old = in
		}
		seen[host] = v
		fmt.Printf("PASS %s via %s  %s/%s  generation=%d\n", host, v.Route, v.OS, v.Arch, v.Generation)
	}
	owner := digest([]byte("second demo conversation"))
	second, err := h.join(ctx, d, openOptions{Host: "build", Conversation: owner})
	if err != nil {
		return err
	}
	sibling := h.r.forOwner(owner).get("build")
	primary := h.r.get("build")
	if sibling == nil || primary == nil || sibling.session != primary.session ||
		sibling.workspaces["demo"].Workspace == primary.workspaces["demo"].Workspace || sibling.probe(ctx) != nil {
		return errors.New("SSH conversation did not receive an independent project on the same connection")
	}
	if _, err = h.r.closeSession(second.ID); err != nil {
		return err
	}
	fmt.Println("PASS independent SSH sessions on one transport")
	if seen["build"].Instance == seen["edge"].Instance {
		return errors.New("target identities collided")
	}
	cut()
	if err := waitFor(ctx, h.r, "edge", false); err != nil {
		return err
	}
	if _, err := invoke[status](ctx, session, "probe", target{"edge"}); err == nil {
		return errors.New("offline target was routed")
	}
	alive, err := invoke[status](ctx, session, "probe", target{"build"})
	if err != nil || alive != seen["build"] {
		return errors.New("other target was affected")
	}
	fmt.Println("PASS offline target rejected, other route unaffected")
	again := startReverse()
	defer again()
	if err := waitFor(ctx, h.r, "edge", true); err != nil {
		return err
	}
	after, err := invoke[status](ctx, session, "probe", target{"edge"})
	if err != nil || after.Generation <= seen["edge"].Generation || after.Instance == seen["edge"].Instance {
		return errors.New("reconnect failed")
	}
	if _, err := invoke[result[workspace.FileChunk]](ctx, session, "read_file", old); err == nil {
		return errors.New("old workspace survived reconnect")
	}
	fmt.Println("PASS both projects read via MCP, old workspace invalid after reconnect, generation", after.Generation)
	if _, err := admin(ctx, hubDir, adminRequest{Operation: "close", ID: edge.Session.ID}); err != nil {
		return err
	}
	if h.r.get("edge") != nil {
		return errors.New("close left a live route")
	}
	fmt.Println("PASS manual close removed the selected session")
	reopened, err := admin(ctx, hubDir, adminRequest{Operation: "open", Open: openOptions{Host: "edge"}})
	if err != nil {
		return err
	}
	if h.r.peer("edge") == nil {
		return errors.New("standby device lost")
	}
	if err := waitFor(ctx, h.r, "edge", true); err != nil {
		return err
	}
	if _, err := admin(ctx, hubDir, adminRequest{Operation: "close", ID: edge.Session.ID}); err != nil {
		return err
	}
	if _, err := invoke[status](ctx, session, "probe", target{"edge"}); err != nil {
		return errors.New("stale ID closed new route")
	}
	if _, err := admin(ctx, hubDir, adminRequest{Operation: "close", ID: reopened.Session.ID}); err != nil {
		return err
	}
	if v, err := invoke[status](ctx, session, "probe", target{"build"}); err != nil || v != seen["build"] {
		return errors.New("unrelated SSH session interrupted")
	}
	fmt.Println("PASS stale ID ignored, unrelated SSH session still available")
	active, err := admin(ctx, hubDir, adminRequest{Operation: "list"})
	if err != nil {
		return err
	}
	if len(active.Sessions) != 1 || active.Sessions[0].Host != "build" {
		return errors.New("expected only the SSH session to remain")
	}
	if _, err := admin(ctx, hubDir, adminRequest{Operation: "close", ID: active.Sessions[0].ID}); err != nil {
		return err
	}
	if inv, err := invoke[inventory](ctx, session, "list_hosts", empty{}); err != nil || len(inv.Hosts) != 0 {
		return errors.New("SSH close did not clear the last route")
	}
	fmt.Println("PASS SSH closed by ID, no online targets left")
	return nil
}
