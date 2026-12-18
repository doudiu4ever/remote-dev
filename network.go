package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"remote-dev/internal/workspace"
)

const workerCommand = "./remote-dev worker"
const socketName = "agent.sock"

type forwards map[string]string

func (f forwards) String() string { return "host=ssh-alias" }
func (f forwards) Set(v string) error {
	name, alias, ok := strings.Cut(v, "=")
	if !ok || !validName.MatchString(name) || name == "hub" || !validAlias.MatchString(alias) || f[name] != "" {
		return errors.New("expected a unique host=ssh-alias")
	}
	f[name] = alias
	return nil
}

// Only the operator can supply SSH aliases. No connection options come from MCP.
func sshTransport(ctx context.Context, config, alias, worker string, roots workspace.Specs) mcp.Transport {
	args := []string{"-T", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=8", "-o", "ControlMaster=no"}
	if config != "" {
		args = append(args, "-F", config)
	}
	command := workerCommand
	if worker != "" {
		command = worker + " worker"
	}
	args = append(args, alias, command+roots.SSHArgs())
	cmd := exec.CommandContext(ctx, "ssh", args...)
	// OpenSSH debug output includes the entire command, including the
	// operator's project paths. Keep it off the Hub log for authorized roots.
	if len(roots) == 0 {
		cmd.Stderr = os.Stderr
	}
	return &mcp.CommandTransport{Command: cmd, MaxLineLength: maxFrame, TerminateDuration: time.Second}
}

type hub struct {
	ctx       context.Context
	sshConfig string
	admin     net.Listener
	r         *registry
	local     net.Listener
	ingress   net.Listener
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func (h *hub) close() {
	h.cancel()
	h.r.shutdown()
	if h.admin != nil {
		h.admin.Close()
	}
	h.local.Close()
	if h.ingress != nil {
		h.ingress.Close()
	}
	h.wg.Wait()
}

func (h *hub) serve(ctx context.Context, l net.Listener, limit int, fn func(net.Conn) error) {
	h.wg.Go(func() {
		slots := make(chan struct{}, limit)
		for {
			conn, err := l.Accept()
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("accept failed: %v", err)
				}
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			h.wg.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				if err := fn(conn); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("connection ended: %q", err.Error())
				}
			})
		}
	})
}

func startHub(parent context.Context, dir, listen, config string, sshHosts forwards) (*hub, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	var cfg *tls.Config
	var allowed pins
	if listen != "off" {
		var err error
		cfg, allowed, err = identity(dir, true)
		if err != nil {
			return nil, err
		}
		for _, name := range allowed {
			if sshHosts[name] != "" {
				return nil, fmt.Errorf("conflicting host %s", name)
			}
		}
	}
	sock := filepath.Join(dir, socketName)
	local, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(sock, 0600); err != nil {
		local.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	h := &hub{ctx: ctx, sshConfig: config, r: newRegistry(allowed), local: local, cancel: cancel}
	h.admin, err = net.Listen("unix", filepath.Join(dir, adminName))
	if err != nil {
		h.close()
		return nil, err
	}
	if err = os.Chmod(filepath.Join(dir, adminName), 0600); err != nil {
		h.close()
		return nil, err
	}

	if cfg != nil {
		h.ingress, err = net.Listen("tcp", listen)
		if err != nil {
			h.close()
			return nil, err
		}
		h.serve(ctx, h.ingress, 32, func(raw net.Conn) error {
			c := tls.Server(raw, cfg)
			if err := c.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
				return err
			}
			if err := c.HandshakeContext(ctx); err != nil {
				return err
			}
			if err := c.SetDeadline(time.Time{}); err != nil {
				return err
			}
			who := allowed[digest(c.ConnectionState().PeerCertificates[0].Raw)]
			return h.r.attach(who, nil, stream(c))
		})
	}
	h.serve(ctx, local, 16, func(c net.Conn) error { return h.r.gateway().Run(ctx, stream(c)) })
	for name, alias := range sshHosts {
		if _, err := h.open(openOptions{Host: name, SSH: alias}); err != nil {
			h.close()
			return nil, err
		}
	}
	h.serve(ctx, h.admin, 8, h.manage)
	return h, nil
}

func reverse(ctx context.Context, dir, to string, specs workspace.Specs) error {
	cfg, _, err := identity(dir, false)
	if err != nil {
		return err
	}
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 8 * time.Second}}
	c, err := d.DialContext(ctx, "tcp", to)
	if err != nil {
		return err
	}
	defer c.Close()
	// The TLS dialer is the MCP server. The first MCP message comes from the hub.
	return worker(ctx, stream(c), specs)
}

func localConn(ctx context.Context, dir string) (net.Conn, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", filepath.Join(dir, socketName))
}

// The short-lived stdio adapter owns no network or routing state.
func stdio(ctx context.Context, dir string) error {
	c, err := localConn(ctx, dir)
	if err != nil {
		return err
	}
	defer c.Close()
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(c, os.Stdin)
		if err == nil {
			err = c.(*net.UnixConn).CloseWrite()
		}
		if err != nil {
			done <- err
		}
	}()
	go func() { _, err := io.Copy(os.Stdout, c); done <- err }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
