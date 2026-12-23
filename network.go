package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const socketName = "agent.sock"

type hub struct {
	ctx                   context.Context
	sshConfig, binDir     string
	admin, local, ingress net.Listener
	r                     *registry
	lock                  *os.File
	ca                    authority
	cancel                context.CancelFunc
	wg                    sync.WaitGroup
	busy                  sync.Map
	operations            chan struct{}
}

func (h *hub) close() {
	h.r.shutdown()
	h.cancel()
	if h.admin != nil {
		h.admin.Close()
	}
	if h.local != nil {
		h.local.Close()
	}
	if h.ingress != nil {
		h.ingress.Close()
	}
	h.wg.Wait()
	h.lock.Close()
}

func (h *hub) serve(ctx context.Context, l net.Listener, limit int, fn func(net.Conn, func()) error) {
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
				release := sync.OnceFunc(func() { <-slots })
				defer release()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				if err := fn(conn, release); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("connection ended: %q", err.Error())
				}
			})
		}
	})
}

func startHub(parent context.Context, dir, listen, config, binDir string) (*hub, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	// Listener lifetimes are shorter than the registry lifetime: a previous
	// Hub can still be finishing a write after closing its sockets.
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("Hub directory already in use")
		}
		return nil, err
	}
	r := newRegistry(dir)
	ctx, cancel := context.WithCancel(parent)
	h := &hub{operations: make(chan struct{}, 16), ctx: ctx, sshConfig: config, binDir: binDir, r: r, lock: lock, cancel: cancel}
	ok := false
	defer func() {
		if !ok {
			h.close()
		}
	}()
	if err := loadJSON(filepath.Join(dir, "devices.json"), &r.devices); err != nil {
		return nil, err
	}
	if r.devices == nil {
		return nil, errors.New("missing device database")
	}
	for name, d := range r.devices {
		if !validHost(name) || d.Host != name || d.HostKeyFile != "" && !tokenPattern.MatchString(d.HostKeyFile) || !tokenPattern.MatchString(d.ID) || d.Roots.Validate() != nil ||
			(d.Route != reverseRoute && d.Route != directRoute) || d.Route == directRoute && (d.SSH == nil || d.SSH.validate() != nil || !buildPattern.MatchString(d.Build)) {
			return nil, errors.New("invalid persisted device")
		}
	}
	h.local, err = net.Listen("unix", filepath.Join(dir, socketName))
	if err != nil {
		return nil, err
	}
	h.admin, err = net.Listen("unix", filepath.Join(dir, adminName))
	if err != nil {
		return nil, err
	}
	for _, n := range []string{socketName, adminName} {
		if err = os.Chmod(filepath.Join(dir, n), 0600); err != nil {
			return nil, err
		}
	}
	if listen != "off" {
		if err = loadJSON(filepath.Join(dir, "authority.json"), &h.ca); err != nil {
			return nil, err
		}
		cfg, err := h.ca.server()
		if err != nil {
			return nil, err
		}
		h.ingress, err = net.Listen("tcp", listen)
		if err != nil {
			return nil, err
		}
		h.serve(ctx, h.ingress, 64, func(raw net.Conn, release func()) error { return h.acceptReverse(tls.Server(raw, cfg), release) })
	}
	h.serve(ctx, h.local, 16, func(c net.Conn, _ func()) error { return r.gateway().Run(ctx, stream(c)) })
	h.serve(ctx, h.admin, cap(h.operations)+8, func(c net.Conn, _ func()) error { return h.manage(c) })
	ok = true
	return h, nil
}

func (h *hub) acceptReverse(c *tls.Conn, release func()) error {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.HandshakeContext(h.ctx); err != nil {
		return err
	}
	state := c.ConnectionState()
	switch state.NegotiatedProtocol {
	case enrollment:
		var req pairing
		if err := json.NewDecoder(io.LimitReader(c, 8192)).Decode(&req); err != nil {
			return errors.New("invalid pairing request")
		}
		res, err := h.pair(req)
		if err != nil {
			return err
		}
		return json.NewEncoder(c).Encode(res)
	case alpn:
		cert := state.PeerCertificates[0]
		pin := digest(cert.Raw)
		r := h.r
		r.mu.Lock()
		d := r.devices[cert.Subject.CommonName]
		if !d.accepts(pin) {
			r.mu.Unlock()
			c.Write([]byte{0})
			return errors.New("unregistered or revoked device")
		}
		// Only a new connection can resolve an ambiguous renewal. A duplicate
		// cannot overwrite a pending fingerprint of an active device.
		if r.peers[d.Host] != nil {
			r.mu.Unlock()
			return errors.New("duplicate reverse connection")
		}
		if d.NextPin != "" || d.Receipt != "" {
			d.Pin, d.NextPin, d.Expires, d.NextExpires = pin, "", cert.NotAfter.Unix(), 0
			d.Receipt, d.Issued, d.Deadline = "", nil, 0
			if err := r.saveLocked(d); err != nil {
				r.mu.Unlock()
				return err
			}
		}
		r.mu.Unlock()
		if _, err := c.Write([]byte{1}); err != nil {
			return err
		}
		if err := c.SetDeadline(time.Time{}); err != nil {
			return err
		}
		return h.attach(h.ctx, d, nil, stream(c), release)
	default:
		return errors.New("unexpected device protocol")
	}
}

func (h *hub) maintain(p *peer) {
	interval := min(time.Hour, h.ca.Life/12)
	if interval <= 0 {
		return
	}
	retry := time.Second
	for {
		delay := interval
		// Removal takes the peer out of the registry before sending the
		// final revocation. Only its retirement path may then close it.
		h.r.mu.RLock()
		if h.r.peers[p.base.Host] != p {
			h.r.mu.RUnlock()
			return
		}
		d := h.r.devices[p.base.Host]
		if time.Now().Unix() >= d.Expires {
			p.cancel()
			h.r.mu.RUnlock()
			return
		}
		h.r.mu.RUnlock()
		// Leave at least half a short certificate lifetime for renewal and
		// reconnection. Long certificates retain the quarter-life policy.
		margin := max(h.ca.Life/4, min(time.Minute, h.ca.Life/2))
		if time.Until(time.Unix(d.Expires, 0)) <= margin {
			if err := h.rotate(p); err != nil {
				// An ambiguous installation cancels the peer. If the old
				// credential is known to be unchanged, retry in place.
				if p.ctx.Err() != nil {
					return
				}
				delay = min(interval, retry)
				retry = min(time.Minute, retry*2)
				log.Printf("renewal deferred host=%s retry=%s: %v", d.Host, delay, err)
			} else {
				retry = time.Second
			}
		}
		select {
		case <-p.ctx.Done():
			return
		case <-time.After(min(delay, time.Until(time.Unix(d.Expires, 0)))):
		}
	}
}

// Only withdraw a candidate that could not have replaced the old identity.
func (r *registry) withdrawRenewalLocked(d device) error {
	d.NextPin, d.NextExpires = "", 0
	err := r.saveLocked(d)
	if !replacementVisible(err) {
		// Keep the live registry correct even if the rollback write failed.
		// The next successful database write includes this correction.
		r.devices[d.Host] = d
		if s := r.byHost[d.Host]; s != nil && r.peers[d.Host] == nil {
			r.expireWaitingLocked(s)
		}
	}
	return err
}

func (h *hub) rotate(p *peer) error {
	if p == nil {
		return errors.New("device offline")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	r := h.r
	r.mu.Lock()
	d := r.devices[p.base.Host]
	if r.peers[d.Host] != p || !r.onlineLocked(d.Host) || !d.active() || d.Route != reverseRoute {
		r.mu.Unlock()
		return errors.New("need an online, unexpired reverse device")
	}
	if d.NextPin != "" {
		r.mu.Unlock()
		p.cancel()
		return errors.New("reconnect before renewing an unconfirmed certificate")
	}
	cert, expires, err := h.ca.issue(d.Host, d.Key)
	if err == nil {
		d.NextPin, d.NextExpires = digest(cert), expires
		err = r.saveLocked(d)
		if errors.Is(err, errDirectorySync) {
			// Nothing was sent, but the preparation is already visible.
			err = errors.Join(err, r.withdrawRenewalLocked(d))
		}
	}
	r.mu.Unlock()
	if err != nil {
		return err
	}
	// Both fingerprints are recognized until durable installation is acknowledged.
	response, err := control[renewalResult](p, "renew", renewal{base64.StdEncoding.EncodeToString(cert)})
	if err != nil || (response.State != renewalInstalled && response.State != renewalUnchanged) {
		p.cancel()
		return errors.New("certificate installation unconfirmed")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.devices[d.Host]
	if current.NextPin != d.NextPin || !current.active() {
		return errors.New("registration changed during renewal")
	}
	if response.State == renewalUnchanged {
		reason := errors.New("Worker could not write renewal, previous certificate unchanged")
		if response.NotYetValid {
			reason = errors.New("renewal not yet valid on Worker, previous certificate unchanged")
		}
		return errors.Join(reason, r.withdrawRenewalLocked(current))
	}
	current.Pin, current.NextPin, current.Expires, current.NextExpires = d.NextPin, "", expires, 0
	if err := r.saveLocked(current); err != nil {
		p.cancel()
		return err
	}
	return nil
}

func localConn(ctx context.Context, dir string) (net.Conn, error) {
	dir, err := privateDirPath(dir, false)
	if err != nil {
		return nil, err
	}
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
