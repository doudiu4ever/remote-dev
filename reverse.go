package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"
)

type ack struct {
	OK bool `json:"ok"`
}

type readyRequest struct {
	Build build `json:"build"`
	Sync  bool  `json:"sync"`
}

type readiness struct {
	OK         bool `json:"ok"`
	SyncFailed bool `json:"sync_failed"`
}

type build struct {
	Hash    string `json:"hash"`
	Version string `json:"version"`
}

var runningDigest = executableDigest("/proc/self/exe")

// A transient read failure must not disable every later handshake in
// this process. Only a successful read identifies the running executable.
func executableDigest(path string) func() string {
	var mu sync.Mutex
	var hash string
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		if hash == "" {
			if data, err := os.ReadFile(path); err == nil {
				hash = digest(data)
			}
		}
		return hash
	}
}

type renewal struct {
	Cert string `json:"cert"`
}

type renewalResult struct {
	State       string `json:"state"`
	NotYetValid bool   `json:"not_yet_valid,omitempty"`
}

const (
	renewalInstalled = "installed"
	renewalUnchanged = "unchanged"
)

type workerRuntime struct {
	checks          *sync.Map
	cleanup         *sync.WaitGroup
	slots           projectSlots
	validating      *atomic.Bool
	needsSupervisor bool
	dir             string
	mu              sync.Mutex
	cred            credentials
	ready           bool
	upload          *upload
	idle            *time.Timer
	staged          build
	activated       bool
	trial           bool
}

func (w *workerRuntime) register(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{Name: "ready", Description: "Confirm the verified build and projects."}, w.confirm)
	mcp.AddTool(s, &mcp.Tool{Name: "ensure_installed", Description: "Verify or restore the running build at the Worker entry point."}, w.ensureInstalled)
	mcp.AddTool(s, &mcp.Tool{Name: "activate", Description: "Activate the staged build after disconnect."}, w.activate)
	mcp.AddTool(s, &mcp.Tool{Name: "renew", Description: "Install this device's new certificate."}, func(_ context.Context, _ *mcp.CallToolRequest, in renewal) (*mcp.CallToolResult, renewalResult, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		c := w.cred
		raw, err := base64.StdEncoding.DecodeString(in.Cert)
		if err != nil {
			return nil, renewalResult{}, errors.New("invalid certificate encoding")
		}
		if _, err := c.verify(raw); err != nil {
			if notYetValid(err) {
				return nil, renewalResult{State: renewalUnchanged, NotYetValid: true}, nil
			}
			return nil, renewalResult{}, errors.New("invalid replacement certificate")
		}
		c.Cert = raw
		err = writeJSON(filepath.Join(w.dir, "device.json"), c)
		if !replacementVisible(err) {
			return nil, renewalResult{State: renewalUnchanged}, nil
		}
		// After rename, reconnect using the lifetime of the visible identity
		// even if its directory sync failed and we cannot confirm installation.
		w.cred = c
		if err != nil {
			return nil, renewalResult{}, errors.New("cannot persist certificate")
		}
		return nil, renewalResult{State: renewalInstalled}, nil
	})
	mcp.AddTool(s, &mcp.Tool{Name: "stage", Description: "Stage a checked Worker executable."}, w.stage)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (w *workerRuntime) confirm(_ context.Context, _ *mcp.CallToolRequest, in readyRequest) (*mcp.CallToolResult, readiness, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if in.Build.Hash == "" || in.Build.Hash != runningDigest() || in.Build.Version != version {
		return nil, readiness{}, errors.New("cannot verify running executable")
	}
	if w.trial && !w.ready {
		if err := os.Rename(filepath.Join(updates(w.dir), "trial"), filepath.Join(w.dir, "remote-dev")); err != nil {
			return nil, readiness{}, errors.New("cannot commit upgrade")
		}
	}
	// The verified build is live after rename even if durability is uncertain.
	// Repeat the sync when reconnecting after a lost confirmation.
	out := readiness{OK: true}
	if w.trial || in.Sync {
		if err := errors.Join(syncDirectory(w.dir), syncDirectory(updates(w.dir))); err != nil {
			log.Printf("cannot persist Worker upgrade: %v", err)
			out.SyncFailed = true
		}
	}
	w.ready = true
	return nil, out, nil
}

func (w *workerRuntime) activate(_ context.Context, _ *mcp.CallToolRequest, in build) (*mcp.CallToolResult, ack, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if in.Hash == "" || in != w.staged || !w.ready {
		return nil, ack{}, errors.New("no matching staged executable")
	}
	if w.idle != nil {
		w.idle.Stop()
		w.idle = nil
	}
	w.activated = true
	return nil, ack{true}, nil
}

// Lose a silent NAT mapping even when neither side sees a TCP reset. A healthy
// Hub sends heartbeats on idle transports, including on standby devices.
type timedConn struct {
	net.Conn
	idle         time.Duration
	disconnected context.CancelFunc
}

func (c timedConn) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(c.idle))
	n, err := c.Conn.Read(b)
	if err != nil {
		c.disconnected()
	}
	return n, err
}

func (c timedConn) Write(b []byte) (int, error) {
	c.SetWriteDeadline(time.Now().Add(min(c.idle, 30*time.Second)))
	n, err := c.Conn.Write(b)
	if err != nil {
		c.disconnected()
	}
	return n, err
}

var errUntrusted = errors.New("device rejected or expired; pair again")
var errUpgrade = errors.New("switch worker executable")

// Never let a single failed step consume the rest of the renewal window.
// Keep a floor to avoid spinning in the last fraction of a second.
func reconnectLimit(requested, remaining time.Duration) time.Duration {
	return min(requested, max(250*time.Millisecond, remaining/4))
}

func (w *workerRuntime) dial(ctx context.Context) error {
	cfg, err := w.cred.config(false)
	if err != nil {
		if notYetValid(err) {
			return err
		}
		return fmt.Errorf("%w: %v", errUntrusted, err)
	}
	leaf := cfg.Certificates[0].Leaf
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: reconnectLimit(8*time.Second, time.Until(leaf.NotAfter))}}
	conn, err := d.DialContext(ctx, "tcp", w.cred.Address)
	if err != nil {
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) && !notYetValid(err) {
			return fmt.Errorf("%w: invalid hub certificate", errUntrusted)
		}
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != alpn {
		return errUntrusted
	}
	conn.SetReadDeadline(time.Now().Add(reconnectLimit(10*time.Second, time.Until(leaf.NotAfter))))
	var result [1]byte
	if _, err = io.ReadFull(conn, result[:]); err != nil {
		return err
	}
	if result[0] != 1 {
		return errUntrusted
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore) - certificateBackdate
	idle := min(54*time.Second, 4*heartbeatInterval(life))
	// Transport loss precedes MCP shutdown when existing handlers are
	// blocked. Cancel this connection's jobs without stopping the supervisor.
	connected, disconnect := context.WithCancel(ctx)
	defer disconnect()
	err = worker(connected, stream(timedConn{conn, idle, disconnect}), w)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.activated {
		return errUpgrade
	}
	w.clearUploadLocked()
	return err
}

func updates(dir string) string { return filepath.Join(dir, ".remote-dev-updates") }

// The service account may differ from the owner of a restored executable.
func checkWorkerExecutable(path string) error {
	// Avoid Faccessat's user-space emulation of AT_EACCESS, which misses
	// noexec mounts and ACLs. Access uses real IDs on older kernels.
	err := unix.Faccessat2(unix.AT_FDCWD, path, unix.X_OK, unix.AT_EACCESS)
	if errors.Is(err, unix.ENOSYS) && os.Getuid() == os.Geteuid() && os.Getgid() == os.Getegid() {
		err = unix.Access(path, unix.X_OK)
	}
	if err != nil {
		return fmt.Errorf("Worker executable is not runnable by the current account: %w", err)
	}
	return nil
}

// Set up only files owned by this installation, before consuming the invite.
// The offline installer already supplied a binary; standalone enroll copies it.
func installWorker(ctx context.Context, dir string, inv invitation) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	work := updates(dir)
	if err := os.Mkdir(work, 0700); err != nil {
		return fmt.Errorf("need an unused Worker directory: %w", err)
	}
	exe := filepath.Join(dir, "remote-dev")
	created, installed := false, false
	defer func() {
		if !installed {
			if created {
				os.Remove(exe)
			}
			os.Remove(work)
		}
	}()
	if st, err := os.Lstat(exe); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("invalid existing Worker executable")
		}
		raw, err := readReleaseFile(exe, maxBinary)
		if err != nil || digest(raw) != runningDigest() {
			return errors.New("installation already contains another executable")
		}
	} else if os.IsNotExist(err) {
		src, err := os.Open("/proc/self/exe")
		if err != nil {
			return err
		}
		defer src.Close()
		dst, err := os.OpenFile(exe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
		if err != nil {
			return err
		}
		created = true
		_, err = io.Copy(dst, src)
		if err == nil {
			err = dst.Sync()
		}
		if e := dst.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
	} else {
		return err
	}
	if err := checkWorkerExecutable(exe); err != nil {
		return err
	}
	err := enroll(ctx, dir, inv)
	installed = replacementVisible(err)
	return err
}

// A live upgrade replaces serve, but not the already-running supervisor.
// A pre-0.6 supervisor cannot give serve time to close command groups.
const supervisorEnv = "REMOTE_DEV_JOB_SUPERVISOR_PID"

func serveReverse(ctx context.Context, dir string) error {
	parent := os.Getppid()
	needsSupervisor := parent <= 1 || os.Getenv(supervisorEnv) != strconv.Itoa(parent)
	delay := time.Second
	// A directory lookup can remain in the kernel across retries. A new
	// transport in this process must not start a second outstanding lookup.
	var validating atomic.Bool
	// Outstanding filesystem calls continue to count against the same
	// Worker limits even after the transport that submitted them is gone.
	slots := newProjectSlots()
	// Redial without waiting for slow project I/O, but give deferred
	// cleanup from every connection a chance to finish before process exit.
	var checks sync.Map
	var cleanup sync.WaitGroup
	defer func() {
		done := make(chan struct{})
		go func() {
			cleanup.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(toolTimeout):
			log.Print("worker stopped before project cleanup finished")
		}
	}()
	for ctx.Err() == nil {
		_, trialErr := os.Stat(filepath.Join(updates(dir), "trial"))
		if trialErr != nil && !os.IsNotExist(trialErr) {
			return trialErr
		}
		w := &workerRuntime{
			dir: dir, trial: trialErr == nil, needsSupervisor: needsSupervisor,
			checks: &checks, validating: &validating, slots: slots, cleanup: &cleanup,
		}
		if err := loadJSON(filepath.Join(dir, "device.json"), &w.cred); err != nil {
			return err
		}
		err := w.dial(ctx)
		if w.trial && !w.ready || errors.Is(err, errUntrusted) || errors.Is(err, errUpgrade) {
			return err
		}
		if w.ready {
			delay = time.Second
		}
		if ctx.Err() != nil {
			break
		}
		// The connection may have installed a new certificate before it ended.
		cert, verifyErr := w.cred.verify(w.cred.Cert)
		pause := min(delay, 5*time.Second)
		if verifyErr == nil {
			pause = reconnectLimit(delay, time.Until(cert.NotAfter))
			if notYetValid(err) {
				pause = min(pause, 5*time.Second)
			}
		} else if !notYetValid(verifyErr) {
			return fmt.Errorf("%w: %v", errUntrusted, verifyErr)
		}
		log.Printf("connection lost; retry in %s", pause)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}
		delay = min(30*time.Second, delay*2)
	}
	return nil
}

// The committed entry point remains usable across a supervisor restart.
// Only a verified child may rename trial onto remote-dev.
func supervise(ctx context.Context, dir string) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "device.json")); err != nil {
		return errors.New("enroll this worker before starting it")
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("worker directory already in use")
	}
	exe := filepath.Join(dir, "remote-dev")
	work := updates(dir)
	if err := checkDir(work); err != nil {
		return errors.New("missing private Worker update directory")
	}
	trial := filepath.Join(work, "trial")
	next := filepath.Join(work, "next")
	discardTrial := func() error {
		if err := os.Remove(trial); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := discardTrial(); err != nil {
		return err
	}
	if err := clearAbandonedUploads(work); err != nil {
		return err
	}
	launch := exe
	for ctx.Err() == nil {
		child, stop := context.WithCancel(ctx)
		cmd := exec.CommandContext(child, launch, "serve", "--dir", dir)
		cmd.Env = append(os.Environ(), supervisorEnv+"="+strconv.Itoa(os.Getpid()))
		// A normal supervisor stop must let serve close its grant and jobs.
		// Keep the existing hard deadline for unconfirmed upgrade probes.
		cmd.Cancel = func() error {
			if ctx.Err() == nil {
				return cmd.Process.Kill()
			}
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		cmd.WaitDelay = toolTimeout + 2*time.Second
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		var timeout *time.Timer
		if launch == trial {
			// Reserve at least half the remaining lifetime for fallback.
			var c credentials
			if err := loadJSON(filepath.Join(dir, "device.json"), &c); err != nil {
				stop()
				return err
			}
			cert, err := c.verify(c.Cert)
			if err != nil {
				stop()
				if notYetValid(err) {
					// Only the confirmed Worker can wait for the clock to recover.
					if err := discardTrial(); err != nil {
						return err
					}
					launch = exe
					continue
				}
				return err
			}
			timeout = time.AfterFunc(min(35*time.Second, time.Until(cert.NotAfter)/2), func() {
				if _, err := os.Stat(trial); err == nil {
					stop()
				}
			})
		}
		err = cmd.Run()
		if timeout != nil {
			timeout.Stop()
		}
		timedOut := timeout != nil && child.Err() != nil && ctx.Err() == nil
		stop()
		if launch == trial {
			launch = exe
			if _, pending := os.Stat(trial); !os.IsNotExist(pending) {
				if err := discardTrial(); err != nil {
					return err
				}
				log.Print("upgrade probe failed, restarting previous executable")
				continue
			}
			// The child can commit between the timer's Stat and cancellation.
			// Its verified entry point is now the executable to restart.
			if timedOut {
				continue
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 43 {
			return nil
		}
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 42 {
			return err
		}
		if err := os.Rename(next, trial); err != nil {
			log.Print("cannot activate update, restarting original Worker")
			continue
		}
		launch = trial
	}
	return nil
}
