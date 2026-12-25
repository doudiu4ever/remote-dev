package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"

	"remote-dev/internal/jobs"
	"remote-dev/internal/release"
)

const (
	maxBinary = 128 << 20
	// The package contains a version line and a two-architecture manifest.
	maxReleaseMetadata = 64 << 10
)

type artifact struct {
	data    []byte
	hash    string
	version string
}

func (h *hub) artifact(dir, arch string) (artifact, error) {
	var pkg artifact
	if dir == "" {
		dir = h.binDir
	}
	if dir == "" || (arch != "amd64" && arch != "arm64") {
		return pkg, errors.New("need --bin-dir and supported architecture")
	}
	name := arch + "/remote-dev"
	// Append only fixed package names. Cleaning dir would change the meaning
	// of a symlink followed by .. in an administrator-supplied path.
	manifest, err := readReleaseFile(dir+"/checksums.sha256", maxReleaseMetadata)
	if err != nil {
		return pkg, err
	}
	for line := range strings.SplitSeq(string(manifest), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == name {
			pkg.hash = f[0]
		}
	}
	b, err := readReleaseFile(dir+"/VERSION", maxReleaseMetadata)
	if err != nil {
		return pkg, err
	}
	pkg.version, err = release.ParseVersion(b)
	if err != nil {
		return pkg, err
	}
	pkg.data, err = readReleaseFile(dir+"/"+name, maxBinary)
	if err != nil {
		return pkg, err
	}
	if pkg.hash != digest(pkg.data) {
		return pkg, errors.New("invalid release or SHA-256 mismatch")
	}
	return pkg, nil
}

func readReleaseFile(path string, limit int64) ([]byte, error) {
	// Avoid opening special files. A FIFO substituted after Stat must not
	// block Open while the Hub holds the device's operation slot.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file: %s", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file: %s", path)
	}
	size := info.Size()
	if size <= 0 || size > limit {
		return nil, fmt.Errorf("invalid size %d for %s (expected 1 to %d bytes)", size, path, limit)
	}
	// One extra byte detects growth after Stat without growing the buffer.
	data := make([]byte, size+1)
	n, err := io.ReadFull(f, data)
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if int64(n) != size {
		return nil, fmt.Errorf("file size changed during read: %s", path)
	}
	return data[:n], nil
}

// Repair only the running build, without stopping the sole working process
// when its on-disk entry point is missing. New builds still require a trial.
func (w *workerRuntime) ensureInstalled(ctx context.Context, _ *mcp.CallToolRequest, want build) (*mcp.CallToolResult, ack, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.ready || w.activated || want.Hash == "" || want.Hash != runningDigest() || want.Version != version {
		return nil, ack{}, errors.New("running Worker build changed")
	}
	path := filepath.Join(w.dir, "remote-dev")
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return nil, ack{}, errors.New("invalid Worker entry point")
		}
		if checkWorkerExecutable(path) == nil {
			data, err := readReleaseFile(path, maxBinary)
			if err == nil && digest(data) == want.Hash {
				// Retry a directory sync that may have failed after a repair.
				return nil, ack{true}, syncDirectory(w.dir)
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, ack{}, err
	}
	data, err := readReleaseFile("/proc/self/exe", maxBinary)
	if err != nil || digest(data) != want.Hash {
		return nil, ack{}, errors.New("cannot verify the running Worker executable")
	}
	if err := ctx.Err(); err != nil {
		return nil, ack{}, err
	}
	if err := writeAtomic(path, data, 0700); err != nil {
		return nil, ack{}, err
	}
	if err := checkWorkerExecutable(path); err != nil {
		return nil, ack{}, err
	}
	return nil, ack{true}, nil
}

type segment struct {
	Hash    string `json:"hash"`
	Version string `json:"version"`
	Offset  int    `json:"offset"`
	Data    string `json:"data"`
	Last    bool   `json:"last"`
}

type upload struct {
	f             *os.File
	offset        int
	hash, version string
}

func (u *upload) cleanup() { u.f.Close(); os.Remove(u.f.Name()) }

// Called only by the supervisor while holding the exclusive installation lock.
func clearAbandonedUploads(dir string) error {
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, file := range files {
		name := file.Name()
		if name != "next" && !uploadName.MatchString(name) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

var uploadName = regexp.MustCompile(`^\.upload-[0-9]+$`)

func (w *workerRuntime) clearUploadLocked() {
	if w.idle != nil {
		w.idle.Stop()
		w.idle = nil
	}
	if w.upload != nil {
		w.upload.cleanup()
		w.upload = nil
	}
	if w.staged.Hash != "" {
		os.Remove(filepath.Join(updates(w.dir), "next"))
		w.staged = build{}
	}
}

// An administrator may abandon an upload without dropping the device itself.
func (w *workerRuntime) expireAfterIdleLocked() {
	if w.idle != nil {
		w.idle.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(45*time.Second, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.idle == timer {
			w.clearUploadLocked()
		}
	})
	w.idle = timer
}

func (w *workerRuntime) stage(ctx context.Context, _ *mcp.CallToolRequest, in segment) (*mcp.CallToolResult, ack, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fail := func() (*mcp.CallToolResult, ack, error) {
		if !w.activated {
			w.clearUploadLocked()
		}
		return nil, ack{}, errors.New("invalid or unverifiable worker update")
	}
	raw, err := base64.StdEncoding.DecodeString(in.Data)
	if err != nil || w.activated || !w.ready || len(raw) == 0 || in.Offset < 0 || in.Offset > maxBinary-len(raw) {
		return fail()
	}
	if in.Offset == 0 {
		w.clearUploadLocked()
		f, err := os.CreateTemp(updates(w.dir), ".upload-*")
		if err != nil {
			return fail()
		}
		w.upload = &upload{f: f, hash: in.Hash, version: in.Version}
	}
	u := w.upload
	if u == nil || u.offset != in.Offset || u.hash != in.Hash || u.version != in.Version {
		return fail()
	}
	if _, err := u.f.Write(raw); err != nil {
		return fail()
	}
	u.offset += len(raw)
	if in.Last {
		if u.f.Chmod(0700) != nil || u.f.Sync() != nil || u.f.Close() != nil {
			return fail()
		}
		b, err := os.ReadFile(u.f.Name())
		if err != nil || digest(b) != u.hash {
			return fail()
		}
		if !verifyCandidate(ctx, u.f.Name(), in.Version) {
			return fail()
		}
		if os.Rename(u.f.Name(), filepath.Join(updates(w.dir), "next")) != nil {
			return fail()
		}
		w.staged = build{u.hash, u.version}
		w.upload = nil
	}
	w.expireAfterIdleLocked()
	return nil, ack{true}, nil
}

// verifyCandidate runs under the renewal lock. A malformed version command
// must not hold the lock by flooding stdout or leaving the pipe open.
func verifyCandidate(ctx context.Context, path, want string) bool {
	if jobs.CheckWait() != nil {
		return false
	}
	check, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(check, path, "version")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	r, w, err := os.Pipe()
	if err != nil {
		return false
	}
	defer r.Close()
	cmd.Stdout = w
	err = cmd.Start()
	w.Close()
	if err != nil {
		return false
	}

	result := make(chan bool, 1)
	go func() {
		// One extra byte beyond the longest valid line including CRLF.
		data, err := io.ReadAll(io.LimitReader(r, release.MaxVersionBytes+3))
		version, parseErr := release.ParseVersion(data)
		match := err == nil && parseErr == nil && version == want
		if !match {
			cancel()
		}
		result <- match
	}()

	pid := cmd.Process.Pid
	if waitErr := jobs.WaitLeader(pid); waitErr != nil {
		if waitErr != syscall.ECHILD {
			_ = cmd.Process.Kill()
		}
		jobs.FinishWait(cmd, waitErr)
		return false
	}
	var match bool
	select {
	case match = <-result:
	case <-check.Done():
	case <-time.After(250 * time.Millisecond):
	}
	// The leader still owns this process group until FinishWait reaps it.
	killErr := syscall.Kill(-pid, syscall.SIGKILL)
	_, err = jobs.FinishWait(cmd, nil)
	return (killErr == nil || killErr == syscall.ESRCH) && match && err == nil && check.Err() == nil
}

var errUpgradeSync = errors.New("new Worker running, upgrade directory sync failed")

func (h *hub) replacement(ctx context.Context, name string, old *peer, want, hash string) error {
	for {
		r := h.r
		r.mu.RLock()
		// Readiness confirms the device build. On rollback, individual
		// projects can still be waiting for a directory retry.
		p := r.peers[name]
		ok := p != old && r.onlineLocked(name)
		r.mu.RUnlock()
		if ok {
			if p.version != want || hash != "" && p.hash != hash {
				return fmt.Errorf("upgrade failed, different build active (version %s)", p.version)
			}
			if p.syncFailed {
				return errUpgradeSync
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (h *hub) upgrade(ctx context.Context, d device, req adminRequest, ask promptFunc) error {
	if !d.active() {
		return errors.New("device not registered")
	}
	// Both transports deploy these exact verified bytes. A concurrent
	// replacement of the release directory cannot change the payload.
	pkg, err := h.artifact(req.BinDir, d.Arch)
	if err != nil {
		return err
	}
	if req.WorkerBuild != "" && (req.WorkerBuild != pkg.hash || pkg.version != version) {
		return errors.New("Worker release changed; review before upgrading")
	}
	progress := req.progress
	if d.Route == directRoute {
		return h.deploySSHUpgrade(ctx, d, pkg, ask, progress, req.ID != "")
	}
	r := h.r
	r.mu.RLock()
	p := r.peers[d.Host]
	online := r.onlineLocked(d.Host)
	r.mu.RUnlock()
	if !online {
		return errors.New("reverse device must be online")
	}
	want := build{pkg.hash, pkg.version}
	current := build{p.hash, p.version}
	if current != want {
		release, err := r.guardUpgrade(ctx, d.Host, p)
		if err != nil {
			return err
		}
		defer release()
	}
	if current == want {
		if p.syncFailed {
			return errUpgradeSync
		}
	} else {
		lastProgress := time.Now()
		for offset := 0; offset < len(pkg.data); {
			end := min(offset+32*1024, len(pkg.data))
			chunk := segment{pkg.hash, pkg.version, offset, base64.StdEncoding.EncodeToString(pkg.data[offset:end]), end == len(pkg.data)}
			out, err := invoke[ack](ctx, p.base.session, "stage", chunk)
			if err != nil || !out.OK {
				return errors.New("worker rejected or interrupted the transfer")
			}
			offset = end
			if time.Since(lastProgress) >= 15*time.Second {
				if err := progress(); err != nil {
					return err
				}
				lastProgress = time.Now()
			}
		}
		// A short-lived identity may be close to expiry after a slow upload.
		if time.Until(time.Unix(r.snapshot(d.Host).Expires, 0)) < 25*time.Second {
			if err := h.rotate(p); err != nil {
				return err
			}
		}
	}
	// The running build is also the supervisor's rollback target. Verify it
	// after any long transfer, before allowing the current process to exit.
	out, err := invoke[ack](ctx, p.base.session, "ensure_installed", current)
	if err != nil {
		return fmt.Errorf("cannot confirm installed Worker: %w", err)
	}
	if !out.OK {
		return errors.New("Worker installation not confirmed")
	}
	r.mu.Lock()
	if r.peers[d.Host] != p || !r.onlineLocked(d.Host) || ctx.Err() != nil {
		r.mu.Unlock()
		return errors.New("device disconnected before activation")
	}
	if current == want {
		r.mu.Unlock()
		return nil
	}
	r.trials[d.Host] = want
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.trials, d.Host); r.mu.Unlock() }()
	// A lost activation response has an unknown outcome. Reconnect and check
	// the actual build, just as for an acknowledged activation.
	_, _ = invoke[ack](ctx, p.base.session, "activate", want)
	p.cancel()
	wait, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return h.replacement(wait, d.Host, p, pkg.version, pkg.hash)
}

// A reconnect launches only the digest selected by the device registry.
func (h *hub) deploySSHUpgrade(ctx context.Context, d device, pkg artifact, ask promptFunc, progress func() error, onlineOnly bool) error {
	r := h.r
	r.mu.RLock()
	old, s := r.peers[d.Host], r.byHost[d.Host]
	if old != nil && !old.ready {
		r.mu.RUnlock()
		return errors.New("wait for session to reconnect")
	}
	if onlineOnly && (s == nil || !r.onlineLocked(d.Host) || r.devices[d.Host].ID != d.ID) {
		r.mu.RUnlock()
		return errors.New("device changed or offline; review before upgrading")
	}
	var pw []byte
	if s != nil {
		pw = append(pw, s.password...)
	}
	r.mu.RUnlock()
	if s != nil {
		defer clear(pw)
		if old == nil {
			return errors.New("wait for session to reconnect")
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(s.ctx, cancel)
		defer stop()
	} else {
		var err error
		pw, err = h.credentials(ctx, d, ask)
		if err != nil {
			return err
		}
		defer clear(pw)
	}
	if old != nil && (old.hash != pkg.hash || old.version != pkg.version) {
		release, err := r.guardUpgrade(ctx, d.Host, old)
		if err != nil {
			return err
		}
		defer release()
	}
	// A running Worker can outlive its executable. Check the file used for
	// reconnects even when the current process needs no restart.
	if err := h.deploy(ctx, &d, pw, &pkg, progress); err != nil {
		return err
	}
	if old != nil && old.hash == pkg.hash && old.version == pkg.version {
		r.mu.RLock()
		online := r.peers[d.Host] == old && r.onlineLocked(d.Host) && r.devices[d.Host].ID == d.ID && r.devices[d.Host].active()
		r.mu.RUnlock()
		if !online {
			return errors.New("SSH session changed or disconnected during upgrade")
		}
		return nil
	}
	_, err := h.startSSH(ctx, d, pw, s, old, false)
	if errors.Is(err, errDirectorySync) {
		return fmt.Errorf("new SSH build selected, persistence uncertain: %w", err)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("upgrade failed, previous version restored: %w", err)
	}
	return nil
}

type retainedCheck struct {
	Snapshot   bool   `json:"snapshot,omitempty"`
	Generation uint64 `json:"generation"`
	Grant      string `json:"grant"`
}
type retainedIDs struct {
	IDs []string `json:"ids"`
}

// Prevent new retained starts while the registered peer is checked and
// replaced. A replacement of that peer itself invalidates the upgrade.
func (r *registry) guardUpgrade(ctx context.Context, name string, p *peer) (func(), error) {
	var releases []func()
	release := func() {
		for _, f := range releases {
			f()
		}
	}
	links, unavailable := r.currentLinks(name)
	blocked := []error{unavailable}
	for _, l := range links {
		f, err := r.guardLink(ctx, name, p, l)
		if err != nil {
			blocked = append(blocked, err)
			continue
		}
		releases = append(releases, f)
	}
	if err := errors.Join(blocked...); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
func (r *registry) guardLink(ctx context.Context, name string, p *peer, l *link) (func(), error) {
	if l == nil || l.access != accessExec || l.recovery == nil {
		return func() {}, nil
	}
	if l.session != p.base.session || !l.upgrading.CompareAndSwap(false, true) {
		return nil, errors.New("upgrade or connection change in progress")
	}
	release := func() { l.upgrading.Store(false) }
	// Report known blockers even when a concurrent launch is stuck before
	// registering its own ID. A snapshot alone cannot authorize a switch.
	if err := r.checkRetained(ctx, name, l, retainedCheck{Grant: l.grant, Snapshot: true}); err != nil {
		release()
		return nil, err
	}
	if l.starts.Load() != 0 {
		release()
		return nil, errors.New("retained job start in progress; retry upgrade")
	}
	// Advance even on a lost reply. Only new starts submitted after
	// release can carry this generation, and late checks cannot rewind it.
	check := retainedCheck{Grant: l.grant, Generation: l.startGeneration.Add(1)}
	if err := r.checkRetained(ctx, name, l, check); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func (r *registry) checkRetained(ctx context.Context, name string, l *link, check retainedCheck) error {
	out, err := invoke[retainedIDs](ctx, l.session, "retained_jobs", check)
	if err != nil || !r.liveLink(name, l) || out.IDs == nil {
		return errors.New("could not confirm retained jobs before upgrade")
	}
	for _, id := range out.IDs {
		if !validTaskID(id) {
			return errors.New("invalid retained job ID")
		}
	}
	if len(out.IDs) > 0 {
		return fmt.Errorf("close active terminals or wait for running tasks before upgrade: %v", out.IDs)
	}
	return nil
}
