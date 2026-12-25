package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"remote-dev/internal/workspace"
)

type sshSettings struct {
	Alias    string `json:"alias,omitempty"`
	IP       string `json:"ip,omitempty"`
	User     string `json:"user,omitempty"`
	Port     int    `json:"port,omitempty"`
	Identity string `json:"identity,omitempty"`
	Password bool   `json:"password,omitempty"`
}

func (s sshSettings) validate() error {
	if s.Alias != "" {
		if !validAlias.MatchString(s.Alias) || s.IP != "" || s.User != "" || s.Identity != "" || s.Port != 0 || s.Password {
			return errors.New("supply an SSH alias alone")
		}
		return nil
	}
	if net.ParseIP(s.IP) == nil || !validAlias.MatchString(s.User) || s.Port < 1 || s.Port > 65535 || s.Password == (s.Identity != "") {
		return errors.New("supply --ip --user [--port] and exactly one of --identity or --password")
	}
	// OpenSSH expands -i after trustSSH checks the literal filename.
	if strings.Contains(s.Identity, "%") || strings.Contains(s.Identity, "${") {
		return errors.New("SSH --identity path must not contain % or ${")
	}
	return nil
}

func (h *hub) hostKeys(d device) string {
	id := d.HostKeyFile
	if id == "" {
		id = d.ID
	}
	return filepath.Join(h.r.dir, "known_hosts", id)
}

func (h *hub) sshCmd(ctx context.Context, d device, keyFile, check, command string) *exec.Cmd {
	// OpenSSH parses -o values as configuration lines and expands % tokens.
	keyFile = strconv.Quote(strings.ReplaceAll(keyFile, "%", "%%"))
	// A quiet alias must not hide authentication rejection from followSSH.
	args := []string{"-T", "-oLogLevel=ERROR", "-o", "StrictHostKeyChecking=" + check, "-o", "UserKnownHostsFile=" + keyFile, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=rd-" + d.ID, "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no", "-o", "VerifyHostKeyDNS=no", "-o", "HashKnownHosts=no",
		"-o", "ControlPath=none", "-o", "ControlMaster=no", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=2", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"}
	if d.SSH.IP != "" {
		args = append(args, "-F", "/dev/null")
	} else if h.sshConfig != "" {
		args = append(args, "-F", h.sshConfig)
	}
	s := d.SSH
	if check == "accept-new" {
		// An isolated no-credentials handshake collects a candidate, never installs
		// it in the trusted file. The real login always uses strict checking.
		args = append(args, "-oBatchMode=yes", "-oPreferredAuthentications=none")
	} else if s.Password {
		args = append(args, "-oBatchMode=no", "-oPreferredAuthentications=password", "-oPasswordAuthentication=yes", "-oNumberOfPasswordPrompts=1")
	} else {
		args = append(args, "-oBatchMode=yes")
	}
	if s.IP != "" {
		args = append(args, "-l", s.User, "-p", strconv.Itoa(s.Port))
		if s.Identity != "" {
			args = append(args, "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oIdentityFile=none", "-i", s.Identity)
		}
		args = append(args, s.IP)
	} else {
		args = append(args, s.Alias)
	}
	cmd := exec.CommandContext(ctx, "ssh", append(args, command)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

func fingerprint(data []byte) (string, error) {
	_, _, key, _, rest, err := ssh.ParseKnownHosts(data)
	if err != nil || key == nil || len(bytes.TrimSpace(rest)) != 0 {
		return "", errors.New("no usable SSH host key")
	}
	return ssh.FingerprintSHA256(key), nil
}

type sshPinKey struct{}

type promptFunc func(context.Context, string, bool) ([]byte, error)

func (h *hub) trustSSH(ctx context.Context, d device, ask promptFunc) error {
	if id := d.SSH.Identity; id != "" {
		if info, err := os.Stat(id); err != nil || !info.Mode().IsRegular() {
			return errors.New("SSH private key is missing or not a regular file")
		}
	}
	path := h.hostKeys(d)
	if strings.Contains(path, "${") || strings.ContainsAny(path, "\r\n\t") {
		return errors.New("unsupported expansion or control character in SSH known_hosts path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".candidate-")
	if err != nil {
		return err
	}
	temp.Close()
	defer os.Remove(temp.Name())
	probe, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := h.sshCmd(probe, d, temp.Name(), "accept-new", "true")
	_ = cmd.Run() // authentication is deliberately disabled
	if probe.Err() != nil {
		return probe.Err()
	}
	data, err := os.ReadFile(temp.Name())
	if err != nil {
		return err
	}
	fp, err := fingerprint(data)
	if err != nil {
		return errors.New("cannot obtain SSH host key; verify address, port and SSH configuration")
	}
	pin, _ := ctx.Value(sshPinKey{}).(string)
	if pin != "" && pin != fp {
		return errors.New("SSH fingerprint mismatch; verify again")
	}
	old, err := os.ReadFile(path)
	label := "First connection"
	if err == nil {
		prev, err := fingerprint(old)
		if err != nil {
			return err
		}
		if prev == fp {
			return nil
		}
		label = "WARNING: SSH host key changed! Previous " + prev
	} else if !os.IsNotExist(err) {
		return err
	}
	if pin != "" {
		return writeAtomic(path, data, 0600)
	}
	target := d.SSH.Alias
	if target == "" {
		target = net.JoinHostPort(d.SSH.IP, strconv.Itoa(d.SSH.Port))
	}
	answer, err := ask(ctx, fmt.Sprintf("%s\n%s (%s) host key %s\nVerify independently. Trust this key? [y/N] ", label, d.Host, target, fp), false)
	if err != nil {
		return err
	}
	if string(answer) != "yes" && string(answer) != "y" {
		return errors.New("SSH key not accepted")
	}
	return writeAtomic(path, data, 0600)
}

// OpenSSH invokes our executable via SSH_ASKPASS. Only the socket path enters
// the environment. Serve exactly one prompt from a private temporary directory.
const askEnv = "REMOTE_DEV_ASK_SOCKET"

func askpass(path string) error {
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = io.Copy(os.Stdout, io.LimitReader(c, 4097))
	return err
}

func passwordPrompt(cmd *exec.Cmd, password []byte) (func(), error) {
	if len(password) == 0 {
		return func() {}, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("/tmp", "rd-ask-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "ask")
	l, err := net.Listen("unix", path)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	// Older OpenSSH clients use askpass only without a controlling terminal
	// and with DISPLAY set. Our helper uses the socket, never an X server.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = append(cmd.Env, "DISPLAY=remote-dev", "SSH_ASKPASS="+exe, "SSH_ASKPASS_REQUIRE=force", askEnv+"="+path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err == nil {
			c.SetWriteDeadline(time.Now().Add(3 * time.Second))
			c.Write(password)
			c.Write([]byte("\n"))
			c.Close()
		}
	}()
	return func() { l.Close(); <-done; os.RemoveAll(dir) }, nil
}

// os/exec requests another buffer only after writing the previous buffer
// to the SSH process. A stalled upload therefore stops extending adminIdle.
type sshUpload struct {
	data     *bytes.Reader
	progress func() error
	last     time.Time
}

func (u *sshUpload) Read(buf []byte) (int, error) {
	if u.progress != nil && time.Since(u.last) >= 15*time.Second {
		if err := u.progress(); err != nil {
			return 0, err
		}
		u.last = time.Now()
	}
	return u.data.Read(buf)
}

// Keep the end of stderr so a long banner can't hide the final diagnostic.
// On stdout, one extra byte marks an oversized probe before whitespace trimming.
const maxSSHOutput = 4 << 10

type sshOutput []byte

func (out *sshOutput) Write(p []byte) (int, error) {
	const keep = maxSSHOutput + 1
	tail := p[max(0, len(p)-keep):]
	if drop := len(*out) + len(tail) - keep; drop > 0 {
		*out = (*out)[:copy(*out, (*out)[drop:])]
	}
	*out = append(*out, tail...)
	return len(p), nil
}

func (h *hub) sshQuery(ctx context.Context, d device, pw []byte, command string) (string, error) {
	var reply sshOutput
	if err := h.sshRun(ctx, d, pw, command, nil, &reply); err != nil {
		return "", err
	}
	if len(reply) > maxSSHOutput {
		return "", errors.New("SSH probe output too large")
	}
	return strings.TrimSpace(string(reply)), nil
}

func (h *hub) sshRun(ctx context.Context, d device, pw []byte, command string, input io.Reader, output io.Writer) error {
	cmd := h.sshCmd(ctx, d, h.hostKeys(d), "yes", command)
	cleanup, err := passwordPrompt(cmd, pw)
	if err != nil {
		return err
	}
	defer cleanup()
	var stderr sshOutput
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, &stderr
	if err := cmd.Run(); err != nil {
		stage := "install"
		if command == "uname -sm" {
			stage = "login and platform check"
		} else if input == nil {
			stage = "remote verification"
		}
		switch {
		case bytes.Contains(stderr, []byte("timed out")):
			return fmt.Errorf("SSH %s timed out", stage)
		case bytes.Contains(stderr, []byte("Permission denied")):
			return fmt.Errorf("SSH %s denied", stage)
		}
		return fmt.Errorf("SSH %s failed; check authentication, remote permissions and available tools", stage)
	}
	return nil
}

func (h *hub) credentials(ctx context.Context, d device, ask promptFunc) ([]byte, error) {
	if err := h.trustSSH(ctx, d, ask); err != nil {
		return nil, err
	}
	if !d.SSH.Password {
		return nil, nil
	}
	pw, err := ask(ctx, "SSH password: ", true)
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 || len(pw) > 4096 || bytes.ContainsAny(pw, "\r\n\x00") {
		return nil, errors.New("invalid password input")
	}
	return pw, nil
}

func remoteDir(d device) string { return `"$HOME/.remote-dev/` + d.ID + `"` }

// The filename is derived only from a verified SHA-256 (also checked when
// loading devices.json). A delayed upload cannot overwrite a different build.
var buildPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func executable(d device) string { return "remote-dev." + d.Build }

// sshd passes the command to the login shell. Keep the outer command on one
// line for tcsh and leave stdin free for the binary. Each script line below
// is a complete sh command.
func sshScript(script string) string {
	script = strings.ReplaceAll(script, "\n", "; ")
	return "/bin/sh -c '" + strings.ReplaceAll(script, "'", `'"'"'`) + "'"
}

func (h *hub) deploy(ctx context.Context, d *device, pw []byte, pkg *artifact, progress func() error) error {
	machine, err := h.sshQuery(ctx, *d, pw, "uname -sm")
	if err != nil {
		return err
	}
	var arch string
	switch machine {
	case "Linux x86_64":
		arch = "amd64"
	case "Linux aarch64", "Linux arm64":
		arch = "arm64"
	default:
		return errors.New("unsupported SSH platform")
	}
	// Only device add resolves the initial package after discovering the arch.
	initial := pkg == nil
	if initial {
		release, err := h.artifact("", arch)
		if err != nil {
			return err
		}
		pkg = &release
	} else if arch != d.Arch {
		return errors.New("SSH device architecture changed")
	}
	d.Arch, d.Version, d.Build = arch, pkg.version, pkg.hash
	path := remoteDir(*d)
	file := executable(*d)
	// An initial upload owns a freshly created directory. Clean it on the
	// same SSH connection, including failures after the final rename.
	setup := `mkdir -p -- "$HOME/.remote-dev"
mkdir -- "$dir"
trap 'rm -f -- "$tmp" "$dest"; rmdir -- "$dir"' EXIT`
	if !initial {
		probe := `if test -x ` + path + `/` + file + `; then sha256sum ` + path + `/` + file + ` | cut -d ' ' -f1; fi`
		sum, err := h.sshQuery(ctx, *d, pw, sshScript(probe))
		if err != nil || sum == pkg.hash {
			return err
		}
		// The destination may already be the registered build.
		setup = `mkdir -p -- "$dir"
test ! -L "$dir"
trap 'rm -f -- "$tmp"' EXIT`
	}
	cmd := `set -eu
umask 077
test ! -L "$HOME/.remote-dev"
dir=` + path + `
dest="$dir/` + file + `"
tmp=
` + setup + `
tmp=$(mktemp "$dir/.stage.XXXXXXXX")
cat >"$tmp"
sum=$(sha256sum <"$tmp")
test "${sum%% *}" = '` + pkg.hash + `'
chmod 700 "$tmp"
mv -fT "$tmp" "$dest"
test -x "$dest"
trap - EXIT`
	input := &sshUpload{data: bytes.NewReader(pkg.data), progress: progress, last: time.Now()}
	return h.sshRun(ctx, *d, pw, sshScript(cmd), input, nil)
}

var errSSHAuth = errors.New("SSH authentication rejected; open a new session")
var errSSHBuild = errors.New("running SSH worker does not match the registered build")

// OpenSSH may be disconnected at the attempt limit before listing methods.
// A remote shell can also report "Permission denied" after a successful login.
var authRefusal = regexp.MustCompile(`(?m)((^|: )Permission denied \([[:alnum:]@,._-]*\)\.|^Authentication failed\.|` +
	`^Received disconnect from [^\r\n]+:2: Too many authentication failures)\r?$`)

// Retain only enough stderr to recognize a split OpenSSH diagnostic. Never
// expose the login banner or raw server diagnostics through the admin API.
type authDiagnostic struct {
	tail   string
	denied atomic.Bool
}

func (m *authDiagnostic) Write(b []byte) (int, error) {
	text := m.tail + string(b)
	if authRefusal.MatchString(text) {
		m.denied.Store(true)
	}
	m.tail = strings.Clone(text[max(0, len(text)-256):])
	return len(b), nil
}

// Start and check the actual candidate on a private connection. An upgrade
// keeps the existing peer serving until both the roots and database commit.
func (h *hub) startSSH(ctx context.Context, d device, pw []byte, s *hubSession, old *peer, add bool) (sessionInfo, error) {
	var zero sessionInfo
	r := h.r
	parent := ctx
	var group []*hubSession
	roots := make(map[*hubSession]workspace.Specs)
	access := make(map[*hubSession]string)
	if s != nil {
		parent = s.ctx
		r.mu.RLock()
		for _, m := range r.membersLocked(d.Host) {
			// A join that raced a disconnect is still the caller's
			// responsibility. Its failure cannot reject the existing group.
			if m.joiningSSH {
				continue
			}
			group = append(group, m)
			roots[m] = m.roots
			access[m] = m.info.Access
		}
		r.mu.RUnlock()
	}
	cmd := h.sshCmd(parent, d, h.hostKeys(d), "yes", "exec "+remoteDir(d)+"/"+executable(d)+" worker")
	// A foreground Hub handles Ctrl+C by revoking live grants first.
	// Keep its SSH transport alive until that shutdown completes.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cleanup, err := passwordPrompt(cmd, pw)
	if err != nil {
		return zero, err
	}
	var diagnostic authDiagnostic
	cmd.Stderr = &diagnostic
	p, v, err := connectPeer(parent, ctx, d, &mcp.CommandTransport{Command: cmd, MaxLineLength: maxFrame, TerminateDuration: time.Second})
	cleanup()
	if err != nil {
		if diagnostic.denied.Load() {
			return zero, errSSHAuth
		}
		return zero, err
	}
	keep := false
	defer func() {
		if !keep {
			p.close()
		}
	}()
	if v.Version != d.Version || v.Arch != d.Arch || v.Hash != d.Build {
		return zero, errSSHBuild
	}
	// A group can take longer to restore than the SSH idle deadline.
	// Monitor this candidate through restoration and normal operation.
	disconnected := make(chan struct{})
	go func() {
		_ = p.base.wait(p.ctx, 15*time.Second)
		p.cancel()
		close(disconnected)
	}()
	// Reconnects can reattach live keepers before the last project is
	// checked. Register for revocation now, but admit no traffic until
	// the group has settled. An upgrade keeps its old peer until commit.
	expected := old
	if old == nil && s != nil {
		r.mu.Lock()
		cur, leader := r.devices[d.Host], r.byHost[d.Host]
		if r.stopping || leader == nil || leader.ctx != s.ctx || r.peers[d.Host] != nil ||
			(add && cur.ID != "") || (!add && (cur.ID != d.ID || !cur.active())) {
			r.mu.Unlock()
			return zero, errors.New("SSH connection or registration changed")
		}
		p.initialCleanup = make(chan struct{})
		expected, r.peers[d.Host] = p, p
		r.mu.Unlock()
		defer func() {
			if !keep {
				p.waitInitialCleanup()
				r.detach(p)
			}
		}()
		h.wg.Go(func() {
			defer close(p.initialCleanup)
			_ = r.deliverClosed(p, d.ID)
		})
	} else if err = r.deliverClosed(p, d.ID); err != nil {
		return zero, err
	}
	candidates := make(map[*hubSession]*link)
	prepare := func(m *hubSession) (*link, error) {
		m.grantMu.Lock()
		defer m.grantMu.Unlock()
		for waited := false; ; waited = true {
			r.mu.RLock()
			active := r.activeLocked(m) && m.ctx.Err() == nil && r.peers[d.Host] == expected
			blocked := m.info.Generation == 0 && r.pendingOverlapLocked(d.ID, roots[m])
			r.mu.RUnlock()
			if !active {
				return nil, nil
			}
			if !blocked {
				break
			}
			if waited {
				return nil, errRootBusy
			}
			// Admission only depends on the matching leases. Teardown
			// still waits for the complete initial cleanup batch.
			if err := r.deliverClosedFor(p.ctx, p, d.ID, roots[m]); err != nil {
				return nil, err
			}
		}
		// The candidate outlives the handshake. An upgrade still belongs
		// to its administrator until the whole group commits.
		if old != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return prepareGrant(p, configuration{Scope: m.info.ID, Recovery: m.nextRecovery(old != nil, p.hash), Roots: roots[m], Access: access[m], Force: true})
	}
	if old == nil {
		restored := h.restoreGrants(p, group, roots, prepare)
		err = r.settleRestoration(p, d.ID, group, restored)
		if err != nil {
			return zero, err
		}
		for i, m := range group {
			if restored[i].live != nil {
				candidates[m] = restored[i].live
			}
		}
	} else {
		// An upgrade still requires every scope on the candidate.
		for _, m := range group {
			if err := ctx.Err(); err != nil {
				return zero, err
			}
			live, e := prepare(m)
			if e != nil {
				return zero, e
			}
			if live != nil {
				candidates[m] = live
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.devices[d.Host]
	if leader := r.byHost[d.Host]; leader != nil && s != nil && leader.ctx == s.ctx {
		s = leader
	}
	if ctx.Err() != nil || p.ctx.Err() != nil || r.byHost[d.Host] != s || r.peers[d.Host] != expected ||
		(add && cur.ID != "") || (!add && (cur.ID != d.ID || !cur.active())) {
		return zero, errors.New("SSH connection or registration changed")
	}
	if add || cur.Build != d.Build || cur.HostKeyFile != d.HostKeyFile {
		err = r.saveLocked(d)
		// Keep an active upgrade aligned with the visible registry even if
		// the final directory sync failed. A failed add grants no session.
		if err != nil && (old == nil || !replacementVisible(err)) {
			return zero, err
		}
	}
	if s == nil {
		return zero, err
	}
	if s.info.Generation == 0 {
		s.password = bytes.Clone(pw)
	}
	r.peers[d.Host] = p
	p.ready = true
	// A busy scope may already have recovered while a sibling was slow.
	for _, m := range r.membersLocked(d.Host) {
		if m.live != nil {
			m.info.State = "online"
		}
	}
	for m, live := range candidates {
		if r.activeLocked(m) {
			r.publishLocked(m, roots[m], live)
		} else {
			p.enqueueRevokeLocked(m)
		}
	}
	if len(p.pending) > 0 {
		go r.resetPeer(p)
	}
	keep = true
	if old != nil {
		old.cancel()
	}
	h.wg.Go(func() { <-disconnected; h.followSSH(d.Host, s, p) })
	return r.sessionViewLocked(s), err
}

func (h *hub) connectSSH(ctx context.Context, d device, o openOptions, add bool, ask promptFunc, progress func() error) (sessionInfo, error) {
	var zero sessionInfo
	if err := o.validateBinding(); err != nil {
		return zero, err
	}
	pw, err := h.credentials(ctx, d, ask)
	if err != nil {
		return zero, err
	}
	defer clear(pw)
	if add {
		if err = h.deploy(ctx, &d, pw, nil, progress); err != nil {
			return zero, err
		}
		defer func() {
			if h.r.snapshot(d.Host).ID != d.ID && !errors.Is(err, errSSHAuth) {
				clean, cancel := context.WithTimeout(h.ctx, 10*time.Second)
				defer cancel()
				remove := "rm -f -- " + remoteDir(d) + "/" + executable(d) + " && rmdir -- " + remoteDir(d)
				_ = h.sshRun(clean, d, pw, sshScript(remove), nil, nil)
			}
		}()
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	s, err := h.reserveFor(d, o)
	if err != nil {
		return zero, err
	}
	release := s.inUse()
	if release == nil {
		return sessionInfo{}, errSessionExpired
	}
	defer release()
	info, err := h.startSSH(ctx, d, pw, s, nil, add)
	if err != nil {
		h.r.closeSession(s.info.ID)
	}
	return info, err
}

const sshCleanupNotice = "SSH command termination unconfirmed. If commands were running, check the remote processes."

// Every successful connection gets a fresh retry budget. On handoff the old
// peer exits without reconnecting or invalidating the new authorization.
func (h *hub) followSSH(host string, s *hubSession, p *peer) {
	r := h.r
	owner := r.detach(p)
	p.close()
	if !owner {
		return
	}
	for delay := time.Second; s.ctx.Err() == nil; delay = min(delay*2, 30*time.Second) {
		r.mu.RLock()
		leader := r.byHost[host]
		retry := leader != nil && leader.ctx == s.ctx && r.peers[host] == nil
		if retry {
			s = leader
		}
		d := r.devices[host]
		r.mu.RUnlock()
		if !retry {
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(delay):
		}
		changed := false
		err := h.trustSSH(s.ctx, d, func(context.Context, string, bool) ([]byte, error) {
			changed = true
			return nil, errors.New("host key changed")
		})
		if changed {
			r.mu.Lock()
			if cur := r.byHost[host]; cur != nil && cur.ctx == s.ctx && r.peers[host] == nil {
				r.finishAllLocked(host, "host_key_changed")
			}
			r.mu.Unlock()
			return
		}
		if err != nil {
			continue
		}
		r.mu.RLock()
		previous := s
		s = r.byHost[host]
		if s == nil || s.ctx != previous.ctx || r.peers[host] != nil {
			r.mu.RUnlock()
			return
		}
		pw := bytes.Clone(s.password)
		r.mu.RUnlock()
		_, err = h.startSSH(s.ctx, d, pw, s, nil, false)
		clear(pw)
		var state string
		switch {
		case err == nil:
			return
		case errors.Is(err, errSSHBuild):
			state = "build_mismatch"
		case errors.Is(err, errRootRejected):
			state = "roots_rejected"
		case errors.Is(err, errSSHAuth), errors.Is(err, errOldWorker):
			state = "authentication_rejected"
		default:
			continue
		}
		r.mu.Lock()
		if cur := r.byHost[host]; cur != nil && cur.ctx == s.ctx && r.peers[host] == nil {
			r.finishAllLocked(host, state)
		}
		r.mu.Unlock()
		return
	}
}

// The database selects the trusted file and endpoint together by one rename.
func (h *hub) updateSSH(ctx context.Context, d device, ask promptFunc) error {
	old := h.hostKeys(d)
	data, err := os.ReadFile(old)
	if err != nil {
		return err
	}
	d.HostKeyFile = rand.Text()
	next := h.hostKeys(d)
	if err = writeAtomic(next, data, 0600); err != nil {
		return err
	}
	defer func() {
		if h.r.snapshot(d.Host).HostKeyFile != d.HostKeyFile {
			os.Remove(next)
		}
	}()
	pw, err := h.credentials(ctx, d, ask)
	if err != nil {
		return err
	}
	defer clear(pw)
	if _, err = h.startSSH(ctx, d, pw, nil, nil, false); err != nil {
		return err
	}
	os.Remove(old)
	return nil
}

func newSSH(host string, settings sshSettings, roots workspace.Specs) (device, error) {
	if !validHost(host) {
		return device{}, errors.New("invalid device name")
	}
	if err := settings.validate(); err != nil {
		return device{}, err
	}
	if err := roots.Validate(); err != nil {
		return device{}, err
	}
	return device{ID: rand.Text(), Host: host, Route: directRoute, SSH: &settings, Roots: roots, State: "registered"}, nil
}
