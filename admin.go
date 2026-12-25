package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"remote-dev/internal/workspace"
)

const adminName = "admin.sock"
const adminIdle = 4 * time.Minute

type adminRequest struct {
	// Local callbacks on either side of the socket, never serialized.
	saveInvite       func(invitation) error
	progress         func() error
	TerminalID       string
	Fingerprint      string
	Force            bool
	Operation        string
	ID               string
	FromConversation string  `json:",omitempty"`
	BindGeneration   *uint64 `json:",omitempty"` // zero until the first connection
	All              bool
	Open             openOptions
	SSH              *sshSettings
	Approval         bool
	TTL              time.Duration
	Address          string
	BinDir           string
	HubBuild         string
	WorkerBuild      string
}

type adminResponse struct {
	Running          []string      `json:"running,omitempty"`
	Status           *hubStatus    `json:"status,omitempty"`
	Progress         bool          `json:"progress,omitempty"`
	Session          *sessionInfo  `json:"session,omitempty"`
	Sessions         []sessionInfo `json:"sessions,omitempty"`
	Devices          []deviceView  `json:"devices,omitempty"`
	Invite           *invitation   `json:"invitation,omitempty"`
	InviteRegistered bool          `json:"invite_registered,omitempty"`
	Prompt           string        `json:"prompt,omitempty"`
	Hidden           bool          `json:"hidden,omitempty"`
	Error            string        `json:"error,omitempty"`
}

func (h *hub) manage(c net.Conn) error {
	ctx, cancel := context.WithCancel(h.ctx)
	idle := time.AfterFunc(adminIdle, cancel)
	defer idle.Stop()
	defer cancel()
	c.SetDeadline(time.Now().Add(adminIdle))
	dec := json.NewDecoder(io.LimitReader(c, 64<<10))
	dec.DisallowUnknownFields()
	enc := json.NewEncoder(c)
	var req adminRequest
	if err := dec.Decode(&req); err != nil {
		return errors.New("invalid admin request")
	}
	// Bound slow network operations independently. Always leave room for
	// local lifecycle calls such as close, revoke and remove.
	switch req.Operation {
	case "review", "takeover":
		// A valid stream may outlive any number of administrative
		// requests, including the downgrade that ends this stream.
		select {
		case h.streams <- struct{}{}:
			defer func() { <-h.streams }()
		default:
			return enc.Encode(adminResponse{Error: "too many review or takeover connections"})
		}
	case "inspect", "add", "open", "update", "upgrade", "rotate", "roots", "invite", "access":
		select {
		case h.operations <- struct{}{}:
			defer func() { <-h.operations }()
		default:
			return enc.Encode(adminResponse{Error: "too many device operations in progress"})
		}
	}
	if req.Operation == "review" || req.Operation == "takeover" {
		idle.Stop()
		c.SetDeadline(time.Time{})
		if req.Operation == "takeover" {
			return h.openTakeover(ctx, req, c)
		}
		return h.openReview(ctx, req, c)
	}
	// Keep reading after the last prompt so a disconnected operator cannot
	// inadvertently leave an unfinished SSH setup running.
	answers := make(chan []byte)
	go func() {
		defer cancel()
		for {
			var answer []byte
			if err := dec.Decode(&answer); err != nil {
				return
			}
			select {
			case answers <- answer:
			case <-ctx.Done():
				clear(answer)
				return
			}
		}
	}()
	ask := func(opCtx context.Context, prompt string, hidden bool) ([]byte, error) {
		if err := enc.Encode(adminResponse{Prompt: prompt, Hidden: hidden}); err != nil {
			return nil, err
		}
		select {
		case answer := <-answers:
			return answer, nil
		case <-opCtx.Done():
			return nil, opCtx.Err()
		}
	}
	req.saveInvite = func(inv invitation) error {
		if err := enc.Encode(adminResponse{Invite: &inv}); err != nil {
			return err
		}
		select {
		case answer := <-answers:
			if string(answer) != "saved" {
				return errors.New("invitation not saved")
			}
			return ctx.Err()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	req.progress = func() error {
		idle.Reset(adminIdle)
		c.SetDeadline(time.Now().Add(adminIdle))
		return enc.Encode(adminResponse{Progress: true})
	}
	out, err := h.handle(ctx, req, ask)
	if err != nil {
		out = adminResponse{
			Error:            err.Error(),
			InviteRegistered: req.Operation == "invite" && errors.Is(err, errDirectorySync),
		}
	}
	err = enc.Encode(out)
	if req.Operation == "shutdown" && out.Error == "" {
		h.stopOnce.Do(func() { close(h.stopRequested) })
	}
	if err != nil && out.Session != nil && (req.Operation == "add" || req.Operation == "open") {
		r := h.r
		r.closeSession(out.Session.ID)
	}
	return err
}

// A join and a permission change use the registry's per-session checks.
// A new SSH connection and device-wide operations still need exclusivity.
// Keep admission atomic with device revocation and session reservation.
func (h *hub) admitAdmin(host, op string, cancel context.CancelFunc) (func(), bool) {
	r := h.r
	r.mu.Lock()
	defer r.mu.Unlock()
	shared := op == "roots" || op == "access" || op == "open" && (r.devices[host].Route == reverseRoute || r.byHost[host] != nil)
	if _, busy := h.busy.Load(host); busy || !shared && h.scoped[host] > 0 {
		return nil, false
	}
	if !shared {
		h.busy.Store(host, cancel)
		return func() { h.busy.Delete(host) }, false
	}
	if h.scoped == nil {
		h.scoped = make(map[string]int)
	}
	h.scoped[host]++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		h.scoped[host]--
		if h.scoped[host] == 0 {
			delete(h.scoped, host)
		}
	}, true
}

func (h *hub) handle(ctx context.Context, req adminRequest, ask promptFunc) (adminResponse, error) {
	var out adminResponse
	host := req.Open.Host
	r := h.r
	if req.Fingerprint != "" {
		ctx = context.WithValue(ctx, sshPinKey{}, req.Fingerprint)
	}
	switch req.Operation {
	case "inspect":
		r.mu.RLock()
		_, s, e := r.lookupLocked(req.ID)
		if e != nil || s == nil || s.live == nil || !r.onlineLocked(s.info.Host) {
			r.mu.RUnlock()
			return out, errors.New("session unavailable")
		}
		l, roots := s.live, s.roots
		r.mu.RUnlock()
		if e = l.probe(ctx); e != nil {
			return out, errors.New("worker probe failed")
		}
		if roots == nil {
			roots = workspace.Specs{}
		}
		checked, e := invoke[ack](ctx, l.session, "check_projects", projectCheck{l.grant, roots})
		if e != nil || !checked.OK {
			return out, errors.New("cannot verify project directories; check names, permissions and directory identities")
		}
		if l.access == accessExec {
			ids, e := invoke[retainedIDs](ctx, l.session, "retained_jobs", retainedCheck{Grant: l.grant, Snapshot: true})
			if e != nil || ids.IDs == nil {
				return out, errors.New("cannot inspect running tasks")
			}
			out.Running = ids.IDs
		}
		if !r.liveLink(l.Host, l) {
			return out, errors.New("session changed during inspection")
		}
		return out, nil
	case "health":
		out.Status = h.health()
		return out, nil
	case "shutdown":
		// A service ID is reused by automatic restarts. A shutdown
		// belongs only to the instance seen in the preceding health call.
		if req.ID == "" || req.ID != h.instance {
			return out, errors.New("Hub instance changed; review status and sessions before stopping")
		}
		r.mu.Lock()
		if len(r.byHost) > 0 && !req.Force {
			r.mu.Unlock()
			return out, errors.New("active sessions; review session list and close them before stopping, or authorize --force")
		}
		r.stopping = true
		r.mu.Unlock()
		// Drain remote scopes under the management request's budget.
		// The CLI's short process-exit deadline starts after this reply.
		r.shutdown()
		return out, nil
	case "list":
		out.Sessions = r.sessions(req.All)
		return out, nil
	case "show":
		s, e := r.show(req.ID)
		out.Session = &s
		return out, e
	case "device-list", "pending":
		out.Devices = r.views("", req.Operation == "pending")
		return out, nil
	case "device-show":
		out.Devices = r.views(host, false)
		if !validHost(host) || len(out.Devices) != 1 {
			return out, errors.New("unknown device")
		}
		return out, nil
	case "bind":
		if !req.Force || req.FromConversation == "" || req.BindGeneration == nil {
			return out, errors.New("review session show and pass --from-conversation, --generation and --confirm")
		}
		session, e := r.show(req.ID)
		if e != nil {
			return out, e
		}
		finish, _ := h.admitAdmin(session.Host, req.Operation, func() {})
		if finish == nil {
			return out, errors.New("another operation in progress on this device")
		}
		defer finish()
		info, e := r.rebind(ctx, req.ID, req.FromConversation, *req.BindGeneration, req.Open.Conversation)
		out.Session = &info
		return out, e
	case "close":
		s, err := r.closeSession(req.ID)
		out.Session = &s
		return out, err
	}
	if !validHost(host) {
		return out, errors.New("invalid or missing host name")
	}
	if req.Operation == "revoke" || req.Operation == "remove" {
		return out, h.modify(host, req.Operation, nil)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	finish, shared := h.admitAdmin(host, req.Operation, cancel)
	if finish == nil {
		return out, errors.New("another operation in progress on this device")
	}
	defer finish()
	d := r.snapshot(host)
	if req.Fingerprint != "" && req.Operation != "add" {
		if d.Route != directRoute || (req.Operation == "update" && req.SSH == nil) {
			return out, errors.New("--fingerprint requires an SSH connection")
		}
		if r.hasSession(host) {
			data, e := os.ReadFile(h.hostKeys(d))
			fp, check := fingerprint(data)
			if e != nil || check != nil || fp != req.Fingerprint {
				return out, errors.New("SSH fingerprint mismatch for existing connection")
			}
		}
	}
	roots := req.Open.Roots
	if err := roots.Validate(); err != nil {
		return out, err
	}
	var s sessionInfo
	var err error
	switch req.Operation {
	case "add":
		if d.ID != "" {
			return out, errors.New("device already registered")
		}
		if req.SSH == nil {
			return out, errors.New("supply SSH connection settings")
		}
		d, err = newSSH(host, *req.SSH, roots)
		if err == nil {
			s, err = h.connectSSH(ctx, d, req.Open, true, ask, req.progress)
			if err != nil && r.snapshot(host).ID != d.ID {
				os.Remove(h.hostKeys(d))
			}
		}
	case "open":
		if !d.active() {
			return out, errors.New("device not registered")
		}
		if d.Route == directRoute {
			if shared {
				// Never promote a join to a new SSH connection if the
				// original session closed after admission.
				s, err = h.join(ctx, d, req.Open)
			} else {
				s, err = h.connectSSH(ctx, d, req.Open, false, ask, nil)
			}
		} else {
			s, err = h.openReverse(ctx, req.Open)
		}
	case "roots", "access":
		// Only the original, unbound roots command predates scoped approval.
		if (req.Operation == "access" || req.Open.Conversation != "") && (req.Open.SessionID == "" || req.Open.Generation == 0) {
			return out, errors.New("check session show and supply --session and --generation for the reviewed scope")
		}
		s, err = r.changeSession(ctx, req.Open, req.Force, req.Operation == "access")
	case "invite":
		_, err := h.issueInvite(host, req.Address, req.Approval, req.TTL, roots, req.saveInvite)
		return out, err
	case "rotate":
		return out, h.rotate(r.peer(host))
	case "upgrade":
		if req.HubBuild != "" && req.HubBuild != runningDigest() {
			return out, errors.New("Hub build changed; review before upgrading")
		}
		if req.ID != "" {
			if !d.active() || d.ID != req.ID {
				return out, errors.New("registered device changed; inspect before upgrading")
			}
		}
		return out, h.upgrade(ctx, d, req, ask)
	case "update":
		if req.SSH != nil {
			if !d.active() || d.Route != directRoute || r.hasSession(host) {
				return out, errors.New("close the registered SSH session before changing connection settings")
			}
			if err := req.SSH.validate(); err != nil {
				return out, err
			}
			if roots != nil {
				d.Roots = roots
			}
			d.SSH = req.SSH
			return out, h.updateSSH(ctx, d, ask)
		}
		return out, h.modify(host, req.Operation, roots)
	case "approve", "reject":
		return out, h.modify(host, req.Operation, roots)
	default:
		return out, errors.New("unknown operation")
	}
	out.Session = &s
	return out, err
}

// Keep canonical editing and signals. Polling bounds cancellation latency
// without leaving a blocked reader consuming input after echo is restored.
func interactive(ctx context.Context, prompt string, hidden bool) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	limit := 32
	if hidden {
		saved, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return nil, errors.New("password authentication requires a terminal")
		}
		state := *saved
		state.Lflag &^= unix.ECHO
		state.Lflag |= unix.ICANON | unix.ISIG
		state.Iflag |= unix.ICRNL
		if err = unix.IoctlSetTermios(fd, unix.TCSETS, &state); err != nil {
			return nil, err
		}
		defer func() { unix.IoctlSetTermios(fd, unix.TCSETSF, saved); fmt.Fprintln(os.Stderr) }()
		limit = 4096
	}
	fmt.Fprint(os.Stderr, prompt)
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	line := make([]byte, 0, limit)
	for ctx.Err() == nil {
		n, err := unix.Poll(fds, 100)
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil {
			clear(line)
			return nil, err
		}
		var b [1]byte
		n, err = unix.Read(fd, b[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			clear(line)
			return nil, io.ErrUnexpectedEOF
		}
		if b[0] == '\n' {
			if hidden {
				return line, nil
			}
			return []byte(strings.ToLower(strings.TrimSpace(string(line)))), nil
		}
		if len(line) >= limit {
			clear(line)
			return nil, errors.New("prompt response too long")
		}
		line = append(line, b[0])
	}
	clear(line)
	return nil, ctx.Err()
}

func admin(ctx context.Context, dir string, req adminRequest) (adminResponse, error) {
	var out adminResponse
	dir, err := privateDirPath(dir, false)
	if err != nil {
		return out, err
	}
	if err := checkDir(dir); err != nil {
		return out, err
	}
	if workspace.EncodedSize(req) > 24<<10 {
		return out, errors.New("admin request too large")
	}
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", filepath.Join(hubSocketDir(dir), adminName))
	if err != nil {
		return out, fmt.Errorf("connect to Hub admin socket: %w", err)
	}
	defer c.Close()
	return exchangeAdmin(ctx, c, req)
}

func exchangeAdmin(ctx context.Context, c net.Conn, req adminRequest) (adminResponse, error) {
	var out adminResponse
	var err error
	ctx, cancel := context.WithCancel(ctx)
	idle := time.AfterFunc(adminIdle, cancel)
	defer idle.Stop()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(adminIdle))
	enc := json.NewEncoder(c)
	dec := json.NewDecoder(c)
	if err = enc.Encode(req); err != nil {
		return out, err
	}
	for {
		out = adminResponse{}
		err = dec.Decode(&out)
		for err == nil && out.Prompt != "" {
			out, err = answerPrompt(ctx, c, dec, enc, out)
		}
		if err != nil {
			return out, err
		}
		if out.Error != "" {
			return out, errors.New(out.Error)
		}
		if out.Progress {
			idle.Reset(adminIdle)
			c.SetDeadline(time.Now().Add(adminIdle))
			continue
		}
		if out.Invite != nil {
			if req.saveInvite == nil {
				return out, errors.New("missing invitation writer")
			}
			if err = req.saveInvite(*out.Invite); err != nil {
				return out, err
			}
			if err = enc.Encode([]byte("saved")); err != nil {
				return out, err
			}
			continue
		}
		return out, nil
	}
}

// The Hub may revoke the device or disconnect while the terminal is waiting.
// Read the next response concurrently, keeping a single reader on the decoder.
func answerPrompt(ctx context.Context, c net.Conn, dec *json.Decoder, enc *json.Encoder, prompt adminResponse) (adminResponse, error) {
	input, cancel := context.WithCancel(ctx)
	defer cancel()
	var next adminResponse
	done := make(chan error, 1)
	go func() {
		err := dec.Decode(&next)
		cancel()
		done <- err
	}()

	answer, err := interactive(input, prompt.Prompt, prompt.Hidden)
	if err == nil && input.Err() == nil {
		err = enc.Encode(answer)
	}
	clear(answer)
	if err != nil && input.Err() == nil {
		// Local input or write failed. Release the pending read before returning.
		c.Close()
		<-done
		return adminResponse{}, err
	}
	err = <-done
	return next, err
}

// The Hub may have a different working directory. Leave symlinks and .. for
// the filesystem to resolve in order, without filepath.Abs or Join cleaning them.
func deploymentPath(path string) (string, error) {
	if path != "" && !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = wd + "/" + path
	}
	// JSON would silently replace invalid bytes, including those from wd.
	if !utf8.ValidString(path) {
		return "", errors.New("--identity and --bin-dir paths must be valid UTF-8")
	}
	return path, nil
}

func adminCLI(ctx context.Context, group string, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	sub := args[0]
	args = args[1:]
	op := group + " " + sub
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	req := adminRequest{Operation: sub}
	dir := fs.String("dir", os.Getenv("REMOTE_DEV_DIR"), "Hub private directory")
	var roots rootFlags
	var write, execute bool
	var ssh sshSettings
	var timeout time.Duration
	var bindGeneration uint64
	var outFile string
	positional := func(v *string) {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			*v = args[0]
			args = args[1:]
		}
	}
	switch op {
	case "session open", "session roots", "session access", "session bind", "device add":
		if sub == "access" || sub == "roots" {
			fs.StringVar(&req.Open.SessionID, "session", "", "reviewed session ID")
			fs.Uint64Var(&req.Open.Generation, "generation", 0, "reviewed session generation")
		}
		fs.StringVar(&req.Open.Conversation, "conversation", "", "approved binding from remote_dev_setup")
		if sub != "bind" {
			fs.BoolVar(&req.Open.Shared, "allow-shared", false, "confirm overlap with writable sessions")
		}
		if sub == "open" || sub == "add" {
			fs.DurationVar(&req.Open.Idle, "idle", 0, "close after inactivity (0 keeps session)")
		}
	}
	switch op {
	case "device add", "device update", "device upgrade", "session open":
		fs.StringVar(&req.Fingerprint, "fingerprint", "", "independently verified SHA256 SSH host fingerprint")
	}
	switch op {
	case "session bind":
		positional(&req.ID)
		fs.StringVar(&req.FromConversation, "from-conversation", "", "reviewed original conversation binding")
		fs.Uint64Var(&bindGeneration, "generation", 0, "reviewed generation (0 before first connection)")
		fs.BoolVar(&req.Force, "confirm", false, "authorize recovery in a newly verified client")
	case "session access":
		positional(&req.Open.Host)
		fs.StringVar(&req.Open.Host, "host", req.Open.Host, "host")
		fs.StringVar(&req.Open.Access, "access", "", "read, write or exec")
		fs.BoolVar(&req.Force, "force", false, "stop blocking tasks")
	case "session list":
		fs.BoolVar(&req.All, "all", false, "include ended sessions")
	case "session wait", "session close", "session show":
		positional(&req.ID)
		if sub == "wait" {
			req.Operation = "show"
			fs.DurationVar(&timeout, "timeout", 15*time.Second, "maximum wait")
		}
	case "device list", "device pending":
		if sub == "list" {
			req.Operation = "device-list"
		}
	case "session open", "session roots", "device add", "device update", "device invite", "device show", "device remove", "device revoke", "device approve", "device reject", "device rotate", "device upgrade":
		positional(&req.Open.Host)
		fs.StringVar(&req.Open.Host, "host", req.Open.Host, "registered device name")
		switch sub {
		case "open", "roots", "update", "add", "invite":
			roots.register(fs)
		}
		if sub == "open" || sub == "add" {
			fs.BoolVar(&write, "writable", false, "allow file edits for this session")
			fs.DurationVar(&req.Open.Offline, "offline", 0, "retention for disconnected terminals and kept commands (default 30m)")
			fs.BoolVar(&execute, "exec", false, "allow editing and full Worker account commands for this session")
		}
		if sub == "roots" {
			fs.BoolVar(&req.Force, "force", false, "stop running tasks after validating replacement roots")
		}
		switch sub {
		case "show":
			req.Operation = "device-show"
		case "add", "update":
			fs.StringVar(&ssh.Alias, "ssh", "", "OpenSSH alias")
			fs.StringVar(&ssh.IP, "ip", "", "target IP")
			fs.StringVar(&ssh.User, "user", "", "SSH login")
			fs.Func("port", "SSH port (default 22)", func(value string) error {
				port, err := strconv.Atoi(value)
				if err != nil || port < 1 || port > 65535 {
					return errors.New("SSH port must be between 1 and 65535")
				}
				ssh.Port = port
				return nil
			})
			fs.StringVar(&ssh.Identity, "identity", "", "private key file")
			fs.BoolVar(&ssh.Password, "password", false, "prompt for password")
		case "invite":
			fs.DurationVar(&req.TTL, "ttl", 24*time.Hour, "invitation lifetime")
			fs.StringVar(&req.Address, "to", "", "reachable Hub host:port")
			fs.StringVar(&outFile, "out", "", "invitation file")
			fs.BoolVar(&req.Approval, "require-approval", false, "require operator approval")
		case "upgrade":
			fs.StringVar(&req.WorkerBuild, "worker-sha256", "", "require this Worker digest and the Hub release version")
			fs.StringVar(&req.HubBuild, "hub-sha256", "", "require this running Hub build")
			fs.StringVar(&req.ID, "online-id", "", "require this registered device and an existing connection")
			fs.StringVar(&req.BinDir, "bin-dir", "", "release directory")
		}
	default:
		return errors.New(usage)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if roots.err != nil {
		return roots.err
	}
	if *dir == "" || fs.NArg() != 0 {
		return errors.New("pass --dir or REMOTE_DEV_DIR and check positional arguments")
	}
	if sub == "wait" && timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	// Even an explicit zero value requests a connection update. Never let
	// incomplete settings fall through to replacing the default projects.
	var empty string
	var retentionSpecified bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "generation":
			if sub == "bind" {
				req.BindGeneration = &bindGeneration
			} else if req.Open.Generation == 0 {
				empty = f.Name
			}
		case "offline":
			retentionSpecified = true
		case "port", "password":
			req.SSH = &ssh
		case "ssh", "ip", "user", "identity":
			req.SSH = &ssh
			fallthrough
		case "session", "bin-dir", "conversation", "from-conversation", "fingerprint", "online-id", "hub-sha256", "worker-sha256":
			if f.Value.String() == "" {
				empty = f.Name
			}
		}
	})
	if empty != "" {
		return fmt.Errorf("--%s must not be empty", empty)
	}
	if ssh.IP != "" && ssh.Port == 0 {
		ssh.Port = 22
	}
	for _, p := range []*string{&ssh.Identity, &req.BinDir} {
		v, err := deploymentPath(*p)
		if err != nil {
			return err
		}
		*p = v
	}
	if retentionSpecified && (!execute || req.Open.Offline < time.Second) {
		return errors.New("--offline needs --exec and a duration of at least 1s")
	}
	if write && execute {
		return errors.New("use either --writable or --exec")
	}
	if write {
		req.Open.Access = accessWrite
	}
	if execute {
		req.Open.Access = accessExec
	}
	req.Open.Roots = roots.specs
	if sub == "wait" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if sub == "invite" {
		if !validHost(req.Open.Host) {
			return errors.New("invalid host name")
		}
		if outFile == "" {
			outFile = req.Open.Host + ".invite"
		}
		f, err := os.OpenFile(outFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		success := false
		defer func() {
			f.Close()
			if !success {
				os.Remove(outFile)
			}
		}()
		req.saveInvite = func(inv invitation) error {
			if err := json.NewEncoder(f).Encode(inv); err != nil {
				return err
			}
			if err := f.Sync(); err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			// Split keeps symlink/.. components as OpenFile resolved them.
			parent, _ := filepath.Split(outFile)
			if parent == "" {
				parent = "."
			}
			if err := syncDirectory(parent); err != nil {
				return err
			}
			// Preserve the only secret if the final commit response is lost.
			success = true
			return nil
		}
		out, err := admin(ctx, *dir, req)
		if err != nil {
			if out.Error != "" && !out.InviteRegistered {
				success = false
			}
			return err
		}
		fmt.Println(outFile)
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	for {
		out, err := admin(ctx, *dir, req)
		if err != nil {
			return err
		}
		switch op {
		case "device list", "device pending":
			if out.Devices == nil {
				out.Devices = []deviceView{}
			}
			return enc.Encode(out.Devices)
		case "device show":
			return enc.Encode(out.Devices[0])
		case "session list":
			if out.Sessions == nil {
				out.Sessions = []sessionInfo{}
			}
			return enc.Encode(out.Sessions)
		}
		if out.Session == nil {
			return enc.Encode(ack{true})
		}
		if op == "session close" && out.Session.Route == directRoute && out.Session.Access == accessExec && out.Session.Generation != 0 {
			fmt.Fprintln(os.Stderr, sshCleanupNotice)
		}
		if sub != "wait" || out.Session.State == "online" {
			return enc.Encode(out.Session)
		}
		if out.Session.Ended != nil {
			return fmt.Errorf("session ended: %s", out.Session.State)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
