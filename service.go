package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"remote-dev/internal/workspace"
)

type serviceConfig struct {
	Listen string `json:"listen"`
	Bin    string `json:"bin_dir"`
	SSH    string `json:"ssh_config,omitempty"`
	Mode   string `json:"mode"`
	// Published with the background selection until disablement is confirmed.
	PendingDisable bool `json:"pending_disable,omitempty"`
}

func (c serviceConfig) usesUserUnit() bool {
	return c.Mode == "systemd" || c.PendingDisable
}

type hubStatus struct {
	Instance  string `json:"instance"`
	ServiceID string `json:"service_id,omitempty"`
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	Listener  string `json:"listener"`
	Bin       string `json:"bin_dir"`
	Build     string `json:"sha256"`
}

func (h *hub) health() *hubStatus {
	v := &hubStatus{Instance: h.instance, ServiceID: h.serviceID, Version: version, PID: os.Getpid(), Bin: h.binDir, Listener: "off", Build: runningDigest()}
	if h.ingress != nil {
		v.Listener = h.ingress.Addr().String()
	}
	return v
}

func hubState(ctx context.Context, dir string) (*hubStatus, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := admin(c, dir, adminRequest{Operation: "health"})
	if err != nil {
		return nil, err
	}
	if out.Status == nil || out.Status.PID < 1 {
		return nil, errors.New("Hub did not return a valid status")
	}
	return out.Status, nil
}

func runUserSystemd(ctx context.Context, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "systemctl", append([]string{"--user"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	b, err := cmd.CombinedOutput()
	if err != nil {
		if c.Err() != nil {
			return "", c.Err()
		}
		detail := strings.TrimSpace(string(b))
		return detail, fmt.Errorf("systemctl --user %s: %w %s", args[0], err, detail)
	}
	return "", nil
}

func userSystemd(ctx context.Context, args ...string) error {
	_, err := runUserSystemd(ctx, args...)
	return err
}

// Missing systemctl or a missing user bus allows background operation.
// An inconclusive probe must not switch an existing service away from systemd.
func autoServiceMode(ctx context.Context) (string, error) {
	detail, err := runUserSystemd(ctx, "show", "--property=Version")
	if err == nil {
		return "systemd", nil
	}
	detail = strings.TrimSuffix(detail, " (consider using --machine=<user>@.host --user to connect to bus of other user)")
	noBus := (strings.HasPrefix(detail, "Failed to connect to") || strings.HasPrefix(detail, "Failed to set bus address:")) &&
		(strings.HasSuffix(detail, ": No medium found") || strings.HasSuffix(detail, ": No such file or directory") ||
			strings.HasSuffix(detail, ": $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined"))
	if errors.Is(err, exec.ErrNotFound) || noBus {
		return "background", nil
	}
	return "", fmt.Errorf("cannot verify user manager: %w", err)
}
func unitFor(dir string) string { return "remote-dev-hub-" + digest([]byte(dir))[:16] + ".service" }
func serviceUnit(executable string, args []string) ([]byte, error) {
	var cmd []string
	for _, a := range append([]string{executable}, args...) {
		if strings.ContainsAny(a, "\x00\r\n") {
			return nil, errors.New("unsafe service argument")
		}
		cmd = append(cmd, strconv.Quote(strings.ReplaceAll(a, "%", "%%")))
	}
	// KillMode=mixed leaves SSH children alive for orderly revocation.
	// ':' disables systemd environment substitution for ExecStart.
	return []byte("# managed by remote-dev\n[Unit]\nDescription=remote-dev Hub\n[Service]\nType=simple\nKillMode=mixed\nUMask=0077\nExecStart=:" + strings.Join(cmd, " ") + "\nRestart=on-failure\nRestartSec=3\n[Install]\nWantedBy=default.target\n"), nil
}
func unitPath(dir string) (string, error) {
	base, e := os.UserConfigDir()
	if e != nil {
		return "", e
	}
	physical, e := filepath.EvalSymlinks(dir)
	if e != nil {
		return "", e
	}
	return filepath.Join(base, "systemd", "user", unitFor(physical)), nil
}

// An installer can run with a different XDG_CONFIG_HOME and no user bus.
// Index the unit in each managed installation while its shared lock is held.
// Both architectures and all retained releases link to the same guard.
func rememberUnitLocation(dir string, locks ...*os.File) error {
	seen := make(map[string]bool)
	for _, lock := range locks {
		if lock == nil {
			continue
		}
		// Preserve parent components until after resolving symbolic links.
		name, err := deploymentPath(lock.Name())
		if err != nil {
			return err
		}
		path, err := filepath.EvalSymlinks(name)
		if err != nil {
			return err
		}
		base := filepath.Dir(filepath.Dir(filepath.Dir(path)))
		if seen[base] {
			continue
		}
		held, err := lock.Stat()
		if err != nil {
			return err
		}
		shared, err := os.Stat(filepath.Join(base, ".remote-dev-use"))
		if err != nil || !os.SameFile(held, shared) {
			return errors.New("cannot verify managed installation for user unit")
		}
		unit, err := unitPath(dir)
		if err != nil {
			return err
		}
		record := filepath.Join(base, ".remote-dev-unit-"+digest([]byte(unit)))
		if err = writeAtomic(record, []byte(unit), 0600); err != nil {
			return fmt.Errorf("cannot register user unit with managed installation: %w", err)
		}
		seen[base] = true
	}
	return nil
}

// Exercise the publication path without replacing the installed file.
// File readability alone does not establish directory write access.
func probePublication(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	probe, err := os.CreateTemp(dir, ".remote-dev-check-*")
	if err != nil {
		return err
	}
	if err = probe.Close(); err == nil {
		err = writeAtomic(probe.Name(), nil, 0600)
	}
	return errors.Join(err, os.Remove(probe.Name()))
}

type unitCheck uint8

const (
	beforeUnitInstall unitCheck = iota // allow a new name
	beforeUnitStart                    // require the installed unit to be idle
	beforeUnitStop                     // explicitly authorized to stop an active unit
)

// The invoking shell and the user manager may use different unit search
// paths. A successful daemon-reload alone does not identify the loaded file.
func checkManagerUnit(ctx context.Context, file string, check unitCheck, hubPID int, command ...string) error {
	c, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "systemctl", "--user", "show", "--property=LoadState,ActiveState,FragmentPath,MainPID,ExecStart", filepath.Base(file)).Output()
	if err != nil {
		return fmt.Errorf("cannot verify loaded user unit: %w", err)
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(string(out), "\n") {
		key, value, _ := strings.Cut(line, "=")
		fields[key] = value
	}
	// RestartSec timers leave the directory unlocked while activating.
	if active := fields["ActiveState"]; check != beforeUnitStop && active != "inactive" && active != "failed" {
		return fmt.Errorf("user unit is %q; check status and stop it before replacing the service", active)
	}
	if check == beforeUnitInstall && len(command) == 0 && fields["LoadState"] == "not-found" {
		// There is no FragmentPath to compare on first installation.
		// Ask the running manager, not the CLI's environment.
		paths, err := exec.CommandContext(c, "systemctl", "--user", "show", "--property=UnitPath", "--value").Output()
		if err != nil {
			return fmt.Errorf("cannot check user unit search path: %w", err)
		}
		destination := filepath.Dir(file)
		target, err := os.Stat(destination)
		if err != nil {
			return err
		}
		for _, dir := range strings.Fields(string(paths)) {
			if candidate, e := os.Stat(dir); e == nil && os.SameFile(target, candidate) {
				return nil
			}
		}
		// UnitPath is space-separated. Preserve complete paths containing
		// spaces when the selected directory is listed verbatim.
		if strings.Contains(" "+strings.TrimSuffix(string(paths), "\n")+" ", " "+destination+" ") {
			return nil
		}
		return errors.New("service directory is not in the user manager's unit search path; check XDG_CONFIG_HOME")
	}
	expected, e1 := os.Stat(file)
	actual, e2 := os.Stat(fields["FragmentPath"])
	if fields["LoadState"] != "loaded" || e1 != nil || e2 != nil || !os.SameFile(expected, actual) {
		return errors.New("user manager did not load the expected service file; check XDG_CONFIG_HOME")
	}
	if check == beforeUnitStop {
		// A drop-in can replace ExecStart without changing FragmentPath.
		// Only a verified Hub or a unit with no running process may stop.
		pid, err := strconv.Atoi(fields["MainPID"])
		if err != nil || pid < 0 || pid != 0 && pid != hubPID || pid == 0 && fields["ActiveState"] == "active" {
			return errors.New("cannot match the running user service to this Hub; check status and unit overrides")
		}
	}
	if len(command) != 0 {
		// A pending restart has no PID. Verify the effective command
		// both before stopping and after publishing a new unit.
		expected := "{ path=" + command[0] + " ; argv[]=" + strings.Join(command, " ") + " ; "
		if !strings.HasPrefix(fields["ExecStart"], expected) {
			return errors.New("user manager did not load the expected Hub command; check service overrides")
		}
	}

	return nil
}

// An existing unit can already be enabled. Record both possible files
// before replacing it, so recovery does not depend on CLI error handling.
const unitJournal = "service.pending.json"

type unitReplacement struct {
	Before, After string
	Settings      serviceConfig
}

func clearUnitJournal(dir string) error {
	if err := os.Remove(filepath.Join(dir, unitJournal)); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// Service transitions hold service.lock. Read-only diagnostics must not
// publish settings or implicitly authorize a changed listener.
func recoverUnit(ctx context.Context, dir string, diagnostic bool) error {
	var change unitReplacement
	if err := loadJSON(filepath.Join(dir, unitJournal), &change); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if diagnostic {
		return errors.New("interrupted user unit replacement; review the unit, listener and sessions before stop or restart")
	}
	file, command, err := verifiedUnitCommand(dir)
	if err != nil {
		return err
	}
	if file == "" {
		return errors.New("interrupted user unit replacement; check XDG_CONFIG_HOME and the original service file")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	current := digest(data)
	if current != change.Before && current != change.After {
		return errors.New("user unit changed during interrupted replacement; verify the installed service")
	}
	// The manager may still have the old ExecStart cached. Reload without
	// starting or enabling anything, then check the effective command.
	if err = userSystemd(ctx, "daemon-reload"); err != nil {
		return err
	}
	var pid int
	if hubLocked(dir) {
		state, err := hubState(ctx, dir)
		if err != nil {
			return err
		}
		pid = state.PID
	}
	if err = checkManagerUnit(ctx, file, beforeUnitStop, pid, command...); err != nil {
		return err
	}
	if current == change.After {
		if err = writeJSON(filepath.Join(dir, "service.json"), change.Settings); err != nil {
			return err
		}
	}
	return clearUnitJournal(dir)
}

func installUnit(ctx context.Context, dir, exe string, args []string, c serviceConfig, enableLogin bool) error {
	text, e := serviceUnit(exe, args)
	if e != nil {
		return e
	}
	file, e := unitPath(dir)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(file), 0700); e != nil {
		return e
	}
	if _, e = verifiedUnit(dir); e != nil {
		return e
	}
	previous, e := os.ReadFile(file)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	finish := func() error {
		if previous != nil {
			return clearUnitJournal(dir)
		}
		return nil
	}
	// An enabled unit can launch on the next login even if enable --now
	// was never called. Restore it on failure before service.json changes.
	rollback := func(cause error) error {
		var restore error
		if previous == nil {
			restore = os.Remove(file)
		} else {
			restore = writeAtomic(file, previous, 0600)
		}
		reload := userSystemd(context.WithoutCancel(ctx), "daemon-reload")
		if err := errors.Join(restore, reload); err != nil {
			return errors.Join(cause, fmt.Errorf("service unit rollback unconfirmed: %w", err))
		}
		return errors.Join(cause, finish())
	}
	if e = checkManagerUnit(ctx, file, beforeUnitInstall, 0); e != nil {
		return e
	}
	if previous != nil {
		change := unitReplacement{Before: digest(previous), After: digest(text), Settings: c}
		if e = writeJSON(filepath.Join(dir, unitJournal), change); e != nil {
			return e
		}
	}
	if e = writeAtomic(file, text, 0600); e != nil {
		if replacementVisible(e) {
			return rollback(e)
		}
		return errors.Join(e, finish())
	}
	if e = userSystemd(ctx, "daemon-reload"); e != nil {
		return rollback(e)
	}
	if e = checkManagerUnit(ctx, file, beforeUnitStart, 0, append([]string{exe}, args...)...); e != nil {
		return rollback(e)
	}
	if e = writeJSON(filepath.Join(dir, "service.json"), c); e != nil {
		if !replacementVisible(e) {
			return rollback(e)
		}
		return e
	}
	if e = finish(); e != nil {
		return e
	}
	if enableLogin {
		return userSystemd(ctx, "enable", "--now", filepath.Base(file))
	}
	return userSystemd(ctx, "start", filepath.Base(file))
}

func logFile(dir string, flags int) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "hub.log"), flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, errors.New("expected private regular hub.log")
	}
	return f, nil
}
func waitService(ctx context.Context, dir string, id string) error {
	deadline := time.Now().Add(12 * time.Second)
	for {
		if id != "" {
			if state, err := hubState(ctx, dir); err == nil && state.ServiceID == id && state.Build != "" && state.Build == runningDigest() && checkCompatibility(ctx, dir) == nil {
				return nil
			}
		} else if !hubLocked(dir) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("Hub transition unconfirmed; inspect status and logs")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func hubLocked(dir string) bool {
	lock, err := lockHubDir(dir)
	if err != nil {
		return true
	}
	lock.Close()
	return false
}

// Keep concurrent service commands out of the gap before the new Hub
// takes its lifetime lock. Installers take the same lock for publication.
func lockTransition(dir string) (*os.File, error) {
	f, e := os.OpenFile(filepath.Join(dir, "service.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("service transition in progress or invalid lock")
	}
	return f, nil
}

func verifiedUnit(dir string) (string, error) {
	file, _, err := verifiedUnitCommand(dir)
	return file, err
}

// Decode the same quoted argv written by serviceUnit. The manager can
// retain this fragment while a drop-in redirects the effective ExecStart.
func verifiedUnitCommand(dir string) (string, []string, error) {
	file, e := unitPath(dir)
	if e != nil {
		return "", nil, e
	}
	st, e := os.Lstat(file)
	if os.IsNotExist(e) {
		return "", nil, nil
	}
	if e != nil || !st.Mode().IsRegular() {
		return "", nil, errors.New("cannot verify managed user unit")
	}
	data, e := os.ReadFile(file)
	if e != nil || !strings.HasPrefix(string(data), "# managed by remote-dev\n") {
		return "", nil, errors.New("refuse to modify an unmanaged service")
	}
	var command []string
	var target string
	_, line, _ := strings.Cut(string(data), "\nExecStart=:")
	line, _, _ = strings.Cut(line, "\n")
	for line != "" {
		quoted, err := strconv.QuotedPrefix(line)
		if err != nil {
			return "", nil, errors.New("invalid managed service command")
		}
		value, err := strconv.Unquote(quoted)
		if err != nil {
			return "", nil, err
		}
		command = append(command, strings.ReplaceAll(value, "%%", "%"))
		line = strings.TrimSpace(line[len(quoted):])
	}
	for i, arg := range command {
		if arg == "--dir" && i+1 < len(command) {
			target = command[i+1]
		}
	}
	if !filepath.IsAbs(target) {
		return "", nil, errors.New("refuse to modify unverified user unit")
	}
	stored, e := unitPath(target)
	if e != nil || stored != file {
		return "", nil, errors.New("user unit refers to another Hub directory")
	}
	return file, command, nil
}

// Check both the local definition and the manager's selection. A copy in
// another XDG_CONFIG_HOME can have the same name and the same contents.
func requiredUnit(ctx context.Context, dir string, check unitCheck, hubPID int) (string, error) {
	file, command, err := verifiedUnitCommand(dir)
	if err != nil {
		return "", err
	}
	if file == "" {
		return "", errors.New("previous user unit missing; cannot verify whether a restart is pending")
	}
	if err = checkManagerUnit(ctx, file, check, hubPID, command...); err != nil {
		return "", err
	}
	return filepath.Base(file), nil
}
func stopService(ctx context.Context, dir string, force bool, c serviceConfig) error {
	var pid int
	var instance string
	if hubLocked(dir) {
		state, e := hubState(ctx, dir)
		if e != nil {
			return fmt.Errorf("cannot verify running Hub, stop it from its original terminal or service manager: %w", e)
		}
		pid, instance = state.PID, state.Instance
	}
	if c.usesUserUnit() {
		if _, err := requiredUnit(ctx, dir, beforeUnitStop, pid); err != nil {
			return err
		}
	}
	if pid != 0 {
		// Closing admission and checking all grants must be atomic.
		if _, e := admin(ctx, dir, adminRequest{Operation: "shutdown", ID: instance, Force: force}); e != nil {
			return e
		}
		if e := waitService(ctx, dir, ""); e != nil {
			return e
		}
	}
	if c.usesUserUnit() {
		// A pending automatic restart can race the admission check above.
		// Never stop a replacement Hub that may already have new sessions.
		lock, err := lockHubDir(dir)
		if err != nil {
			return fmt.Errorf("cannot exclude a concurrent Hub restart; check status and sessions before stopping: %w", err)
		}
		defer lock.Close()
		name, err := requiredUnit(ctx, dir, beforeUnitStop, pid)
		if err != nil {
			return err
		}
		return userSystemd(ctx, "stop", name)
	}
	return nil
}

func releaseBuilds(dir, wantVersion, wantBuild string) (map[string]string, error) {
	hashes := make(map[string]string)
	var issues []error
	for _, arch := range []string{"amd64", "arm64"} {
		pkg, err := new(hub).artifact(dir, arch)
		if err != nil || pkg.version != wantVersion || arch == runtime.GOARCH && pkg.hash != wantBuild {
			issues = append(issues, fmt.Errorf("check %s release files and manifest", arch))
		} else {
			hashes[arch] = pkg.hash
		}
	}
	return hashes, errors.Join(issues...)
}

func validateService(dir string, c serviceConfig) error {
	if c.SSH != "" {
		f, err := os.OpenFile(c.SSH, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err != nil {
			return fmt.Errorf("check --ssh-config: %w", err)
		}
		st, err := f.Stat()
		f.Close()
		if err != nil || !st.Mode().IsRegular() {
			return errors.New("expected a readable file for --ssh-config")
		}
	}
	if err := newRegistry(dir).loadDevices(); err != nil {
		return fmt.Errorf("verify Hub initialization: %w", err)
	}
	if c.Listen != "off" {
		if c.Listen == "" {
			return errors.New("expected listen address or off")
		}
		var ca authority
		if err := loadJSON(filepath.Join(dir, "authority.json"), &ca); err != nil {
			return err
		}
		if _, err := ca.server(); err != nil {
			return err
		}
	}
	return nil
}

func sameListener(requested, active string) bool {
	want, e1 := net.ResolveTCPAddr("tcp", requested)
	have, e2 := net.ResolveTCPAddr("tcp", active)
	if e1 != nil || e2 != nil || want.Port != have.Port || want.Zone != have.Zone {
		return false
	}
	// An omitted host is nil in a resolved address but the live listener
	// reports the concrete wildcard chosen by net.Listen.
	return want.IP.Equal(have.IP) || (want.IP == nil || want.IP.IsUnspecified()) && have.IP.IsUnspecified()
}

// Probe with the same network as startInstance. Only the running Hub's
// own endpoint is allowed to be busy during a restart.
func checkListener(ctx context.Context, dir, address string) error {
	if address == "off" {
		return nil
	}
	probe, err := net.Listen("tcp", address)
	if err == nil {
		return probe.Close()
	}
	if errors.Is(err, syscall.EADDRINUSE) && hubLocked(dir) {
		active, e := hubState(ctx, dir)
		if e == nil && active.Listener != "off" && sameListener(address, active.Listener) {
			return nil
		}
	}
	return fmt.Errorf("check --listen before starting: %w", err)
}

// Resolve and preflight the requested mode before stopping an existing
// service or publishing replacement configuration.
func prepareService(ctx context.Context, dir string, c *serviceConfig) error {
	if len(filepath.Join(dir, socketName)) >= 108 {
		return errors.New("Hub socket path too long; select a shorter path to the private directory")
	}
	if err := validateService(dir, *c); err != nil {
		return err
	}
	// A running Hub owns its listeners until stop. When idle, only an
	// absent path or a socket that listenLocal can recover is usable.
	if !hubLocked(dir) {
		for _, name := range []string{socketName, adminName, dialogSocket} {
			if err := checkLocalSocket(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("check Hub socket %s before starting: %w", name, err)
			}
		}
	}
	// Do not persist a guessed release directory for an unpackaged CLI.
	// A supplied or previously selected release must match this build.
	if c.Bin == "" {
		defaults := withDefaultBin(*c)
		if _, err := os.Stat(filepath.Join(defaults.Bin, "VERSION")); !os.IsNotExist(err) {
			c.Bin = defaults.Bin
		}
	}
	if c.Bin != "" {
		if _, err := releaseBuilds(c.Bin, version, runningDigest()); err != nil {
			return fmt.Errorf("check --bin-dir: %w", err)
		}
	}
	if err := checkListener(ctx, dir, c.Listen); err != nil {
		return err
	}
	switch c.Mode {
	case "auto":
		mode, err := autoServiceMode(ctx)
		if err != nil {
			return err
		}
		c.Mode = mode
	case "systemd":
		if err := userSystemd(ctx, "show", "--property=Version"); err != nil {
			return err
		}
	case "background":
	default:
		return errors.New("use --mode auto, systemd or background")
	}
	if c.Mode == "systemd" {
		file, err := unitPath(dir)
		if err != nil {
			return err
		}
		if _, err = verifiedUnit(dir); err != nil {
			return err
		}
		exe, args, err := serviceCommand(dir, *c, rand.Text())
		if err != nil {
			return err
		}
		if _, err = serviceUnit(exe, args); err != nil {
			return err
		}
		if err = probePublication(filepath.Dir(file)); err != nil {
			return fmt.Errorf("cannot publish user unit: %w", err)
		}
	}
	if err := probePublication(dir); err != nil {
		return fmt.Errorf("cannot publish Hub configuration: %w", err)
	}
	f, err := logFile(dir, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return err
	}
	return f.Close()
}

func serviceCommand(dir string, c serviceConfig, id string) (string, []string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	if c.Listen == "" {
		return "", nil, errors.New("expected a listener or off")
	}
	args := []string{"hub", "--service-id", id, "--dir", dir, "--listen", c.Listen, "--bin-dir", withDefaultBin(c).Bin, "--service-log"}
	if c.SSH != "" {
		args = append(args, "--ssh-config", c.SSH)
	}
	return exe, args, nil
}

func startService(ctx context.Context, dir string, c, previous serviceConfig, enabled string, enableLogin bool) error {
	if hubLocked(dir) {
		return errors.New("Hub directory in use; inspect status before restarting")
	}
	id := rand.Text()
	exe, args, err := serviceCommand(dir, c, id)
	if err != nil {
		return err
	}
	if c.Mode == "systemd" {
		if err = installUnit(ctx, dir, exe, args, c, enableLogin); err != nil {
			return err
		}
	} else {
		cmd := exec.Command(exe, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Dir = dir
		f, e := logFile(dir, os.O_CREATE|os.O_WRONLY|os.O_APPEND)
		if e != nil {
			return e
		}
		defer f.Close()
		cmd.Stdout = f
		cmd.Stderr = f
		if err = launchBackground(ctx, dir, c, previous, enabled, writeJSON, cmd.Start); err != nil {
			return err
		}
		go cmd.Wait()
	}
	return waitService(ctx, dir, id)
}

func unitEnablement(ctx context.Context, unit string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "systemctl", "--user", "is-enabled", unit).Output()
	state := strings.TrimSpace(string(out))
	var exit *exec.ExitError
	if (err == nil && (state == "enabled" || state == "enabled-runtime")) ||
		(state == "disabled" && errors.As(err, &exit) && exit.ExitCode() == 1) {
		return state, nil
	}
	return "", fmt.Errorf("cannot verify login enablement of %s (%q, %v)", unit, state, err)
}

func restoreEnablement(ctx context.Context, unit, previous string) error {
	if state, err := unitEnablement(ctx, unit); err == nil && state == previous {
		return nil
	}
	args := []string{"enable", unit}
	if previous == "enabled-runtime" {
		args = []string{"enable", "--runtime", unit}
	}
	restore := userSystemd(ctx, args...)
	state, err := unitEnablement(ctx, unit)
	if err != nil || state != previous {
		return errors.Join(errors.New("login enablement rollback unconfirmed; check systemctl --user is-enabled "+unit), restore, err)
	}
	return nil
}

func disableLogin(ctx context.Context, unit, enabled string) error {
	if enabled == "disabled" {
		return nil
	}
	args := []string{"disable", unit}
	if enabled == "enabled-runtime" {
		args = []string{"disable", "--runtime", unit}
	}
	if err := userSystemd(ctx, args...); err != nil {
		return err
	}
	// A successful disable can leave another enablement in place.
	state, err := unitEnablement(ctx, unit)
	if err != nil {
		return err
	}
	if state != "disabled" {
		return fmt.Errorf("%s still %s after disable; check user service before changing mode", unit, state)
	}
	return nil
}

// Roll back only a definite pre-launch failure. After Start succeeds the
// detached service owns the new configuration, even if the CLI is cancelled.
func launchBackground(ctx context.Context, dir string, c, previous serviceConfig, enabled string, publish func(string, any) error, start func() error) error {
	file := filepath.Join(dir, "service.json")
	prior, readErr := os.ReadFile(file)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	var unit string
	if previous.usesUserUnit() && enabled != "disabled" {
		path, err := unitPath(dir)
		if err != nil {
			return err
		}
		unit = filepath.Base(path)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.PendingDisable = unit != ""
	err := publish(file, c)
	if !replacementVisible(err) {
		return err
	}
	// Do not change login enablement until the replacement is durable.
	disable := err == nil && unit != ""
	if disable {
		err = disableLogin(ctx, unit, enabled)
		if err == nil {
			c.PendingDisable = false
			err = publish(file, c)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = start()
	}
	if err == nil {
		return nil
	}
	var restore error
	if readErr == nil {
		restore = writeAtomic(file, prior, 0600)
	} else if restore = os.Remove(file); restore == nil {
		restore = syncDirectory(dir)
	}
	// Retrying an interrupted switch must never re-enable the old unit.
	if disable && previous.Mode == "systemd" && replacementVisible(restore) {
		restore = errors.Join(restore, restoreEnablement(context.WithoutCancel(ctx), unit, enabled))
	}
	if restore != nil {
		return errors.Join(err, fmt.Errorf("background launch rollback unconfirmed: %w", restore))
	}
	return err
}

func defaultDir() string {
	if s := os.Getenv("REMOTE_DEV_DIR"); s != "" {
		return s
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return ""
	}
	return filepath.Join(home, ".remote-dev-hub")
}
func serviceCLI(ctx context.Context, op string, args []string) error {
	flags := flag.NewFlagSet(op, flag.ContinueOnError)
	dir := flags.String("dir", defaultDir(), "private Hub directory")
	var host string
	var force, fix, resetSSH bool
	var updates serviceConfig
	if op == "start" || op == "restart" {
		flags.StringVar(&updates.Mode, "mode", "", "auto, systemd or background")
		flags.StringVar(&updates.Listen, "listen", "", "reverse endpoint (default off)")
		flags.StringVar(&updates.Bin, "bin-dir", "", "release directory")
		flags.StringVar(&updates.SSH, "ssh-config", "", "OpenSSH configuration")
		flags.BoolVar(&resetSSH, "reset-ssh-config", false, "restore default OpenSSH configuration for aliases")
	}
	if op == "stop" || op == "restart" {
		flags.BoolVar(&force, "force", false, "explicitly terminate all sessions and tasks")
	}
	if op == "doctor" {
		flags.StringVar(&host, "host", "", "registered host")
		flags.BoolVar(&fix, "start", false, "start a stopped Hub using its saved listener and service configuration, then recheck")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	var empty string
	flags.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			empty = f.Name
		}
	})
	if empty != "" {
		return fmt.Errorf("--%s must not be empty", empty)
	}
	if resetSSH && updates.SSH != "" {
		return errors.New("use either --ssh-config or --reset-ssh-config")
	}
	if flags.NArg() != 0 || *dir == "" || host != "" && !validHost(host) {
		return errors.New(usage)
	}
	d, err := privateDirPath(*dir, false)
	if err != nil {
		return fmt.Errorf("verify Hub directory or run init first: %w", err)
	}
	if err = checkDir(d); err != nil {
		return err
	}
	d = hubSocketDir(d)
	if op == "logs" {
		f, e := logFile(d, os.O_RDONLY)
		if e != nil {
			return e
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil {
			return e
		}
		if _, e = f.Seek(max(0, st.Size()-65536), io.SeekStart); e != nil {
			return e
		}
		_, e = io.CopyN(os.Stdout, f, min(st.Size(), 65536))
		return e
	}
	// A different Hub directory has its own transition lock, but can
	// use this same managed release. Keep the shared lock through
	// preflight and handoff until the new Hub holds its own reference.
	var installation, selection *os.File
	if op == "start" || op == "restart" || fix {
		installation, err = holdInstallation()
		if err != nil {
			return err
		}
		if installation != nil {
			defer installation.Close()
		}
	}
	if op == "start" || op == "restart" || op == "stop" || fix {
		lock, e := lockTransition(d)
		if e != nil {
			return e
		}
		defer lock.Close()
	}
	if op == "status" {
		return printStatus(ctx, d)
	}
	if err = recoverUnit(ctx, d, op == "doctor"); err != nil {
		return err
	}
	var c serviceConfig
	if op != "doctor" {
		c = serviceConfig{Mode: "auto", Listen: "off"}
	}
	if err = loadJSON(filepath.Join(d, "service.json"), &c); err != nil && !os.IsNotExist(err) {
		return err
	}
	if op == "stop" {
		if err = stopService(ctx, d, force, c); err != nil || !c.PendingDisable {
			return err
		}
		// Finish only the disable authorized by the interrupted switch.
		// A normal systemd stop preserves the user's login settings.
		name, err := requiredUnit(ctx, d, beforeUnitStart, 0)
		if err != nil {
			return err
		}
		enabled, err := unitEnablement(ctx, name)
		if err != nil {
			return err
		}
		if err = disableLogin(ctx, name, enabled); err != nil {
			return err
		}
		c.PendingDisable = false
		return writeJSON(filepath.Join(d, "service.json"), c)
	}
	if op == "start" || op == "restart" || fix {
		bin := c.Bin
		if updates.Bin != "" {
			bin = updates.Bin
		}
		selection, err = holdRelease(bin)
		if err != nil {
			return err
		}
		if selection != nil {
			defer selection.Close()
		}
	}
	if op == "doctor" {
		if c.PendingDisable {
			return errors.New("interrupted switch to background; check status and sessions, then run stop or retry start --mode background")
		}
		if fix && !hubLocked(d) {
			if c.Listen == "" || (c.Mode != "systemd" && c.Mode != "background") {
				return errors.New("no saved Hub service settings to restore; explicitly choose start --mode and --listen")
			}
			if err = prepareService(ctx, d, &c); err != nil {
				return err
			}
			if c.Mode == "systemd" {
				if err = rememberUnitLocation(d, installation, selection); err != nil {
					return err
				}
			}
			if err = startService(ctx, d, c, c, "", false); err != nil {
				return err
			}
		}
		return diagnose(ctx, d, host)
	}
	if op == "start" || op == "restart" {
		previous := c
		c.PendingDisable = false
		// An existing user service needs a working manager even to
		// disable it. Only an explicit background choice can do that.
		if updates.Mode != "" && !(updates.Mode == "auto" && previous.Mode == "systemd") {
			c.Mode = updates.Mode
		}
		if updates.Listen != "" {
			c.Listen = updates.Listen
		}
		if resetSSH {
			c.SSH = ""
		} else if updates.SSH != "" {
			c.SSH, err = deploymentPath(updates.SSH)
			if err != nil {
				return err
			}
		}
		if updates.Bin != "" {
			c.Bin, err = deploymentPath(updates.Bin)
			if err != nil {
				return err
			}
		}
		if c.Mode != "auto" && c.Mode != "systemd" && c.Mode != "background" {
			return errors.New("use --mode auto, systemd or background")
		}
		if err = prepareService(ctx, d, &c); err != nil {
			return err
		}
		var enabled string
		if previous.usesUserUnit() {
			if userSystemd(ctx, "show", "--property=Version") != nil {
				return errors.New("cannot verify previous user unit; check the user manager before restarting")
			}
			unit, err := verifiedUnit(d)
			if err != nil {
				return err
			}
			if unit == "" && (previous.PendingDisable || c.Mode != "systemd" || hubLocked(d)) {
				return errors.New("previous user unit missing; check service configuration before restarting")
			}
			if c.Mode == "background" {
				enabled, err = unitEnablement(ctx, filepath.Base(unit))
				if err != nil {
					return err
				}
			}
		}
		if op == "restart" && !previous.usesUserUnit() && c.Mode == "systemd" {
			// A disabled unit from an earlier transition may still have
			// an override. Check it before giving up the background Hub.
			file, command, err := verifiedUnitCommand(d)
			if err != nil {
				return err
			}
			if file == "" {
				file, err = unitPath(d)
				if err != nil {
					return err
				}
			}
			if err = checkManagerUnit(ctx, file, beforeUnitInstall, 0, command...); err != nil {
				return err
			}
		}
		if previous.usesUserUnit() || c.Mode == "systemd" {
			if err = rememberUnitLocation(d, installation, selection); err != nil {
				return err
			}
		}
		if op == "restart" {
			if err = stopService(ctx, d, force, previous); err != nil {
				return err
			}
		}
		if previous.usesUserUnit() && c.Mode == "background" {
			// Only an explicit restart above may stop the old service.
			// A pending auto-restart can leave the Hub directory unlocked.
			if _, err = requiredUnit(ctx, d, beforeUnitStart, 0); err != nil {
				return err
			}
		}
		if err = startService(ctx, d, c, previous, enabled, true); err != nil {
			return err
		}
	}
	return printStatus(ctx, d)
}
func printStatus(ctx context.Context, d string) error {
	state, e := hubState(ctx, d)
	if e != nil {
		return fmt.Errorf("Hub unavailable; run remote-dev doctor: %w", e)
	}
	return json.NewEncoder(os.Stdout).Encode(state)
}
func withDefaultBin(c serviceConfig) serviceConfig {
	if c.Bin == "" {
		if exe, e := os.Executable(); e == nil {
			c.Bin = filepath.Dir(filepath.Dir(exe))
		}
	}
	return c
}
func diagnose(ctx context.Context, dir, host string) error {
	fmt.Printf("CLI %s linux/%s\n", version, runtime.GOARCH)
	status, e := hubState(ctx, dir)
	if e != nil {
		return fmt.Errorf("verify service status and permissions; if stopped, review the saved listener before doctor --start: %w", e)
	}
	fmt.Printf("Hub %s pid=%d listener=%s\n", status.Version, status.PID, status.Listener)
	var issues []error
	if err := checkCompatibility(ctx, dir); err != nil {
		issues = append(issues, err)
	} else {
		fmt.Println("MCP handshake OK")
	}
	if status.Build == "" || status.Build != runningDigest() {
		issues = append(issues, errors.New("CLI and Hub builds differ; review sessions before restart"))
	}
	hashes, err := releaseBuilds(status.Bin, status.Version, status.Build)
	if err != nil {
		issues = append(issues, err)
	}
	list, e := admin(ctx, dir, adminRequest{Operation: "device-list"})
	if e != nil {
		return e
	}
	sessions, e := admin(ctx, dir, adminRequest{Operation: "list"})
	if e != nil {
		return e
	}
	found := false
	for _, d := range list.Devices {
		if host != "" && host != d.Host {
			continue
		}
		found = true
		fmt.Printf("%s route=%s state=%s online=%t authorized=%t version=%q\n", d.Host, d.Route, d.State, d.Online, d.Authorized, d.Version)
		if !d.active() {
			issues = append(issues, fmt.Errorf("%s: inspect device registration", d.Host))
			continue
		}
		if d.Route == reverseRoute {
			fmt.Printf("certificate expires %s\n", time.Unix(d.Expires, 0).UTC())
			if d.expired() {
				issues = append(issues, fmt.Errorf("%s: certificate expired; check rotation and pairing", d.Host))
			}
			if !d.Online {
				issues = append(issues, fmt.Errorf("%s: check reverse listener, network and Worker logs", d.Host))
			}
		} else if !d.Online && d.Authorized {
			issues = append(issues, fmt.Errorf("%s: check SSH availability, host key and login", d.Host))
		}
		if d.PendingBuild != nil {
			issues = append(issues, fmt.Errorf("%s: upgrade persistence unconfirmed; verify the running build and reconnect to confirm synchronization", d.Host))
		}
		if d.Online && hashes[d.Arch] != "" && hashes[d.Arch] != d.Build {
			issues = append(issues, fmt.Errorf("%s: Worker build differs from release, review device upgrade", d.Host))
		} else if d.Version != "" && d.Version != version {
			issues = append(issues, fmt.Errorf("%s: review device upgrade", d.Host))
		}
		if !d.Authorized {
			fmt.Println("no project authorized; inspect session open options")
		}
		for _, s := range sessions.Sessions {
			if s.Host != d.Host {
				continue
			}
			fmt.Printf("session %s %s %s projects=%v last=%s\n", s.ID, s.State, s.Access, workspace.SortedNames(s.Projects), s.LastActivity.UTC())
			if s.State == "online" {
				probe, e := admin(ctx, dir, adminRequest{Operation: "inspect", ID: s.ID})
				if e != nil {
					issues = append(issues, fmt.Errorf("%s: session %s: %w", d.Host, s.ID, e))
				} else if len(probe.Running) > 0 {
					fmt.Printf("upgrade blocked by running tasks or terminals %v\n", probe.Running)
				}
			} else {
				issues = append(issues, fmt.Errorf("%s: session %s: check session connectivity and authorized directories", d.Host, s.ID))
			}
		}
	}
	if host != "" && !found {
		issues = append(issues, errors.New("unknown host; check device list"))
	}
	return errors.Join(issues...)
}

// Select the same socket directory for services, management and MCP.
// A short ancestor alias may be required by sockaddr_un. Unit identity
// uses the physical directory independently of this socket address.
func hubSocketDir(dir string) string {
	if physical, err := filepath.EvalSymlinks(dir); err == nil && len(filepath.Join(physical, socketName)) < 108 {
		return physical
	}
	return dir
}

// Preflight must leave stale sockets in place until the Hub owns the lock.
func checkLocalSocket(path string) error {
	st, statErr := os.Lstat(path)
	if statErr != nil {
		return statErr
	}
	if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return syscall.EADDRINUSE
	}
	conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
	if dialErr == nil {
		conn.Close()
		return syscall.EADDRINUSE
	}
	if !errors.Is(dialErr, syscall.ECONNREFUSED) {
		return dialErr
	}
	current, statErr := os.Lstat(path)
	if statErr != nil || !os.SameFile(st, current) {
		return syscall.EADDRINUSE
	}
	return nil
}

// The caller owns the Hub directory lock. A crash can leave kernel socket
// names behind. Only remove a dead Unix stream socket at our reserved path.
func listenLocal(dir, name string) (net.Listener, error) {
	path := filepath.Join(hubSocketDir(dir), name)
	l, e := net.Listen("unix", path)
	if !errors.Is(e, syscall.EADDRINUSE) || checkLocalSocket(path) != nil {
		return l, e
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	return net.Listen("unix", path)
}
