package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReservedSocketRecovery(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, dialogSocket)
	l, err := listenLocal(d, dialogSocket)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	if _, err = listenLocal(d, dialogSocket); err == nil {
		t.Fatal("replaced live socket")
	}
	l.Close()
	l, err = listenLocal(d, dialogSocket)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err = os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = listenLocal(d, dialogSocket); err == nil {
		t.Fatal("replaced non-socket")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatal("lost ordinary file")
	}
}

func TestReservedSocketPreflight(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	prepare := func() error {
		return prepareService(t.Context(), dir, &serviceConfig{Mode: "background", Listen: "off"})
	}
	for _, name := range []string{socketName, adminName, dialogSocket} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := prepare(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("missed reserved file %s: %v", name, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
			t.Fatal("preflight damaged reserved file", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		if err := prepare(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("missed live socket %s: %v", name, err)
		}
		l.Close()
		if err := prepare(); err != nil {
			t.Fatal("stale socket blocked recovery", err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatal("preflight removed the stale socket", err)
		}
	}
}

func TestServiceUnitArguments(t *testing.T) {
	b, err := serviceUnit("/home/dev user/remote-dev", []string{"--dir", "/a/$id%u"})
	if err != nil || !strings.Contains(string(b), "\nKillMode=mixed\n") || !strings.Contains(string(b), `ExecStart=:"/home/dev user/remote-dev" "--dir" "/a/$id%%u"`) {
		t.Fatal(string(b), err)
	}
	if _, err = serviceUnit("/bin/test", []string{"bad\nargs"}); err == nil {
		t.Fatal("accepted multiline argument")
	}
}

func TestManagedUnitLocationFollowsRelease(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "unit directory"))
	arch := filepath.Join(base, "version", "amd64")
	if err := os.MkdirAll(arch, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("version", filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	guard := filepath.Join(base, ".remote-dev-use")
	if err := os.WriteFile(guard, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(guard, filepath.Join(arch, ".remote-dev-use")); err != nil {
		t.Fatal(err)
	}
	lock, err := holdSelection(filepath.Join(base, "current", "amd64"))
	if err != nil || lock == nil {
		t.Fatal("missing release lock", err)
	}
	defer lock.Close()
	dir := t.TempDir()
	if err := rememberUnitLocation(dir, nil, lock, lock); err != nil {
		t.Fatal(err)
	}
	unit, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(base, ".remote-dev-unit-"+digest([]byte(unit)))
	if data, err := os.ReadFile(record); err != nil || string(data) != unit {
		t.Fatal("missing or incorrect unit location", string(data), err)
	}
	if err := os.Symlink(arch, filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ cwd, release string }{
		{filepath.Dir(arch), "."}, {arch, ".."}, {base, "alias/.."},
	} {
		t.Chdir(tc.cwd)
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
		relative, err := holdSelection(tc.release + "/amd64")
		if err != nil || relative == nil {
			t.Fatal(tc, err)
		}
		err = rememberUnitLocation(dir, relative)
		relative.Close()
		if err != nil {
			t.Error(tc, err)
		}
		if data, err := os.ReadFile(record); err != nil || string(data) != unit {
			t.Fatal("relative lock did not register in the installation", tc, err)
		}
	}
	if err := os.Remove(guard); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guard, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := rememberUnitLocation(dir, lock); err == nil {
		t.Fatal("accepted a different installation lock")
	}
}

func TestServiceTransitionPreflight(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := serviceCLI(t.Context(), "start", []string{"--dir", dir, "--mode", "background"}); e == nil || !strings.Contains(e.Error(), "initialization") {
		t.Fatal("accepted empty Hub", e)
	}
	if _, e := os.Stat(filepath.Join(dir, "service.json")); !os.IsNotExist(e) {
		t.Fatal("wrote service state before validation")
	}
	lock, e := lockTransition(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if _, e = lockTransition(dir); e == nil {
		t.Fatal("concurrent start allowed")
	}
}

func TestCompatibilityChecksDialogSocket(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	if e := checkCompatibility(ctx, h.r.dir); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(h.r.dir, dialogSocket)); e != nil {
		t.Fatal(e)
	}
	if e := checkCompatibility(ctx, h.r.dir); e == nil || !strings.Contains(e.Error(), dialogSocket) {
		t.Fatal("missed broken dialog socket", e)
	}
	for _, option := range []string{"mode", "bin-dir", "listen", "ssh-config"} {
		if e := serviceCLI(ctx, "restart", []string{"--dir", h.r.dir, "--" + option, ""}); e == nil || !strings.Contains(e.Error(), "must not be empty") {
			t.Fatal(option, e)
		}
	}
	if _, e := hubState(ctx, h.r.dir); e != nil {
		t.Fatal("stopped before validating", e)
	}
}

func TestUnitRestoredOnPublicationFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PATH", dir)
	stub := filepath.Join(dir, "systemctl")
	unit, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(unit), 0700); err != nil {
		t.Fatal(err)
	}
	previous, err := serviceUnit("/original", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	original := string(previous)
	if err = os.WriteFile(unit, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIT", unit)
	t.Setenv("TEST_HUB", dir)
	for _, stage := range []string{"reload", "fragment", "program", "directory", "config"} {
		t.Setenv("STAGE", stage)
		code := `#!/bin/sh
if [ "$2" = show ]; then
  path="$UNIT"
  if [ "$STAGE" = fragment ] && ! /bin/grep -q original "$UNIT"; then path="$0"; fi
  echo LoadState=loaded
  echo ActiveState=inactive
  echo FragmentPath="$path"
  exe=/example
  dir="$TEST_HUB"
  if [ "$STAGE" = program ]; then exe=/obsolete; fi
  if [ "$STAGE" = directory ]; then dir=/other; fi
  echo "ExecStart={ path=$exe ; argv[]=$exe hub --dir $dir ; }"
elif [ "$STAGE" = reload ]; then
  exit 1
fi
`
		if stage == "config" {
			if err := os.Mkdir(filepath.Join(dir, "service.json"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err = os.WriteFile(stub, []byte(code), 0700); err != nil {
			t.Fatal(err)
		}
		if err = installUnit(t.Context(), dir, "/example", []string{"hub", "--dir", dir}, serviceConfig{}, true); err == nil {
			t.Fatal("publication succeeded", stage)
		}
		if stage == "program" || stage == "directory" {
			if !strings.Contains(err.Error(), "expected Hub command") {
				t.Fatal("missed overridden command", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "service.json")); !os.IsNotExist(err) {
				t.Fatal("published before verifying the command", err)
			}
		}
		if stage == "fragment" && !strings.Contains(err.Error(), "XDG_CONFIG_HOME") {
			t.Fatal("missed loaded unit mismatch", err)
		}
		if data, err := os.ReadFile(unit); err != nil || string(data) != original {
			t.Fatal("failed transition changed the user unit", err)
		}
	}
}

func TestExplicitServicePathsCheckedBeforeStop(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--bin-dir", "--ssh-config"} {
		err := serviceCLI(t.Context(), "restart", []string{"--mode", "background", "--dir", dir, flag, filepath.Join(dir, "absent")})
		if err == nil || !strings.Contains(err.Error(), flag) {
			t.Fatal("invalid path accepted", flag, err)
		}
		if _, err = os.Stat(filepath.Join(dir, "service.json")); !os.IsNotExist(err) {
			t.Fatal("invalid path persisted")
		}
	}
}

func TestPreviousHubSocketLength(t *testing.T) {
	base := t.TempDir()
	if len(base) >= 95 {
		t.Skip("test parent exceeds the supported socket path")
	}
	dir := filepath.Join(base, strings.Repeat("x", 95-len(base)))
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	h, err := startHub(t.Context(), dir, "off", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if err = checkCompatibility(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
}

func TestShortAliasForLongHubPath(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, strings.Repeat("x", 110))
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "a")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(alias, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	h, err := startHub(t.Context(), dir, "off", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if err = serviceCLI(t.Context(), "status", []string{"--dir", dir}); err != nil {
		t.Fatal(err)
	}
	a, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := unitPath(filepath.Join(real, "hub"))
	if err != nil || a != b {
		t.Fatal("directory identity changed between aliases", err)
	}
}

func TestFailedBackgroundPublicationKeepsEnablement(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PATH", dir)
	t.Setenv("CALLS", filepath.Join(dir, "calls"))
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\necho called > \"$CALLS\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	previous := serviceConfig{Mode: "systemd", Listen: "off"}
	replacement := serviceConfig{Mode: "background", Listen: "off"}
	file := filepath.Join(dir, "service.json")
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	if err := launchBackground(t.Context(), dir, replacement, previous, "enabled", writeJSON, unexpectedLaunch(t)); err == nil {
		t.Fatal("published over a directory")
	}
	if _, err := os.Stat(os.Getenv("CALLS")); !os.IsNotExist(err) {
		t.Fatal("changed enablement before publication")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(file, previous); err != nil {
		t.Fatal(err)
	}
	if err := launchBackground(t.Context(), dir, replacement, previous, "enabled", writeJSON, unexpectedLaunch(t)); err == nil {
		t.Fatal("ignored failed disable")
	}
	var got serviceConfig
	if err := loadJSON(file, &got); err != nil || got != previous {
		t.Fatal("lost prior selection", got, err)
	}
}

func TestUnavailableListenerPreservesHub(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	dir := h.r.dir
	if err := checkListener(ctx, dir, h.ingress.Addr().String()); err != nil {
		t.Fatal("cannot reuse the Hub listener", err)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	err = serviceCLI(ctx, "restart", []string{"--dir", dir, "--listen", busy.Addr().String(), "--mode", "background"})
	if err == nil || !strings.Contains(err.Error(), "--listen") {
		t.Fatal("accepted occupied listener", err)
	}
	if _, err = hubState(ctx, dir); err != nil {
		t.Fatal("original Hub stopped", err)
	}
	if _, err = os.Stat(filepath.Join(dir, "service.json")); !os.IsNotExist(err) {
		t.Fatal("persisted unavailable listener", err)
	}
}

func TestStopRequiresSelectedUserUnit(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := writeJSON(filepath.Join(dir, "service.json"), serviceConfig{Mode: "systemd", Listen: "off"}); err != nil {
		t.Fatal(err)
	}
	if err := serviceCLI(t.Context(), "stop", []string{"--dir", dir}); err == nil || !strings.Contains(err.Error(), "unit missing") {
		t.Fatal("unverified pending restart reported as stopped", err)
	}
}

func TestServiceWildcardListenerIdentity(t *testing.T) {
	if !sameListener(":9443", "[::]:9443") || !sameListener(":9443", "0.0.0.0:9443") ||
		sameListener(":9443", "127.0.0.1:9443") || sameListener(":9443", "[::]:9444") {
		t.Fatal("listener identity mismatch")
	}
}

func TestUnitDirectoryPreflight(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	base := t.TempDir()
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	if err := os.WriteFile(filepath.Join(base, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "systemd", "user")
	if os.Geteuid() == 0 {
		// A read-only kernel directory also refuses creation by root.
		if err := os.Mkdir(filepath.Dir(dir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/proc", dir); err != nil {
			t.Fatal(err)
		}
	} else if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		t.Fatal(err)
	} else if err := os.Mkdir(dir, 0500); err != nil {
		t.Fatal(err)
	}
	err := serviceCLI(ctx, "restart", []string{"--dir", h.r.dir, "--mode", "systemd"})
	if err == nil || !strings.Contains(err.Error(), "cannot publish user unit") {
		t.Fatal("expected publication error", err)
	}
	if _, err = hubState(ctx, h.r.dir); err != nil {
		t.Fatal("stopped original Hub", err)
	}
}

func TestDisableFailureRestoresLoginState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	state := filepath.Join(dir, "state")
	t.Setenv("STATE", state)
	const stub = `#!/bin/sh
case "$2" in
  is-enabled) read value < "$STATE"; echo "$value"; test "$value" != disabled ;;
  disable) echo disabled > "$STATE"; exit 1 ;;
  enable) test "$FAIL_RESTORE" != yes || exit 1
    if test "$3" = --runtime; then echo enabled-runtime > "$STATE"; else echo enabled > "$STATE"; fi ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	for _, prior := range []string{"enabled", "enabled-runtime"} {
		for _, fail := range []string{"yes", "no"} {
			t.Setenv("FAIL_RESTORE", fail)
			if err := os.WriteFile(state, []byte(prior+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			previous := serviceConfig{Mode: "systemd", Listen: "off"}
			file := filepath.Join(dir, "service.json")
			if err := writeJSON(file, previous); err != nil {
				t.Fatal(err)
			}
			err := launchBackground(t.Context(), dir, serviceConfig{Mode: "background", Listen: "off"}, previous, prior, writeJSON, unexpectedLaunch(t))
			if err == nil || strings.Contains(err.Error(), "rollback unconfirmed") != (fail == "yes") {
				t.Fatal("wrong rollback result", prior, fail, err)
			}
			var got serviceConfig
			if err = loadJSON(file, &got); err != nil || got != previous {
				t.Fatal("configuration not restored", got, err)
			}
			if data, e := os.ReadFile(state); e != nil || (strings.TrimSpace(string(data)) == prior) != (fail == "no") {
				t.Fatal(prior, fail, string(data), e)
			}
		}
	}
}

func TestReadOnlyHubBeforeRestart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a 0500 directory")
	}
	ctx, _, h := newSessionTest(t)
	dir := h.r.dir
	for _, name := range []string{"service.lock", "hub.log"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	err := serviceCLI(ctx, "restart", []string{"--dir", dir, "--mode", "background"})
	if err == nil || !strings.Contains(err.Error(), "cannot publish Hub configuration") {
		t.Fatal("missing preflight failure", err)
	}
	if _, err = hubState(ctx, dir); err != nil {
		t.Fatal("stopped original service", err)
	}
}

func TestSavedReleaseCheckedBeforeRestartAndRepair(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	for _, op := range []string{"restart", "doctor"} {
		dir := h.r.dir
		args := []string{"--dir", dir}
		if op == "doctor" {
			dir = filepath.Join(t.TempDir(), "stopped")
			if err := initHub(dir, defaultLife); err != nil {
				t.Fatal(err)
			}
			args = []string{"--dir", dir, "--start"}
		}
		stale := serviceConfig{Mode: "background", Listen: "off", Bin: filepath.Join(dir, "removed")}
		file := filepath.Join(dir, "service.json")
		if err := writeJSON(file, stale); err != nil {
			t.Fatal(err)
		}
		if err := serviceCLI(ctx, op, args); err == nil || !strings.Contains(err.Error(), "--bin-dir") {
			t.Fatal(op, err)
		}
		var got serviceConfig
		if err := loadJSON(file, &got); err != nil || got != stale {
			t.Fatal("configuration changed", got, err)
		}
		if hubLocked(dir) != (op == "restart") {
			t.Fatal("unexpected service state", op)
		}
	}
}

func TestDoctorVerifiesSavedUnitBeforeRepair(t *testing.T) {
	base := t.TempDir()
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	if err := os.WriteFile(filepath.Join(base, "systemctl"), []byte("#!/bin/sh\ntest \"$2\" = show\n"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dir, "service.json"), serviceConfig{Mode: "systemd", Listen: "off"}); err != nil {
		t.Fatal(err)
	}
	file, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	old, err := serviceUnit("/old", []string{"hub", "--dir", other})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err = serviceCLI(t.Context(), "doctor", []string{"--dir", dir, "--start"}); err == nil || !strings.Contains(err.Error(), "another Hub") {
		t.Fatal("unexpected repair", err)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != string(old) {
		t.Fatal("replaced a different service", err)
	}
}

func TestDoctorStartRequiresSavedSettings(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("PATH", base)
	file := filepath.Join(dir, "service.json")
	for _, payload := range []string{"", "null", "{}", `{"mode":"systemd"}`, `{"listen":"off"}`} {
		if payload != "" {
			if err := os.WriteFile(file, []byte(payload), 0600); err != nil {
				t.Fatal(err)
			}
		}
		err := serviceCLI(t.Context(), "doctor", []string{"--dir", dir, "--start"})
		if err == nil || !strings.Contains(err.Error(), "start --mode") || hubLocked(dir) {
			t.Fatal("unexpected repair", payload, err)
		}
		got, err := os.ReadFile(file)
		if payload == "" && !os.IsNotExist(err) || string(got) != payload {
			t.Fatal("repair wrote new settings", err)
		}
	}
}

func TestAutoManagerFailure(t *testing.T) {
	base := t.TempDir()
	t.Setenv("PATH", base)
	check := func(want string) {
		t.Helper()
		if mode, err := autoServiceMode(t.Context()); mode != want || (err == nil) != (want != "") {
			t.Fatalf("mode %q, error %v, want %q", mode, err, want)
		}
	}
	check("background") // systemctl not installed
	stub := `#!/bin/sh
test "$LC_ALL" = C || exit 2
echo "$DETAIL" >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	for detail, mode := range map[string]string{
		"Failed to connect to bus: No such file or directory": "background",
		"Failed to connect to user scope bus via local transport: No medium found (consider using --machine=<user>@.host --user to connect to bus of other user)": "background",
		"Failed to connect to bus: Permission denied":    "",
		"Failed to connect to bus: Connection timed out": "",
		"": "",
	} {
		t.Setenv("DETAIL", detail)
		check(mode)
	}
}

func TestCanceledAutoProbeCannotPublish(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", base)
	t.Setenv("PROBE", filepath.Join(base, "probe"))
	if err := os.WriteFile(filepath.Join(base, "systemctl"), []byte("#!/bin/sh\n: > \"$PROBE\"\nexec /bin/sleep 20\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	config := serviceConfig{Mode: "auto", Listen: "off"}
	done := make(chan error, 1)
	go func() { done <- prepareService(ctx, dir, &config) }()
	wait, stop := context.WithTimeout(t.Context(), toolTimeout)
	defer stop()
	if err := waitForMarker(wait, os.Getenv("PROBE")); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation selected another mode", err)
	}
	if err := launchBackground(ctx, dir, serviceConfig{Mode: "background", Listen: "off"}, serviceConfig{}, "", writeJSON, unexpectedLaunch(t)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "service.json")); !os.IsNotExist(err) {
		t.Fatal("canceled start published configuration", err)
	}
}

func TestSystemdPendingRestartBlocksReplacement(t *testing.T) {
	base := t.TempDir()
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	dir := filepath.Join(base, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	original := serviceConfig{Mode: "systemd", Listen: "off"}
	if err := writeJSON(filepath.Join(dir, "service.json"), original); err != nil {
		t.Fatal(err)
	}
	stub := `#!/bin/sh
if [ "$2" = is-enabled ]; then echo enabled; exit 0; fi
test "$2" = show || exit 1
echo LoadState=loaded
echo ActiveState=activating
echo FragmentPath="$UNIT"
`
	if err := os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	file, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIT", file)
	if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	unit, err := serviceUnit("/old", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, unit, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"start", "--listen", "127.0.0.1:0"}, {"doctor", "--start"}, {"start", "--mode", "background"}} {
		err = serviceCLI(t.Context(), args[0], append(args[1:], "--dir", dir))
		if err == nil || !strings.Contains(err.Error(), "activating") {
			t.Fatal(args, err)
		}
		var got serviceConfig
		if err = loadJSON(filepath.Join(dir, "service.json"), &got); err != nil || got != original {
			t.Fatal(got, err)
		}
		if data, e := os.ReadFile(file); e != nil || string(data) != string(unit) {
			t.Fatal("changed unit", e)
		}
	}
}

func TestRefuseStoppingDifferentLoadedUnit(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	dir := h.r.dir
	base := t.TempDir()
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	if err := writeJSON(filepath.Join(dir, "service.json"), serviceConfig{Mode: "systemd", Listen: "off"}); err != nil {
		t.Fatal(err)
	}
	file, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	alternate := filepath.Join(base, filepath.Base(file))
	if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := serviceUnit("/example", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, alternate} {
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OTHER", alternate)
	stub := `#!/bin/sh
if [ "$2" != show ]; then echo called > "$OTHER.called"; exit 1; fi
echo LoadState=loaded
echo ActiveState=active
echo FragmentPath="$OTHER"
`
	if err = os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"stop", "restart"} {
		if err = serviceCLI(ctx, op, []string{"--dir", dir}); err == nil || !strings.Contains(err.Error(), "XDG_CONFIG_HOME") {
			t.Fatal(op, err)
		}
		if _, err = hubState(ctx, dir); err != nil {
			t.Fatal("stopped before verifying identity", err)
		}
		if _, err = os.Stat(alternate + ".called"); !os.IsNotExist(err) {
			t.Fatal("sent an unverified command", err)
		}
	}
}

func TestManagerSearchPathBeforeStoppingBackgroundHub(t *testing.T) {
	ctx, _, h := newSessionTest(t)
	dir := h.r.dir
	base := t.TempDir()
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	stub := `#!/bin/sh
test "$2" = show || exit 1
if [ "$3" = --property=UnitPath ]; then echo /unrelated/systemd/user; exit 0; fi
echo LoadState=not-found
echo ActiveState=inactive
`
	if err := os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	previous := serviceConfig{Mode: "background", Listen: "off"}
	file := filepath.Join(dir, "service.json")
	if err := writeJSON(file, previous); err != nil {
		t.Fatal(err)
	}
	err := serviceCLI(ctx, "restart", []string{"--dir", dir, "--mode", "systemd"})
	if err == nil || !strings.Contains(err.Error(), "unit search path") {
		t.Fatal("missed wrong search path", err)
	}
	if _, err = hubState(ctx, dir); err != nil {
		t.Fatal("background service stopped", err)
	}
	var got serviceConfig
	if err = loadJSON(file, &got); err != nil || got != previous {
		t.Fatal(got, err)
	}
	if unit, err := verifiedUnit(dir); err != nil || unit != "" {
		t.Fatal("published inaccessible file", err)
	}

	// A previous systemd installation can be idle while the background
	// Hub is online. The main fragment still matches despite an override.
	unit, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	original, err := serviceUnit("/example", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(unit, original, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIT", unit)
	stub = `#!/bin/sh
test "$2" = show || exit 1
echo LoadState=loaded
echo ActiveState=inactive
echo FragmentPath="$UNIT"
echo 'ExecStart={ path=/example ; argv[]=/example hub --dir /other ; }'
`
	if err = os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	err = serviceCLI(ctx, "restart", []string{"--dir", dir, "--mode", "systemd"})
	if err == nil || !strings.Contains(err.Error(), "expected Hub command") {
		t.Fatal("did not reject conflicting override", err)
	}
	if status, err := hubState(ctx, dir); err != nil || status.Instance != h.instance {
		t.Fatal("lost the running Hub", err)
	}
	if err = loadJSON(file, &got); err != nil || got != previous {
		t.Fatal("changed background settings", got, err)
	}
	if data, err := os.ReadFile(unit); err != nil || string(data) != string(original) {
		t.Fatal("changed disabled unit", err)
	}
}

func TestStopFencesAutomaticRestart(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "hub")
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dir, "service.json"), serviceConfig{Mode: "systemd", Listen: "off"}); err != nil {
		t.Fatal(err)
	}
	file, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := serviceUnit("/example", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(base, "stopping")
	t.Setenv("UNIT", file)
	t.Setenv("MARKER", marker)
	t.Setenv("TEST_HUB", dir)
	stub := `#!/bin/sh
if [ "$2" = show ]; then
 echo LoadState=loaded
 echo ActiveState=activating
 echo MainPID="${SERVICE_PID:-0}"
 echo ExecStart="{ path=/example ; argv[]=/example hub --dir $TEST_HUB ; }"
 echo FragmentPath="$UNIT"
elif [ "$2" = stop ]; then
 : > "$MARKER"
 while [ ! -f "$MARKER.done" ]; do /bin/sleep .01; done
else
 exit 1
fi
`
	if err = os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), toolTimeout)
	defer cancel()
	t.Setenv("SERVICE_PID", "12345")
	for _, args := range [][]string{{"--dir", dir}, {"--dir", dir, "--force"}} {
		if err = serviceCLI(ctx, "stop", args); err == nil || !strings.Contains(err.Error(), "cannot match") {
			t.Fatal("accepted a different running Hub", err)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("stopped a different Hub", err)
		}
	}
	t.Setenv("SERVICE_PID", "0")
	t.Setenv("TEST_HUB", "/other")
	if err = serviceCLI(ctx, "stop", []string{"--dir", dir}); err == nil || !strings.Contains(err.Error(), "expected Hub command") {
		t.Fatal("stopped a different pending Hub", err)
	}
	t.Setenv("TEST_HUB", dir)
	done := make(chan error, 1)
	go func() { done <- serviceCLI(ctx, "stop", []string{"--dir", dir}) }()
	if err = waitForMarker(ctx, marker); err != nil {
		t.Fatal(err)
	}
	if h, err := startHub(ctx, dir, "off", "", ""); err == nil {
		h.close()
		t.Fatal("automatic restart admitted while stopping")
	} else if !strings.Contains(err.Error(), "already in use") {
		t.Fatal(err)
	}
	if err = os.WriteFile(marker+".done", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil || hubLocked(dir) {
		t.Fatal("stop did not release directory lock", err)
	}
}

func TestResetSSHConfigRequiresExplicitChoice(t *testing.T) {
	for _, op := range []string{"start", "restart"} {
		err := serviceCLI(t.Context(), op, []string{"--ssh-config", "/custom", "--reset-ssh-config"})
		if err == nil || !strings.Contains(err.Error(), "either") {
			t.Fatal(op, err)
		}
	}
}

func TestBackgroundLaunchFailureRestoresPriorSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	state := filepath.Join(dir, "enabled")
	t.Setenv("STATE", state)
	stub := `#!/bin/sh
case "$2" in
  is-enabled) read value < "$STATE"; echo "$value"; test "$value" != disabled ;;
  disable) echo disabled > "$STATE" ;;
  enable) if test "$3" = --runtime; then echo enabled-runtime > "$STATE"; else echo enabled > "$STATE"; fi ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "service.json")
	next := serviceConfig{Mode: "background", Listen: "off"}
	failure := errors.New("launch failed")
	if err := launchBackground(t.Context(), dir, next, serviceConfig{}, "", writeJSON, func() error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("created settings on failed first start", err)
	}
	for _, enabled := range []string{"enabled", "enabled-runtime", "disabled"} {
		previous := serviceConfig{Mode: "systemd", Listen: "127.0.0.1:0"}
		if err := writeJSON(file, previous); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(state, []byte(enabled+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		err := launchBackground(ctx, dir, next, previous, enabled, writeJSON, func() error {
			data, e := os.ReadFile(state)
			if e != nil || strings.TrimSpace(string(data)) != "disabled" {
				t.Fatal("expected disabled before start", e)
			}
			cancel()
			return failure
		})
		cancel()
		if err != failure {
			t.Fatal("launch error or rollback failure", err)
		}
		var got serviceConfig
		if e := loadJSON(file, &got); e != nil || got != previous {
			t.Fatal("previous service settings lost", got, e)
		}
		if data, e := os.ReadFile(state); e != nil || strings.TrimSpace(string(data)) != enabled {
			t.Fatal("lost login state", enabled, string(data), e)
		}
	}
}

func unexpectedLaunch(t *testing.T) func() error {
	return func() error {
		t.Fatal("start attempted after failed publication")
		return nil
	}
}

func TestBackgroundSyncFailureRestoresSettings(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "service.json")
	next := serviceConfig{Mode: "background", Listen: "off"}
	failSync := func(path string, value any) error {
		if err := writeJSON(path, value); err != nil {
			t.Fatal(err)
		}
		return errDirectorySync
	}
	for _, saved := range []string{"", `{"mode":"background","listen":"127.0.0.1:0"}`} {
		var previous serviceConfig
		if saved != "" {
			if err := os.WriteFile(file, []byte(saved), 0600); err != nil {
				t.Fatal(err)
			}
			if err := loadJSON(file, &previous); err != nil {
				t.Fatal(err)
			}
		}
		if err := launchBackground(t.Context(), dir, next, previous, "", failSync, unexpectedLaunch(t)); err != errDirectorySync {
			t.Fatal("lost sync error or failed rollback", err)
		}
		got, err := os.ReadFile(file)
		if saved == "" && !os.IsNotExist(err) || string(got) != saved {
			t.Fatal("unexpected settings after sync failure", string(got), err)
		}
	}
}

func TestRepairDoesNotEnableLogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	unit, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIT", unit)
	t.Setenv("ACTION", filepath.Join(dir, "action"))
	t.Setenv("TEST_HUB", dir)
	if err = os.MkdirAll(filepath.Dir(unit), 0700); err != nil {
		t.Fatal(err)
	}
	previous, err := serviceUnit("/existing", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(unit, previous, 0600); err != nil {
		t.Fatal(err)
	}
	control := `#!/bin/sh
case "$2" in
  show) echo LoadState=loaded; echo ActiveState=inactive; echo FragmentPath="$UNIT"
    echo "ExecStart={ path=/example ; argv[]=/example hub --dir $TEST_HUB ; }" ;;
  daemon-reload) ;;
  *) echo "$2 $3" > "$ACTION" ;;
esac
`
	if err = os.WriteFile(filepath.Join(dir, "systemctl"), []byte(control), 0700); err != nil {
		t.Fatal(err)
	}
	for _, enable := range []bool{true, false} {
		c := serviceConfig{Mode: "systemd", Listen: "off"}
		if err = installUnit(t.Context(), dir, "/example", []string{"hub", "--dir", dir}, c, enable); err != nil {
			t.Fatal(err)
		}
		want := "start " + filepath.Base(unit)
		if enable {
			want = "enable --now"
		}
		if data, err := os.ReadFile(os.Getenv("ACTION")); err != nil || strings.TrimSpace(string(data)) != want {
			t.Fatal("incorrect enablement action", want, string(data), err)
		}
	}
}

func TestBackgroundRequiresConfirmedDisablement(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	state := filepath.Join(dir, "state")
	t.Setenv("STATE", state)
	stub := `#!/bin/sh
case "$2" in
  is-enabled) read value < "$STATE"; echo "$value"; test "$value" != unknown ;;
  disable) echo "$REMAINING" > "$STATE" ;;
  enable) echo enabled > "$STATE" ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "service.json")
	previous := serviceConfig{Mode: "systemd", Listen: "127.0.0.1:0"}
	next := serviceConfig{Mode: "background", Listen: "off"}
	for _, remaining := range []string{"enabled-runtime", "enabled", "unknown"} {
		t.Setenv("REMAINING", remaining)
		if err := writeJSON(file, previous); err != nil {
			t.Fatal(err)
		}
		if err := launchBackground(t.Context(), dir, next, previous, "enabled", writeJSON, unexpectedLaunch(t)); err == nil || strings.Contains(err.Error(), "rollback unconfirmed") {
			t.Fatal("disablement not verified", remaining, err)
		}
		var got serviceConfig
		if err := loadJSON(file, &got); err != nil || got != previous {
			t.Fatal("settings not restored", got, err)
		}
		if data, err := os.ReadFile(state); err != nil || strings.TrimSpace(string(data)) != "enabled" {
			t.Fatal("login state not restored", string(data), err)
		}
	}
}

func TestInterruptedBackgroundSwitch(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	unit, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(unit), 0700); err != nil {
		t.Fatal(err)
	}
	definition, err := serviceUnit("/old", []string{"hub", "--dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(unit, definition, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIT", unit)
	t.Setenv("TARGET", dir)
	t.Setenv("STATE", filepath.Join(base, "state"))
	stub := `#!/bin/sh
case "$2" in
  show)
    echo LoadState=loaded
    echo ActiveState=inactive
    echo MainPID=0
    echo FragmentPath="$UNIT"
    echo ExecStart="{ path=/old ; argv[]=/old hub --dir $TARGET ; }" ;;
  stop) ;;
  is-enabled) read value < "$STATE"; echo "$value"; test "$value" != disabled ;;
  disable) echo "${REMAINING:-disabled}" > "$STATE" ;;
  enable) echo enabled > "$STATE" ;;
  *) exit 2 ;;
esac
`
	if err = os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "service.json")
	prior := serviceConfig{Mode: "systemd", Listen: "127.0.0.1:0"}
	next := serviceConfig{Mode: "background", Listen: "off"}
	if err = writeJSON(file, prior); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("STATE"), []byte("enabled\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want serviceConfig, enabled string) {
		t.Helper()
		var got serviceConfig
		if err := loadJSON(file, &got); err != nil || got != want {
			t.Fatal("unexpected saved settings", got, err)
		}
		if state, err := unitEnablement(t.Context(), filepath.Base(unit)); err != nil || state != enabled {
			t.Fatal("unexpected login state", state, err)
		}
	}

	// Capture the durable configuration at the exact interruption point.
	// A reported error clearing it, unlike process death, must roll back.
	var interrupted []byte
	failure := errors.New("cannot publish final settings")
	publish := func(path string, value any) error {
		if interrupted != nil {
			return failure
		}
		if err := writeJSON(path, value); err != nil {
			return err
		}
		interrupted, err = os.ReadFile(path)
		return err
	}
	if err = launchBackground(t.Context(), dir, next, prior, "enabled", publish, unexpectedLaunch(t)); !errors.Is(err, failure) {
		t.Fatal("lost final publication failure", err)
	}
	check(prior, "enabled")
	if err = os.WriteFile(file, interrupted, 0600); err != nil {
		t.Fatal(err)
	}
	pending := next
	pending.PendingDisable = true
	check(pending, "enabled")
	run := func(op string, args ...string) error {
		return serviceCLI(t.Context(), op, append(args, "--dir", dir))
	}
	if err = run("doctor", "--start"); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatal("repair accepted incomplete switch", err)
	}
	t.Setenv("TARGET", "/other")
	for _, op := range []string{"start", "restart", "stop"} {
		if err = run(op); err == nil || !strings.Contains(err.Error(), "expected Hub command") {
			t.Fatal(op, "accepted conflicting command", err)
		}
		check(pending, "enabled")
	}
	t.Setenv("TARGET", dir)
	t.Setenv("REMAINING", "enabled-runtime")
	if err = run("start"); err == nil || !strings.Contains(err.Error(), "still enabled-runtime") {
		t.Fatal("accepted partial disablement", err)
	}
	check(pending, "enabled-runtime")
	t.Setenv("REMAINING", "disabled")
	if err = run("stop"); err != nil {
		t.Fatal(err)
	}
	check(next, "disabled")
}

func TestShutdownInstance(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	start := func() *hub {
		t.Helper()
		h, err := startInstance(ctx, dir, "off", "", "", "same-unit")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	first := start()
	prior, err := hubState(ctx, dir)
	first.close()
	if err != nil {
		t.Fatal(err)
	}
	next := start()
	defer next.close()
	for _, id := range []string{"", prior.Instance} {
		if _, err = admin(ctx, dir, adminRequest{Operation: "shutdown", ID: id, Force: true}); err == nil || !strings.Contains(err.Error(), "instance changed") {
			t.Fatal("stale shutdown admitted", err)
		}
	}
	if got, err := hubState(ctx, dir); err != nil || got.Instance == prior.Instance || got.ServiceID != prior.ServiceID {
		t.Fatal("replacement not available", err)
	}
	select {
	case <-next.stopRequested:
		t.Fatal("queued stale shutdown")
	default:
	}
}

func TestRecoverUnitReplacement(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "hub")
	if err := initHub(dir, defaultLife); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", base)
	t.Setenv("XDG_CONFIG_HOME", base)
	unit, err := unitPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIT", unit)
	t.Setenv("HUB", dir)
	if err = os.MkdirAll(filepath.Dir(unit), 0700); err != nil {
		t.Fatal(err)
	}
	stub := `#!/bin/sh
case "$2" in
  show)
    echo LoadState=loaded
    echo ActiveState=inactive
    echo MainPID=0
    echo FragmentPath="$UNIT"
    echo ExecStart="{ path=$PROGRAM ; argv[]=$PROGRAM hub --dir $HUB ; }" ;;
  stop|daemon-reload) ;;
  *) exit 2 ;;
esac
`
	if err = os.WriteFile(filepath.Join(base, "systemctl"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	before, after := serviceConfig{Mode: "systemd", Listen: "off"}, serviceConfig{Mode: "systemd", Listen: "127.0.0.1:0"}
	args := []string{"hub", "--dir", dir}
	old, _ := serviceUnit("/old", args)
	next, _ := serviceUnit("/new", args)
	journal := filepath.Join(dir, unitJournal)
	file := filepath.Join(dir, "service.json")
	change := unitReplacement{Before: digest(old), After: digest(next), Settings: after}
	stop := func() error { return serviceCLI(t.Context(), "stop", []string{"--dir", dir}) }
	for _, replacement := range []bool{false, true} {
		if err = writeJSON(file, before); err != nil {
			t.Fatal(err)
		}
		if err = writeJSON(journal, change); err != nil {
			t.Fatal(err)
		}
		body, program, want := old, "/old", before
		if replacement {
			body, program, want = next, "/new", after
		}
		if err = os.WriteFile(unit, body, 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PROGRAM", "/override")
		if err = stop(); err == nil || !strings.Contains(err.Error(), "expected Hub command") {
			t.Fatal("ignored conflicting override", err)
		}
		var got serviceConfig
		if err = loadJSON(file, &got); err != nil || got != before {
			t.Fatal("published unverified configuration", got, err)
		}
		if _, err = os.Stat(journal); err != nil {
			t.Fatal("lost pending change", err)
		}
		t.Setenv("PROGRAM", program)
		if err = stop(); err != nil {
			t.Fatal(err)
		}
		if err = loadJSON(file, &got); err != nil || got != want {
			t.Fatal("selected incorrect settings", got, err)
		}
		if _, err = os.Stat(journal); !os.IsNotExist(err) {
			t.Fatal("did not finish recovery", err)
		}
	}
}
