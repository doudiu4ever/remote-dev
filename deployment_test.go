package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"remote-dev/internal/workspace"
)

func writeTestRelease(t *testing.T, dir string) map[string]string {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, "amd64"), 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"amd64/remote-dev": "pkg",
		"checksums.sha256": digest([]byte("pkg")) + "  amd64/remote-dev",
		"VERSION":          "test",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestReleaseVersionBoundary(t *testing.T) {
	dir := t.TempDir()
	writeTestRelease(t, dir)
	h := &hub{binDir: dir}
	limit := strings.Repeat("a", 61) + "版"
	for _, tc := range []struct {
		label string
		valid bool
	}{
		{"v", true}, {limit, true}, {limit + "x", false},
		{" alpha", false}, {"alpha ", false}, {"a$b beta", true},
		{"0.5.0-" + strings.Repeat("f", 64), false}, {"", false}, {"v\nsecond", false},
	} {
		if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(tc.label+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		pkg, err := h.artifact("", "amd64")
		if tc.valid {
			if err != nil || pkg.version != tc.label {
				t.Errorf("valid version %q: got %q, %v", tc.label, pkg.version, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "version") || pkg.data != nil {
			t.Errorf("expected rejection before loading binary for %q: %v", tc.label, err)
		}
	}
}

func writeDualRelease(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := writeTestRelease(t, dir)
	if err := os.Mkdir(filepath.Join(dir, "arm64"), 0700); err != nil {
		t.Fatal(err)
	}
	files["arm64/remote-dev"] = files["amd64/remote-dev"]
	files["checksums.sha256"] += "\n" + digest([]byte("pkg")) + "  arm64/remote-dev\n"
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestPackageRejectsStaleChecksums(t *testing.T) {
	dir := t.TempDir()
	files := writeDualRelease(t, dir)
	out := filepath.Join(dir, "installer")
	if err := os.WriteFile(out, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		// Cover a single-architecture rebuild and an omitted entry.
		manifest := files["checksums.sha256"]
		suffix := "  " + arch + "/remote-dev"
		line := digest([]byte("pkg")) + suffix
		for _, replacement := range []string{"", digest([]byte("old")) + suffix} {
			raw := strings.Replace(manifest, line, replacement, 1)
			if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "bash", "scripts/package.sh", dir, out)
			if msg, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(msg), arch+"/remote-dev") {
				t.Fatalf("expected rejection for %s: %v, %s", arch, err, msg)
			}
			if got, err := os.ReadFile(out); err != nil || string(got) != "previous" {
				t.Fatal("replaced the previous installer", err)
			}
		}
	}
}

func TestPackageRejectsSymlinkInputs(t *testing.T) {
	dir := t.TempDir()
	files := writeDualRelease(t, dir)
	for name := range files {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			target := filepath.Join(dir, "outside-archive")
			if err := os.Rename(path, target); err != nil {
				t.Fatal(err)
			}
			defer os.Rename(target, path)
			rel, err := filepath.Rel(filepath.Dir(path), target)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(rel, path); err != nil {
				t.Fatal(err)
			}
			// Refuse the output before either compiler starts, even under -j.
			// GO=false keeps a failed preflight test from writing a real release.
			build := exec.CommandContext(t.Context(), "make", "-j2", "package", "OUT="+dir, "GO=false")
			if msg, err := build.CombinedOutput(); err == nil || !strings.Contains(string(msg), "invalid release output "+path) {
				t.Fatalf("expected build to reject %s: %v, %s", name, err, msg)
			}
			out := filepath.Join(dir, "installer")
			cmd := exec.CommandContext(t.Context(), "bash", "scripts/package.sh", dir, out)
			if msg, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(msg), name) {
				t.Fatalf("expected rejection of %s: %v, %s", name, err, msg)
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("created an installer from a symlink")
			}
		})
	}
}

func TestSSHPasswordPromptWithoutForce(t *testing.T) {
	t.Setenv("DISPLAY", "")
	// Older clients check for a controlling terminal and DISPLAY, ignoring
	// SSH_ASKPASS_REQUIRE. Verify the environment seen by the child.
	cmd := exec.CommandContext(t.Context(), "sh", "-c", `
		test -n "$DISPLAY" && test -x "$SSH_ASKPASS" &&
		test -S "$REMOTE_DEV_ASK_SOCKET" && ! (exec </dev/tty) 2>/dev/null`)
	cmd.Env = os.Environ()
	cleanup, err := passwordPrompt(cmd, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setsid {
		t.Fatal("SSH could prompt on the Hub terminal")
	}
	if err := cmd.Run(); err != nil {
		t.Fatal("SSH cannot use askpass without force", err)
	}
}

func TestSSHDeploymentOutput(t *testing.T) {
	var diagnostic sshOutput
	diagnostic.Write(bytes.Repeat([]byte("banner"), maxSSHOutput))
	diagnostic.Write([]byte("Permission denied"))
	if len(diagnostic) != maxSSHOutput+1 || !bytes.HasSuffix(diagnostic, []byte("Permission denied")) {
		t.Fatal("did not retain bounded diagnostic suffix")
	}
	dir := t.TempDir()
	writeTestRelease(t, dir)
	// A valid response padded with whitespace must not pass by truncation.
	const script = `#!/bin/sh
for cmd do :; done
case "$cmd" in
    'uname -sm') echo 'Linux x86_64'; stage=platform ;;
    "/bin/sh -c 'if test -x "*) stage=checksum ;;
    "/bin/sh -c 'set -eu;"*) cat >/dev/null; touch "$HOME/upload"; stage=install ;;
    *) exit 2 ;;
esac
if [ "$stage" = "$NOISY" ]; then printf '%1048576s' ' '; fi
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("HOME", dir)
	h := &hub{r: newRegistry(dir), binDir: dir}
	pkg, err := h.artifact("", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	d := device{ID: "test", Arch: "amd64", SSH: &sshSettings{Alias: "node"}}
	for _, stage := range []string{"platform", "checksum"} {
		t.Setenv("NOISY", stage)
		if err := h.deploy(t.Context(), &d, nil, &pkg, nil); err == nil || !strings.Contains(err.Error(), "output too large") {
			t.Errorf("%s: expected size error, got %v", stage, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "upload")); !os.IsNotExist(err) {
			t.Fatal("unexpected upload after oversized probe")
		}
	}
	t.Setenv("NOISY", "install")
	if err := h.deploy(t.Context(), &d, nil, &pkg, nil); err != nil {
		t.Fatal("unused installation output affected deployment", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "upload")); err != nil {
		t.Fatal(err)
	}
}

func TestFailedSSHUploadCleanup(t *testing.T) {
	dir := t.TempDir()
	// Run the actual remote shell script locally. Revoke execution just
	// after mv to force the final check to fail even when running as root.
	const ssh = `#!/bin/sh
for cmd do :; done
if [ "$cmd" = "uname -sm" ]; then echo 'Linux x86_64'; exit; fi
exec /bin/sh -c "$cmd"
`
	const mv = `#!/bin/sh
/bin/mv "$@" || exit 1
for dest do :; done
chmod 600 "$dest"
echo renamed >> "$HOME/renames"
`
	if err := os.WriteFile(filepath.Join(dir, "mv"), []byte(mv), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("HOME", dir)
	writeTestRelease(t, dir)
	h := &hub{r: newRegistry(dir), binDir: dir}
	pkg, err := h.artifact("", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	d := device{ID: "test", SSH: &sshSettings{Alias: "node"}}
	path := filepath.Join(dir, ".remote-dev", d.ID)
	if err := h.deploy(t.Context(), &d, nil, nil, nil); err == nil {
		t.Fatal("initial install reported success")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("initial install left a device directory", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, executable(d))
	if err := os.WriteFile(file, pkg.data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.deploy(t.Context(), &d, nil, &pkg, nil); err == nil {
		t.Fatal("upgrade reported success")
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, pkg.data) {
		t.Fatal("upgrade removed the registered build", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "renames")); err != nil || string(got) != "renamed\nrenamed\n" {
		t.Fatal("expected both failures after rename", string(got), err)
	}
}

func TestSSHUpdateIntent(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	roots := workspace.Specs{"api": root, "web": root + "/two"}
	d, err := newSSH("build", sshSettings{Alias: "original"}, roots)
	if err != nil {
		t.Fatal(err)
	}
	d.Build = digest([]byte("installed"))
	h.r.mu.Lock()
	err = h.r.saveLocked(d)
	h.r.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(h.r.dir, "devices.json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	update := func(opts ...string) error {
		return adminCLI(ctx, "device", append([]string{"update", "build", "--dir", h.r.dir}, opts...))
	}
	for _, opts := range [][]string{
		{"--ssh", ""}, {"--ip", ""}, {"--identity", ""}, {"--user", ""},
		{"--password=false"}, {"--ip", "127.0.0.1"}, {"--ssh", "", "--root", "new=/tmp"},
	} {
		if err := update(opts...); err == nil {
			t.Errorf("accepted incomplete connection update %q", opts)
		}
		after, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(before, after) || !maps.Equal(h.r.snapshot("build").Roots, roots) {
			t.Fatalf("invalid update %q changed saved settings: %v", opts, err)
		}
	}
	if err := update("--root", "new="+root); err != nil {
		t.Fatal(err)
	}
	if got := h.r.snapshot("build"); got.SSH.Alias != "original" || !maps.Equal(got.Roots, workspace.Specs{"new": root}) {
		t.Fatal("roots-only update changed SSH or failed to update defaults")
	}
}

func TestReleaseInputs(t *testing.T) {
	dir := t.TempDir()
	files := writeTestRelease(t, dir)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &hub{r: newRegistry(dir), binDir: dir}
	h.r.devices["node"] = device{Host: "node", Arch: "amd64", Route: reverseRoute, State: "registered"}
	for name, body := range files {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			// Unblock a regressed Open so a failure cannot hang the test process.
			release := time.AfterFunc(2*time.Second, func() {
				if f, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0); err == nil {
					f.Close()
				}
			})
			_, err := h.handle(t.Context(), adminRequest{Operation: "upgrade", Open: openOptions{Host: "node"}}, nil)
			if !release.Stop() || err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Errorf("FIFO did not fail promptly as a non-regular file: %v", err)
			}
			if _, busy := h.busy.Load("node"); busy {
				t.Error("device left busy")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			defer write(name, body)
			if name != "amd64/remote-dev" {
				write(name, body+"\n"+strings.Repeat(" ", 1<<20))
				if _, err := h.artifact("", "amd64"); err == nil || !strings.Contains(err.Error(), "size") {
					t.Errorf("oversized metadata accepted: %v", err)
				}
			}
		})
	}
	if _, err := h.artifact("", "amd64"); err != nil {
		t.Fatal(err)
	}
}

func TestFutureRenewalPreservesIdentity(t *testing.T) {
	ctx, root, h := newSessionTest(t)
	dir := filepath.Join(root, "one")
	if _, err := h.open(openOptions{Host: "one", Roots: workspace.Specs{"project": root}}); err != nil {
		t.Fatal(err)
	}
	go reverseOnce(ctx, dir, h.ingress.Addr().String())
	p := waitPeer(t, h, "one")
	live := h.r.get("one")
	var old credentials
	file := filepath.Join(dir, "device.json")
	if err := loadJSON(file, &old); err != nil {
		t.Fatal(err)
	}
	future := futureCertificate(t, h.ca, old.Cert, time.Now().Add(time.Hour))
	result, err := control[renewalResult](p, "renew", renewal{base64.StdEncoding.EncodeToString(future)})
	if err != nil || result.State != renewalUnchanged || !result.NotYetValid {
		t.Fatal("expected a known-unchanged result for a future certificate", result, err)
	}
	var current credentials
	if err := loadJSON(file, &current); err != nil || !bytes.Equal(old.Cert, current.Cert) {
		t.Fatal("installed a future certificate", err)
	}
	if err := h.rotate(p); err != nil || live == nil || h.r.get("one") != live || live.probe(ctx) != nil {
		t.Fatal("could not renew in place after time recovered", err)
	}
}

// Also run this test with TMPDIR on a noexec mount to cover mount restrictions.
func TestWorkerExecutableAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "remote-dev")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0600, 0700} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		run := exec.CommandContext(t.Context(), path).Run()
		if run != nil && !errors.Is(run, os.ErrPermission) {
			t.Fatal(run)
		}
		if err := checkWorkerExecutable(path); (err == nil) != (run == nil) {
			t.Errorf("mode %o: executable check %v, actual launch %v", mode, err, run)
		}
	}
}

func TestPackageRollback(t *testing.T) {
	for _, test := range []string{"invalid destination", "failed rename"} {
		t.Run(test, func(t *testing.T) {
			dir := t.TempDir()
			writeDualRelease(t, dir)
			out := filepath.Join(dir, "installer.bin")
			archive := filepath.Join(dir, "installer.tar.gz")
			for _, file := range []string{archive, archive + ".sha256", out + ".sha256", out} {
				if file == out && test == "invalid destination" {
					if err := os.Mkdir(out, 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(file, []byte("previous"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test == "failed rename" {
				mv, err := exec.LookPath("mv")
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("SYSTEM_MV", mv)
				script := "#!/bin/sh\n" + `case "$3" in */installer) echo "rename refused" >&2; exit 1;; esac
exec "$SYSTEM_MV" "$@"
`
				if err = os.WriteFile(filepath.Join(dir, "mv"), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			}
			cmd := exec.CommandContext(t.Context(), "bash", "scripts/package.sh", dir, out)
			msg, err := cmd.CombinedOutput()
			if err == nil || !(strings.Contains(string(msg), "rename refused") || strings.Contains(string(msg), "invalid package destination")) {
				t.Fatalf("unexpected result %s %v", msg, err)
			}
			for _, file := range []string{archive, archive + ".sha256", out + ".sha256", out} {
				if file == out && test == "invalid destination" {
					continue
				}
				if got, e := os.ReadFile(file); e != nil || string(got) != "previous" {
					t.Fatal("lost old release", file, e)
				}
			}
		})
	}
}

func TestPackageHoldsPublicationLock(t *testing.T) {
	dir := t.TempDir()
	writeDualRelease(t, dir)
	out := filepath.Join(dir, "installer.bin")
	if err := os.WriteFile(out, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	// A different open descriptor must be unable to lock the destination,
	// both while backing up the previous release and at each rename.
	for _, name := range []string{"ln", "mv"} {
		tool, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("REAL_"+name, tool)
		script := `#!/bin/sh
flock -n -E 59 "$DESTINATION" true
[ "$?" = 59 ] || { echo "unlocked publication" >&2; exit 1; }
exec "$REAL_` + name + `" "$@"
`
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("DESTINATION", dir)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if msg, err := exec.CommandContext(t.Context(), "bash", "scripts/package.sh", dir, out).CombinedOutput(); err != nil {
		t.Fatal(string(msg), err)
	}
}

func TestBuildPreflight(t *testing.T) {
	for _, bad := range []string{"amd64", "dangling", "VERSION", "checksums.sha256", "ARCHES"} {
		t.Run(bad, func(t *testing.T) {
			dir := t.TempDir()
			files := writeDualRelease(t, dir)
			args := []string{"-j2", "build", "OUT=" + dir, "GO=false"}
			want := "invalid release output"
			switch bad {
			case "amd64", "dangling":
				if err := os.Rename(filepath.Join(dir, "amd64"), filepath.Join(dir, "old")); err != nil {
					t.Fatal(err)
				}
				if bad == "dangling" {
					if err := os.Rename(filepath.Join(dir, "arm64"), filepath.Join(dir, "other")); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink("arm64", filepath.Join(dir, "amd64")); err != nil {
					t.Fatal(err)
				}
				want = "architecture directories"
			case "ARCHES":
				args = append(args, "ARCHES=amd64")
				want = "ARCHES"
			default:
				if err := os.Link(filepath.Join(dir, bad), filepath.Join(dir, "previous")); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "make", args...)
			if msg, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(msg), want) {
				t.Fatalf("expected preflight failure: %v, %s", err, msg)
			}
			for _, name := range []string{"VERSION", "checksums.sha256"} {
				if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != files[name] {
					t.Fatalf("changed %s", name)
				}
			}
		})
	}
}

func TestPackageRejectsUnexpectedInputs(t *testing.T) {
	for _, bad := range []string{"extra checksum", "same directory"} {
		t.Run(bad, func(t *testing.T) {
			dir := t.TempDir()
			files := writeDualRelease(t, dir)
			want := "checksums.sha256"
			if bad == "extra checksum" {
				// The source validates, but this file would not be in the archive.
				if err := os.WriteFile(filepath.Join(dir, "notes"), []byte("notes"), 0600); err != nil {
					t.Fatal(err)
				}
				manifest := files["checksums.sha256"] + digest([]byte("notes")) + "  notes\n"
				if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(manifest), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(filepath.Join(dir, "arm64"), filepath.Join(dir, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("amd64", filepath.Join(dir, "arm64")); err != nil {
					t.Fatal(err)
				}
				want = "architecture directories"
			}
			dest := filepath.Join(dir, "installer")
			assets := []string{".bin", ".bin.sha256", ".tar.gz", ".tar.gz.sha256"}
			for _, suffix := range assets {
				if err := os.WriteFile(dest+suffix, []byte("previous"+suffix), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", "scripts/package.sh", dir, dest+".bin")
			if msg, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(msg), want) {
				t.Fatalf("unexpected package result: %v, %s", err, msg)
			}
			for _, suffix := range assets {
				if got, err := os.ReadFile(dest + suffix); err != nil || string(got) != "previous"+suffix {
					t.Errorf("changed %s", suffix)
				}
			}
		})
	}
}
