package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"remote-dev/internal/workspace"
)

var validName = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")
var validAlias = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,126}$")

type device struct {
	ID          string          `json:"id"`
	Host        string          `json:"host"`
	Route       string          `json:"route"`
	State       string          `json:"state"`
	SSH         *sshSettings    `json:"ssh,omitempty"`
	HostKeyFile string          `json:"host_key_file,omitempty"`
	Build       string          `json:"build_sha256,omitempty"`
	Roots       workspace.Specs `json:"roots,omitempty"`
	Arch        string          `json:"arch,omitempty"`
	Version     string          `json:"version,omitempty"`
	// The raw invite secret and SSH password never enter the database.
	Ticket       string `json:"ticket_hash,omitempty"`
	Deadline     int64  `json:"invite_expires_ms,omitempty"`
	Approval     bool   `json:"require_approval,omitempty"`
	Key          []byte `json:"public_key,omitempty"`
	Pin          string `json:"certificate_sha256,omitempty"`
	Expires      int64  `json:"certificate_expires,omitempty"`
	NextPin      string `json:"renewal_sha256,omitempty"`
	NextExpires  int64  `json:"renewal_expires,omitempty"`
	PendingBuild *build `json:"pending_build,omitempty"`
	Receipt      string `json:"enrollment_hash,omitempty"`
	Issued       []byte `json:"issued_certificate,omitempty"`
}

type deviceView struct {
	device
	Online      bool   `json:"online"`
	Authorized  bool   `json:"authorized"`
	Fingerprint string `json:"key_fingerprint,omitempty"`
}

func validHost(s string) bool { return validName.MatchString(s) && s != "hub" }

func (d device) active() bool { return d.State == "registered" }

func (d device) expired() bool {
	return d.Route == reverseRoute && time.Now().Unix() >= d.Expires
}

func (d device) accepts(pin string) bool {
	return d.Route == reverseRoute && d.active() && pin != "" && (d.Pin == pin && !d.expired() || d.NextPin == pin && time.Now().Unix() < d.NextExpires)
}

var errDirectorySync = errors.New("replacement visible but directory sync failed")

// A failed directory sync does not undo a successful rename.
func replacementVisible(err error) bool {
	return err == nil || errors.Is(err, errDirectorySync)
}

func writeAtomic(file string, body []byte, mode os.FileMode) error {
	dir, err := os.Open(filepath.Dir(file))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".remote-dev-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(body)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), file); err != nil {
		return err
	}
	// A renewal may retire the old certificate as soon as we acknowledge it.
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("%w: %w", errDirectorySync, err)
	}
	return nil
}

func writeJSON(file string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(file, append(b, '\n'), 0600)
}

func loadJSON(file string, v any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Abs removes .. before the filesystem resolves symlinks. Check that it
// selects the same directory, or the same parent for a new Hub.
func privateDirPath(dir string, create bool) (string, error) {
	if dir == "" {
		return "", errors.New("missing private directory")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil || dir == absolute {
		return absolute, err
	}
	raw, clean := dir, absolute
	if create {
		parent, base := filepath.Split(strings.TrimRight(dir, "/"))
		if base == "" || base == "." || base == ".." {
			return "", errors.New("need an unused Hub directory")
		}
		if parent == "" {
			parent = "."
		}
		raw, clean = parent, filepath.Dir(absolute)
	}
	selected, err := os.Stat(raw)
	if err != nil {
		return "", err
	}
	resolved, err := os.Stat(clean)
	if err != nil || !os.SameFile(selected, resolved) {
		return "", errors.New("ambiguous private directory; use its physical path")
	}
	return absolute, nil
}

func checkDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s must be a private directory (0700)", dir)
	}
	return nil
}

// Updates are serialized under the registry lock. Values (including Roots and
// SSH) are immutable once published. Only swap after the rename succeeds.
func (r *registry) saveLocked(d device) error {
	next := maps.Clone(r.devices)
	if d.State == "removed" {
		delete(next, d.Host)
	} else {
		next[d.Host] = d
	}
	err := writeJSON(filepath.Join(r.dir, "devices.json"), next)
	// Even when durability is uncertain, follow the visible rename. In
	// particular, a revoked device must not retain access in memory.
	if replacementVisible(err) {
		previous := r.devices[d.Host]
		r.devices = next
		// A reconnect can resolve a pending renewal but fail before attach.
		// No peer would then detach to reschedule the waiting session.
		if d.active() && (d.Expires != previous.Expires || d.NextExpires != previous.NextExpires) {
			if r.peers[d.Host] == nil {
				for _, s := range r.membersLocked(d.Host) {
					r.expireWaitingLocked(s)
				}
			}
		}
	}
	return err
}

func (r *registry) snapshot(host string) device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.devices[host]
}

func (r *registry) views(host string, pending bool) []deviceView {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []deviceView{}
	for _, name := range workspace.SortedNames(r.devices) {
		d := r.devices[name]
		if host != "" && name != host {
			continue
		}
		if d.Ticket != "" && time.Now().UnixMilli() >= d.Deadline {
			d.State = "expired"
		}
		if pending && d.State != "pending" {
			continue
		}
		v := deviceView{device: d, Online: r.onlineLocked(name), Authorized: r.byHost[name] != nil}
		v.Ticket, v.Receipt, v.Issued = "", "", nil
		if d.active() {
			v.Deadline = 0
		}
		if d.Key != nil {
			v.Fingerprint = digest(d.Key)
			v.Key = nil
		}
		out = append(out, v)
	}
	return out
}

func (h *hub) invite(host, addr string, approval bool, ttl time.Duration, roots workspace.Specs) (invitation, error) {
	return h.issueInvite(host, addr, approval, ttl, roots, nil)
}

func (h *hub) issueInvite(host, addr string, approval bool, ttl time.Duration, roots workspace.Specs, save func(invitation) error) (invitation, error) {
	var inv invitation
	if h.ingress == nil {
		return inv, errors.New("reverse listener disabled")
	}
	if addr == "" {
		addr = h.ingress.Addr().String()
	}
	if err := validateAddress(addr); err != nil {
		return inv, err
	}
	if ttl < time.Second || ttl > 30*24*time.Hour {
		return inv, errors.New("invite TTL must be between 1s and 720h")
	}
	if err := roots.Validate(); err != nil {
		return inv, err
	}
	r := h.r
	if !validHost(host) || r.snapshot(host).ID != "" {
		return inv, errors.New("invalid or occupied device name; remove the old registration first")
	}
	inv = invitation{host, addr, rand.Text(), h.ca.Root, time.Now().Add(ttl).UnixMilli()}
	if save != nil {
		if err := save(inv); err != nil {
			return inv, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.devices[host]; exists || r.byHost[host] != nil {
		return inv, errors.New("invalid or occupied device name; remove the old registration first")
	}
	if inv.Deadline <= time.Now().UnixMilli() {
		return inv, errors.New("invitation expired before registration")
	}
	d := device{ID: rand.Text(), Host: host, Route: reverseRoute, State: "invited", Roots: roots, Ticket: digest([]byte(inv.Secret)), Deadline: inv.Deadline, Approval: approval}
	return inv, r.saveLocked(d)
}

func (h *hub) modify(host, op string, roots workspace.Specs) error {
	r := h.r
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.devices[host]
	if !ok {
		return errors.New("unknown device")
	}
	switch op {
	case "approve", "reject":
		if d.State != "pending" || time.Now().UnixMilli() >= d.Deadline {
			return errors.New("no pending request")
		}
		if op == "approve" {
			d.State = "approved"
		} else {
			d.State = "rejected"
			d.Ticket = ""
		}
	case "update":
		if err := roots.Validate(); err != nil {
			return err
		}
		d.Roots = roots
	case "revoke", "remove":
		d.State = "revoked"
		d.Ticket = ""
		d.Pin = ""
		d.NextPin, d.NextExpires, d.PendingBuild = "", 0, nil
		d.Receipt, d.Issued, d.Deadline = "", nil, 0
		if op == "remove" {
			d.State = "removed"
		}
	default:
		return errors.New("unknown device operation")
	}
	err := r.saveLocked(d)
	if !replacementVisible(err) {
		return err
	}
	if op == "remove" || op == "revoke" {
		if cancel, ok := h.busy.Load(host); ok {
			cancel.(context.CancelFunc)()
		}
		r.retireDeviceLocked(host, d.ID)
		for key := range r.closedScopes {
			if strings.HasPrefix(key, d.ID+"/") {
				delete(r.closedScopes, key)
			}
		}
		r.finishAllLocked(host, "closed")
		if op == "remove" && d.SSH != nil {
			if removeErr := os.Remove(h.hostKeys(d)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return errors.Join(err, removeErr)
			}
		}
	}
	return err
}
