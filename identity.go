package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"remote-dev/internal/release"
)

const hubDNS = "hub.remote-dev.invalid"
const alpn = "remote-dev-mcp/2"
const enrollment = "remote-dev-enroll/1"
const defaultLife = 30 * 24 * time.Hour

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

type authority struct {
	Root []byte
	Key  ed25519.PrivateKey
	Life time.Duration
}

type invitation struct {
	Host     string
	Address  string
	Secret   string
	Root     []byte
	Deadline int64
}

type credentials struct {
	Host    string
	Address string
	Root    []byte
	Key     ed25519.PrivateKey
	Cert    []byte
}

func validateAddress(s string) error {
	host, port, err := net.SplitHostPort(s)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || net.ParseIP(host).IsUnspecified() || portErr != nil || number == 0 {
		return errors.New("use --to with the Hub address reachable by this device (host:port)")
	}
	return nil
}

func initHub(dir string, life time.Duration) error {
	if life < 30*time.Second || life > 365*24*time.Hour {
		return errors.New("certificate lifetime must be 30s to 8760h")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "remote-dev CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0)}
	root, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	caFile := filepath.Join(dir, "authority.json")
	caErr := writeJSON(caFile, authority{root, priv, life})
	err = caErr
	if caErr == nil {
		err = writeJSON(filepath.Join(dir, "devices.json"), map[string]device{})
		if replacementVisible(err) {
			// Both files are present even if the last directory sync failed.
			return err
		}
	}
	// Only remove what this attempt installed. Never recursively clear dir.
	if replacementVisible(caErr) {
		err = errors.Join(err, os.Remove(caFile))
	}
	return errors.Join(err, os.Remove(dir))
}

const certificateBackdate = time.Minute

func (ca authority) issue(host string, key ed25519.PublicKey) ([]byte, int64, error) {
	parent, err := x509.ParseCertificate(ca.Root)
	if err != nil {
		return nil, 0, err
	}
	if len(ca.Key) != ed25519.PrivateKeySize || len(key) != ed25519.PublicKeySize {
		return nil, 0, errors.New("invalid signing or device key")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, 0, err
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: now.Add(-certificateBackdate), NotAfter: now.Add(ca.Life)}
	if host == "hub" {
		leaf.DNSNames = []string{hubDNS}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		leaf.NotAfter = parent.NotAfter
	}
	if leaf.NotAfter.After(parent.NotAfter) {
		return nil, 0, errors.New("CA approaching expiry")
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, key, ca.Key)
	return der, leaf.NotAfter.Unix(), err
}

func trust(root []byte) (*x509.CertPool, error) {
	cert, err := x509.ParseCertificate(root)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

func (ca authority) server() (*tls.Config, error) {
	pool, err := trust(ca.Root)
	if err != nil {
		return nil, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cert, _, err := ca.issue("hub", pub)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}, NextProtos: []string{alpn}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	// The invite channel has a separate ALPN and never handles MCP traffic.
	pair := cfg.Clone()
	pair.NextProtos = []string{enrollment}
	pair.ClientAuth = tls.NoClientCert
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == enrollment {
			return pair, nil
		}
		return nil, nil
	}
	return cfg, nil
}

func (c credentials) config(pair bool) (*tls.Config, error) {
	pool, err := trust(c.Root)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: hubDNS, RootCAs: pool, NextProtos: []string{alpn}}
	if pair {
		cfg.NextProtos = []string{enrollment}
		return cfg, nil
	}
	leaf, err := c.verify(c.Cert)
	if err != nil {
		return nil, err
	}
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{c.Cert}, PrivateKey: c.Key, Leaf: leaf}}
	return cfg, nil
}

// Go reports both ends of the validity window as x509.Expired. An early
// clock at boot warrants a new verification attempt after time sync.
func notYetValid(err error) bool {
	var invalid x509.CertificateInvalidError
	return errors.As(err, &invalid) && invalid.Reason == x509.Expired &&
		invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore)
}

// A validity error can mask a wrong name, usage or issuer. Recheck the
// chain only to decide whether to retry, never to authorize a connection.
func pendingHubCertificate(cfg *tls.Config, failure *tls.CertificateVerificationError) bool {
	certs := failure.UnverifiedCertificates
	var invalid x509.CertificateInvalidError
	if len(certs) == 0 || !errors.As(failure, &invalid) || invalid.Reason != x509.Expired || invalid.Cert == nil {
		return false
	}
	// The clock may already have caught up since the failed handshake.
	at := time.Now()
	if at.Before(invalid.Cert.NotBefore) {
		at = invalid.Cert.NotBefore
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots: cfg.RootCAs, DNSName: cfg.ServerName, Intermediates: intermediates,
		CurrentTime: at,
	})
	return err == nil
}

func (c credentials) verify(raw []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	pool, err := trust(c.Root)
	if err != nil {
		return nil, err
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, err
	}
	if len(c.Key) != ed25519.PrivateKeySize || !c.Key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) || cert.Subject.CommonName != c.Host {
		return nil, errors.New("device certificate mismatch")
	}
	return cert, nil
}

type pairing struct {
	Host, Secret, Attempt string
	Public                ed25519.PublicKey
}

type pairReply struct {
	State string
	Cert  []byte
}

func (h *hub) pair(req pairing) (pairReply, error) {
	denied := pairReply{State: "denied"}
	r := h.r
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.devices[req.Host]
	if len(req.Public) != ed25519.PublicKeySize || !tokenPattern.MatchString(req.Attempt) || time.Now().UnixMilli() >= d.Deadline {
		return denied, nil
	}
	receipt := digest([]byte(req.Secret + "." + req.Attempt))
	// Idempotent delivery only for this pending response, never reissue a
	// certificate or allow another registration with a consumed invitation.
	if d.active() && !d.expired() && d.Receipt == receipt && req.Public.Equal(ed25519.PublicKey(d.Key)) && digest(d.Issued) == d.Pin {
		return pairReply{"registered", d.Issued}, nil
	}
	if d.Ticket == "" || d.Ticket != digest([]byte(req.Secret)) {
		return denied, nil
	}
	if len(d.Key) > 0 && !req.Public.Equal(ed25519.PublicKey(d.Key)) {
		return denied, nil
	}
	d.Key = req.Public
	if d.Approval && d.State != "approved" {
		if d.State == "pending" {
			return pairReply{State: "pending"}, nil
		}
		d.State = "pending"
		return pairReply{State: "pending"}, r.saveLocked(d)
	}
	raw, expires, err := h.ca.issue(d.Host, req.Public)
	if err != nil {
		return denied, err
	}
	d.Pin, d.Expires, d.Ticket, d.State = digest(raw), expires, "", "registered"
	d.Receipt, d.Issued = receipt, raw
	if err = r.saveLocked(d); err != nil {
		return denied, err
	}
	return pairReply{"registered", raw}, nil
}

// The boolean records a verified enrollment channel even when the reply
// was lost after the Hub bound this request to the device key.
func pairOnce(ctx context.Context, c credentials, secret, attempt string) (pairReply, bool, error) {
	var out pairReply
	cfg, err := c.config(true)
	if err != nil {
		return out, false, err
	}
	d := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 8 * time.Second}}
	conn, err := d.DialContext(ctx, "tcp", c.Address)
	if err != nil {
		return out, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if conn.(*tls.Conn).ConnectionState().NegotiatedProtocol != enrollment {
		return out, false, errors.New("unexpected Hub protocol")
	}
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	err = json.NewEncoder(conn).Encode(pairing{c.Host, secret, attempt, c.Key.Public().(ed25519.PublicKey)})
	if err == nil {
		err = json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&out)
	}
	return out, true, err
}

func enroll(ctx context.Context, dir string, inv invitation) error {
	// A successful pairing consumes the invitation before the first probe.
	if err := release.CheckVersion(version); err != nil {
		return err
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	file := filepath.Join(dir, "device.json")
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		return errors.New("identity exists, choose an empty private directory")
	}
	if !validHost(inv.Host) || validateAddress(inv.Address) != nil || !tokenPattern.MatchString(inv.Secret) {
		return errors.New("invalid invitation")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Device key SHA256:", digest(pub))
	c := credentials{inv.Host, inv.Address, inv.Root, key, nil}
	cfg, err := c.config(true)
	if err != nil {
		return err
	}
	deadline := time.UnixMilli(inv.Deadline)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// The context timer uses the original delay. A forward clock correction
	// can put the invitation past its absolute expiry before that timer fires.
	checkDeadline := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return nil
	}
	attempt := rand.Text()
	retrying, verified := false, false
	for {
		if err := checkDeadline(); err != nil {
			return err
		}
		reply, authenticated, err := pairOnce(ctx, c, inv.Secret, attempt)
		verified = verified || authenticated
		if err := checkDeadline(); err != nil {
			return err
		}
		if err != nil {
			var certErr *tls.CertificateVerificationError
			var netErr net.Error
			var dialErr *net.OpError
			if !retrying && errors.As(err, &dialErr) && dialErr.Op == "dial" {
				return err
			}
			if errors.As(err, &certErr) {
				if !verified || !pendingHubCertificate(cfg, certErr) {
					return err
				}
			} else if !(errors.As(err, &netErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				return err
			}
			// A lost poll must not abandon the key bound to a pending approval.
			fmt.Fprintln(os.Stderr, "Pairing interrupted, retrying with the same device key")
			reply.State = "pending"
		}
		switch reply.State {
		case "pending":
			retrying = true
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(min(2*time.Second, max(50*time.Millisecond, time.Until(deadline)/4))):
			}
		case "registered":
			// The invitation is spent. Keep this key and reply until the
			// local clock catches up or the original enrollment ends.
			for {
				if err := checkDeadline(); err != nil {
					return err
				}
				if _, err = c.verify(reply.Cert); err == nil {
					break
				}
				if !notYetValid(err) {
					return err
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Second):
				}
			}
			c.Cert = reply.Cert
			if err := checkDeadline(); err != nil {
				return err
			}
			return writeJSON(file, c)
		default:
			return errors.New("invitation expired, already used or denied")
		}
	}
}
