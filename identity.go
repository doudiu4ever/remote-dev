package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Each lab gets an independent, short-lived CA. The signing key never goes to disk.
const hubDNS = "hub.remote-dev.invalid"
const alpn = "remote-dev-mcp/1"

var validName = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")
var validAlias = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,126}$")

type pins map[string]string // SHA256(leaf certificate DER) -> operator-assigned host

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func initKeys(dir string, names []string) error {
	if dir == "" || len(names) == 0 {
		return errors.New("need -dir and at least one reverse host")
	}
	seen := map[string]bool{"hub": true}
	for _, n := range names {
		if !validName.MatchString(n) || seen[n] {
			return fmt.Errorf("invalid or duplicate host %q", n)
		}
		seen[n] = true
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(dir)
		}
	}()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "remote-dev ephemeral CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(7 * 24 * time.Hour)}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if err != nil {
		return err
	}
	allowed := pins{}
	for i, name := range append([]string{"hub"}, names...) {
		sub := filepath.Join(dir, name)
		if err := os.Mkdir(sub, 0700); err != nil {
			return err
		}
		pk, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if i == 0 {
			cert.DNSNames = []string{hubDNS}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, pk, priv)
		if err != nil {
			return err
		}
		key, err := x509.MarshalPKCS8PrivateKey(sk)
		if err != nil {
			return err
		}
		for file, b := range map[string]*pem.Block{
			"ca.pem": {Type: "CERTIFICATE", Bytes: root}, "cert.pem": {Type: "CERTIFICATE", Bytes: der}, "key.pem": {Type: "PRIVATE KEY", Bytes: key},
		} {
			if err := os.WriteFile(filepath.Join(sub, file), pem.EncodeToMemory(b), 0600); err != nil {
				return err
			}
		}
		if i != 0 {
			allowed[digest(der)] = name
		}
	}
	b, err := json.MarshalIndent(allowed, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "hub", "pins.json"), append(b, '\n'), 0600); err != nil {
		return err
	}
	complete = true
	return nil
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

func identity(dir string, server bool) (*tls.Config, pins, error) {
	if err := checkDir(dir); err != nil {
		return nil, nil, err
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, nil, err
	}
	pemCA, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemCA) {
		return nil, nil, errors.New("invalid CA")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}, Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true}
	allowed := pins{}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
		b, err := os.ReadFile(filepath.Join(dir, "pins.json"))
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(b, &allowed); err != nil {
			return nil, nil, err
		}
		seen := map[string]bool{}
		for fingerprint, name := range allowed {
			raw, err := hex.DecodeString(fingerprint)
			if err != nil || len(raw) != 32 || seen[name] || !validName.MatchString(name) || name == "hub" {
				return nil, nil, errors.New("invalid host pin")
			}
			seen[name] = true
		}
	} else {
		cfg.ServerName = hubDNS
		cfg.RootCAs = pool
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.NegotiatedProtocol != alpn || len(cs.VerifiedChains) == 0 {
			return errors.New("unexpected TLS peer or protocol")
		}
		if server && allowed[digest(cs.PeerCertificates[0].Raw)] == "" {
			return errors.New("device not enrolled")
		}
		return nil
	}
	return cfg, allowed, nil
}
