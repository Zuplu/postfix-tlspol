/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

var testLogID = sha256.Sum256([]byte("test CT log"))

func testSCT(t *testing.T) []byte {
	t.Helper()
	// One RFC 6962 v1 SCT. Only the log ID and timestamp are used.
	list := append([]byte{0, 45, 0, 43, 0}, testLogID[:]...)
	list = binary.BigEndian.AppendUint64(list, 1000)
	raw, err := asn1.Marshal(append(list, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type upkiServer struct {
	dir    string
	addr   string
	issuer *x509.Certificate
	roots  *x509.CertPool
}

func newUPKIServer(t *testing.T, sct []byte) *upkiServer {
	t.Helper()
	// The internal test binary doesn't include package main's go:debug.
	t.Setenv("GODEBUG", "tlsupki=1")
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	dir := filepath.Join(cache, "upki", "revocation")
	if runtime.GOOS == "darwin" {
		t.Setenv("HOME", cache)
		dir = filepath.Join(cache, "Library", "Caches", "dev.rustls.upki", "revocation")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	issue := func(template, parent *x509.Certificate, signer ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, signer = template, key
		}
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	ca, key := issue(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	template := &x509.Certificate{SerialNumber: big.NewInt(42), DNSNames: []string{"mta-sts.example.test", "resolver.test"}}
	if sct != nil {
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: sct}}
	}
	leaf, leafKey := issue(template, ca, key)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.URL.Path != "/.well-known/mta-sts.txt" {
			t.Errorf("unexpected request: %s %s", r.Proto, r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "version: STSv1\nmode: none\nmax_age: 600\n")
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey}}}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &upkiServer{dir, server.Listener.Addr().String(), ca, roots}
}

func writeUPKIFile(t *testing.T, path string, fields ...any) {
	t.Helper()
	var buf bytes.Buffer
	for _, field := range fields {
		if err := binary.Write(&buf, binary.BigEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path+".tmp", buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

// Publish a minimal C2SP upki-revocation index and a v4 Clubcard. The
// rank-zero issuer block matches no serials, or all serials when inverted.
func (s *upkiServer) publish(t *testing.T, revoked bool) {
	t.Helper()
	name := "good.filter"
	if revoked {
		name = "revoked.filter"
	}
	var slot [32]byte
	copy(slot[:], name)
	writeUPKIFile(t, filepath.Join(s.dir, name),
		[]byte{4, 0}, uint16(1), testLogID, uint64(0), uint64(2000),
		uint32(1), sha256.Sum256(s.issuer.RawSubjectPublicKeyInfo),
		[17]byte{}, revoked, uint16(0), uint8(0), uint32(0))
	writeUPKIFile(t, filepath.Join(s.dir, "index.bin"),
		[]byte("upkiidx1"), uint16(1), uint32(1), slot,
		testLogID, uint64(14+32+42), uint16(1),
		uint16(0), uint64(0), uint64(2000))
}

func (s *upkiServer) client() *tls.Config {
	return outboundTLSConfig(&tls.Config{ServerName: "resolver.test", RootCAs: s.roots})
}

func (s *upkiServer) handshake(t *testing.T, cfg *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(t.Context(), "tcp", s.addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

func TestUPKIRotationAndResumption(t *testing.T) {
	s := newUPKIServer(t, testSCT(t))
	cfg := s.client()
	// TLS 1.2 delivers the session ticket during the handshake.
	cfg.MaxVersion = tls.VersionTLS12
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	s.publish(t, false)
	for _, resumed := range []bool{false, true} {
		state, err := s.handshake(t, cfg)
		if err != nil || state.DidResume != resumed {
			t.Fatalf("want resumed=%t, got %t, %v", resumed, state.DidResume, err)
		}
	}
	// Keep the old filter readable. Only index.bin points at the new one.
	s.publish(t, true)
	if _, err := s.handshake(t, cfg); !isUPKIRevoked(err) {
		t.Fatalf("resumption after revocation: %v", err)
	}
	s.publish(t, false)
	if _, err := s.handshake(t, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestUPKICoverageAndErrors(t *testing.T) {
	s := newUPKIServer(t, testSCT(t))
	cfg := s.client()
	index := filepath.Join(s.dir, "index.bin")
	writeUPKIFile(t, index, []byte("upkiidx1"), uint16(0), uint32(0))
	if _, err := s.handshake(t, cfg); err != nil {
		t.Fatalf("uncovered: %v", err)
	}
	s.publish(t, true)
	if err := os.Remove(filepath.Join(s.dir, "revoked.filter")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.handshake(t, cfg); upkiLogAttr(err).Value.String() != "check_failed" {
		t.Fatalf("missing referenced filter: %v", err)
	}
	for _, file := range []string{"revoked.filter", "index.bin"} {
		writeUPKIFile(t, filepath.Join(s.dir, file), []byte("corrupt"))
		if _, err := s.handshake(t, cfg); upkiLogAttr(err).Value.String() != "check_failed" {
			t.Fatalf("corrupt %s: %v", file, err)
		}
	}
	t.Run("no SCTs", func(t *testing.T) {
		s := newUPKIServer(t, nil)
		writeUPKIFile(t, filepath.Join(s.dir, "index.bin"), []byte("corrupt"))
		if _, err := s.handshake(t, s.client()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("malformed SCT", func(t *testing.T) {
		s := newUPKIServer(t, []byte{4, 5, 0})
		s.publish(t, false)
		if _, err := s.handshake(t, s.client()); upkiLogAttr(err).Value.String() != "check_failed" {
			t.Fatalf("malformed SCT: %v", err)
		}
	})
}

func TestUPKIPreservesVerification(t *testing.T) {
	s := newUPKIServer(t, testSCT(t))
	s.publish(t, true)
	cfg := s.client()
	cfg.ServerName = "wrong.test"
	_, err := s.handshake(t, cfg)
	if _, ok := errors.AsType[x509.HostnameError](err); !ok || upkiLogAttr(err).Key != "" {
		t.Fatalf("hostname mismatch: %v", err)
	}
	cfg = s.client()
	cfg.RootCAs = x509.NewCertPool()
	_, err = s.handshake(t, cfg)
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok || upkiLogAttr(err).Key != "" {
		t.Fatalf("untrusted issuer: %v", err)
	}
}

func TestUPKIInstallHint(t *testing.T) {
	bin, cache := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin)
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	logUPKIHint("", cache)
	if !bytes.Contains(logs.Bytes(), []byte("level=INFO")) || !bytes.Contains(logs.Bytes(), []byte("#standalone-upki-cache-updates")) {
		t.Fatalf("missing UPKI setup advice: %s", logs.String())
	}
	logs.Reset()
	if err := os.WriteFile(filepath.Join(cache, "index.bin"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	logUPKIHint(cache, bin)
	logUPKIHint("", cache)
	if err := os.WriteFile(filepath.Join(bin, "upki"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	logUPKIHint("", bin)
	if logs.Len() != 0 {
		t.Fatalf("unexpected UPKI setup advice: %s", logs.String())
	}
}

func TestUPKIMissingCache(t *testing.T) {
	_, system := upkiCacheDirs()
	if _, err := os.Stat(filepath.Join(system, "index.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Skip("automatic discovery also searches the host's system cache")
	}
	s := newUPKIServer(t, testSCT(t))
	if _, err := s.handshake(t, s.client()); err != nil {
		t.Fatal(err)
	}
}

func (s *upkiServer) route(t *testing.T, client *http.Client) {
	t.Helper()
	tr := client.Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, s.addr)
	}
	tr.TLSClientConfig.RootCAs = s.roots
	client.Transport = tr
	t.Cleanup(tr.CloseIdleConnections)
}

func useTestSTS(t *testing.T, s *upkiServer) {
	t.Helper()
	resolver := startDNSClientTestServer(t, "udp", dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg)
		setDNSReply(reply, m)
		reply.Answer = []dns.RR{dnsTXT(dnsQuestion(m).Name, 300, "v=STSv1; id=new")}
		if err := writeDNSMsg(w, reply); err != nil {
			t.Error(err)
		}
	}))
	old, address := httpClient, config.Dns.Address
	t.Cleanup(func() { httpClient, config.Dns.Address = old, address })
	client := *httpClient
	s.route(t, &client)
	httpClient, config.Dns.Address = &client, &resolver
}

func TestRevokedSTSDoesNotReplacePolicy(t *testing.T) {
	s := newUPKIServer(t, testSCT(t))
	useTestSTS(t, s)
	s.publish(t, true)
	const domain = "example.test"
	if policy, _, ttl, err := checkMtaStsOnce(t.Context(), domain, *config.Dns.Address); policy != "" || ttl != 0 || !isUPKIRevoked(err) {
		t.Fatalf("revoked policy fetch: %q, ttl %d, %v", policy, ttl, err)
	}
	now := time.Now()
	cached := &CacheStruct{
		Dane: PolicyBranch{TTL: 3600, ExpiresAt: now.Add(time.Hour)},
		MtaSts: PolicyBranch{
			Policy: "secure match=mx.example.test servername=hostname", Report: "policy_type=sts",
			TTL: 600, ExpiresAt: now.Add(20 * time.Second),
		},
	}
	refresh := func() domainResult {
		return queryDomainBranchesWithOptions(domain, cached, now, queryBranchOptions{prefetch: true, renewBefore: 30})
	}
	result := refresh()
	merged := mergeCacheResult(cached, result, now)
	if !result.MtaStsAttempted || result.MtaSts.HasData() || result.Policy != cached.MtaSts.Policy || merged.MtaSts != cached.MtaSts {
		t.Fatalf("revoked refresh changed policy or expiry: %+v, %+v", result, merged.MtaSts)
	}
	if _, _, _, ok := selectCachedPolicy(merged, cached.MtaSts.ExpiresAt); ok {
		t.Fatal("served a policy after its original expiry")
	}
	s.publish(t, false)
	if result := refresh(); result.Policy != "" || result.MtaSts.TTL != 600 {
		t.Fatalf("valid mode none did not replace policy: %+v", result)
	}
}

func TestRevokedDoHIsIsolated(t *testing.T) {
	sts := newUPKIServer(t, testSCT(t))
	useTestSTS(t, sts)
	// A second issuer is enrolled and revoked in the same discovery path.
	doh := newUPKIServer(t, testSCT(t))
	doh.publish(t, true)
	client := newVersionCheckClient()
	doh.route(t, client)
	const endpoint = "https://resolver.test/dns-query"
	id := newInstanceID()
	if version, err := queryLatestVersion(t.Context(), client, endpoint, id); version != "" || upkiLogAttr(err).Value.String() != "revoked" {
		t.Fatalf("revoked DoH query: %q, %v", version, err)
	}
	old := versionCheckResolvers
	t.Cleanup(func() { versionCheckResolvers = old })
	for i := range versionCheckResolvers {
		versionCheckResolvers[i] = endpoint
	}
	runVersionCheckCycle(t.Context(), client, id, "1.0.0", 0)
	if _, _, ttl, err := checkMtaStsOnce(t.Context(), "example.test", *config.Dns.Address); err != nil || ttl != 600 {
		t.Fatalf("independent policy lookup: ttl %d, %v", ttl, err)
	}
}
