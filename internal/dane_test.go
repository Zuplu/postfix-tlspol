/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func init() {
	address := "8.8.8.8:53"
	config = Config{
		Server: ServerConfig{},
		Dns: DnsConfig{
			Address: &address,
		},
	}
}

func TestDane(t *testing.T) {
	requireLiveNetworkTests(t)
	t.Parallel()
	domains := []string{"ietf.org", "nlnet.nl", "denic.de", "bund.de", "zuplu.com", "mailbox.org", "protonmail.com"}

	passedOnce := false
	for _, domain := range domains {
		func(domain string) {
			t.Run(fmt.Sprintf("Domain=%q", domain), func(t *testing.T) {
				if passedOnce && testing.Short() {
					t.SkipNow()
					return
				}
				result := checkDane(bgCtx, domain, true)
				policy := result.Policy
				if policy != "dane-only" {
					t.Skipf("Expected DANE for %q, but not detected", domain)
				} else if !passedOnce {
					passedOnce = true
				}
			})
		}(domain)
	}
	if !passedOnce {
		t.Error("All tests failed.")
	}
}

func BenchmarkGetDanePolicy(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		results := make(chan ResultWithTTL, 1)
		results <- ResultWithTTL{Result: "dane-only", TTL: 120}
		if _, _, err := getDanePolicy(context.Background(), func() {}, 300, false, 1, results); err != nil {
			b.Fatal(err)
		}
	}
}

func TestGetDanePolicyRejectsIncompleteResults(t *testing.T) {
	t.Parallel()

	results := make(chan ResultWithTTL)
	close(results)
	if _, _, err := getDanePolicy(context.Background(), func() {}, 300, false, 1, results); err == nil {
		t.Fatal("expected incomplete TLSA lookup results to fail")
	}
}

func TestCheckDaneOnceReturnsErrorWhenMxAddressLookupTimesOut(t *testing.T) {
	originalDialTimeout := client.Transport.Dialer.Timeout
	originalReadTimeout := client.Transport.ReadTimeout
	originalWriteTimeout := client.Transport.WriteTimeout
	client.Transport.Dialer.Timeout = 50 * time.Millisecond
	client.Transport.ReadTimeout = 50 * time.Millisecond
	client.Transport.WriteTimeout = 50 * time.Millisecond
	t.Cleanup(func() {
		client.Transport.Dialer.Timeout = originalDialTimeout
		client.Transport.ReadTimeout = originalReadTimeout
		client.Transport.WriteTimeout = originalWriteTimeout
	})

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}

		q := dnsQuestion(r)
		switch q.Qtype {
		case dns.TypeMX:
			msg := new(dns.Msg)
			setDNSReply(msg, r)
			msg.AuthenticatedData = true
			msg.Answer = []dns.RR{dnsMX(q.Name, 300, 0, "mx.example.test.")}
			_ = writeDNSMsg(w, msg)
		case dns.TypeA, dns.TypeAAAA:
			// Simulate a temporary DNS transport failure for address records.
			return
		default:
			msg := new(dns.Msg)
			setDNSReply(msg, r)
			msg.Rcode = dns.RcodeNameError
			msg.AuthenticatedData = true
			_ = writeDNSMsg(w, msg)
		}
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatalf("failed to listen for test DNS server: %v", err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := checkDaneOnce(ctx, "example.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err == nil {
		t.Fatalf("expected temporary MX address lookup failure to be returned as an error, got policy=%q ttl=%d", policy, ttl)
	}
}

func TestGetMxRecordsDeduplicatesAndLimitsAddressLookups(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var slowInFlight atomic.Int32
	var addressQueries atomic.Int32
	var unexpectedAAAA atomic.Int32
	var drainedBeforeBatch atomic.Bool
	var seenMu sync.Mutex
	seenQueries := map[string]int{}

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}

		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		switch {
		case q.Name == "many.test." && q.Qtype == dns.TypeMX:
			msg.Answer = []dns.RR{
				dnsMX(q.Name, 300, 10, "mx0.many.test."),
				dnsMX(q.Name, 300, 20, "mx1.many.test."),
				dnsMX(q.Name, 300, 30, "mx2.many.test."),
				dnsMX(q.Name, 300, 40, "mx3.many.test."),
				dnsMX(q.Name, 123, 50, "MX0.MANY.TEST."),
				dnsMX(q.Name, 300, 60, "mx4.many.test."),
				dnsMX(q.Name, 300, 70, "mx5.many.test."),
			}
		case strings.HasSuffix(q.Name, ".many.test.") && q.Qtype == dns.TypeA:
			addressQueries.Add(1)
			current := inFlight.Add(1)
			updateMaxInt32(&maxInFlight, current)

			name := strings.ToLower(q.Name)
			seenMu.Lock()
			seenQueries[name]++
			seenMu.Unlock()

			slow := false
			switch name {
			case "mx0.many.test.", "mx1.many.test.", "mx2.many.test.":
				slow = true
				slowInFlight.Add(1)
				time.Sleep(200 * time.Millisecond)
			case "mx4.many.test.":
				if slowInFlight.Load() != 0 {
					drainedBeforeBatch.Store(true)
				}
				time.Sleep(10 * time.Millisecond)
			default:
				time.Sleep(10 * time.Millisecond)
			}
			if slow {
				slowInFlight.Add(-1)
			}
			inFlight.Add(-1)

			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.10"))
		case strings.HasSuffix(q.Name, ".many.test.") && q.Qtype == dns.TypeAAAA:
			unexpectedAAAA.Add(1)
			msg.Rcode = dns.RcodeNameError
		default:
			msg.Rcode = dns.RcodeNameError
		}

		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := getMxRecords(ctx, "many.test", packetConn.LocalAddr().String())
	mxRecords, ttl, incompl := result.hosts, result.ttl, result.insecure
	if err != nil {
		t.Fatalf("expected MX records to validate without error: %v", err)
	}
	if incompl {
		t.Fatal("expected authenticated MX and address lookups to be complete")
	}
	if len(mxRecords) != 6 {
		t.Fatalf("expected duplicate MX hosts to be collapsed to 6 records, got %d: %v", len(mxRecords), mxRecords)
	}
	if ttl != 123 {
		t.Fatalf("expected duplicate MX host to retain minimum TTL 123, got %d", ttl)
	}
	if addressQueries.Load() != 6 {
		t.Fatalf("expected one address query per unique MX host, got %d", addressQueries.Load())
	}
	if unexpectedAAAA.Load() != 0 {
		t.Fatalf("expected signed A responses to short-circuit AAAA lookups, got %d AAAA queries", unexpectedAAAA.Load())
	}
	if maxInFlight.Load() != DANE_MX_LOOKUP_CONCURRENCY {
		t.Fatalf("expected exactly %d concurrent address lookups, got %d", DANE_MX_LOOKUP_CONCURRENCY, maxInFlight.Load())
	}
	if !drainedBeforeBatch.Load() {
		t.Fatal("expected the next MX lookup to start as soon as a worker finished")
	}

	seenMu.Lock()
	defer seenMu.Unlock()
	if seenQueries["mx0.many.test."] != 1 {
		t.Fatalf("expected duplicate mx0 host to be queried once, got %d", seenQueries["mx0.many.test."])
	}
}

func TestIsTlsaUsableFull(t *testing.T) {
	// RFC 7671 section 9, TLSA 3 1 0.
	const spki = "3059301306072A8648CE3D020106082A8648CE3D0301070342000471CB1F504F" +
		"9E4B33971376C005445DACD33CD79A2881C3DED1981F18E7AAA76609DD0E4EF2" +
		"8265C82703030AD60C5DBA6FB8A9397AC0FCF06D424C885D484887"

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := hex.EncodeToString(der)

	for _, tc := range []struct {
		name   string
		record *dns.TLSA
		want   bool
	}{
		{"DANE-EE SPKI", dnsTLSA("", 0, 3, 1, 0, spki), true},
		{"DANE-TA SPKI", dnsTLSA("", 0, 2, 1, 0, spki), true},
		{"certificate", dnsTLSA("", 0, 3, 0, 0, cert), true},
		{"SPKI as certificate", dnsTLSA("", 0, 3, 0, 0, spki), false},
		{"certificate as SPKI", dnsTLSA("", 0, 3, 1, 0, cert), false},
		{"truncated SPKI", dnsTLSA("", 0, 3, 1, 0, spki[:len(spki)-2]), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTlsaUsable(tc.record); got != tc.want {
				t.Fatalf("isTlsaUsable = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheckTlsaRecordsLimitsConcurrentLookups(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var slowInFlight atomic.Int32
	var drainedBeforeBatch atomic.Bool

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if len(r.Question) == 0 {
			return
		}

		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		if q.Qtype == dns.TypeTLSA && strings.HasSuffix(q.Name, ".tlsa.test.") {
			current := inFlight.Add(1)
			updateMaxInt32(&maxInFlight, current)

			slow := false
			switch q.Name {
			case "_25._tcp.mx0.tlsa.test.", "_25._tcp.mx1.tlsa.test.", "_25._tcp.mx2.tlsa.test.":
				slow = true
				slowInFlight.Add(1)
				time.Sleep(200 * time.Millisecond)
			case "_25._tcp.mx4.tlsa.test.":
				if slowInFlight.Load() != 0 {
					drainedBeforeBatch.Store(true)
				}
				time.Sleep(10 * time.Millisecond)
			default:
				time.Sleep(10 * time.Millisecond)
			}
			if slow {
				slowInFlight.Add(-1)
			}
			inFlight.Add(-1)
			msg.Rcode = dns.RcodeNameError
		} else {
			msg.Rcode = dns.RcodeNameError
		}

		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	results := checkTlsaRecords(ctx, []string{
		"mx0.tlsa.test.",
		"mx1.tlsa.test.",
		"mx2.tlsa.test.",
		"mx3.tlsa.test.",
		"mx4.tlsa.test.",
		"mx5.tlsa.test.",
	}, packetConn.LocalAddr().String())

	count := 0
	for result := range results {
		if result.Err != nil {
			t.Fatalf("expected TLSA lookup to complete without error: %v", result.Err)
		}
		count++
	}
	if count != 6 {
		t.Fatalf("expected 6 TLSA results, got %d", count)
	}
	if maxInFlight.Load() != DANE_MX_LOOKUP_CONCURRENCY {
		t.Fatalf("expected exactly %d concurrent TLSA lookups, got %d", DANE_MX_LOOKUP_CONCURRENCY, maxInFlight.Load())
	}
	if !drainedBeforeBatch.Load() {
		t.Fatal("expected the next TLSA lookup to start as soon as a worker finished")
	}
}

func updateMaxInt32(maxValue *atomic.Int32, value int32) {
	for {
		old := maxValue.Load()
		if value <= old || maxValue.CompareAndSwap(old, value) {
			return
		}
	}
}

func TestDaneMxAddressLookupFailureIsTemporary(t *testing.T) {
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		switch {
		case q.Name == "victim.test." && q.Qtype == dns.TypeMX:
			msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 10, "mx.victim.test."))
		case q.Name == "mx.victim.test." && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA):
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeServerFailure
		case strings.HasPrefix(q.Name, "_25._tcp.mx.victim.test.") && q.Qtype == dns.TypeTLSA:
			msg.Answer = append(msg.Answer, dnsTLSA(q.Name, 300, 3, 1, 1, strings.Repeat("a", 64)))
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "victim.test", packetConn.LocalAddr().String())
	policy := result.Policy
	if err == nil {
		t.Fatalf("expected MX address lookup failure to be treated as temporary error, got policy %q", policy)
	}
}

func TestDaneUnauthenticatedSuccessfulMxAddressLookupIsNotTemporary(t *testing.T) {
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)

		q := dnsQuestion(r)
		switch {
		case q.Name == "unsigned.test." && q.Qtype == dns.TypeMX:
			msg.AuthenticatedData = false
			msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 10, "mx.unsigned.test."))
		case q.Name == "mx.unsigned.test." && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA):
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeSuccess
			if q.Qtype == dns.TypeA {
				msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.10"))
			}
		default:
			msg.AuthenticatedData = true
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "unsigned.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("expected unsigned successful MX address lookup to be treated as no DANE, got error %v", err)
	}
	if policy != "" || ttl != 0 {
		t.Fatalf("expected no DANE policy for unsigned MX address lookup, got policy=%q ttl=%d", policy, ttl)
	}
}

func TestDaneInsecureMxAddressDoesNotFailOnOtherAddressFamily(t *testing.T) {
	var aaaaQueries atomic.Int32
	var tlsaQueries atomic.Int32

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)

		q := dnsQuestion(r)
		switch {
		case q.Name == "mixed-security.test." && q.Qtype == dns.TypeMX:
			msg.AuthenticatedData = true
			msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 10, "mx.insecure-address.test."))
		case q.Name == "mx.insecure-address.test." && q.Qtype == dns.TypeA:
			msg.AuthenticatedData = false
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.10"))
		case q.Name == "mx.insecure-address.test." && q.Qtype == dns.TypeAAAA:
			aaaaQueries.Add(1)
			msg.Rcode = dns.RcodeServerFailure
		case q.Name == "_25._tcp.mx.insecure-address.test." && q.Qtype == dns.TypeTLSA:
			tlsaQueries.Add(1)
			msg.AuthenticatedData = true
			msg.Answer = append(msg.Answer, dnsTLSA(q.Name, 300, 3, 1, 1, strings.Repeat("a", 64)))
		default:
			msg.AuthenticatedData = true
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "mixed-security.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("expected an insecure address response to disable DANE without a temporary error, got %v", err)
	}
	if policy != "" || ttl != 0 {
		t.Fatalf("expected no DANE policy for an insecure MX address, got policy=%q ttl=%d", policy, ttl)
	}
	if got := aaaaQueries.Load(); got != 0 {
		t.Fatalf("expected the insecure A response to make the broken AAAA lookup irrelevant, got %d AAAA queries", got)
	}
	if got := tlsaQueries.Load(); got != 0 {
		t.Fatalf("expected TLSA lookup to be skipped for an insecure MX address, got %d queries", got)
	}
}

func TestDaneSecureAddressNodataDoesNotHideOtherAddressFamilyFailure(t *testing.T) {
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		switch {
		case q.Name == "secure-partial.test." && q.Qtype == dns.TypeMX:
			msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 10, "mx.secure-partial.test."))
		case q.Name == "mx.secure-partial.test." && q.Qtype == dns.TypeA:
			// Authenticated NODATA does not establish whether an AAAA address exists.
		case q.Name == "mx.secure-partial.test." && q.Qtype == dns.TypeAAAA:
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeServerFailure
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "secure-partial.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err == nil {
		t.Fatalf("expected the unresolved AAAA lookup to remain a temporary error, got policy=%q ttl=%d", policy, ttl)
	}
}

func TestDaneUnauthenticatedNxdomainForOneMxDoesNotBlockOthers(t *testing.T) {
	var validTlsaQueries atomic.Int32
	var unreachableTlsaQueries atomic.Int32

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)

		q := dnsQuestion(r)
		switch {
		case q.Name == "mixed.test." && q.Qtype == dns.TypeMX:
			msg.AuthenticatedData = false
			msg.Answer = append(msg.Answer,
				dnsMX(q.Name, 300, 10, "missing.mixed.test."),
				dnsMX(q.Name, 300, 20, "mx.reachable.test."),
			)
		case q.Name == "missing.mixed.test." && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA):
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeNameError
		case q.Name == "mx.reachable.test." && q.Qtype == dns.TypeA:
			msg.AuthenticatedData = true
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.10"))
		case q.Name == "_25._tcp.mx.reachable.test." && q.Qtype == dns.TypeTLSA:
			validTlsaQueries.Add(1)
			msg.AuthenticatedData = true
			msg.Rcode = dns.RcodeNameError
		case q.Name == "_25._tcp.missing.mixed.test." && q.Qtype == dns.TypeTLSA:
			unreachableTlsaQueries.Add(1)
			msg.AuthenticatedData = true
			msg.Rcode = dns.RcodeNameError
		default:
			msg.AuthenticatedData = true
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "mixed.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("expected an unsigned NXDOMAIN MX target not to block reachable MX hosts, got %v", err)
	}
	if policy != "" || ttl != 0 {
		t.Fatalf("expected no DANE policy for the unsigned mixed MX set, got policy=%q ttl=%d", policy, ttl)
	}
	if got := validTlsaQueries.Load(); got != 1 {
		t.Fatalf("expected one TLSA lookup for the reachable MX, got %d", got)
	}
	if got := unreachableTlsaQueries.Load(); got != 0 {
		t.Fatalf("expected no TLSA lookup for the unreachable MX, got %d", got)
	}
}

func TestDaneUnauthenticatedNxdomainPreventsMandatoryDane(t *testing.T) {
	var validTlsaQueries atomic.Int32
	var unreachableTlsaQueries atomic.Int32

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		switch {
		case q.Name == "mixed-secure.test." && q.Qtype == dns.TypeMX:
			msg.Answer = append(msg.Answer,
				dnsMX(q.Name, 300, 10, "missing.unsigned.test."),
				dnsMX(q.Name, 300, 20, "mx.secure.test."),
			)
		case q.Name == "missing.unsigned.test." && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA):
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeNameError
		case q.Name == "mx.secure.test." && q.Qtype == dns.TypeA:
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.20"))
		case q.Name == "_25._tcp.mx.secure.test." && q.Qtype == dns.TypeTLSA:
			validTlsaQueries.Add(1)
			msg.Answer = append(msg.Answer, dnsTLSA(q.Name, 300, 3, 1, 1, strings.Repeat("a", 64)))
		case q.Name == "_25._tcp.missing.unsigned.test." && q.Qtype == dns.TypeTLSA:
			unreachableTlsaQueries.Add(1)
			msg.Rcode = dns.RcodeNameError
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "mixed-secure.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("expected an unsigned NXDOMAIN MX target not to fail DANE discovery, got %v", err)
	}
	if policy != "dane" || ttl != 300 {
		t.Fatalf("expected opportunistic DANE with TTL 300, got policy=%q ttl=%d", policy, ttl)
	}
	if got := validTlsaQueries.Load(); got != 1 {
		t.Fatalf("expected one TLSA lookup for the reachable MX, got %d", got)
	}
	if got := unreachableTlsaQueries.Load(); got != 0 {
		t.Fatalf("expected no TLSA lookup for the unreachable MX, got %d", got)
	}
}

func TestCheckMxAddressClassifiesCompletedAndTemporaryResponses(t *testing.T) {
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)

		q := dnsQuestion(r)
		switch q.Name {
		case "secure.test.":
			msg.AuthenticatedData = true
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.30"))
		case "unsigned.test.":
			msg.AuthenticatedData = false
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.31"))
		case "secure-nxdomain.test.":
			msg.AuthenticatedData = true
			msg.Rcode = dns.RcodeNameError
		case "unsigned-nxdomain.test.":
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeNameError
		case "unsigned-nodata.test.":
			msg.AuthenticatedData = false
		case "secure-nodata.test.":
			msg.AuthenticatedData = true
		case "servfail.test.":
			msg.AuthenticatedData = false
			msg.Rcode = dns.RcodeServerFailure
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	tests := []struct {
		name   string
		host   string
		status uint8
	}{
		{name: "authenticated address", host: "secure.test", status: MxOk},
		{name: "unauthenticated address", host: "unsigned.test", status: MxNotSec},
		{name: "authenticated nxdomain", host: "secure-nxdomain.test", status: MxNoAddress},
		{name: "unauthenticated nxdomain", host: "unsigned-nxdomain.test", status: MxInsecureNoAddress},
		{name: "authenticated nodata", host: "secure-nodata.test", status: MxNoAddress},
		{name: "unauthenticated nodata", host: "unsigned-nodata.test", status: MxInsecureNoAddress},
		{name: "servfail", host: "servfail.test", status: MxFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkMxAddress(context.Background(), tt.host, packetConn.LocalAddr().String(), dns.TypeA); got != tt.status {
				t.Fatalf("checkMxAddress(%q) = %d, want %d", tt.host, got, tt.status)
			}
		})
	}
}

func TestDaneAuthenticatedAddressNodataSkipsTlsa(t *testing.T) {
	var tlsaQueries atomic.Int32
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		switch {
		case q.Name == "nodata.test." && q.Qtype == dns.TypeMX:
			msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 10, "mx.nodata.test."))
		case q.Name == "mx.nodata.test." && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA):
			// Authenticated NODATA: the host has no address and is not reachable.
		case q.Name == "_25._tcp.mx.nodata.test." && q.Qtype == dns.TypeTLSA:
			tlsaQueries.Add(1)
			msg.Answer = append(msg.Answer, dnsTLSA(q.Name, 300, 3, 1, 1, strings.Repeat("a", 64)))
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "nodata.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("expected authenticated NODATA to be treated as unreachable, got %v", err)
	}
	if policy != "" || ttl != 0 {
		t.Fatalf("expected no DANE policy for unreachable MX, got policy=%q ttl=%d", policy, ttl)
	}
	if got := tlsaQueries.Load(); got != 0 {
		t.Fatalf("expected TLSA lookup to be skipped, got %d queries", got)
	}
}

func TestDaneAuthenticatedMxNodataUsesImplicitMx(t *testing.T) {
	var addressQueries atomic.Int32
	var tlsaQueries atomic.Int32
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true

		q := dnsQuestion(r)
		switch {
		case q.Name == "implicit.test." && q.Qtype == dns.TypeMX:
			soa := dnsSOA("test.", 240, 120)
			soa.Ns = "ns.test."
			soa.Mbox = "hostmaster.test."
			soa.Refresh = 3600
			soa.Retry = 600
			soa.Expire = 86400
			msg.Ns = append(msg.Ns, soa)
		case q.Name == "implicit.test." && q.Qtype == dns.TypeA:
			addressQueries.Add(1)
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.20"))
		case q.Name == "_25._tcp.implicit.test." && q.Qtype == dns.TypeTLSA:
			tlsaQueries.Add(1)
			msg.Answer = append(msg.Answer, dnsTLSA(q.Name, 600, 3, 1, 1, strings.Repeat("a", 64)))
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "implicit.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("implicit MX lookup failed: %v", err)
	}
	if policy != "dane-only" || ttl != 120 {
		t.Fatalf("expected implicit MX DANE policy with negative MX TTL, got policy=%q ttl=%d", policy, ttl)
	}
	if addressQueries.Load() != 1 || tlsaQueries.Load() != 1 {
		t.Fatalf("expected address and TLSA lookup, got address=%d tlsa=%d", addressQueries.Load(), tlsaQueries.Load())
	}
}

func TestDaneDoesNotUseImplicitMxForNxdomainOrNullMx(t *testing.T) {
	tests := []struct {
		name   string
		rcode  uint16
		nullMx bool
	}{
		{name: "nxdomain", rcode: dns.RcodeNameError},
		{name: "null mx", rcode: dns.RcodeSuccess, nullMx: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var followupQueries atomic.Int32
			handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
				msg := new(dns.Msg)
				setDNSReply(msg, r)
				msg.AuthenticatedData = true
				q := dnsQuestion(r)
				if q.Name == "nomail.test." && q.Qtype == dns.TypeMX {
					msg.Rcode = tt.rcode
					if tt.nullMx {
						msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 0, "."))
					}
				} else {
					followupQueries.Add(1)
					msg.Rcode = dns.RcodeNameError
				}
				_ = writeDNSMsg(w, msg)
			})

			server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
			packetConn, err := net.ListenPacket("udp", server.Addr)
			if err != nil {
				t.Fatal(err)
			}
			server.PacketConn = packetConn
			startTestDNSServer(t, server)

			result, err := checkDaneOnce(context.Background(), "nomail.test", packetConn.LocalAddr().String())
			policy, ttl := result.Policy, result.TTL
			if err != nil || policy != "" || ttl != 0 {
				t.Fatalf("expected no DANE policy, got policy=%q ttl=%d err=%v", policy, ttl, err)
			}
			if followupQueries.Load() != 0 {
				t.Fatalf("expected no address or TLSA lookup, got %d follow-up queries", followupQueries.Load())
			}
		})
	}
}

func TestNegativeResponseTTLUsesSoaMinimum(t *testing.T) {
	msg := new(dns.Msg)
	msg.Ns = append(msg.Ns,
		dnsSOA("", 600, 120),
		dnsSOA("", 90, 300),
	)
	if got := negativeResponseTTL(msg); got != 90 {
		t.Fatalf("negative response TTL = %d, want 90", got)
	}
}

func TestDaneFollowsSecureCnameDuringMxLookup(t *testing.T) {
	var targetMxQueries atomic.Int32
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		setDNSReply(msg, r)
		msg.AuthenticatedData = true
		q := dnsQuestion(r)
		switch {
		case q.Name == "alias.test." && q.Qtype == dns.TypeMX:
			msg.Answer = append(msg.Answer, dnsCNAME(q.Name, 100, "target.test."))
		case q.Name == "target.test." && q.Qtype == dns.TypeMX:
			targetMxQueries.Add(1)
			msg.Answer = append(msg.Answer, dnsMX(q.Name, 300, 10, "mx.target.test."))
		case q.Name == "mx.target.test." && q.Qtype == dns.TypeA:
			msg.Answer = append(msg.Answer, dnsA(q.Name, 300, "192.0.2.30"))
		case q.Name == "_25._tcp.mx.target.test." && q.Qtype == dns.TypeTLSA:
			msg.Answer = append(msg.Answer, dnsTLSA(q.Name, 600, 3, 1, 1, strings.Repeat("b", 64)))
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = writeDNSMsg(w, msg)
	})

	server := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: handler}
	packetConn, err := net.ListenPacket("udp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	server.PacketConn = packetConn
	startTestDNSServer(t, server)

	result, err := checkDaneOnce(context.Background(), "alias.test", packetConn.LocalAddr().String())
	policy, ttl := result.Policy, result.TTL
	if err != nil {
		t.Fatalf("CNAME MX lookup failed: %v", err)
	}
	if policy != "dane-only" || ttl != 100 {
		t.Fatalf("expected CNAME-limited DANE policy, got policy=%q ttl=%d", policy, ttl)
	}
	if targetMxQueries.Load() != 1 {
		t.Fatalf("expected one target MX query, got %d", targetMxQueries.Load())
	}
}
