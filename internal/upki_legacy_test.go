//go:build !go1.28

/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"crypto/x509"
	"path/filepath"
	"testing"
)

func TestUPKICacheOrderAndIssuerPaths(t *testing.T) {
	s := newUPKIServer(t, testSCT(t))
	s.publish(t, false)
	state, err := s.handshake(t, s.client())
	if err != nil {
		t.Fatal(err)
	}
	other := newUPKIServer(t, testSCT(t))
	other.publish(t, true)
	chain := state.VerifiedChains[0]
	paths := [][]*x509.Certificate{chain[:1], chain, chain, {chain[0], other.issuer}}
	if err := checkUPKICaches(paths, s.dir, other.dir); err != nil {
		t.Fatalf("user index must take precedence: %v", err)
	}
	missing := t.TempDir()
	if err := checkUPKICaches(paths, missing); err != nil {
		t.Fatalf("missing cache: %v", err)
	}
	if err := checkUPKICaches(paths, missing, other.dir); !isUPKIRevoked(err) {
		t.Fatalf("missed revocation on later issuer path: %v", err)
	}
	writeUPKIFile(t, filepath.Join(other.dir, "index.bin"), []byte("corrupt"))
	if err := checkUPKICaches(paths, other.dir, s.dir); err == nil {
		t.Fatal("fell through a corrupt index")
	}
}
