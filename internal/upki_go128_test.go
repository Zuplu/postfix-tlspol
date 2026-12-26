//go:build go1.28

/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import "testing"

func TestNativeUPKIOverride(t *testing.T) {
	s := newUPKIServer(t, testSCT(t))
	s.publish(t, true)
	cfg := s.client()
	if cfg.VerifyConnection != nil {
		t.Fatal("native UPKI must run without a fallback callback")
	}
	if _, err := s.handshake(t, cfg); !isUPKIRevoked(err) {
		t.Fatalf("native revocation: %v", err)
	}
	t.Setenv("GODEBUG", "tlsupki=0")
	if _, err := s.handshake(t, cfg); err != nil {
		t.Fatalf("runtime override: %v", err)
	}
}
