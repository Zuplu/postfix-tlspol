//go:build go1.28

/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"crypto/tls"
	"errors"
)

func outboundTLSConfig(cfg *tls.Config) *tls.Config {
	// Leave discovery and GODEBUG=tlsupki=0 to crypto/tls.
	return cfg
}

func isUPKIRevoked(err error) bool {
	return errors.Is(err, tls.ErrUPKIRevoked)
}
