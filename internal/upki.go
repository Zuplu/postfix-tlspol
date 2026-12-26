/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func upkiCacheDirs() (user, system string) {
	user, _ = os.UserCacheDir()
	system = "/var/cache/upki/revocation"
	subdir := "upki/revocation"
	if runtime.GOOS == "darwin" {
		subdir = "dev.rustls.upki/revocation"
		system = "/Library/Caches/" + subdir
	}
	if user != "" {
		user = filepath.Join(user, subdir)
	}
	return user, system
}

// An external updater can supply a cache without installing the CLI here.
func logUPKIHint(dirs ...string) {
	if _, err := exec.LookPath("upki"); err == nil {
		return
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if info, err := os.Stat(filepath.Join(dir, "index.bin")); err == nil && info.Mode().IsRegular() {
			return
		}
	}
	slog.Info("Install UPKI on this host and schedule regular cache updates to enable offline HTTPS certificate revocation checks. See https://github.com/Zuplu/postfix-tlspol#standalone-upki-cache-updates")
}

// Annotate the existing lookup log once, without logging every TLS attempt.
func upkiLogAttr(err error) slog.Attr {
	if isUPKIRevoked(err) {
		return slog.String("upki", "revoked")
	}
	// crypto/tls exposes no sentinel for processing errors. Use the
	// diagnostic only for logging, never to decide whether to accept a peer.
	if e, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		if strings.HasPrefix(e.Err.Error(), "UPKI revocation check failed:") ||
			strings.HasPrefix(e.Err.Error(), "opening UPKI revocation index:") {
			return slog.String("upki", "check_failed")
		}
	}
	return slog.Attr{}
}
