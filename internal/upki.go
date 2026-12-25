package tlspol

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
)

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
