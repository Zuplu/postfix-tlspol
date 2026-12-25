//go:build !go1.28

package tlspol

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/cpu/go-upki/upki"
)

var errUPKIRevoked = errors.New("certificate is revoked according to UPKI")

func isUPKIRevoked(err error) bool {
	return errors.Is(err, errUPKIRevoked)
}

func outboundTLSConfig(cfg *tls.Config) *tls.Config {
	// VerifyConnection runs after normal verification, including on resumption.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := checkUPKI(cs.VerifiedChains); err != nil {
			return &tls.CertificateVerificationError{
				UnverifiedCertificates: cs.PeerCertificates,
				Err:                    fmt.Errorf("UPKI revocation check failed: %w", err),
			}
		}
		return nil
	}
	return cfg
}

func checkUPKI(chains [][]*x509.Certificate) error {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return nil
	}
	// Like crypto/tls, skip discovery for missing SCTs. A malformed SCT
	// is a processing error only if a cache is available.
	scts, err := upki.EmbeddedSCTs(chains[0][0])
	if err == nil && len(scts) == 0 {
		return nil
	}
	user, _ := os.UserCacheDir()
	system := "/var/cache/upki/revocation"
	subdir := "upki/revocation"
	if runtime.GOOS == "darwin" {
		subdir = "dev.rustls.upki/revocation"
		system = "/Library/Caches/" + subdir
	}
	if user != "" {
		user = filepath.Join(user, subdir)
	}
	return checkUPKICaches(chains, user, system)
}

func checkUPKICaches(chains [][]*x509.Certificate, dirs ...string) error {
	// Scope the index to one handshake. Rotation can leave all the
	// old filters in place, so a missing filter isn't a freshness test.
	checker, err := openUPKICache(dirs)
	if err != nil || checker == nil {
		return err
	}
	defer checker.Close()

	seen := make(map[[sha256.Size]byte]bool)
	for _, chain := range chains {
		if len(chain) < 2 {
			continue
		}
		if len(chains) > 1 {
			issuer := sha256.Sum256(chain[1].RawSubjectPublicKeyInfo)
			if seen[issuer] {
				continue
			}
			seen[issuer] = true
		}
		status, err := checker.Check(chain)
		if err != nil {
			return err
		}
		if status == upki.StatusRevoked {
			return errUPKIRevoked
		}
	}
	return nil
}

func openUPKICache(dirs []string) (*upki.Checker, error) {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		opener := upki.DirOpener{Dir: dir}
		checker, err := upki.NewCheckerWith(opener, opener)
		// Only an unavailable index is optional. A read or parse failure
		// after opening it must never fall through to a different cache.
		if e, ok := errors.AsType[*os.PathError](err); ok && e.Op == "open" &&
			(errors.Is(e, os.ErrNotExist) || errors.Is(e, os.ErrPermission) || errors.Is(e, syscall.ENOTDIR)) {
			continue
		}
		return checker, err
	}
	return nil, nil
}
