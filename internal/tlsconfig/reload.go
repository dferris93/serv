package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"serv/internal/security"
)

// EnableReload installs the lookup before the server clones or uses cfg.
// Keeping Certificates empty makes TLS call GetCertificate even without SNI.
// Existing connections retain their identity and the client CA pool stays fixed.
func EnableReload(cfg *tls.Config, certFile, keyFile string, history *security.InputHistory) func() error {
	var active atomic.Pointer[tls.Certificate]
	active.Store(&cfg.Certificates[0])
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return active.Load(), nil
	}
	return func() error {
		inputs, err := history.Register(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("cannot locate certificate or key: %w", err)
		}
		next, err := loadPair(certFile, keyFile, inputs)
		if err != nil {
			return err
		}
		if err := checkChain(next, time.Now()); err != nil {
			return err
		}
		active.Store(next)
		return nil
	}
}

// Check the supplied portion of the leaf-first chain. Clients determine trust
// and hostname suitability. The server does not know their trust roots.
func checkChain(pair *tls.Certificate, now time.Time) error {
	var child *x509.Certificate
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("invalid certificate %d", i+1)
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("certificate %d is outside its validity period", i+1)
		}
		if len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) > 0 &&
			!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) &&
			!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return fmt.Errorf("certificate %d disallows TLS server authentication", i+1)
		}
		if child != nil && child.CheckSignatureFrom(cert) != nil {
			return fmt.Errorf("certificate %d does not sign the previous certificate", i+1)
		}
		child = cert
	}
	return nil
}
