package tlsconfig

import (
	"crypto/tls"
	"fmt"
	"sync/atomic"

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
		active.Store(next)
		return nil
	}
}
