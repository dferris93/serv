package tlsconfig

import (
	"crypto/tls"
	"testing"
)

func TestReviewMTLSWithoutCACannotDisableAuthentication(t *testing.T) {
	cert, key, _ := writeSelfSignedCert(t, t.TempDir())
	cfg, err := Configure("", cert, key, true)
	if err == nil && cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("-mtls without -cacert silently returns ClientAuth=%v", cfg.ClientAuth)
	}
}
