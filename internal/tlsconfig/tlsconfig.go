package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"time"

	"serv/internal/security"
)

func loadPair(certFile, keyFile string, protected []security.SensitiveFile) (*tls.Certificate, error) {
	certPEM, err := security.ReadConfigInput(certFile, protected)
	if err != nil {
		return nil, fmt.Errorf("loading certificate: %w", err)
	}
	keyPEM, err := security.ReadConfigInput(keyFile, protected)
	if err != nil {
		return nil, fmt.Errorf("loading key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// The parser may include input text such as arbitrary PEM labels.
		return nil, fmt.Errorf("invalid TLS certificate or mismatched private key")
	}
	if err := checkChain(&cert, time.Now()); err != nil {
		return nil, err
	}
	return &cert, nil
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

func Configure(CAcertFile string, certFile string, keyFile string, clientCertAuth bool, protected ...security.SensitiveFile) (*tls.Config, error) {
	if clientCertAuth && CAcertFile == "" {
		return nil, fmt.Errorf("-mtls requires -cacert")
	}
	cert, err := loadPair(certFile, keyFile, protected)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
	}

	var CAcert *x509.CertPool

	if CAcertFile != "" {
		caPEM, err := security.ReadConfigInput(CAcertFile, protected)
		if err != nil {
			return nil, fmt.Errorf("loading CA certificate: %w", err)
		}

		CAcert = x509.NewCertPool()
		if !CAcert.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("failed to append CA certificate to pool")
		}
		if clientCertAuth {
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			tlsConfig.ClientCAs = CAcert
		}
		tlsConfig.RootCAs = CAcert
	}

	return tlsConfig, nil
}
