package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"serv/internal/security"
)

func Configure(CAcertFile string, certFile string, keyFile string, clientCertAuth bool, protected ...security.SensitiveFile) (*tls.Config, error) {
	if clientCertAuth && CAcertFile == "" {
		return nil, fmt.Errorf("-mtls requires -cacert")
	}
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
		return nil, fmt.Errorf("loading certificate and key: %w", err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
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
