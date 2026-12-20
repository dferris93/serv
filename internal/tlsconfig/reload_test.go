package tlsconfig

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"serv/internal/security"
)

func TestConfigureAndReloadRejectInvalidCertificates(t *testing.T) {
	cert, key, leaf := writeSelfSignedCert(t, t.TempDir())
	cfg, err := Configure("", cert, key, false)
	if err != nil {
		t.Fatal(err)
	}
	original := &cfg.Certificates[0]
	reload := EnableReload(cfg, cert, key, new(security.InputHistory))
	signer := original.PrivateKey.(*rsa.PrivateKey)
	_, _, unrelated := writeSelfSignedCert(t, t.TempDir())
	now := time.Now()
	for _, tc := range []struct {
		name string
		cert []byte
		want string
	}{
		{"wrong issuer", append(leaf, unrelated...), "certificate 2 does not sign the previous certificate"},
		{"expired leaf", selfSignedCertPEM(t, signer, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour)),
			"certificate 1 is outside its validity period"},
		{"client only", selfSignedCertPEM(t, signer, x509.ExtKeyUsageClientAuth, now.Add(time.Hour)),
			"certificate 1 disallows TLS server authentication"},
		{"sensitive PEM label", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE CONFIG VALUE", Bytes: []byte("fixture")}),
			"invalid TLS certificate or mismatched private key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(cert, tc.cert, 0600); err != nil {
				t.Fatal(err)
			}
			if startup, err := Configure("", cert, key, false); startup != nil || err == nil || err.Error() != tc.want {
				t.Errorf("startup error = %v, want %q and no TLS config", err, tc.want)
			}
			if err := reload(); err == nil || err.Error() != tc.want {
				t.Errorf("reload error = %v, want %q", err, tc.want)
			}
			if current, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err != nil || current != original {
				t.Errorf("failed reload did not retain original pair: %v", err)
			}
		})
	}
}

func TestReload(t *testing.T) {
	dir := t.TempDir()
	cert, key, ca := writeSelfSignedCert(t, dir)
	caFile := filepath.Join(dir, "clients.pem")
	if err := os.WriteFile(caFile, ca, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Configure(caFile, cert, key, true)
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.ClientCAs
	tree := security.Tree{RotatedInputs: new(security.InputHistory)}
	reload := EnableReload(cfg, cert, key, tree.RotatedInputs)
	clone := cfg.Clone()
	lookup := func() *tls.Certificate {
		c, err := clone.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil || c == nil {
			t.Fatalf("GetCertificate = %v, %v", c, err)
		}
		return c
	}
	first := lookup()
	newCert, newKey, _ := writeSelfSignedCert(t, t.TempDir())
	move := func(old, next string) {
		t.Helper()
		if err := os.Rename(old, next); err != nil {
			t.Fatal(err)
		}
	}
	move(newKey, key)
	if reload() == nil || lookup() != first {
		t.Fatal("mismatched key displaced the working pair")
	}
	move(newCert, cert)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	second := lookup()
	if bytes.Equal(second.Certificate[0], first.Certificate[0]) ||
		len(clone.Certificates) != 0 || clone.ClientCAs != pool ||
		clone.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("expected certificate rotation with unchanged client trust")
	}
	saved := key + ".old"
	move(key, saved)
	if reload() == nil || lookup() != second {
		t.Fatal("missing key displaced the working pair")
	}
	newCert, newKey, _ = writeSelfSignedCert(t, t.TempDir())
	move(newCert, cert)
	move(newKey, key)
	if err := reload(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(saved)
	if err != nil || !tree.IsSensitiveFile(info, nil) {
		t.Fatalf("rotated key no longer protected: %v", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 500 {
			if _, err := clone.GetCertificate(&tls.ClientHelloInfo{}); err != nil ||
				!tree.IsSensitiveFile(info, nil) {
				t.Error("concurrent lookup failed")
				return
			}
		}
	})
	for range 5 {
		if err := reload(); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()

	move(cert, cert+".old")
	_, partialKey, _ := writeSelfSignedCert(t, t.TempDir())
	move(partialKey, key)
	if reload() == nil {
		t.Fatal("missing certificate accepted")
	}
	move(key, key+".partial")
	partial, err := os.Stat(key + ".partial")
	if err != nil || !tree.IsSensitiveFile(partial, nil) {
		t.Fatalf("key from partial rotation no longer protected: %v", err)
	}
}

func TestCheckChain(t *testing.T) {
	cert, key, _ := writeSelfSignedCert(t, t.TempDir())
	pair, err := loadPair(cert, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if checkChain(pair, leaf.NotBefore.Add(-time.Second)) == nil ||
		checkChain(pair, leaf.NotAfter.Add(time.Second)) == nil {
		t.Fatal("expected rejection outside validity period")
	}
	pair.Certificate = append(pair.Certificate, []byte("broken"))
	if checkChain(pair, time.Now()) == nil {
		t.Fatal("invalid intermediate accepted")
	}
}
