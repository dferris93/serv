package integration

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// Use a QUIC-only client so a fallback to TCP cannot hide a broken listener.
func quicClient(t *testing.T, certs ...tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(filepath.Join(os.Getenv("SERV_TEST_TLS"), "ca.pem"))
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatalf("read client trust bundle: %v", err)
	}
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs}}
	t.Cleanup(func() { tr.Close() })
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func TestLiveHTTP3(t *testing.T) {
	url := os.Getenv("SERV_TEST_HTTP3")
	if url == "" {
		t.Skip("run scripts/integration.sh for the live HTTP/3 listener")
	}
	dir := os.Getenv("SERV_TEST_TLS")
	if resp, err := quicClient(t).Get(url + "/hello.txt"); err == nil {
		resp.Body.Close()
		t.Fatal("mTLS accepted an unauthenticated client")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	h3 := quicClient(t, cert)
	request := func(method, path, body string, status int) string {
		t.Helper()
		req, err := http.NewRequest(method, url+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h3.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.ProtoMajor != 3 || resp.TLS.Version != tls.VersionTLS13 || resp.StatusCode != status {
			t.Fatalf("%s %s: %s %s, %v", method, path, resp.Proto, resp.Status, err)
		}
		return string(data)
	}
	request("GET", "/protected/secret.txt", "", 401)
	request("GET", "/tls/server.key", "", 404)
	const file = "/uploads/http3.txt"
	const contents = "sent using QUIC"
	request("POST", file, contents, 201)
	if got := request("GET", file, "", 200); got != contents {
		t.Fatalf("downloaded %q, want %q", got, contents)
	}
}

func TestLiveHTTP3Head(t *testing.T) {
	url := os.Getenv("SERV_TEST_HTTP3_HEAD")
	if url == "" {
		t.Skip("run scripts/integration.sh for the live HTTP/3 listener")
	}
	client := quicClient(t)
	for _, tc := range []struct{ path, encoding, size string }{
		{"/", "", ""},
		{"/large.txt", "gzip", ""},
		{"/large.txt", "zstd", ""},
		{"/large.txt", "", "2097152"},
	} {
		req, err := http.NewRequest("HEAD", url+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept-Encoding", tc.encoding)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.ProtoMajor != 3 || resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != tc.encoding ||
			resp.Header.Get("Content-Length") != tc.size {
			t.Errorf("HEAD %s (%s), expected size %q, got %s %v", tc.path, tc.encoding, tc.size, resp.Status, resp.Header)
		}
	}
}
