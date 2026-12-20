package integration

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/quic-go/quic-go/http3"
)

func clientTLS(t *testing.T, certs ...tls.Certificate) *tls.Config {
	t.Helper()
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(filepath.Join(os.Getenv("SERV_TEST_TLS"), "ca.pem"))
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatalf("read client trust bundle: %v", err)
	}
	return &tls.Config{RootCAs: roots, Certificates: certs}
}

// Use a QUIC-only client so a fallback to TCP cannot hide a broken listener.
func quicClient(t *testing.T, certs ...tls.Certificate) *http.Client {
	t.Helper()
	tr := &http3.Transport{TLSClientConfig: clientTLS(t, certs...)}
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

func TestLiveHTTP2AndHTTP3(t *testing.T) {
	url := os.Getenv("SERV_TEST_HTTP3_PUBLIC")
	if url == "" {
		t.Skip("run scripts/integration.sh for the live HTTP/3 listener")
	}
	h3 := quicClient(t)
	tcp := &http.Transport{TLSClientConfig: clientTLS(t), ForceAttemptHTTP2: true}
	t.Cleanup(tcp.CloseIdleConnections)
	h2 := &http.Client{Transport: tcp, Timeout: 5 * time.Second}
	decoder, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	// Keep a connection on each transport while opening further streams.
	for _, tc := range []struct {
		client *http.Client
		major  int
	}{{h3, 3}, {h2, 2}} {
		t.Run(fmt.Sprintf("HTTP%d", tc.major), func(t *testing.T) {
			for _, file := range []struct{ path, want string }{
				{"/hello.txt", "hello\n"}, {"/large.txt", strings.Repeat("x", 2<<20)},
			} {
				req, err := http.NewRequest("GET", url+file.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Accept-Encoding", "gzip, zstd")
				resp, err := tc.client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || resp.ProtoMajor != tc.major || resp.Header.Get("Content-Encoding") != "zstd" {
					t.Fatalf("%s %s %s: %v, %v", file.path, resp.Proto, resp.Status, resp.Header, err)
				}
				decoded, err := decoder.DecodeAll(data, nil)
				if err != nil || string(decoded) != file.want {
					t.Fatalf("%s: decoded %d bytes, error %v", file.path, len(decoded), err)
				}
			}
		})
	}
	// The cap is two per IP across protocols. A third TCP handshake must
	// fail even though the server has only one existing TCP connection.
	dial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", strings.TrimPrefix(url, "https://"), clientTLS(t))
	}
	if extra, err := dial(); err == nil {
		extra.Close()
		t.Fatal("connection limit did not count QUIC and TCP together")
	} else if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.EPIPE) {
		t.Fatalf("expected the server to close the excess connection, got %v", err)
	}
	tcp.CloseIdleConnections()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err := dial()
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP slot was not released: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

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
		resp, err := h3.Do(req)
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
