package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestHTTP3BindFailure(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	address := tcp.Addr().String()
	busy, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	err = serveWithHTTP3(newHTTPServer(address, nil), tcp, newClientLimits(0, 0))
	if err == nil || !strings.Contains(err.Error(), "HTTP/3") {
		t.Fatalf("busy UDP port: %v", err)
	}
	reopened, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("TCP port still held after failed startup: %v", err)
	}
	reopened.Close()
}

func TestHTTP3SharedPortAndLimit(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	client := fixture.Client()
	client.Timeout = 5 * time.Second
	roots := client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	limits := newClientLimits(1, 0)
	server := newHTTPServer(tcp.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Proto)
	}))
	server.TLSConfig = fixture.TLS.Clone()
	done := make(chan error, 1)
	go func() { done <- serveWithHTTP3(server, limits.listener(tcp), limits) }()
	defer func() {
		server.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("HTTP/3 server did not stop with TCP")
		}
	}()
	url := "https://" + server.Addr + "/"
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	want := fmt.Sprintf(`h3=":%d"; ma=86400`, tcp.Addr().(*net.TCPAddr).Port)
	if got := resp.Header.Get("Alt-Svc"); got != want {
		t.Fatalf("Alt-Svc = %q, want %q", got, want)
	}
	// The idle TCP socket occupies the only allowed slot.
	transport := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer transport.Close()
	h3 := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	if r, err := h3.Get(url); err == nil {
		r.Body.Close()
		t.Fatal("QUIC admission exceeded the shared TCP connection limit")
	}
	waitForRelease := func() {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			limits.mu.Lock()
			remaining := len(limits.connections)
			limits.mu.Unlock()
			if remaining == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("slot not released")
			}
			time.Sleep(time.Millisecond)
		}
	}
	client.CloseIdleConnections()
	waitForRelease()
	resp, err = h3.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.ProtoMajor != 3 || string(data) != "HTTP/3.0" {
		t.Fatalf("QUIC response %q (%s), %v", data, resp.Proto, err)
	}
	if r, err := client.Get(url); err == nil {
		r.Body.Close()
		t.Fatal("TCP admission exceeded the shared QUIC connection limit")
	}
	transport.Close()
	waitForRelease()
}
