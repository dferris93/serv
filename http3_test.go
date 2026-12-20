package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	err = serveWithHTTP3(newHTTPServer(address, nil), tcp, "udp4", newClientLimits(0, 0))
	if err == nil || !strings.Contains(err.Error(), "HTTP/3") {
		t.Fatalf("busy UDP port: %v", err)
	}
	reopened, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("TCP port still held after failed startup: %v", err)
	}
	reopened.Close()
}

func startHTTP3TestServer(t *testing.T, host string, limits *clientLimits) (int, *http.Client, *http.Client) {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	t.Cleanup(fixture.Close)
	client := fixture.Client()
	client.Timeout = 5 * time.Second
	roots := client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	addr, tcpNetwork, udpNetwork := listenNetworks(host, 0)
	tcp, err := net.Listen(tcpNetwork, addr)
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(tcp.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Proto)
	}))
	server.TLSConfig = fixture.TLS.Clone()
	done := make(chan error, 1)
	go func() { done <- serveWithHTTP3(server, limits.listener(tcp), udpNetwork, limits) }()
	t.Cleanup(func() {
		server.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("HTTP/3 server did not stop with TCP")
		}
	})
	transport := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(func() { transport.Close() })
	h3 := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	return tcp.Addr().(*net.TCPAddr).Port, client, h3
}

func TestHTTP3WildcardFamilies(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Skip("wildcard binds require a loopback-only network namespace")
	}
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()
	for _, tc := range []struct {
		host     string
		allowed  []string
		excluded string
	}{
		{"0.0.0.0", []string{"127.0.0.1"}, "::1"},
		{"::", []string{"::1"}, "127.0.0.1"},
		{"*", []string{"127.0.0.1", "::1"}, ""},
	} {
		t.Run(tc.host, func(t *testing.T) {
			port, tcp, quic := startHTTP3TestServer(t, tc.host, newClientLimits(0, 0))
			for _, host := range tc.allowed {
				url := "https://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
				for _, client := range []*http.Client{tcp, quic} {
					resp, err := client.Get(url)
					if err != nil {
						t.Fatalf("%T: %v", client.Transport, err)
					}
					resp.Body.Close()
					if resp.StatusCode != 200 {
						t.Errorf("%s %s: %s", resp.Proto, url, resp.Status)
					}
				}
			}
			if tc.excluded == "" {
				return
			}
			// A successful second bind proves the server left the opposite
			// family free, without relying on a timeout for a QUIC dial.
			other := net.JoinHostPort(tc.excluded, strconv.Itoa(port))
			if ln, err := net.Listen("tcp", other); err != nil {
				t.Errorf("excluded TCP address: %v", err)
			} else {
				ln.Close()
			}
			if conn, err := net.ListenPacket("udp", other); err != nil {
				t.Errorf("excluded QUIC address: %v", err)
			} else {
				conn.Close()
			}
		})
	}
}

func TestHTTP3SharedPortAndLimit(t *testing.T) {
	limits := newClientLimits(1, 0)
	port, client, h3 := startHTTP3TestServer(t, "127.0.0.1", limits)
	url := fmt.Sprintf("https://127.0.0.1:%d/", port)
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	want := fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	if got := resp.Header.Get("Alt-Svc"); got != want {
		t.Fatalf("Alt-Svc = %q, want %q", got, want)
	}
	// The idle TCP socket occupies the only allowed slot.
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
	h3.CloseIdleConnections()
	waitForRelease()
}
