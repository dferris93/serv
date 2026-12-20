package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"serv/internal/security"
)

func TestConnectionSlots(t *testing.T) {
	limits := newClientLimits(1, 0)
	if security.SocketPeer("[::ffff:127.0.0.1]:443") != security.SocketPeer("127.0.0.1:80") {
		t.Fatal("mapped IPv4 was counted separately")
	}
	a := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8001}
	b := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 8002}
	release, ok := limits.acquire(a)
	if !ok {
		t.Fatal("first connection failed")
	}
	if _, ok := limits.acquire(b); ok {
		t.Fatal("second connection used a new budget")
	}
	other, ok := limits.acquire(&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 8001})
	if !ok {
		t.Fatal("different IP shares the first peer's budget")
	}
	other()
	release()
	next, ok := limits.acquire(b)
	if !ok {
		t.Fatal("slot not released")
	}
	release()
	if _, ok := limits.acquire(a); ok {
		t.Fatal("repeated release freed the next connection's slot")
	}
	next()
	if len(limits.connections) != 0 {
		t.Fatal("retained inactive peer")
	}
}

func TestConnectionHalfCloseRetainsSlot(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	limits := newClientLimits(1, 0)
	client, err := net.DialTimeout("tcp", tcp.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := limits.listener(tcp).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("client did not see the half-close: %v", err)
	}
	if _, ok := limits.acquire(client.LocalAddr()); ok {
		t.Fatal("slot released before full close")
	}
}

func TestBandwidthSharedAndSeparatePeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := newClientLimits(0, 100)
		payload := bytes.Repeat([]byte("x"), 100)
		h := limits.limitBandwidth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				if body, err := io.ReadAll(r.Body); err != nil || !bytes.Equal(body, payload) {
					t.Errorf("read %d bytes, err=%v", len(body), err)
				}
			} else if n, err := w.Write(payload); err != nil || n != len(payload) {
				t.Errorf("wrote %d bytes, err=%v", n, err)
			}
		}))
		for _, test := range []struct {
			peer string
			want time.Duration
		}{
			{"[::ffff:192.0.2.1]:3001", 2 * time.Second},
			{"192.0.2.2:3001", time.Second},
		} {
			up := httptest.NewRequest("POST", "/", bytes.NewReader(payload))
			up.RemoteAddr = "192.0.2.1:3000"
			up.Header.Set("X-Forwarded-For", "198.51.100.1")
			down := httptest.NewRequest("GET", "/", nil)
			down.RemoteAddr = test.peer
			down.Header.Set("X-Forwarded-For", "198.51.100.2")
			start := time.Now()
			var wg sync.WaitGroup
			for _, r := range []*http.Request{up, down} {
				wg.Go(func() { h.ServeHTTP(httptest.NewRecorder(), r) })
			}
			wg.Wait()
			if elapsed := time.Since(start); elapsed != test.want {
				t.Errorf("peer %s: elapsed %s, want %s", test.peer, elapsed, test.want)
			}
			if len(limits.transfers) != 0 {
				t.Fatal("retained unused bandwidth budget")
			}
		}
	})
}

func TestBandwidthCancellationAndFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits := newClientLimits(0, 1)
		raw := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		h := limits.limitBandwidth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := http.NewResponseController(w).Flush(); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("flush returned %v", err)
			}
			if n, err := w.Write([]byte("hello")); n != 0 || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("canceled write: n=%d err=%v", n, err)
			}
		}))
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		withTransferTimeout(h, time.Second).ServeHTTP(raw, httptest.NewRequestWithContext(ctx, "GET", "/", nil))
		if elapsed := time.Since(start); elapsed != 50*time.Millisecond || len(limits.transfers) != 0 {
			t.Fatalf("canceled transfer took %s, %d remaining budgets", elapsed, len(limits.transfers))
		}
	})
}

func TestBandwidthWithTLSAndTimeout(t *testing.T) {
	limits := newClientLimits(1, 8)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := w.Write(body); err != nil {
			t.Error(err)
		}
	})
	// Each byte is paced for 125ms, exceeding the 100ms I/O deadline.
	for _, proto := range []int{1, 2} {
		server := httptest.NewUnstartedServer(withTransferTimeout(limits.limitBandwidth(h), 100*time.Millisecond))
		server.Listener = limits.listener(server.Listener)
		server.EnableHTTP2 = proto == 2
		server.StartTLS()
		client := server.Client()
		client.Timeout = 5 * time.Second
		resp, err := client.Post(server.URL, "text/plain", strings.NewReader("ok"))
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		server.Close()
		if err != nil || resp.ProtoMajor != proto || string(body) != "ok" {
			t.Fatalf("proto=%s, body=%q err=%v", resp.Proto, body, err)
		}
	}
}
