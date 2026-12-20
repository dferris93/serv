package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Bind both sockets before accepting requests. Use the TCP listener's actual
// address so that even -port 0 serves both protocols on one port.
func serveWithHTTP3(server *http.Server, tcp net.Listener, udpNetwork string, limits *clientLimits) error {
	defer tcp.Close()
	udp, err := net.ListenPacket(udpNetwork, tcp.Addr().String())
	if err != nil {
		return fmt.Errorf("HTTP/3: %w", err)
	}
	defer udp.Close()

	transport := &quic.Transport{Conn: udp}
	defer transport.Close()
	if limits.maxConnections > 0 {
		// Require proof of the source address before reserving one of the
		// peer's slots. Release even when the TLS handshake fails.
		transport.VerifySourceAddress = func(net.Addr) bool { return true }
		transport.ConnContext = func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
			release, ok := limits.acquire(info.RemoteAddr)
			if !ok {
				return nil, errors.New("connection limit reached")
			}
			context.AfterFunc(ctx, release)
			return ctx, nil
		}
	}
	// Clone the existing mTLS and certificate reload policy. Reject early
	// data because even a GET can have side effects in a one-time directory.
	cfg := http3.ConfigureTLSConfig(server.TLSConfig)
	cfg.MinVersion = tls.VersionTLS13
	listener, err := transport.Listen(cfg, &quic.Config{
		Allow0RTT:            false,
		HandshakeIdleTimeout: server.ReadHeaderTimeout,
		MaxIdleTimeout:       server.IdleTimeout,
	})
	if err != nil {
		return fmt.Errorf("HTTP/3: %w", err)
	}
	defer listener.Close()
	h3 := &http3.Server{
		Handler:           server.Handler,
		ReadHeaderTimeout: server.ReadHeaderTimeout,
		IdleTimeout:       server.IdleTimeout,
		MaxHeaderBytes:    server.MaxHeaderBytes,
	}
	altSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, udp.LocalAddr().(*net.UDPAddr).Port)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", altSvc)
		h3.Handler.ServeHTTP(w, r)
	})

	done := make(chan error, 2)
	go func() { done <- h3.ServeListener(listener) }()
	go func() { done <- server.ServeTLS(tcp, "", "") }()
	err = <-done
	server.Close()
	h3.Close()
	<-done
	return err
}
