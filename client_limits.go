package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

type clientLimits struct {
	maxConnections int
	bandwidth      int64

	mu          sync.Mutex
	connections map[netip.Addr]int
	transfers   map[netip.Addr]*pacer
}

func newClientLimits(maxConnections int, bandwidth int64) *clientLimits {
	return &clientLimits{
		maxConnections: maxConnections, bandwidth: bandwidth,
		connections: make(map[netip.Addr]int),
		transfers:   make(map[netip.Addr]*pacer),
	}
}

// Always use the socket peer, even if the log uses forwarded addresses.
// Group unrecognized peers under one key rather than bypassing a limit.
func peerIP(remote string) netip.Addr {
	addr, _ := netip.ParseAddrPort(remote)
	return addr.Addr().Unmap()
}

// acquire counts actual connections, including TLS handshakes and idle
// keep-alives. Multiple HTTP streams on one connection share a slot.
func (l *clientLimits) acquire(remote net.Addr) (release func(), ok bool) {
	if l.maxConnections == 0 {
		return func() {}, true
	}
	ip := peerIP(remote.String())
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.connections[ip] >= l.maxConnections {
		return nil, false
	}
	l.connections[ip]++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.connections[ip]--
		if l.connections[ip] == 0 {
			delete(l.connections, ip)
		}
	}), true
}

func (l *clientLimits) listener(inner net.Listener) net.Listener {
	if l.maxConnections == 0 {
		return inner
	}
	return &limitedListener{inner, l}
}

type limitedListener struct {
	net.Listener
	limits *clientLimits
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if release, ok := l.limits.acquire(conn.RemoteAddr()); ok {
			return &limitedConn{conn, release}, nil
		}
		conn.Close()
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// net/http half-closes TCP after certain early errors (including oversized
// requests). The socket still occupies a slot until the final Close.
func (c *limitedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return http.ErrNotSupported
}

// Only active requests hold a reference to the per-IP transfer budget.
// No connection, file or network I/O is performed under the registry lock.
func (l *clientLimits) limitBandwidth(next http.Handler) http.Handler {
	if l.bandwidth == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := peerIP(r.RemoteAddr)
		l.mu.Lock()
		p := l.transfers[ip]
		if p == nil {
			// Limit each turn to about 50 ms or 32 KiB. Even one byte
			// gets a turn at very low configured rates.
			p = &pacer{
				turn:  make(chan struct{}, 1),
				rate:  l.bandwidth,
				chunk: int(min(32<<10, max(1, l.bandwidth/20))),
			}
			l.transfers[ip] = p
		}
		p.refs++
		l.mu.Unlock()
		defer func() {
			l.mu.Lock()
			p.refs--
			if p.refs == 0 {
				delete(l.transfers, ip)
			}
			l.mu.Unlock()
		}()

		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &pacedBody{r.Body, p, r.Context()}
		}
		if r.Method != http.MethodHead {
			w = &pacedResponse{w, p, r.Context()}
		}
		next.ServeHTTP(w, r)
	})
}

type pacer struct {
	refs  int
	rate  int64
	chunk int
	turn  chan struct{}
	next  time.Time // protected by turn
}

// Serialize only the wait for each chunk. Charge from the first byte and
// accumulate no idle credit. Allow up to 1 ms of scheduler jitter between
// chunks so a series of small writes does not require a timer tick per byte.
func (p *pacer) wait(ctx context.Context, n int) error {
	select {
	case p.turn <- struct{}{}:
		defer func() { <-p.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	now := time.Now()
	if now.Sub(p.next) > time.Millisecond {
		p.next = now
	}
	// Round up, avoiding overflow even for a MaxInt64 rate. n <= 32 KiB.
	end := p.next.Add(time.Duration(1 + (int64(n)*int64(time.Second)-1)/p.rate))
	if delay := end.Sub(now); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	p.next = end
	return ctx.Err()
}

type pacedBody struct {
	io.ReadCloser
	p   *pacer
	ctx context.Context
}

func (b *pacedBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf[:min(len(buf), b.p.chunk)])
	if n > 0 {
		if waitErr := b.p.wait(b.ctx, n); waitErr != nil {
			return 0, waitErr
		}
	}
	return n, err
}

type pacedResponse struct {
	http.ResponseWriter
	p   *pacer
	ctx context.Context
}

func (w *pacedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *pacedResponse) Write(data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		size := min(len(data), w.p.chunk)
		if err := w.p.wait(w.ctx, size); err != nil {
			return written, err
		}
		n, err := w.ResponseWriter.Write(data[:size])
		written += n
		if err != nil {
			return written, err
		}
		if n != size {
			return written, io.ErrShortWrite
		}
		data = data[n:]
	}
	return written, nil
}
