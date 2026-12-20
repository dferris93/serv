package security

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAllowedHosts(t *testing.T) {
	for _, tc := range []struct {
		listen, local string
		allow, deny   []string
	}{
		{"127.0.0.1", "127.0.0.1",
			[]string{"LOCALHOST.", "127.0.0.1:8889", "[::ffff:127.0.0.1]"},
			[]string{"127.0.0.2", "[::1]", "localhost.example", "other.localhost"}},
		{"[::1]", "::1",
			[]string{"[::1]", "[0:0:0:0:0:0:0:1]:8889", "localhost:80"},
			[]string{"127.0.0.1", "::1", "::1:8889", "[::1%eth0]", "[[::1]]", "[::1]:0"}},
		{"*", "192.0.2.1", []string{"192.0.2.1"}, []string{"*", "localhost", "127.0.0.1", "192.0.2.2"}},
		{"0.0.0.0", "127.0.0.1", []string{"localhost", "127.0.0.1"}, []string{"0.0.0.0", "other.example"}},
		{"::", "2001:db8::1", []string{"[2001:db8::1]"}, []string{"localhost", "[::]", "[::1]"}},
		{"FileS.Example.", "192.0.2.1", []string{"files.example:443", "192.0.2.1"}, []string{"localhost", "sub.files.example"}},
	} {
		t.Run(tc.listen, func(t *testing.T) {
			hosts, err := ParseAllowedHosts(tc.listen, []string{"Proxy.Example.", "alt.example"})
			if err != nil {
				t.Fatal(err)
			}
			for _, local := range []net.Addr{
				&net.TCPAddr{IP: net.ParseIP(tc.local), Port: 8889},
				&net.UDPAddr{IP: net.ParseIP(tc.local), Port: 8889},
			} {
				ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, local)
				req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
				req.Header.Set("X-Forwarded-Host", "proxy.example")
				req.Header.Set("Forwarded", "host=proxy.example")
				for _, host := range append(tc.allow, "proxy.example:65535", "ALT.EXAMPLE.") {
					req.Host = host
					if !hosts.Allowed(req) {
						t.Errorf("rejected %q on %v", host, local)
					}
				}
				for _, host := range append(tc.deny, "", ":80", "user@proxy.example", "[proxy.example]:80",
					"[127.0.0.1]", "proxy.example..", "proxy.example,evil", "proxy.example:", "proxy.example:+1",
					"proxy.example:0", "proxy.example:65536", "proxy.example:80:80", "proxy.example:443/") {
					req.Host = host
					if hosts.Allowed(req) {
						t.Errorf("accepted %q on %v", host, local)
					}
				}
			}
		})
	}
}

func TestInvalidHostOptions(t *testing.T) {
	for _, host := range []string{
		"", ".", "*.example", "name:80", "127.0.0.1", "[::1]", "::1", "https://name", "a,b",
		" name", ".a", "a..b", "-name", "name-", "café", "a_b", strings.Repeat("a", 64), strings.Repeat("ab.", 85),
	} {
		if _, err := ParseAllowedHosts("127.0.0.1", []string{"valid.example", host}); err == nil {
			t.Errorf("accepted invalid -host %q", host)
		}
	}
}

func TestHostsWithoutLocalAddress(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	if (HostChecker{}).Allowed(req) {
		t.Fatal("accepted a request without a local address or configured hostname")
	}
	hosts, err := ParseAllowedHosts("127.0.0.1", []string{"files.example"})
	if err != nil {
		t.Fatal(err)
	}
	for host, allowed := range map[string]bool{
		"localhost": false, "127.0.0.1": false, "other.example": false, "FILES.EXAMPLE": true,
	} {
		req.Host = host
		if hosts.Allowed(req) != allowed {
			t.Errorf("without local address, want %q allowed=%v", host, allowed)
		}
	}
}
