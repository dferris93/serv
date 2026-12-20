package security

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// HostChecker compares DNS names literally. Resolving a client-supplied name
// to see whether it points at this server would permit DNS rebinding.
type HostChecker struct {
	names map[string]bool
}

func ParseAllowedHosts(listen string, extra []string) (HostChecker, error) {
	names := make(map[string]bool)
	if name := dnsName(listen); name != "" {
		names[name] = true
	}
	for _, host := range extra {
		name := dnsName(host)
		if name == "" {
			return HostChecker{}, fmt.Errorf("invalid -host %q: expected an ASCII hostname without a port", host)
		}
		names[name] = true
	}
	return HostChecker{names: names}, nil
}

func dnsName(host string) string {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return ""
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return ""
		}
	}
	return strings.ToLower(host)
}

func (c HostChecker) Allowed(r *http.Request) bool {
	// Both net/http and quic-go expose the local endpoint of this connection,
	// including the destination IP on a wildcard listener.
	var local netip.Addr
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(interface{ AddrPort() netip.AddrPort }); ok {
		local = addr.AddrPort().Addr().Unmap().WithZone("")
	}

	host := r.Host
	bracketed := strings.HasPrefix(host, "[")
	if bracketed && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	} else if strings.Contains(host, ":") {
		// A reverse proxy may preserve a public port different from ours.
		var port string
		var err error
		host, port, err = net.SplitHostPort(host)
		if err != nil {
			return false
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return false
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return bracketed == ip.Is6() && ip.Zone() == "" && !ip.IsUnspecified() && ip.Unmap() == local
	}
	if bracketed {
		return false
	}
	name := dnsName(host)
	return c.names[name] || (name == "localhost" && local.IsLoopback())
}
