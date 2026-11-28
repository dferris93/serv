package logging

import (
	"bytes"
	"log"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestResponseByteCountPastTwoGiB(t *testing.T) {
	w := NewResponseWriter(httptest.NewRecorder())
	w.Size = 1<<31 - 1
	if n, err := w.Write([]byte("ok")); n != 2 || err != nil {
		t.Fatalf("write returned %d, %v", n, err)
	}
	if int64(w.Size) != 1<<31+1 {
		t.Fatalf("accumulated byte count %d", w.Size)
	}
	var buf bytes.Buffer
	r := httptest.NewRequest("GET", "/large", nil)
	LogRequest(log.New(&buf, "", 0), r, w.Size, w.StatusCode)
	if !strings.HasSuffix(buf.String(), `"GET /large HTTP/1.1" 200 2147483649`+"\n") {
		t.Fatalf("wrong CLF count: %q", buf.String())
	}
}

func TestLogRequestNoProxyUsesRemoteAddress(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)

	req := httptest.NewRequest("GET", "http://example.test/hello", nil)
	req.RemoteAddr = "203.0.113.8:12345"

	LogRequest(logger, req, 42, 200)
	line := strings.TrimSpace(buf.String())

	if !strings.HasPrefix(line, "203.0.113.8 - - [") {
		t.Fatalf("unexpected log prefix: %q", line)
	}
	if !matchesCLF(line, "203.0.113.8", "GET", "/hello", "HTTP/1.1", 200, 42) {
		t.Fatalf("log line is not valid CLF: %q", line)
	}
}

func TestLogRequestIgnoresXForwardedForByDefault(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)

	req := httptest.NewRequest("GET", "http://example.test/proxied", nil)
	req.RemoteAddr = "10.10.0.4:44321"
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 198.51.100.10")

	LogRequest(logger, req, 5, 304)
	line := strings.TrimSpace(buf.String())

	if !strings.HasPrefix(line, "10.10.0.4 - - [") {
		t.Fatalf("unexpected log prefix: %q", line)
	}
	if !matchesCLF(line, "10.10.0.4", "GET", "/proxied", "HTTP/1.1", 304, 5) {
		t.Fatalf("log line is not valid CLF: %q", line)
	}
}

func TestLogRequestWithProxyHeadersUsesXForwardedForClientIP(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)

	req := httptest.NewRequest("GET", "http://example.test/proxied", nil)
	req.RemoteAddr = "10.10.0.4:44321"
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 198.51.100.10")

	LogRequestWithProxyHeaders(logger, req, 5, 304, true)
	line := strings.TrimSpace(buf.String())

	if !strings.HasPrefix(line, "198.51.100.9 - - [") {
		t.Fatalf("unexpected log prefix: %q", line)
	}
	if !matchesCLF(line, "198.51.100.9", "GET", "/proxied", "HTTP/1.1", 304, 5) {
		t.Fatalf("log line is not valid CLF: %q", line)
	}
}

func TestLogRequestXRealIPWhenForwardedForMissing(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)

	req := httptest.NewRequest("POST", "http://example.test/real", nil)
	req.RemoteAddr = "10.0.0.7:5100"
	req.Header.Set("X-Real-IP", "198.18.0.20")

	LogRequestWithProxyHeaders(logger, req, 18, 201, true)
	line := strings.TrimSpace(buf.String())

	if !strings.HasPrefix(line, "198.18.0.20 - - [") {
		t.Fatalf("unexpected log prefix: %q", line)
	}
	if !matchesCLF(line, "198.18.0.20", "POST", "/real", "HTTP/1.1", 201, 18) {
		t.Fatalf("log line is not valid CLF: %q", line)
	}
}

func TestSplitRemoteHost(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "ipv4", in: "192.0.2.1:8080", want: "192.0.2.1"},
		{name: "ipv6", in: "[2001:db8::1]:8443", want: "2001:db8::1"},
		{name: "ipv6 host only", in: "2001:db8::1", want: "2001:db8::1"},
		{name: "host-only", in: "localhost", want: "localhost"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := splitRemoteHost(tc.in); got != tc.want {
				t.Fatalf("splitRemoteHost(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestLogRequestPreservesRecordBoundaries(t *testing.T) {
	for _, header := range []string{"X-Forwarded-For", "X-Real-IP"} {
		t.Run(header, func(t *testing.T) {
			var buf bytes.Buffer
			req := httptest.NewRequest("GET", "/search", nil)
			req.RemoteAddr = "192.0.2.5:8080"
			req.Header.Set(header, "unknown proxy")
			req.URL.RawQuery = "q=\"notes\"\tand\nmore"
			LogRequestWithProxyHeaders(log.New(&buf, "", 0), req, 0, 200, true)
			line := strings.TrimSuffix(buf.String(), "\n")
			if !strings.HasPrefix(line, "192.0.2.5 - - [") || strings.ContainsAny(line, "\r\n\t") {
				t.Fatalf("invalid client field or record boundary: %q", line)
			}
			if !regexp.MustCompile(`"GET /search\?q=(?:[^"\\]|\\.)+ HTTP/1\.1" 200 0$`).MatchString(line) {
				t.Fatalf("invalid quoted request field: %q", line)
			}
		})
	}
}

func TestLogRequestUsesRequestURI(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	req := httptest.NewRequest("GET", "http://example.test/search?q=go", nil)
	req.RemoteAddr = "192.168.5.118:5111"

	LogRequest(logger, req, 0, 200)
	line := strings.TrimSpace(buf.String())

	if !matchesCLF(line, "192.168.5.118", "GET", "/search?q=go", "HTTP/1.1", 200, 0) {
		t.Fatalf("log line is not valid CLF: %q", line)
	}
}

func matchesCLF(line, host, method, requestURI, proto string, status, size int) bool {
	expr := "^" + regexp.QuoteMeta(host) + ` - - \[[^\]]+\] "` +
		regexp.QuoteMeta(method+" "+requestURI+" "+proto) +
		`" ` + regexp.QuoteMeta(strconv.Itoa(status)) + ` ` + regexp.QuoteMeta(strconv.Itoa(size)) + `$`
	return regexp.MustCompile(expr).MatchString(line)
}
