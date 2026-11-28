package logging

import (
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type ResponseWriter struct {
	http.ResponseWriter
	StatusCode int
	Size       int64
	WriteErr   error
}

func NewResponseWriter(w http.ResponseWriter) *ResponseWriter {
	return &ResponseWriter{ResponseWriter: w, StatusCode: http.StatusOK}
}

func (w *ResponseWriter) WriteHeader(statusCode int) {
	w.StatusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *ResponseWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.Size += int64(n)
	if err != nil && w.WriteErr == nil {
		w.WriteErr = err
	}
	return n, err
}

func LogRequest(logger *log.Logger, r *http.Request, size int64, statusCode int) {
	LogRequestWithProxyHeaders(logger, r, size, statusCode, false)
}

func LogRequestWithProxyHeaders(logger *log.Logger, r *http.Request, size int64, statusCode int, trustProxyHeaders bool) {
	currentTime := time.Now().Format("02/Jan/2006:15:04:05 -0700")
	requestMethod := r.Method
	requestPath := r.URL.RequestURI()
	if requestPath == "" {
		requestPath = r.URL.Path
	}
	httpVersion := r.Proto
	clientIP := splitRemoteHost(r.RemoteAddr)

	if trustProxyHeaders {
		var forwarded string
		if xForwardedFor := r.Header.Get("X-Forwarded-For"); xForwardedFor != "" {
			forwarded, _, _ = strings.Cut(xForwardedFor, ",")
		} else {
			forwarded = r.Header.Get("X-Real-IP")
		}
		if ip := net.ParseIP(strings.TrimSpace(forwarded)); ip != nil {
			clientIP = ip.String()
		}
	}
	if clientIP == "" {
		clientIP = "-"
	}

	requestLine := strconv.Quote(requestMethod + " " + requestPath + " " + httpVersion)
	logger.Printf("%s - - [%s] %s %d %d", clientIP, currentTime, requestLine, statusCode, size)
}

func splitRemoteHost(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
