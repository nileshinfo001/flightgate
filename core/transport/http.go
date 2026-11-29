package transport

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

const (
	// HeaderSessionID is the MCP session header on Streamable HTTP.
	HeaderSessionID = "Mcp-Session-Id"
	// HeaderProtocolVersion is the optional protocol version header.
	HeaderProtocolVersion = "MCP-Protocol-Version"
)

// OriginAllowed reports whether a browser Origin may call the local MCP
// endpoint. An empty Origin is allowed so non-browser clients work. Any other
// value must be http(s) on localhost, 127.0.0.1, or ::1. That rejects a DNS
// rebinding page that points a public name at the loopback listener.
func OriginAllowed(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NormalizeListen returns a loopback host:port. An empty address becomes
// 127.0.0.1:8080. An empty host or the name localhost becomes 127.0.0.1.
// Any other non-loopback bind is rejected.
func NormalizeListen(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("listen address %q: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("listen address %q: port is required", addr)
	}
	if host == "" || strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("listen address %s is not a loopback address", addr)
	}
	return net.JoinHostPort(ip.String(), port), nil
}
