package proxy

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

var blockedCIDRs = []string{
	"0.0.0.0/8",       // "This" network
	"10.0.0.0/8",      // RFC1918 private
	"100.64.0.0/10",   // Shared address space (RFC6598)
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-local / AWS IMDS (169.254.169.254)
	"172.16.0.0/12",   // RFC1918 private
	"192.168.0.0/16",  // RFC1918 private
	"198.18.0.0/15",   // Benchmarking (RFC2544)
	"198.51.100.0/24", // Documentation (RFC5737)
	"203.0.113.0/24",  // Documentation (RFC5737)
	"240.0.0.0/4",     // Reserved (RFC1112)
	"255.255.255.255/32",
	"::1/128",   // IPv6 loopback
	"fc00::/7",  // IPv6 unique local
	"fe80::/10", // IPv6 link-local
}

var blockedNetworks []*net.IPNet

var errBlocked = errors.New("blocked")

func init() {
	for _, cidr := range blockedCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic("invalid CIDR in blocklist: " + cidr)
		}
		blockedNetworks = append(blockedNetworks, network)
	}
}

func isBlockedIP(ip net.IP) bool {
	// Normalize ::ffff:x.x.x.x to plain IPv4 so private IPv4 ranges block
	// both forms, and public IPv4 isn't incorrectly matched by an IPv6 rule.
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	for _, network := range blockedNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func CheckHost(hostport string) error {
	hostname, _, err := net.SplitHostPort(hostport)
	if err != nil {
		hostname = hostport
	}

	if ip := net.ParseIP(hostname); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("access to IP %s is not allowed", ip)
		}
		return nil
	}

	addrs, err := net.LookupHost(hostname)
	if err != nil {
		return fmt.Errorf("failed to resolve %q: %w", hostname, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no addresses for %q", hostname)
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if isBlockedIP(ip) {
			return fmt.Errorf("host %q resolves to blocked IP %s", hostname, ip)
		}
	}
	return nil
}

func dialChecked(hostport string, timeout time.Duration) (net.Conn, error) {
	hostname, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", hostport, err)
	}

	if ip := net.ParseIP(hostname); ip != nil {
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("%w: access to IP %s is not allowed", errBlocked, ip)
		}
		return net.DialTimeout("tcp", hostport, timeout)
	}

	addrs, err := net.LookupHost(hostname)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %q: %w", hostname, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses for %q", hostname)
	}

	// Validate ALL resolved IPs before dialing any (blocks mixed-IP rebinding).
	var ips []net.IP
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("%w: host %q resolves to blocked IP %s", errBlocked, hostname, ip)
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no valid addresses for %q", hostname)
	}

	// Dial by IP so the OS never re-resolves the name.
	var lastErr error
	for _, ip := range ips {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), port), timeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("could not connect to %q: %w", hostname, lastErr)
}

// MatchPattern reports whether host matches the given pattern.
//
// Pattern syntax:
//   - "*"           – match any host
//   - "*.example.com" – match any subdomain of example.com
//   - "example.com"  – exact host match (port-agnostic if pattern has no port)
//   - "example.com:443" – exact host:port match
func MatchPattern(hostport, pattern string) bool {
	hostport = strings.ToLower(strings.TrimSpace(hostport))
	pattern = strings.ToLower(strings.TrimSpace(pattern))

	if pattern == "*" {
		return true
	}

	// If the pattern contains no port, strip the port from the target for comparison.
	patternHasPort := strings.Contains(pattern, ":")
	compareHost := hostport
	if !patternHasPort {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			compareHost = h
		}
	}

	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // e.g. ".example.com"
		bare := pattern[2:]   // e.g. "example.com"
		return compareHost == bare || strings.HasSuffix(compareHost, suffix)
	}

	return compareHost == pattern
}

func CheckPatterns(hostport string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, p := range patterns {
		if MatchPattern(hostport, p) {
			return true
		}
	}
	return false
}
