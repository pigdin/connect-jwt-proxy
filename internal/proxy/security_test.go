package proxy

import (
	"testing"
)

func TestMatchPattern(t *testing.T) {
	tests := []struct {
		hostport string
		pattern  string
		want     bool
	}{
		// Wildcard
		{"anything:443", "*", true},
		// Exact host, pattern without port (port stripped from target)
		{"example.com:443", "example.com", true},
		{"other.com:443", "example.com", false},
		// Exact host:port
		{"example.com:443", "example.com:443", true},
		{"example.com:80", "example.com:443", false},
		// Wildcard subdomain
		{"api.example.com:443", "*.example.com", true},
		{"example.com:443", "*.example.com", true}, // bare matches too
		{"evil.notexample.com:443", "*.example.com", false},
		// Case insensitive
		{"API.Example.COM:443", "*.example.com", true},
	}

	for _, tt := range tests {
		got := MatchPattern(tt.hostport, tt.pattern)
		if got != tt.want {
			t.Errorf("MatchPattern(%q, %q) = %v, want %v", tt.hostport, tt.pattern, got, tt.want)
		}
	}
}

func TestCheckPatterns(t *testing.T) {
	// Empty patterns = deny all
	if CheckPatterns("anything:443", nil) {
		t.Error("empty patterns should deny all")
	}

	patterns := []string{"*.example.com", "api.other.com:443"}
	if !CheckPatterns("sub.example.com:443", patterns) {
		t.Error("should match *.example.com")
	}
	if !CheckPatterns("api.other.com:443", patterns) {
		t.Error("should match api.other.com:443")
	}
	if CheckPatterns("evil.com:443", patterns) {
		t.Error("evil.com should not match")
	}
}

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1:443",
		"169.254.169.254:80", // AWS IMDS
		"10.0.0.1:443",
		"172.16.5.5:443",
		"192.168.1.1:443",
		"[::1]:443",
		"[fc00::1]:443",
	}
	for _, addr := range blocked {
		if err := CheckHost(addr); err == nil {
			t.Errorf("CheckHost(%q) should be blocked", addr)
		}
	}
}
