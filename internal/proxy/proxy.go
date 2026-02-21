package proxy

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"connect-jwt-proxy/internal/auth"
	"connect-jwt-proxy/internal/storage"
)

type Proxy struct {
	store  storage.Store
	auth   *auth.Manager
	server *http.Server
}

func New(store storage.Store, secret []byte, addr string) *Proxy {
	p := &Proxy{
		store: store,
		auth:  auth.NewManager(secret),
	}
	p.server = &http.Server{
		Addr:              addr,
		Handler:           http.HandlerFunc(p.handleRequest),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // tunnels are long-lived; don't timeout writes
	}
	return p
}

func (p *Proxy) Start() error {
	log.Printf("Proxy listening on %s", p.server.Addr)
	return p.server.ListenAndServe()
}

func (p *Proxy) handleRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "only CONNECT is supported", http.StatusMethodNotAllowed)
		return
	}

	tokenStr, err := extractProxyAuth(r)
	if err != nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="JWT Proxy"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}

	claims, err := p.auth.Validate(tokenStr)
	if err != nil {
		log.Printf("jwt validation failed from %s: %v", r.RemoteAddr, err)
		w.Header().Set("Proxy-Authenticate", `Basic realm="JWT Proxy"`)
		http.Error(w, "invalid or expired token", http.StatusProxyAuthRequired)
		return
	}

	token, err := p.store.GetToken(claims.ID)
	if err != nil {
		log.Printf("token store error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if token == nil {
		log.Printf("token not found: %s", claims.ID)
		http.Error(w, "token not found", http.StatusForbidden)
		return
	}
	if token.Revoked {
		log.Printf("revoked token used: %s (%s)", token.ID, token.Name)
		http.Error(w, "token has been revoked", http.StatusForbidden)
		return
	}

	target := r.Host
	if !CheckPatterns(target, token.Patterns) {
		log.Printf("host %q not in allowed patterns for token %s", target, token.Name)
		http.Error(w, "access denied: host not in allowed patterns", http.StatusForbidden)
		return
	}

	// --- Dial target with atomic resolve+validate+dial ------------------
	// dialChecked resolves DNS once, validates every IP against the blocklist,
	// then dials by IP — eliminating the TOCTOU gap of a separate CheckHost call.
	conn, err := dialChecked(target, 10*time.Second)
	if err != nil {
		if errors.Is(err, errBlocked) {
			log.Printf("blocked host %q for token %s (%s): %v", target, token.Name, r.RemoteAddr, err)
			http.Error(w, "access denied: "+err.Error(), http.StatusForbidden)
		} else {
			log.Printf("dial %q failed (token %s, client %s): %v", target, token.Name, r.RemoteAddr, err)
			http.Error(w, "could not connect to target", http.StatusBadGateway)
		}
		return
	}
	defer conn.Close()

	// Send 200 before hijacking so the client knows the tunnel is open.
	w.WriteHeader(http.StatusOK)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		log.Print("ResponseWriter does not support hijacking")
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		log.Printf("hijack failed: %v", err)
		return
	}
	defer clientConn.Close()

	log.Printf("tunnel %s -> %s (token: %s)", r.RemoteAddr, target, token.Name)

	// Bound the maximum tunnel lifetime to prevent goroutine leaks from
	// half-open or idle connections.
	const maxTunnelDuration = 24 * time.Hour
	deadline := time.Now().Add(maxTunnelDuration)
	clientConn.SetDeadline(deadline)
	conn.SetDeadline(deadline)

	// Bidirectional copy; close both halves when either direction closes.
	done := make(chan struct{}, 2)
	go func() { io.Copy(conn, clientConn); done <- struct{}{} }()
	go func() { io.Copy(clientConn, conn); done <- struct{}{} }()
	<-done
}

func extractProxyAuth(r *http.Request) (string, error) {
	header := r.Header.Get("Proxy-Authorization")
	if header == "" {
		return "", fmt.Errorf("missing Proxy-Authorization header")
	}
	if !strings.HasPrefix(header, "Basic ") {
		return "", fmt.Errorf("unsupported auth scheme")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	if err != nil {
		return "", fmt.Errorf("invalid base64: %w", err)
	}
	// Format: "username:password" — password is the JWT.
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", fmt.Errorf("invalid credentials format")
	}
	return parts[1], nil
}
