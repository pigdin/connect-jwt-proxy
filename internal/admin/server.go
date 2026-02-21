package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connect-jwt-proxy/internal/auth"
	"connect-jwt-proxy/internal/storage"
)

type Server struct {
	store     storage.Store
	auth      *auth.Manager
	password  string
	csrfToken string
	server    *http.Server
}

func New(store storage.Store, secret []byte, password, addr string) *Server {
	csrfToken, err := newID()
	if err != nil {
		panic("failed to generate CSRF token: " + err.Error())
	}
	s := &Server{
		store:     store,
		auth:      auth.NewManager(secret),
		password:  password,
		csrfToken: csrfToken,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("POST /tokens", s.handleCreateToken)
	mux.HandleFunc("POST /tokens/{id}/revoke", s.handleRevokeToken)
	mux.HandleFunc("POST /tokens/{id}/delete", s.handleDeleteToken)
	// JSON API endpoints
	mux.HandleFunc("GET /api/tokens", s.apiListTokens)

	s.server = &http.Server{
		Addr:              addr,
		Handler:           basicAuth(password, csrfProtect(csrfToken, mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	return s
}

func basicAuth(password string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="JWT Proxy Admin"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// csrfProtect validates a synchronizer token on all state-mutating requests.
// The token is embedded as a hidden field in every HTML form.
func csrfProtect(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form data", http.StatusBadRequest)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf_token")), []byte(token)) != 1 {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Start() error {
	log.Printf("Admin UI listening on http://%s", s.server.Addr)
	return s.server.ListenAndServe()
}

// --- Handlers ---

type indexData struct {
	Tokens     []*storage.Token
	Flash      string
	NewJWT     string
	NewTokenID string
	Error      string
	CSRFToken  string
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListTokens()
	if err != nil {
		http.Error(w, "failed to list tokens: "+err.Error(), http.StatusInternalServerError)
		return
	}
	renderTemplate(w, indexTmpl, indexData{Tokens: tokens, CSRFToken: s.csrfToken})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form data", http.StatusBadRequest)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		s.renderError(w, "token name is required")
		return
	}

	var expiresAt *time.Time
	if raw := strings.TrimSpace(r.FormValue("expires_in")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			s.renderError(w, "expiry must be a positive integer")
			return
		}
		unit := r.FormValue("expires_unit")
		var mult time.Duration
		switch unit {
		case "seconds":
			mult = time.Second
		case "minutes":
			mult = time.Minute
		case "hours":
			mult = time.Hour
		case "days":
			mult = 24 * time.Hour
		default:
			s.renderError(w, fmt.Sprintf("unknown expiry unit %q", unit))
			return
		}
		t := time.Now().UTC().Add(time.Duration(n) * mult)
		expiresAt = &t
	}

	rawPatterns := strings.TrimSpace(r.FormValue("patterns"))
	var patterns []string
	for _, line := range strings.Split(rawPatterns, "\n") {
		p := strings.TrimSpace(line)
		if p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		s.renderError(w, "at least one URL pattern is required")
		return
	}

	id, err := newID()
	if err != nil {
		http.Error(w, "failed to generate token id", http.StatusInternalServerError)
		return
	}

	jwtStr, err := s.auth.Sign(id, name, expiresAt)
	if err != nil {
		s.renderError(w, "failed to sign token: "+err.Error())
		return
	}

	tok := &storage.Token{
		ID:        id,
		Name:      name,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt,
		Patterns:  patterns,
	}
	if err := s.store.CreateToken(tok); err != nil {
		s.renderError(w, "failed to store token: "+err.Error())
		return
	}

	tokens, err := s.store.ListTokens()
	if err != nil {
		log.Printf("list tokens after create: %v", err)
	}
	renderTemplate(w, indexTmpl, indexData{
		Tokens:     tokens,
		Flash:      "Token created successfully.",
		NewJWT:     jwtStr,
		NewTokenID: id,
		CSRFToken:  s.csrfToken,
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.RevokeToken(id); err != nil {
		s.renderError(w, "failed to revoke token: "+err.Error())
		return
	}
	log.Printf("token revoked: %s", id)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteToken(id); err != nil {
		s.renderError(w, "failed to delete token: "+err.Error())
		return
	}
	log.Printf("token deleted: %s", id)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) apiListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListTokens()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(tokens); err != nil {
		log.Printf("json encode tokens: %v", err)
	}
}

// --- Helpers ---

func (s *Server) renderError(w http.ResponseWriter, msg string) {
	tokens, err := s.store.ListTokens()
	if err != nil {
		log.Printf("list tokens for error page: %v", err)
	}
	renderTemplate(w, indexTmpl, indexData{Tokens: tokens, Error: msg, CSRFToken: s.csrfToken})
}

func renderTemplate(w http.ResponseWriter, tmpl *template.Template, data any) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		log.Printf("template error: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	buf.WriteTo(w)
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
