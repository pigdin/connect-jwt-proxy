# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Build
go build -o connect-jwt-proxy ./cmd/proxy

# Run (JWT secret is auto-generated and persisted in the database on first run)
go run ./cmd/proxy

# Vet + unit tests (BoltDB, no Docker required)
make test

# BoltDB tests only (verbose)
make test-bolt

# DynamoDB tests (requires Docker)
make test-dynamo

# All tests including DynamoDB
make test-all

# Run a specific test
go test -v -run TestName ./internal/...

# Clean build artifacts and proxy.db
make clean
```

## Architecture

Two HTTP servers run concurrently from `cmd/proxy/main.go`:

- **Proxy server** (`internal/proxy/`) — listens on `:8080`, handles `HTTP CONNECT` tunneling. Clients authenticate by putting the JWT in the proxy URL password field (`http://user:<jwt>@host:8080`), which the HTTP library encodes as a `Proxy-Authorization: Basic ...` header. On each `CONNECT` request: validates JWT → checks revocation in storage → blocks sensitive IPs → checks URL patterns → hijacks the connection and proxies TCP traffic bidirectionally.

- **Admin server** (`internal/admin/`) — listens on `127.0.0.1:8081` (localhost only). Serves an HTML UI and a `GET /api/tokens` JSON endpoint. Operators create tokens with a name, optional expiry (seconds/minutes/hours/days), and one or more URL patterns. The signed JWT is shown once at creation time and never stored.

### JWT secret

On startup, `main.go` calls `store.GetOrCreateSecret()`. On first run against an empty database this generates 32 random bytes and persists them; on subsequent runs it loads the stored value.

### Key packages

- `internal/auth/` — `auth.Manager` wraps `golang-jwt/jwt/v5` for HMAC-SHA256 signing and validation. Claims embed the token `id` (used for revocation lookup) and `name`.

- `internal/storage/` — `storage.Store` interface with two backends:
  - `bolt.go` — BoltDB (embedded, default); stores tokens as JSON in a single bucket.
  - `dynamo.go` — DynamoDB; table requires a `id` (String) partition key.

- `internal/proxy/security.go` — `CheckHost` resolves DNS and rejects any IP in blocked CIDR ranges (loopback, RFC1918, link-local/AWS IMDS, etc.), guarding against SSRF and DNS rebinding. `CheckPatterns` / `MatchPattern` implement the wildcard URL pattern syntax.

### Token lifecycle

Token IDs are 16-byte random hex strings generated at creation time. The ID is embedded in the JWT as the `jti` claim. On each proxy request, the JWT `jti` is used to look up the token in the store for revocation status. Revoking sets `Revoked=true`; deleting removes the record entirely (a deleted token will be rejected as "not found").

### Storage backend selection

`STORE_BACKEND=bolt` (default) uses BoltDB; `STORE_BACKEND=dynamodb` uses DynamoDB with standard AWS credential resolution.
