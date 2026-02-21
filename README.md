# connect-jwt-proxy

An HTTP CONNECT proxy authenticated via JWT. Operators manage tokens and allowed URL patterns through a localhost-only admin UI.

## How it works

1. **Proxy** listens on `:8080` (configurable). Clients authenticate by including a JWT in the proxy URL password field:
   ```
   http://<optional username>:<JWT>@proxy-host:8080
   ```
   The HTTP library automatically encodes this as a `Proxy-Authorization: Basic ...` header.

2. **Admin UI** listens on `127.0.0.1:8081` (localhost only). Operators create tokens with a name, optional expiry, and a list of allowed URL patterns. The generated JWT is shown once at creation time.

3. On each `CONNECT` request, the proxy:
   - Validates the JWT signature and expiry.
   - Checks the database for token revocation.
   - Checks the target host against blocked IP ranges (localhost, RFC1918, AWS IMDS at `169.254.169.254`, etc.).
   - Checks the target against the token's allowed URL patterns.
   - Establishes a TCP tunnel if all checks pass.

## Quick start

```bash
go run ./cmd/proxy
```

A JWT signing secret is generated automatically and stored in the database on first run.

Open the admin UI at **http://127.0.0.1:8081** to create your first token.

## Configuration

| Environment variable | Default              | Description                                       |
|----------------------|----------------------|---------------------------------------------------|
| `STORE_BACKEND`      | `bolt`               | Storage backend: `bolt` (default) or `dynamodb`   |
| `DB_PATH`            | `proxy.db`           | BoltDB file path (used when `STORE_BACKEND=bolt`) |
| `DYNAMODB_TABLE`     | `jwt-proxy-tokens`   | DynamoDB table name (used when `STORE_BACKEND=dynamodb`) |
| `AWS_REGION`         | *(from AWS config)*  | AWS region for DynamoDB                           |
| `AWS_PROFILE`        | *(from AWS config)*  | AWS credentials profile                           |
| `PROXY_ADDR`         | `:8080`              | Proxy listen address                              |
| `ADMIN_ADDR`         | `127.0.0.1:8081`     | Admin UI listen address                           |

### Storage backends

**BoltDB** (default) — embedded key-value store, no external dependencies:
```bash
go run ./cmd/proxy   # creates proxy.db in the current directory
DB_PATH=/var/lib/proxy/tokens.db go run ./cmd/proxy
```

**DynamoDB** — requires an AWS account and a DynamoDB table with a partition key named `id` (String):
```bash
STORE_BACKEND=dynamodb DYNAMODB_TABLE=my-tokens go run ./cmd/proxy
```
Standard AWS credential resolution applies (env vars, `~/.aws/credentials`, IAM role, etc.).

## URL pattern syntax

| Pattern          | Matches                                       |
|------------------|-----------------------------------------------|
| `*`              | Any host                                      |
| `*.example.com`  | Any subdomain of example.com (and the bare domain) |
| `example.com`    | Exactly example.com (any port)                |
| `example.com:443`| Exactly example.com on port 443               |

## Blocked IP ranges

The proxy always blocks connections to:

- `127.0.0.0/8` — loopback
- `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` — RFC1918 private
- `169.254.0.0/16` — link-local / **AWS IMDS** (`169.254.169.254`)
- `100.64.0.0/10` — shared address space
- `0.0.0.0/8`, `240.0.0.0/4` — reserved
- IPv6 loopback, unique-local, and link-local ranges

Hostnames are resolved before connecting, and all resolved IPs are checked (guards against DNS rebinding).

## Building

```bash
go build -o connect-jwt-proxy ./cmd/proxy
```
