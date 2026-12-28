# KnuBase Go SDK & CLI (`knubase-go`)

Official zero-dependency Go SDK, authentication/authorization middleware, Edge Function WASM SDK, and prebuilt CLI releases for **[KnuBase](https://knubase.com)**.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE) · [Documentation](https://docs.knubase.com) · [KnuBase Platform](https://knubase.com)

---

## Install the Go SDK

```bash
go get github.com/slashguard/knubase-go@v0.3.6
```

Zero external dependencies — pure Go standard library.

### Packages

| Import Path | Purpose |
|---|---|
| `github.com/slashguard/knubase-go` | Typed allowlisted `RPC[T]`, per-request `WithAccessToken`, RFC 7807/9457 `APIError`, durable `SubscribeSSE`, Realtime Presence & Broadcast, Offline-First Sync (`OfflineSyncClient`, monotonic RFC 9562 UUIDv7 `GenerateUUIDv7`, `DeviceSeqStore`, SQLCipher helpers), `pgvector` search, and Hosted MCP (`MCPCall`). |
| `github.com/slashguard/knubase-go/kbauth` | Fail-closed KnuBase Auth & Cedar RBAC middleware (`Client`, `Provider`, `Middleware`, `RequireAuthz`, `ProxyAuth`, `MountAuthRoutes`) plus local Ed25519 JWKS JWT verification (`JWKSVerifier`, `JWTMiddleware`). |
| `github.com/slashguard/knubase-go/edge` | Go WASM SDK for KnuBase Edge Functions (`edge.Serve`, `edge.SQL`, `edge.Secret`, `edge.Fetch`, `edge.Log`). |

---

## Quick Usage

### 1. Call Allowlisted RPCs & Hosted MCP

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	knubase "github.com/slashguard/knubase-go"
)

type OrderSummary struct {
	OrderID string `json:"order_id"`
	Status  string `json:"status"`
}

func main() {
	client := knubase.New(
		os.Getenv("KNUBASE_URL"),     // e.g. https://knubase.com
		os.Getenv("KNUBASE_PUB_KEY"), // kb_pub_* or kb_sec_*
		knubase.WithTenantSlug(os.Getenv("KNUBASE_TENANT_SLUG")),
	)

	res, err := knubase.RPC[OrderSummary](
		context.Background(),
		client,
		"get_order_summary",
		map[string]any{"order_id": "ord_123"},
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("order=%s status=%s\n", res.OrderID, res.Status)
}
```

### 2. Protect Go HTTP Services with `kbauth` (Remote Cedar Authz + Local Ed25519 JWKS)

```go
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/slashguard/knubase-go/kbauth"
)

func main() {
	authClient := kbauth.New(
		os.Getenv("KNUBASE_URL"),
		kbauth.WithAppAuthMode(),
		kbauth.WithAPIKey(os.Getenv("KNUBASE_PUB_KEY")),
		kbauth.WithProjectSlug(os.Getenv("KNUBASE_PROJECT_SLUG")),
		kbauth.WithTenantID(os.Getenv("KNUBASE_TENANT_ID")),
		kbauth.WithTimeout(5*time.Second),
		kbauth.WithCacheTTL(30*time.Second),
	)

	// Optional: standalone local zero-hop Ed25519 JWT verification via GET /.well-known/jwks.json
	// (kbauth.New also auto-initializes an offline JWKS verifier for 3-part Bearer JWTs by default)
	jwksVerifier := kbauth.NewJWKSVerifier(
		os.Getenv("KNUBASE_URL"),
		kbauth.WithJWKSExpectedTenantID(os.Getenv("KNUBASE_TENANT_ID")),
	)

	mux := http.NewServeMux()

	// Reverse-proxy same-origin /v1/auth/*, /v1/app/auth/*, and /v1/authz/* safely to KnuBase
	authClient.MountAuthRoutes(mux)

	// Guard routes with fail-closed Cedar RBAC
	mux.Handle("GET /v1/items", authClient.RequireAuthz("data:read", "viewer", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := kbauth.PrincipalFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]string{
			"user_id":   p.ID,
			"tenant_id": p.TenantID,
			"role":      p.Role,
		})
	})))

	// Or verify Ed25519 JWTs locally with zero network hop per request
	mux.Handle("GET /v1/fast-me", jwksVerifier.JWTMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := kbauth.PrincipalFromContext(r.Context())
		_ = json.NewEncoder(w).Encode(p)
	})))

	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

---

## Install the `knubase` CLI

Prebuilt static binaries (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`) with SHA-256 checksums are published on [GitHub Releases](https://github.com/slashguard/knubase-go/releases):

```bash
curl -fsSL https://github.com/slashguard/knubase-go/releases/latest/download/install.sh | sh
```

Pin a specific release or custom install directory:

```bash
curl -fsSL https://github.com/slashguard/knubase-go/releases/download/v0.3.6/install.sh | \
  KNUBASE_VERSION=v0.3.6 KNUBASE_INSTALL_DIR="$HOME/.local/bin" sh
```

Verify installation:

```bash
knubase --help
```

---

## Testing

```bash
go vet ./...
go test -race -count=1 ./...
```

---

## Documentation & Support

- **Documentation:** [https://docs.knubase.com](https://docs.knubase.com)
- **KnuBase Console:** [https://knubase.com](https://knubase.com)

---

## License

Licensed under the **Apache License, Version 2.0**. Copyright 2026 SlashGuard Inc. See [LICENSE](LICENSE).
