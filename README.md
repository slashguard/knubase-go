# KnuBase Go SDK (`github.com/slashguard/knubase-go`)

The official public KnuBase Go SDK is distributed from the standalone public repository **[github.com/slashguard/knubase-go](https://github.com/slashguard/knubase-go)** (zero external dependencies, compatible with `proxy.golang.org` without private GitHub credentials).

## Install

```bash
go get github.com/slashguard/knubase-go@v0.3.19
```

### Public Packages

- `github.com/slashguard/knubase-go` — `Health`, hosted end-user `AppAuth` (`SignUp`, `Login`, `Session`, `Me`, `Logout`), typed allowlisted `RPC[T]`, durable `SubscribeSSE`, Realtime Presence (`TrackPresence`, `TrackPresenceWithTTL`, `ExpiresAt`), Broadcast (`Seq`) & Replay (`ReplayChannel`), Offline-First Sync (`OfflineSyncClient`, monotonic RFC 9562 `GenerateUUIDv7`, `natural_key` canonical merge, SQLCipher helpers), `pgvector` search, and Hosted MCP (`MCPCall`).
- `github.com/slashguard/knubase-go/kbauth` — Fail-closed Auth & Cedar RBAC middleware/proxy (`kbauth.New`) and local Ed25519 JWKS JWT verification (`kbauth.NewJWKSVerifier`, `JWTMiddleware`).
- `github.com/slashguard/knubase-go/edge` — Go WASM SDK for KnuBase Edge Functions (`edge.Serve`, `edge.SQL`, `edge.Secret`, `edge.Fetch`, `edge.Log`).

## Hosted Project Selection, Multi-Tenant Per-Request Tokens & RFC 7807 Errors

Pass `knubase.WithProjectSlug("<slug>")` to bind every project-scoped request (`RPC`, `SubscribeSSE`, Realtime, Sync, `VectorSearch`, `MCPCall`) to a hosted project via the `X-KnuBase-Project` header.

Share a single `*knubase.Client` across HTTP handlers to reuse the underlying `*http.Client` connection pool, and derive an isolated per-request client with `WithAccessToken` (which preserves `WithProjectSlug` and `WithTenantSlug`):

```go
base := knubase.New(
    apiURL,
    apiKey,
    knubase.WithProjectSlug("harbor-desk"),
    knubase.WithHTTPClient(sharedHTTPClient),
)

// Safe across concurrent goroutines (never mutates base; preserves X-KnuBase-Project):
reqClient := base.WithAccessToken(userJWT)
res, err := knubase.RPC[TransferResult](r.Context(), reqClient, "transfer_funds_v1", args)
if err != nil {
    var apiErr *knubase.APIError
    if errors.As(err, &apiErr) {
        // RFC 7807 / RFC 9457 application/problem+json fields are parsed automatically:
        // apiErr.StatusCode, apiErr.SQLState, apiErr.Detail, apiErr.Title, apiErr.Type, apiErr.Instance
    }
    return err
}
_ = res
```

## Offline Sync `DeviceSeq` Persistence

When reconstructing `OfflineSyncClient` after a process restart, seed the monotonic `DeviceSeq` counter via `OfflineSyncOptions.InitialDeviceSeq` (or implement the optional `DeviceSeqStore` interface on your durable `LocalSyncStore`) so newly enqueued mutations continue monotonically (`N+1, N+2, ...`).

## `pgvector` Search Schema & Role Grants

`Client.VectorSearch` (`POST /v1/vector/search`) executes under the least-privilege internal PostgreSQL role `knubase_user_sql` with `FORCE ROW LEVEL SECURITY`. Prefer placing tenant vector tables in schema `app` (`Schema: "app"`). For admin-migrated tables in `public`, grant read access explicitly:

```sql
GRANT SELECT ON TABLE public.<table_name> TO knubase_user_sql;
```

## `knubase` CLI Releases

Prebuilt static `knubase` binaries (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`) with SHA-256 verification are published on [github.com/slashguard/knubase-go/releases](https://github.com/slashguard/knubase-go/releases):

```bash
curl -fsSL https://github.com/slashguard/knubase-go/releases/download/v0.3.19/install.sh | \
  KNUBASE_VERSION=v0.3.19 KNUBASE_INSTALL_DIR="$HOME/.local/bin" sh
```
