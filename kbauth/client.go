// Package kbauth provides a zero-external-dependency Go client, middleware, and
// safe auth reverse proxy for customer applications delegating authentication
// and Cedar RBAC authorization to KnuBase.
package kbauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	// SessionCookieName is the KnuBase HttpOnly session cookie name.
	SessionCookieName = "kb_session"

	// DefaultTimeout is the strict default HTTP timeout for KnuBase auth/authz calls.
	DefaultTimeout = 5 * time.Second

	// DefaultCacheTTL is the default TTL for credential and Cedar decision caches.
	DefaultCacheTTL = 30 * time.Second

	maxCacheEntries     = 4096
	maxProxyRequestSize = 1 << 20 // 1 MiB
	maxProxyBodySize    = 4 << 20 // 4 MiB
	maxJSONResponseSize = 1 << 20 // 1 MiB
)

var (
	// ErrUnauthenticated indicates missing, invalid, or expired credentials (HTTP 401).
	ErrUnauthenticated = errors.New("kbauth: unauthenticated")
	// ErrForbidden indicates credentials are valid but access is denied by Cedar policy (HTTP 403).
	ErrForbidden = errors.New("kbauth: forbidden")
	// ErrInvalidRequest indicates a malformed or incomplete request.
	ErrInvalidRequest = errors.New("kbauth: invalid request")
	// ErrUpstream indicates an upstream network, redirect, or unexpected HTTP error.
	ErrUpstream = errors.New("kbauth: upstream auth service error")
)

// Principal represents an authenticated KnuBase caller returned by GET /v1/auth/me.
type Principal struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	TenantID   string `json:"tenant_id"`
	TenantSlug string `json:"tenant_slug,omitempty"`
	TenantName string `json:"tenant_name,omitempty"`
	Role       string `json:"role"`
	Email      string `json:"email,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	KeyType    string `json:"key_type,omitempty"`
}

// CheckRequest is the payload sent to KnuBase POST /v1/authz/check.
type CheckRequest struct {
	Action         string `json:"action"`
	ResourceID     string `json:"resource_id"`
	ResourceTenant string `json:"resource_tenant,omitempty"`
	MinRole        string `json:"min_role,omitempty"`
}

// CheckResponse is the authoritative Cedar evaluation result returned by POST /v1/authz/check.
type CheckResponse struct {
	Allowed     bool   `json:"allowed"`
	Decision    string `json:"decision"`
	PrincipalID string `json:"principal_id"`
	TenantID    string `json:"tenant_id"`
	Role        string `json:"role"`
	Action      string `json:"action"`
	MinRole     string `json:"min_role"`
	Reason      string `json:"reason"`
}

// PermissionsResponse is the server-authoritative permission matrix returned by GET /v1/authz/permissions.
type PermissionsResponse struct {
	TenantID    string          `json:"tenant_id"`
	UserID      string          `json:"user_id"`
	Email       string          `json:"email,omitempty"`
	Role        string          `json:"role"`
	RoleLevel   int64           `json:"role_level"`
	Permissions map[string]bool `json:"permissions"`
}

// Can reports whether the permission matrix grants action.
func (p *PermissionsResponse) Can(action string) bool {
	if p == nil || p.Permissions == nil {
		return false
	}
	return p.Permissions[action]
}

// Option configures optional Client behavior.
type Option func(*Client)

// WithTimeout overrides the default 5s HTTP client timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithCacheTTL overrides the default 30s credential and authz cache TTL.
// A non-positive duration disables caching.
func WithCacheTTL(d time.Duration) Option {
	return func(c *Client) {
		c.cacheTTL = d
	}
}

// WithHTTPClient overrides the underlying HTTP client transport/settings.
// Redirects remain blocked unless the caller explicitly relies on a custom transport;
// CheckRedirect is always enforced to block credential-leaking redirects.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			cp := *hc
			cp.CheckRedirect = blockRedirects
			c.httpClient = &cp
		}
	}
}

// WithClock overrides the time source (useful for deterministic cache expiry tests).
func WithClock(fn func() time.Time) Option {
	return func(c *Client) {
		if fn != nil {
			c.clock = fn
		}
	}
}

type principalCacheEntry struct {
	val       Principal
	expiresAt time.Time
}

type authzCacheEntry struct {
	val       CheckResponse
	expiresAt time.Time
}

// Client delegates authentication, Cedar RBAC authorization, and auth proxying to KnuBase.
type Client struct {
	baseURL    string
	timeout    time.Duration
	cacheTTL   time.Duration
	httpClient *http.Client
	clock      func() time.Time

	mu             sync.RWMutex
	principalCache map[string]principalCacheEntry
	authzCache     map[string]authzCacheEntry
}

func blockRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// New constructs a strict KnuBase auth & authz Client.
func New(baseURL string, opts ...Option) *Client {
	c := &Client{
		baseURL:        strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		timeout:        DefaultTimeout,
		cacheTTL:       DefaultCacheTTL,
		clock:          func() time.Time { return time.Now().UTC() },
		principalCache: make(map[string]principalCacheEntry),
		authzCache:     make(map[string]authzCacheEntry),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{
			Timeout:       c.timeout,
			CheckRedirect: blockRedirects,
		}
	} else {
		if c.httpClient.Timeout == 0 {
			c.httpClient.Timeout = c.timeout
		}
		c.httpClient.CheckRedirect = blockRedirects
	}
	return c
}

// InvalidateCache clears all cached principals and authorization decisions.
func (c *Client) InvalidateCache() {
	c.mu.Lock()
	c.principalCache = make(map[string]principalCacheEntry)
	c.authzCache = make(map[string]authzCacheEntry)
	c.mu.Unlock()
}

func (c *Client) now() time.Time {
	if c != nil && c.clock != nil {
		return c.clock().UTC()
	}
	return time.Now().UTC()
}

func cacheKey(parts ...string) string {
	h := sha256.New()
	for i, part := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func applyCredentials(req *http.Request, authHeader, apiKey, sessionCookie string) {
	if v := strings.TrimSpace(authHeader); v != "" {
		req.Header.Set("Authorization", v)
	}
	if v := strings.TrimSpace(apiKey); v != "" {
		req.Header.Set("X-API-Key", v)
	}
	if v := strings.TrimSpace(sessionCookie); v != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: v})
	}
}

func extractRequestCredentials(r *http.Request) (authHeader, apiKey, sessionCookie string) {
	if r == nil {
		return "", "", ""
	}
	authHeader = strings.TrimSpace(r.Header.Get("Authorization"))
	apiKey = strings.TrimSpace(r.Header.Get("X-API-Key"))
	if ck, err := r.Cookie(SessionCookieName); err == nil {
		sessionCookie = strings.TrimSpace(ck.Value)
	}
	return authHeader, apiKey, sessionCookie
}

func hasCredentials(authHeader, apiKey, sessionCookie string) bool {
	return strings.TrimSpace(authHeader) != "" ||
		strings.TrimSpace(apiKey) != "" ||
		strings.TrimSpace(sessionCookie) != ""
}

// Authenticate validates credentials against KnuBase GET /v1/auth/me with SHA-256 keyed TTL caching.
func (c *Client) Authenticate(ctx context.Context, authHeader, apiKey, sessionCookie string) (*Principal, error) {
	if c == nil || c.baseURL == "" {
		return nil, ErrUpstream
	}
	if !hasCredentials(authHeader, apiKey, sessionCookie) {
		return nil, ErrUnauthenticated
	}

	key := cacheKey("me", authHeader, apiKey, sessionCookie)
	now := c.now()
	if c.cacheTTL > 0 {
		c.mu.RLock()
		entry, ok := c.principalCache[key]
		c.mu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			cp := entry.val
			return &cp, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/auth/me", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	req.Header.Set("Accept", "application/json")
	applyCredentials(req, authHeader, apiKey, sessionCookie)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, ErrUnauthenticated
	case http.StatusForbidden:
		return nil, ErrForbidden
	default:
		return nil, fmt.Errorf("%w: /v1/auth/me returned status %d", ErrUpstream, resp.StatusCode)
	}

	var p Principal
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseSize)).Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: decode /v1/auth/me: %v", ErrUpstream, err)
	}
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.TenantID) == "" {
		return nil, ErrUnauthenticated
	}

	if c.cacheTTL > 0 {
		c.mu.Lock()
		if len(c.principalCache) >= maxCacheEntries {
			c.principalCache = make(map[string]principalCacheEntry)
		}
		c.principalCache[key] = principalCacheEntry{
			val:       p,
			expiresAt: c.now().Add(c.cacheTTL),
		}
		c.mu.Unlock()
	}

	cp := p
	return &cp, nil
}

// Authorize evaluates a Cedar RBAC decision via KnuBase POST /v1/authz/check.
// It is strictly fail-closed: any network, redirect, HTTP, or decode error returns Allowed=false and an error.
func (c *Client) Authorize(ctx context.Context, authHeader, apiKey, sessionCookie string, checkReq CheckRequest) (*CheckResponse, error) {
	failClosed := func(reason string, err error) (*CheckResponse, error) {
		return &CheckResponse{
			Allowed:  false,
			Decision: "deny",
			Action:   strings.TrimSpace(checkReq.Action),
			MinRole:  strings.TrimSpace(checkReq.MinRole),
			Reason:   reason,
		}, err
	}

	if c == nil || c.baseURL == "" {
		return failClosed("upstream_unconfigured", ErrUpstream)
	}
	if !hasCredentials(authHeader, apiKey, sessionCookie) {
		return failClosed("unauthenticated", ErrUnauthenticated)
	}
	if strings.TrimSpace(checkReq.Action) == "" {
		return failClosed("missing_action", ErrInvalidRequest)
	}

	key := cacheKey(
		"check",
		authHeader,
		apiKey,
		sessionCookie,
		strings.TrimSpace(checkReq.Action),
		strings.TrimSpace(checkReq.ResourceID),
		strings.TrimSpace(checkReq.ResourceTenant),
		strings.TrimSpace(checkReq.MinRole),
	)
	now := c.now()
	if c.cacheTTL > 0 {
		c.mu.RLock()
		entry, ok := c.authzCache[key]
		c.mu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			cp := entry.val
			return &cp, nil
		}
	}

	payload, err := json.Marshal(checkReq)
	if err != nil {
		return failClosed("marshal_error", fmt.Errorf("%w: %v", ErrInvalidRequest, err))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/authz/check", bytes.NewReader(payload))
	if err != nil {
		return failClosed("request_build_error", fmt.Errorf("%w: %v", ErrUpstream, err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	applyCredentials(req, authHeader, apiKey, sessionCookie)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return failClosed("authz_upstream_error", fmt.Errorf("%w: %v", ErrUpstream, err))
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return failClosed("unauthenticated", ErrUnauthenticated)
	case http.StatusForbidden:
		return failClosed("forbidden", ErrForbidden)
	case http.StatusBadRequest:
		return failClosed("invalid_request", ErrInvalidRequest)
	default:
		return failClosed("authz_upstream_error", fmt.Errorf("%w: /v1/authz/check returned status %d", ErrUpstream, resp.StatusCode))
	}

	var out CheckResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseSize)).Decode(&out); err != nil {
		return failClosed("authz_decode_error", fmt.Errorf("%w: decode /v1/authz/check: %v", ErrUpstream, err))
	}
	// Fail-closed consistency check between Allowed boolean and Decision string.
	if out.Allowed != (out.Decision == "allow") {
		out.Allowed = false
		out.Decision = "deny"
		out.Reason = "inconsistent_upstream_decision"
	}

	if c.cacheTTL > 0 {
		c.mu.Lock()
		if len(c.authzCache) >= maxCacheEntries {
			c.authzCache = make(map[string]authzCacheEntry)
		}
		c.authzCache[key] = authzCacheEntry{
			val:       out,
			expiresAt: c.now().Add(c.cacheTTL),
		}
		c.mu.Unlock()
	}

	cp := out
	return &cp, nil
}

// Permissions fetches the server-authoritative Cedar permission matrix from KnuBase GET /v1/authz/permissions.
func (c *Client) Permissions(ctx context.Context, authHeader, apiKey, sessionCookie string) (*PermissionsResponse, error) {
	if c == nil || c.baseURL == "" {
		return nil, ErrUpstream
	}
	if !hasCredentials(authHeader, apiKey, sessionCookie) {
		return nil, ErrUnauthenticated
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/authz/permissions", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	req.Header.Set("Accept", "application/json")
	applyCredentials(req, authHeader, apiKey, sessionCookie)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, ErrUnauthenticated
	case http.StatusForbidden:
		return nil, ErrForbidden
	default:
		return nil, fmt.Errorf("%w: /v1/authz/permissions returned status %d", ErrUpstream, resp.StatusCode)
	}

	var out PermissionsResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseSize)).Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: decode /v1/authz/permissions: %v", ErrUpstream, err)
	}
	if out.Permissions == nil {
		out.Permissions = map[string]bool{}
	}
	return &out, nil
}

func validateProxyPath(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	rawPath := u.EscapedPath()
	lower := strings.ToLower(rawPath)
	if strings.Contains(rawPath, "..") ||
		strings.Contains(rawPath, "\\") ||
		strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00") ||
		strings.ContainsRune(u.Path, '\x00') ||
		strings.Contains(u.Path, "..") ||
		strings.Contains(u.Path, "\\") {
		return "", false
	}
	cleaned := path.Clean(u.Path)
	if cleaned != u.Path {
		return "", false
	}
	if !strings.HasPrefix(cleaned, "/v1/auth/") && !strings.HasPrefix(cleaned, "/v1/authz/") {
		return "", false
	}
	return cleaned, true
}

// ProxyAuth safely reverse-proxies /v1/auth/* and /v1/authz/* requests to KnuBase.
// It rejects path traversal attempts and preserves Set-Cookie, Authorization, X-API-Key, and Cookie headers.
func (c *Client) ProxyAuth(w http.ResponseWriter, r *http.Request) {
	if c == nil || c.baseURL == "" {
		writeJSONError(w, http.StatusBadGateway, "auth service unavailable")
		return
	}
	cleanPath, ok := validateProxyPath(r.URL)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid auth proxy path")
		return
	}

	target := c.baseURL + cleanPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = io.LimitReader(r.Body, maxProxyRequestSize)
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "failed to construct upstream auth request")
		return
	}

	for _, hdr := range []string{"Authorization", "X-API-Key", "Cookie", "Content-Type", "Accept", "User-Agent", "X-Request-ID"} {
		for _, val := range r.Header.Values(hdr) {
			upReq.Header.Add(hdr, val)
		}
	}

	resp, err := c.httpClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "auth service unavailable")
		return
	}
	defer resp.Body.Close()

	for _, hdr := range []string{"Content-Type", "Cache-Control", "X-Request-ID", "Set-Cookie"} {
		for _, val := range resp.Header.Values(hdr) {
			w.Header().Add(hdr, val)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxProxyBodySize))
}

type principalContextKey struct{}

// WithPrincipal returns a child context carrying p.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext extracts the authenticated KnuBase Principal from ctx.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	if ctx == nil {
		return nil, false
	}
	p, ok := ctx.Value(principalContextKey{}).(*Principal)
	if !ok || p == nil {
		return nil, false
	}
	return p, true
}

// Middleware authenticates incoming HTTP requests via KnuBase GET /v1/auth/me
// and attaches the verified *Principal to the request context.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader, apiKey, sessionCookie := extractRequestCredentials(r)
		p, err := c.Authenticate(r.Context(), authHeader, apiKey, sessionCookie)
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				writeJSONError(w, http.StatusForbidden, "forbidden")
				return
			}
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// RequireAuthz enforces KnuBase Cedar authorization (POST /v1/authz/check) before invoking next.
// Strictly fail-closed: any error or non-allow decision responds with 401/403 and never invokes next.
func (c *Client) RequireAuthz(action, minRole string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader, apiKey, sessionCookie := extractRequestCredentials(r)
		res, err := c.Authorize(r.Context(), authHeader, apiKey, sessionCookie, CheckRequest{
			Action:     action,
			ResourceID: r.Method + ":" + r.URL.Path,
			MinRole:    minRole,
		})
		if err != nil {
			if errors.Is(err, ErrUnauthenticated) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeJSONError(w, http.StatusForbidden, "forbidden by policy")
			return
		}
		if res == nil || !res.Allowed {
			writeJSONError(w, http.StatusForbidden, "forbidden by policy")
			return
		}
		ctx := r.Context()
		if _, ok := PrincipalFromContext(ctx); !ok && res.PrincipalID != "" && res.TenantID != "" {
			ctx = WithPrincipal(ctx, &Principal{
				ID:       res.PrincipalID,
				TenantID: res.TenantID,
				Role:     res.Role,
			})
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Provider is the unified KnuBase Auth & Cedar Authz interface implemented by both
// the remote HTTP Client (calling KnuBase over HTTP) and pgmodule.Module (mounted
// directly onto a customer project's dedicated PG18 database with FORCE RLS).
type Provider interface {
	Authenticate(ctx context.Context, authHeader, apiKey, sessionCookie string) (*Principal, error)
	Authorize(ctx context.Context, authHeader, apiKey, sessionCookie string, req CheckRequest) (*CheckResponse, error)
	Permissions(ctx context.Context, authHeader, apiKey, sessionCookie string) (*PermissionsResponse, error)
	Middleware(next http.Handler) http.Handler
	RequireAuthz(action, minRole string, next http.Handler) http.Handler
	MountAuthRoutes(mux *http.ServeMux)
}

var _ Provider = (*Client)(nil)

// MountAuthRoutes registers the safe KnuBase /v1/auth/* and /v1/authz/* reverse proxy
// onto mux so customer frontends can talk to same-origin auth endpoints.
func (c *Client) MountAuthRoutes(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	mux.HandleFunc("/v1/auth/", c.ProxyAuth)
	mux.HandleFunc("/v1/authz/", c.ProxyAuth)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
