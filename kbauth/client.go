// Package kbauth provides a zero-external-dependency Go client, middleware, and
// safe auth reverse proxy for customer applications delegating authentication
// and Cedar RBAC authorization to KnuBase.
package kbauth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	// SessionCookieName is the KnuBase HttpOnly studio/control-plane session cookie name.
	SessionCookieName = "kb_session"

	// AppSessionCookieName is the KnuBase HttpOnly customer app end-user session cookie name.
	AppSessionCookieName = "kb_app_session"

	// PrefixAppSession is the opaque token prefix for customer app end-user sessions.
	PrefixAppSession = "kb_app_sess_"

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

// Principal represents an authenticated KnuBase caller returned by GET /v1/auth/me,
// GET /v1/app/auth/me, or offline Ed25519 JWKS verification.
type Principal struct {
	ID             string `json:"id"`
	Type           string `json:"type"`
	TenantID       string `json:"tenant_id"`
	TenantSlug     string `json:"tenant_slug,omitempty"`
	TenantName     string `json:"tenant_name,omitempty"`
	ProjectSlug    string `json:"project_slug,omitempty"`
	Role           string `json:"role"`
	Email          string `json:"email,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	KeyType        string `json:"key_type,omitempty"`
	IsAnonymous    bool   `json:"is_anonymous,omitempty"`
	ExternalIssuer string `json:"external_issuer,omitempty"`
}

// IsAppUser reports whether the principal represents a hosted project end-user.
func (p *Principal) IsAppUser() bool {
	return p != nil && p.Type == "app_user"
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

// WithJWKSVerifier sets a custom offline Ed25519 JWKS verifier for 3-part JWT tokens.
// Passing nil explicitly disables offline JWKS verification.
func WithJWKSVerifier(v *JWKSVerifier) Option {
	return func(c *Client) {
		c.jwksVerifier = v
		c.jwksExplicit = true
	}
}

// WithAutoJWKS enables or disables automatic initialization of an offline JWKS verifier
// targeting <baseURL>/.well-known/jwks.json for 3-part JWT tokens (enabled by default).
func WithAutoJWKS(enabled bool) Option {
	return func(c *Client) {
		c.disableAutoJWKS = !enabled
	}
}

// WithAppAuthMode configures Authenticate and Middleware to validate opaque session tokens
// and cookies against customer end-user GET /v1/app/auth/me instead of control-plane /v1/auth/me.
func WithAppAuthMode() Option {
	return func(c *Client) {
		c.appAuthMode = true
	}
}

// WithAPIKey sets a default KnuBase API key (typically kb_pub_*) forwarded as X-KnuBase-Key
// and X-API-Key when verifying customer end-user credentials against /v1/app/auth/me.
func WithAPIKey(key string) Option {
	return func(c *Client) {
		c.defaultAPIKey = strings.TrimSpace(key)
	}
}

// WithProjectSlug sets a default X-KnuBase-Project header forwarded to /v1/app/auth/me
// and enforces exact ProjectSlug binding on verified app_user principals (fail-closed).
func WithProjectSlug(slug string) Option {
	return func(c *Client) {
		c.defaultProject = strings.TrimSpace(slug)
	}
}

// WithTenantID enforces exact TenantID binding on every authenticated Principal (both offline
// Ed25519 JWKS verification and remote /v1/auth/me or /v1/app/auth/me responses, fail-closed).
func WithTenantID(tenantID string) Option {
	return func(c *Client) {
		c.expectedTenantID = strings.TrimSpace(tenantID)
	}
}

// WithAllowInsecureHTTP explicitly permits plaintext http:// baseURLs for non-localhost hosts
// (e.g. private LAN development). Defaults to false (HTTPS required for remote hosts).
func WithAllowInsecureHTTP(allow bool) Option {
	return func(c *Client) {
		c.allowInsecureHTTP = allow
	}
}

type principalCacheEntry struct {
	val          Principal
	expiresAt    time.Time
	authDigest   string
	cookieDigest string
}

type authzCacheEntry struct {
	val          CheckResponse
	expiresAt    time.Time
	authDigest   string
	cookieDigest string
}

// Client delegates authentication, Cedar RBAC authorization, and auth proxying to KnuBase.
type Client struct {
	baseURL           string
	parsedBaseURL     *url.URL
	allowInsecureHTTP bool
	timeout          time.Duration
	cacheTTL         time.Duration
	httpClient       *http.Client
	clock            func() time.Time
	jwksVerifier     *JWKSVerifier
	jwksExplicit     bool
	disableAutoJWKS  bool
	appAuthMode      bool
	defaultAPIKey    string
	defaultProject   string
	expectedTenantID string
	cacheSecret      [32]byte

	mu             sync.RWMutex
	principalCache map[string]principalCacheEntry
	authzCache     map[string]authzCacheEntry
}

func isLoopbackHost(hostname string) bool {
	switch strings.ToLower(strings.TrimSpace(hostname)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func validateBaseURL(rawURL string, allowInsecureHTTP bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: baseURL is empty", ErrUpstream)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: invalid baseURL %q", ErrUpstream, rawURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: baseURL must not embed username/password credentials", ErrUpstream)
	}
	if u.Scheme == "http" && !allowInsecureHTTP && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: plaintext http:// baseURL is only allowed for localhost/loopback hosts (use https:// for %q)", ErrUpstream, u.Hostname())
	}
	return nil
}

func blockRedirects(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// New constructs a strict KnuBase auth & authz Client.
func New(baseURL string, opts ...Option) *Client {
	trimmedBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	var parsedBase *url.URL
	if trimmedBase != "" {
		if u, err := url.Parse(trimmedBase); err == nil && u.Scheme != "" && u.Host != "" {
			parsedBase = u
		}
	}
	c := &Client{
		baseURL:        trimmedBase,
		parsedBaseURL:  parsedBase,
		timeout:        DefaultTimeout,
		cacheTTL:       DefaultCacheTTL,
		clock:          func() time.Time { return time.Now().UTC() },
		principalCache: make(map[string]principalCacheEntry),
		authzCache:     make(map[string]authzCacheEntry),
	}
	_, _ = rand.Read(c.cacheSecret[:])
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
	if !c.jwksExplicit && !c.disableAutoJWKS && c.baseURL != "" {
		c.jwksVerifier = NewJWKSVerifier(
			c.baseURL,
			WithJWKSHTTPClient(c.httpClient),
			WithJWKSClock(c.clock),
			WithJWKSExpectedTenantID(c.expectedTenantID),
			WithJWKSAllowInsecureHTTP(c.allowInsecureHTTP),
		)
	}
	return c
}

// InvalidateCache clears all cached principals, authorization decisions, and JWKS keys.
func (c *Client) InvalidateCache() {
	c.mu.Lock()
	c.principalCache = make(map[string]principalCacheEntry)
	c.authzCache = make(map[string]authzCacheEntry)
	c.mu.Unlock()
	if c.jwksVerifier != nil {
		c.jwksVerifier.Invalidate()
	}
}

func (c *Client) now() time.Time {
	if c != nil && c.clock != nil {
		return c.clock().UTC()
	}
	return time.Now().UTC()
}

func (c *Client) cacheKey(parts ...string) string {
	h := hmac.New(sha256.New, c.cacheSecret[:])
	for i, part := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *Client) isAppAuthRequest(authHeader, sessionCookie string) bool {
	if c != nil && c.appAuthMode {
		return true
	}
	return strings.HasPrefix(extractBearerToken(authHeader), PrefixAppSession) ||
		strings.HasPrefix(strings.TrimSpace(sessionCookie), PrefixAppSession)
}

func extractBearerToken(authHeader string) string {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
		return strings.TrimSpace(trimmed[7:])
	}
	return ""
}

func isCompactJWT(token string) bool {
	if token == "" || strings.Count(token, ".") != 2 {
		return false
	}
	parts := strings.Split(token, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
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

func applyAppCredentials(req *http.Request, authHeader, apiKey, sessionCookie, projectSlug string) {
	if v := strings.TrimSpace(authHeader); v != "" {
		req.Header.Set("Authorization", v)
	}
	if v := strings.TrimSpace(apiKey); v != "" {
		req.Header.Set("X-KnuBase-Key", v)
		req.Header.Set("X-API-Key", v)
	}
	if v := strings.TrimSpace(projectSlug); v != "" {
		req.Header.Set("X-KnuBase-Project", v)
	}
	if v := strings.TrimSpace(sessionCookie); v != "" {
		req.AddCookie(&http.Cookie{Name: AppSessionCookieName, Value: v})
	}
}

func (c *Client) extractCredentialsFromRequest(r *http.Request) (authHeader, apiKey, sessionCookie string) {
	if r == nil {
		return "", "", ""
	}
	authHeader = strings.TrimSpace(r.Header.Get("Authorization"))
	apiKey = strings.TrimSpace(r.Header.Get("X-API-Key"))
	if apiKey == "" {
		apiKey = strings.TrimSpace(r.Header.Get("X-KnuBase-Key"))
	}
	if c != nil && c.appAuthMode {
		if ck, err := r.Cookie(AppSessionCookieName); err == nil && strings.TrimSpace(ck.Value) != "" {
			sessionCookie = strings.TrimSpace(ck.Value)
		}
		return authHeader, apiKey, sessionCookie
	}
	if ck, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(ck.Value) != "" {
		sessionCookie = strings.TrimSpace(ck.Value)
		return authHeader, apiKey, sessionCookie
	}
	if ck, err := r.Cookie(AppSessionCookieName); err == nil && strings.TrimSpace(ck.Value) != "" {
		sessionCookie = strings.TrimSpace(ck.Value)
	}
	return authHeader, apiKey, sessionCookie
}

func hasCredentials(authHeader, apiKey, sessionCookie string) bool {
	return strings.TrimSpace(authHeader) != "" ||
		strings.TrimSpace(apiKey) != "" ||
		strings.TrimSpace(sessionCookie) != ""
}

func (c *Client) validatePrincipalBinding(p *Principal) error {
	if p == nil {
		return ErrUnauthenticated
	}
	if c.appAuthMode && !p.IsAppUser() {
		return ErrForbidden
	}
	if c.defaultProject != "" && p.IsAppUser() && !strings.EqualFold(strings.TrimSpace(p.ProjectSlug), c.defaultProject) {
		return ErrForbidden
	}
	if c.expectedTenantID != "" && !strings.EqualFold(strings.TrimSpace(p.TenantID), c.expectedTenantID) {
		return ErrForbidden
	}
	return nil
}

// Authenticate validates credentials via:
//  1. Offline Ed25519 JWKS verification (/.well-known/jwks.json) for 3-part JWTs when configured;
//  2. GET /v1/app/auth/me for customer end-user kb_app_sess_* sessions or when WithAppAuthMode() is set;
//  3. GET /v1/auth/me for control-plane sessions and API keys.
func (c *Client) Authenticate(ctx context.Context, authHeader, apiKey, sessionCookie string) (*Principal, error) {
	if c == nil || (c.baseURL == "" && c.jwksVerifier == nil) {
		return nil, ErrUpstream
	}
	if !hasCredentials(authHeader, apiKey, sessionCookie) {
		return nil, ErrUnauthenticated
	}

	bearerTok := extractBearerToken(authHeader)
	if isCompactJWT(bearerTok) && c.jwksVerifier != nil {
		p, err := c.jwksVerifier.Verify(ctx, bearerTok)
		if err != nil {
			return nil, err
		}
		if err := c.validatePrincipalBinding(p); err != nil {
			return nil, err
		}
		return p, nil
	}

	if err := validateBaseURL(c.baseURL, c.allowInsecureHTTP); err != nil {
		return nil, err
	}

	useAppAuth := c.isAppAuthRequest(authHeader, sessionCookie)

	effectiveAPIKey := strings.TrimSpace(apiKey)
	if useAppAuth && effectiveAPIKey == "" {
		effectiveAPIKey = c.defaultAPIKey
	}

	endpointPath := "/v1/auth/me"
	cacheNamespace := "me"
	if useAppAuth {
		endpointPath = "/v1/app/auth/me"
		cacheNamespace = "app_me"
	}

	key := c.cacheKey(cacheNamespace, authHeader, effectiveAPIKey, sessionCookie, c.defaultProject, c.expectedTenantID)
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+endpointPath, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	req.Header.Set("Accept", "application/json")
	if useAppAuth {
		applyAppCredentials(req, authHeader, effectiveAPIKey, sessionCookie, c.defaultProject)
	} else {
		applyCredentials(req, authHeader, apiKey, sessionCookie)
	}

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
		return nil, fmt.Errorf("%w: %s returned status %d", ErrUpstream, endpointPath, resp.StatusCode)
	}

	var p Principal
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseSize)).Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %v", ErrUpstream, endpointPath, err)
	}
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.TenantID) == "" {
		return nil, ErrUnauthenticated
	}
	if err := c.validatePrincipalBinding(&p); err != nil {
		return nil, err
	}

	if c.cacheTTL > 0 {
		var authDigest, cookieDigest string
		if trimmedAuth := strings.TrimSpace(authHeader); trimmedAuth != "" {
			authDigest = c.cacheKey("cred_auth", trimmedAuth)
		}
		if trimmedCookie := strings.TrimSpace(sessionCookie); trimmedCookie != "" {
			cookieDigest = c.cacheKey("cred_cookie", trimmedCookie)
		}
		c.mu.Lock()
		if len(c.principalCache) >= maxCacheEntries {
			c.principalCache = make(map[string]principalCacheEntry)
		}
		c.principalCache[key] = principalCacheEntry{
			val:          p,
			expiresAt:    c.now().Add(c.cacheTTL),
			authDigest:   authDigest,
			cookieDigest: cookieDigest,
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

	if c == nil {
		return failClosed("upstream_unconfigured", ErrUpstream)
	}
	if err := validateBaseURL(c.baseURL, c.allowInsecureHTTP); err != nil {
		return failClosed("insecure_upstream_url", err)
	}
	if !hasCredentials(authHeader, apiKey, sessionCookie) {
		return failClosed("unauthenticated", ErrUnauthenticated)
	}
	if strings.TrimSpace(checkReq.Action) == "" {
		return failClosed("missing_action", ErrInvalidRequest)
	}
	if strings.TrimSpace(checkReq.ResourceTenant) == "" && c.expectedTenantID != "" {
		checkReq.ResourceTenant = c.expectedTenantID
	}

	useAppAuth := c.isAppAuthRequest(authHeader, sessionCookie)
	effectiveAPIKey := strings.TrimSpace(apiKey)
	if useAppAuth && effectiveAPIKey == "" {
		effectiveAPIKey = c.defaultAPIKey
	}

	cacheNamespace := "check"
	if useAppAuth {
		cacheNamespace = "app_check"
	}
	key := c.cacheKey(
		cacheNamespace,
		authHeader,
		effectiveAPIKey,
		sessionCookie,
		c.defaultProject,
		c.expectedTenantID,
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
	if useAppAuth {
		applyAppCredentials(req, authHeader, effectiveAPIKey, sessionCookie, c.defaultProject)
	} else {
		applyCredentials(req, authHeader, apiKey, sessionCookie)
	}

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
	if c.expectedTenantID != "" && !strings.EqualFold(strings.TrimSpace(out.TenantID), c.expectedTenantID) {
		return failClosed("tenant_mismatch", ErrForbidden)
	}
	// Fail-closed consistency check between Allowed boolean and Decision string.
	if out.Allowed != (out.Decision == "allow") {
		out.Allowed = false
		out.Decision = "deny"
		out.Reason = "inconsistent_upstream_decision"
	}

	if c.cacheTTL > 0 {
		var authDigest, cookieDigest string
		if trimmedAuth := strings.TrimSpace(authHeader); trimmedAuth != "" {
			authDigest = c.cacheKey("cred_auth", trimmedAuth)
		}
		if trimmedCookie := strings.TrimSpace(sessionCookie); trimmedCookie != "" {
			cookieDigest = c.cacheKey("cred_cookie", trimmedCookie)
		}
		c.mu.Lock()
		if len(c.authzCache) >= maxCacheEntries {
			c.authzCache = make(map[string]authzCacheEntry)
		}
		c.authzCache[key] = authzCacheEntry{
			val:          out,
			expiresAt:    c.now().Add(c.cacheTTL),
			authDigest:   authDigest,
			cookieDigest: cookieDigest,
		}
		c.mu.Unlock()
	}

	cp := out
	return &cp, nil
}

// Permissions fetches the server-authoritative Cedar permission matrix from KnuBase GET /v1/authz/permissions.
func (c *Client) Permissions(ctx context.Context, authHeader, apiKey, sessionCookie string) (*PermissionsResponse, error) {
	if c == nil {
		return nil, ErrUpstream
	}
	if err := validateBaseURL(c.baseURL, c.allowInsecureHTTP); err != nil {
		return nil, err
	}
	if !hasCredentials(authHeader, apiKey, sessionCookie) {
		return nil, ErrUnauthenticated
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/authz/permissions", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	req.Header.Set("Accept", "application/json")
	if c.isAppAuthRequest(authHeader, sessionCookie) {
		effKey := strings.TrimSpace(apiKey)
		if effKey == "" {
			effKey = c.defaultAPIKey
		}
		applyAppCredentials(req, authHeader, effKey, sessionCookie, c.defaultProject)
	} else {
		applyCredentials(req, authHeader, apiKey, sessionCookie)
	}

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
	if c.expectedTenantID != "" && !strings.EqualFold(strings.TrimSpace(out.TenantID), c.expectedTenantID) {
		return nil, ErrForbidden
	}
	if out.Permissions == nil {
		out.Permissions = map[string]bool{}
	}
	return &out, nil
}

func isSafeProxyPathString(s string) bool {
	if s == "" || !strings.HasPrefix(s, "/") {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '.' && ch != '_' && ch != '~' && ch != '-' && ch != '/' {
			return false
		}
	}
	return true
}

func validateProxyPath(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}
	if u.RawPath != "" && strings.Contains(u.RawPath, "%") {
		return "", false
	}
	rawPath := u.EscapedPath()
	if rawPath != u.Path {
		return "", false
	}
	if !isSafeProxyPathString(rawPath) || !isSafeProxyPathString(u.Path) {
		return "", false
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") {
		return "", false
	}
	cleaned := path.Clean(u.Path)
	if cleaned != u.Path {
		return "", false
	}
	if !strings.HasPrefix(cleaned, "/v1/auth/") &&
		!strings.HasPrefix(cleaned, "/v1/app/auth/") &&
		!strings.HasPrefix(cleaned, "/v1/authz/") {
		return "", false
	}
	return cleaned, true
}

func isCacheEvictingAuthPath(cleanPath string) bool {
	switch cleanPath {
	case "/v1/auth/logout", "/v1/app/auth/logout", "/v1/auth/reset-password", "/v1/app/auth/reset-password":
		return true
	default:
		return false
	}
}

func extractClientIP(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return ""
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func (c *Client) evictCachesForProxyRequest(r *http.Request) {
	if c == nil || r == nil {
		return
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	var authDigest string
	if authHeader != "" {
		authDigest = c.cacheKey("cred_auth", authHeader)
	}
	cookieDigests := make([]string, 0, 2)
	for _, cookieName := range []string{SessionCookieName, AppSessionCookieName} {
		if ck, err := r.Cookie(cookieName); err == nil {
			if val := strings.TrimSpace(ck.Value); val != "" {
				cookieDigests = append(cookieDigests, c.cacheKey("cred_cookie", val))
			}
		}
	}
	matchesCookie := func(digest string) bool {
		if digest == "" {
			return false
		}
		for _, cd := range cookieDigests {
			if digest == cd {
				return true
			}
		}
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if authDigest == "" && len(cookieDigests) == 0 {
		// Body-only logout / reset-password (e.g. refresh_token in JSON body without cookie/Bearer):
		// fail closed by flushing cached principals and authz decisions.
		c.principalCache = make(map[string]principalCacheEntry)
		c.authzCache = make(map[string]authzCacheEntry)
		return
	}
	for k, entry := range c.principalCache {
		if (authDigest != "" && entry.authDigest == authDigest) || matchesCookie(entry.cookieDigest) {
			delete(c.principalCache, k)
		}
	}
	for k, entry := range c.authzCache {
		if (authDigest != "" && entry.authDigest == authDigest) || matchesCookie(entry.cookieDigest) {
			delete(c.authzCache, k)
		}
	}
}

// ProxyAuth safely reverse-proxies /v1/auth/*, /v1/app/auth/*, and /v1/authz/* requests to KnuBase.
// It rejects path traversal, double-encoding, and query/fragment injection attempts, preserves
// Set-Cookie, Authorization, X-API-Key, X-KnuBase-Key, X-KnuBase-Project, X-Tenant-Slug, Cookie,
// Origin, Referer, Sec-Fetch-*, and X-Forwarded-For headers, and evicts cached principals on /logout.
func (c *Client) ProxyAuth(w http.ResponseWriter, r *http.Request) {
	if c == nil || validateBaseURL(c.baseURL, c.allowInsecureHTTP) != nil {
		writeJSONError(w, http.StatusBadGateway, "auth service unavailable")
		return
	}
	cleanPath, ok := validateProxyPath(r.URL)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid auth proxy path")
		return
	}

	baseParsed := c.parsedBaseURL
	if baseParsed == nil {
		var err error
		baseParsed, err = url.Parse(c.baseURL)
		if err != nil || baseParsed.Scheme == "" || baseParsed.Host == "" {
			writeJSONError(w, http.StatusBadGateway, "auth service unavailable")
			return
		}
	}

	upURL := *baseParsed
	upURL.Path = strings.TrimRight(baseParsed.Path, "/") + cleanPath
	upURL.RawPath = ""
	upURL.RawQuery = r.URL.RawQuery
	upURL.Fragment = ""

	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = io.LimitReader(r.Body, maxProxyRequestSize)
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, "", body)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "failed to construct upstream auth request")
		return
	}
	upReq.URL = &upURL
	upReq.Host = upURL.Host

	for _, hdr := range []string{
		"Authorization",
		"X-API-Key",
		"X-KnuBase-Key",
		"X-KnuBase-Project",
		"X-Tenant-Slug",
		"Cookie",
		"Content-Type",
		"Accept",
		"User-Agent",
		"X-Request-ID",
		"Origin",
		"Referer",
	} {
		for _, val := range r.Header.Values(hdr) {
			upReq.Header.Add(hdr, val)
		}
	}
	for hdr, vals := range r.Header {
		if strings.HasPrefix(strings.ToLower(hdr), "sec-fetch-") {
			for _, val := range vals {
				upReq.Header.Add(hdr, val)
			}
		}
	}

	var priorXFF []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			priorXFF = append(priorXFF, trimmed)
		}
	}
	if clientIP := extractClientIP(r.RemoteAddr); clientIP != "" {
		priorXFF = append(priorXFF, clientIP)
	}
	if len(priorXFF) > 0 {
		upReq.Header.Set("X-Forwarded-For", strings.Join(priorXFF, ", "))
	}

	resp, err := c.httpClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "auth service unavailable")
		return
	}
	defer resp.Body.Close()

	if r.Method == http.MethodPost && isCacheEvictingAuthPath(cleanPath) {
		c.evictCachesForProxyRequest(r)
	}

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

// Middleware authenticates incoming HTTP requests (offline Ed25519 JWKS, /v1/app/auth/me,
// or /v1/auth/me) and attaches the verified *Principal to the request context.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader, apiKey, sessionCookie := c.extractCredentialsFromRequest(r)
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
		authHeader, apiKey, sessionCookie := c.extractCredentialsFromRequest(r)
		ctx := r.Context()
		if _, ok := PrincipalFromContext(ctx); !ok && (c.appAuthMode || c.defaultProject != "") {
			p, err := c.Authenticate(ctx, authHeader, apiKey, sessionCookie)
			if err != nil {
				if errors.Is(err, ErrForbidden) {
					writeJSONError(w, http.StatusForbidden, "forbidden by policy")
					return
				}
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			ctx = WithPrincipal(ctx, p)
		}
		res, err := c.Authorize(ctx, authHeader, apiKey, sessionCookie, CheckRequest{
			Action:         action,
			ResourceID:     r.Method + ":" + r.URL.Path,
			ResourceTenant: c.expectedTenantID,
			MinRole:        minRole,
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

// MountAuthRoutes registers the safe KnuBase /v1/auth/*, /v1/app/auth/*, and /v1/authz/*
// reverse proxy onto mux so customer frontends can talk to same-origin auth endpoints.
func (c *Client) MountAuthRoutes(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	mux.HandleFunc("/v1/auth/", c.ProxyAuth)
	mux.HandleFunc("/v1/app/auth/", c.ProxyAuth)
	mux.HandleFunc("/v1/authz/", c.ProxyAuth)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
