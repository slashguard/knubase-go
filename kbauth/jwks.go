package kbauth

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultJWTIssuer is the default issuer claim ("iss") verified on KnuBase EdDSA access tokens.
	DefaultJWTIssuer = "knubase"

	// DefaultJWTAudience is the default audience claim ("aud") verified on KnuBase EdDSA access tokens.
	DefaultJWTAudience = "knubase-api"

	// DefaultJWKSCacheTTL is the default refresh interval for cached /.well-known/jwks.json keys.
	DefaultJWKSCacheTTL = 5 * time.Minute

	jwksUnknownKIDReloadCooldown = 5 * time.Second
	maxAllowedFutureIATSkew      = int64(300) // 5 minutes
)

var (
	// ErrInvalidToken indicates a malformed, untrusted, or signature-invalid JWT.
	ErrInvalidToken = errors.New("kbauth: invalid jwt token")
	// ErrUnsupportedAlg indicates a JWT header with an algorithm other than EdDSA.
	ErrUnsupportedAlg = errors.New("kbauth: unsupported jwt algorithm")
	// ErrUnknownKID indicates no matching Ed25519 public key was found in the JWKS for the token kid.
	ErrUnknownKID = errors.New("kbauth: unknown jwt key id")
	// ErrTokenExpired indicates the JWT exp claim is in the past.
	ErrTokenExpired = errors.New("kbauth: jwt token expired")
	// ErrTokenNotYetValid indicates the JWT nbf claim is in the future.
	ErrTokenNotYetValid = errors.New("kbauth: jwt token not yet valid")
)

// JWK represents an RFC 8037 OKP/Ed25519 public JSON Web Key served by KnuBase.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	KID string `json:"kid"`
	X   string `json:"x"`
}

// JWKSResponse is the RFC 7517 payload served at GET /.well-known/jwks.json.
type JWKSResponse struct {
	Keys []JWK `json:"keys"`
}

// JWTHeader is the compact JWS protected header for KnuBase EdDSA access tokens.
type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	KID string `json:"kid"`
}

// JWTClaims represents the verified claims inside a KnuBase EdDSA access token.
type JWTClaims struct {
	Iss         string `json:"iss"`
	Sub         string `json:"sub"`
	Aud         string `json:"aud"`
	Exp         int64  `json:"exp"`
	Nbf         int64  `json:"nbf"`
	Iat         int64  `json:"iat"`
	Jti         string `json:"jti"`
	TenantID    string `json:"tenant_id"`
	Role        string `json:"role"`
	Email       string `json:"email,omitempty"`
	SessionID   string `json:"sid,omitempty"`
	MFAVerified bool   `json:"mfa_verified,omitempty"`
	TokenType   string `json:"token_type,omitempty"`
	ProjectSlug string `json:"project_slug,omitempty"`
	IsAnonymous bool   `json:"is_anonymous,omitempty"`
}

// Principal converts verified JWTClaims into a KnuBase Principal.
func (c *JWTClaims) Principal() *Principal {
	if c == nil {
		return nil
	}
	pType := "jwt"
	if c.TokenType == "app_user" {
		pType = "app_user"
	}
	return &Principal{
		ID:          c.Sub,
		Type:        pType,
		TenantID:    c.TenantID,
		ProjectSlug: c.ProjectSlug,
		Role:        c.Role,
		Email:       c.Email,
		SessionID:   c.SessionID,
		IsAnonymous: c.IsAnonymous,
	}
}

// JWKSOption configures a JWKSVerifier.
type JWKSOption func(*JWKSVerifier)

// JWKSVerifierOption is an alias for JWKSOption for ergonomic SDK compatibility.
type JWKSVerifierOption = JWKSOption

// WithJWKSIssuer overrides the expected JWT "iss" claim (defaults to DefaultJWTIssuer).
func WithJWKSIssuer(issuer string) JWKSOption {
	return func(v *JWKSVerifier) {
		if s := strings.TrimSpace(issuer); s != "" {
			v.expectedIssuer = s
		}
	}
}

// WithJWKSExpectedIssuer sets the expected JWT "iss" claim (pass "" to disable issuer matching).
func WithJWKSExpectedIssuer(iss string) JWKSOption {
	return func(v *JWKSVerifier) {
		v.expectedIssuer = strings.TrimSpace(iss)
	}
}

// WithJWKSAudience overrides the expected JWT "aud" claim (defaults to DefaultJWTAudience).
func WithJWKSAudience(audience string) JWKSOption {
	return func(v *JWKSVerifier) {
		if s := strings.TrimSpace(audience); s != "" {
			v.expectedAudience = s
		}
	}
}

// WithJWKSExpectedAudience sets the expected JWT "aud" claim (pass "" to disable audience matching).
func WithJWKSExpectedAudience(aud string) JWKSOption {
	return func(v *JWKSVerifier) {
		v.expectedAudience = strings.TrimSpace(aud)
	}
}

// WithJWKSExpectedTenantID enforces an exact JWT "tenant_id" claim match when non-empty (fail-closed ErrForbidden).
func WithJWKSExpectedTenantID(tenantID string) JWKSOption {
	return func(v *JWKSVerifier) {
		v.expectedTenantID = strings.TrimSpace(tenantID)
	}
}

// WithJWKSCacheTTL overrides how long fetched JWKS keys stay cached (defaults to 5m).
func WithJWKSCacheTTL(d time.Duration) JWKSOption {
	return func(v *JWKSVerifier) {
		if d > 0 {
			v.cacheTTL = d
		}
	}
}

// WithJWKSHTTPClient overrides the HTTP client used to fetch /.well-known/jwks.json.
// Redirects are always blocked to prevent SSRF or redirect-based key substitution.
func WithJWKSHTTPClient(hc *http.Client) JWKSOption {
	return func(v *JWKSVerifier) {
		if hc != nil {
			cp := *hc
			cp.CheckRedirect = blockRedirects
			v.httpClient = &cp
		}
	}
}

// WithJWKSClock overrides the time source used for exp/nbf/iat and cache expiry checks.
func WithJWKSClock(fn func() time.Time) JWKSOption {
	return func(v *JWKSVerifier) {
		if fn != nil {
			v.clock = fn
		}
	}
}

// WithStaticJWKS pre-loads a static JWKS key set (useful for air-gapped services or unit tests).
func WithStaticJWKS(jwks JWKSResponse) JWKSOption {
	return func(v *JWKSVerifier) {
		keys, err := parseEd25519JWKS(jwks)
		if err == nil && len(keys) > 0 {
			v.staticKeys = keys
		}
	}
}

// WithJWKSAllowInsecureHTTP explicitly permits plaintext http:// JWKS URLs for non-localhost hosts.
// Defaults to false (HTTPS required for remote hosts).
func WithJWKSAllowInsecureHTTP(allow bool) JWKSOption {
	return func(v *JWKSVerifier) {
		v.allowInsecureHTTP = allow
	}
}

// JWKSVerifier verifies KnuBase Ed25519 (EdDSA) JWT access tokens locally using public keys
// fetched from GET /.well-known/jwks.json (or statically provided via WithStaticJWKS).
type JWKSVerifier struct {
	jwksURL           string
	allowInsecureHTTP bool
	expectedIssuer   string
	expectedAudience string
	expectedTenantID string
	cacheTTL         time.Duration
	unknownCooldown  time.Duration
	httpClient       *http.Client
	clock            func() time.Time
	staticKeys       map[string]ed25519.PublicKey

	refreshMu     sync.Mutex
	mu            sync.RWMutex
	keys          map[string]ed25519.PublicKey
	fetchedAt     time.Time
	lastForcedRef time.Time
}

// NewJWKSVerifier creates a fail-closed Ed25519 JWKS verifier targeting baseURL.
// baseURL may be either the KnuBase origin (e.g. "https://knubase.com") or a full
// "/.well-known/jwks.json" URL.
func NewJWKSVerifier(baseURL string, opts ...JWKSOption) *JWKSVerifier {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	jwksURL := trimmed
	if jwksURL != "" && !strings.HasSuffix(jwksURL, "/.well-known/jwks.json") {
		jwksURL += "/.well-known/jwks.json"
	}
	v := &JWKSVerifier{
		jwksURL:          jwksURL,
		expectedIssuer:   DefaultJWTIssuer,
		expectedAudience: DefaultJWTAudience,
		cacheTTL:         DefaultJWKSCacheTTL,
		unknownCooldown:  jwksUnknownKIDReloadCooldown,
		clock:            func() time.Time { return time.Now().UTC() },
		keys:             make(map[string]ed25519.PublicKey),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	if v.httpClient == nil {
		v.httpClient = &http.Client{
			Timeout:       DefaultTimeout,
			CheckRedirect: blockRedirects,
		}
	} else {
		if v.httpClient.Timeout == 0 {
			v.httpClient.Timeout = DefaultTimeout
		}
		v.httpClient.CheckRedirect = blockRedirects
	}
	if len(v.staticKeys) > 0 {
		v.keys = v.staticKeys
		v.fetchedAt = v.now()
	}
	return v
}

// Invalidate clears the cached JWKS keyset so the next Verify call refreshes from upstream.
// Static keys configured via WithStaticJWKS are preserved.
func (v *JWKSVerifier) Invalidate() {
	if v == nil {
		return
	}
	v.mu.Lock()
	if len(v.staticKeys) > 0 {
		v.keys = v.staticKeys
		v.fetchedAt = v.now()
	} else {
		v.keys = make(map[string]ed25519.PublicKey)
		v.fetchedAt = time.Time{}
	}
	v.lastForcedRef = time.Time{}
	v.mu.Unlock()
}

func (v *JWKSVerifier) now() time.Time {
	if v != nil && v.clock != nil {
		return v.clock().UTC()
	}
	return time.Now().UTC()
}

func parseEd25519JWKS(jwks JWKSResponse) (map[string]ed25519.PublicKey, error) {
	out := make(map[string]ed25519.PublicKey, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		if k.Alg != "" && k.Alg != "EdDSA" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		kid := strings.TrimSpace(k.KID)
		if kid == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(k.X))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		out[kid] = ed25519.PublicKey(raw)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: jwks contained no valid Ed25519 keys", ErrUpstream)
	}
	return out, nil
}

// Refresh fetches /.well-known/jwks.json and replaces the cached Ed25519 public key map.
func (v *JWKSVerifier) Refresh(ctx context.Context) error {
	if v == nil {
		return ErrUpstream
	}
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	return v.refreshLocked(ctx)
}

func (v *JWKSVerifier) refreshLocked(ctx context.Context) error {
	if v == nil || v.jwksURL == "" {
		if v != nil && len(v.staticKeys) > 0 {
			return nil
		}
		return ErrUpstream
	}
	if err := validateBaseURL(v.jwksURL, v.allowInsecureHTTP); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: jwks endpoint returned status %d", ErrUpstream, resp.StatusCode)
	}

	var jwks JWKSResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseSize)).Decode(&jwks); err != nil {
		return fmt.Errorf("%w: decode jwks: %v", ErrUpstream, err)
	}
	parsed, err := parseEd25519JWKS(jwks)
	if err != nil {
		return err
	}

	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.now()
	v.mu.Unlock()
	return nil
}

func (v *JWKSVerifier) lookupKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := v.now()

	v.mu.RLock()
	hasKeys := len(v.keys) > 0
	expired := len(v.staticKeys) == 0 && (v.fetchedAt.IsZero() || now.Sub(v.fetchedAt) >= v.cacheTTL)
	pub, ok := v.keys[kid]
	lastForced := v.lastForcedRef
	v.mu.RUnlock()

	if hasKeys && !expired && ok {
		return pub, nil
	}
	if len(v.staticKeys) > 0 || v.jwksURL == "" {
		if ok {
			return pub, nil
		}
		return nil, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrUnknownKID, kid)
	}
	if hasKeys && !expired && !lastForced.IsZero() && now.Sub(lastForced) < v.unknownCooldown {
		return nil, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrUnknownKID, kid)
	}

	// Serialize refresh attempts with double-checked state and cooldown so concurrent
	// cold-starts or unknown-kid bursts cannot amplify upstream requests to /.well-known/jwks.json.
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now = v.now()
	v.mu.RLock()
	hasKeys = len(v.keys) > 0
	expired = len(v.staticKeys) == 0 && (v.fetchedAt.IsZero() || now.Sub(v.fetchedAt) >= v.cacheTTL)
	pub, ok = v.keys[kid]
	lastForced = v.lastForcedRef
	v.mu.RUnlock()

	if hasKeys && !expired && ok {
		return pub, nil
	}

	if !hasKeys || expired {
		if err := v.refreshLocked(ctx); err != nil && !hasKeys {
			return nil, err
		}
		v.mu.RLock()
		pub, ok = v.keys[kid]
		v.mu.RUnlock()
		if ok {
			return pub, nil
		}
		return nil, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrUnknownKID, kid)
	}

	// Cache is warm and non-expired, but kid is unknown: allow at most one cooldown-guarded
	// forced reload to pick up rotated signing keys without upstream amplification.
	if !lastForced.IsZero() && now.Sub(lastForced) < v.unknownCooldown {
		return nil, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrUnknownKID, kid)
	}

	v.mu.Lock()
	v.lastForcedRef = now
	v.mu.Unlock()

	if err := v.refreshLocked(ctx); err != nil {
		return nil, err
	}
	v.mu.RLock()
	pub, ok = v.keys[kid]
	v.mu.RUnlock()
	if ok {
		return pub, nil
	}

	return nil, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrUnknownKID, kid)
}

func validKnuBaseRole(role string) bool {
	switch role {
	case "owner", "admin", "member", "viewer", "auditor":
		return true
	default:
		return false
	}
}

// VerifyClaims verifies a compact KnuBase EdDSA JWT (stripping an optional "Bearer " prefix)
// and validates its signature, kid, iss, aud, exp, nbf, iat, tenant binding, and principal claims.
func (v *JWKSVerifier) VerifyClaims(ctx context.Context, rawToken string) (*JWTClaims, error) {
	if v == nil {
		return nil, ErrUpstream
	}
	token := strings.TrimSpace(rawToken)
	if len(token) >= 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" || strings.ContainsAny(token, "\r\n\x00 \t") {
		return nil, fmt.Errorf("%w: %w: malformed compact jws", ErrUnauthenticated, ErrInvalidToken)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("%w: %w: malformed compact jws", ErrUnauthenticated, ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w: decode header", ErrUnauthenticated, ErrInvalidToken)
	}
	var hdr JWTHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: %w: parse header", ErrUnauthenticated, ErrInvalidToken)
	}
	// Strictly require EdDSA — reject "none", HS256, RS256, and algorithm confusion attacks.
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("%w: %w: %q", ErrUnauthenticated, ErrUnsupportedAlg, hdr.Alg)
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "JWT") {
		return nil, fmt.Errorf("%w: %w: unsupported typ %q", ErrUnauthenticated, ErrInvalidToken, hdr.Typ)
	}
	if strings.TrimSpace(hdr.KID) == "" {
		return nil, fmt.Errorf("%w: %w: missing kid", ErrUnauthenticated, ErrInvalidToken)
	}

	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: %w: invalid signature encoding", ErrUnauthenticated, ErrInvalidToken)
	}

	pub, err := v.lookupKey(ctx, hdr.KID)
	if err != nil {
		return nil, err
	}

	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), sigBytes) {
		return nil, fmt.Errorf("%w: %w: signature verification failed", ErrUnauthenticated, ErrInvalidToken)
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: %w: decode payload", ErrUnauthenticated, ErrInvalidToken)
	}
	var claims JWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: %w: parse claims", ErrUnauthenticated, ErrInvalidToken)
	}

	if v.expectedIssuer != "" && subtle.ConstantTimeCompare([]byte(claims.Iss), []byte(v.expectedIssuer)) != 1 {
		return nil, fmt.Errorf("%w: %w: issuer mismatch", ErrUnauthenticated, ErrInvalidToken)
	}
	if v.expectedAudience != "" && subtle.ConstantTimeCompare([]byte(claims.Aud), []byte(v.expectedAudience)) != 1 {
		return nil, fmt.Errorf("%w: %w: audience mismatch", ErrUnauthenticated, ErrInvalidToken)
	}

	nowUnix := v.now().Unix()
	if claims.Exp <= 0 || nowUnix >= claims.Exp {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticated, ErrTokenExpired)
	}
	if claims.Nbf > 0 && nowUnix < claims.Nbf {
		return nil, fmt.Errorf("%w: %w", ErrUnauthenticated, ErrTokenNotYetValid)
	}
	if claims.Iat > 0 && claims.Iat > nowUnix+maxAllowedFutureIATSkew {
		return nil, fmt.Errorf("%w: %w: future iat", ErrUnauthenticated, ErrInvalidToken)
	}
	if strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(claims.TenantID) == "" || !validKnuBaseRole(claims.Role) {
		return nil, fmt.Errorf("%w: %w: missing or invalid principal claims", ErrUnauthenticated, ErrInvalidToken)
	}
	if v.expectedTenantID != "" && !strings.EqualFold(strings.TrimSpace(claims.TenantID), v.expectedTenantID) {
		return nil, ErrForbidden
	}
	// Mirror server invariant: app_user tokens may only carry member or viewer roles.
	if claims.TokenType == "app_user" && claims.Role != "member" && claims.Role != "viewer" {
		return nil, fmt.Errorf("%w: %w: app_user token role must be member or viewer", ErrUnauthenticated, ErrInvalidToken)
	}

	return &claims, nil
}

// VerifyToken verifies a compact Ed25519 JWT offline against the cached JWKS and returns its claims.
// It is an alias for VerifyClaims for ergonomic SDK usage.
func (v *JWKSVerifier) VerifyToken(ctx context.Context, rawToken string) (*JWTClaims, error) {
	return v.VerifyClaims(ctx, rawToken)
}

// Verify validates a compact Ed25519 JWT offline via JWKS and returns the authenticated Principal.
func (v *JWKSVerifier) Verify(ctx context.Context, rawToken string) (*Principal, error) {
	claims, err := v.VerifyClaims(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	return claims.Principal(), nil
}

// JWTMiddleware authenticates incoming HTTP requests carrying an "Authorization: Bearer <jwt>"
// Ed25519 token locally against the JWKS and attaches *Principal to the request context.
func (v *JWKSVerifier) JWTMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if authHeader == "" {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		claims, err := v.VerifyToken(r.Context(), authHeader)
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				writeJSONError(w, http.StatusForbidden, "forbidden")
				return
			}
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), claims.Principal())))
	})
}
