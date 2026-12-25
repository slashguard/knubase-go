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
}

// Principal converts verified JWT claims into a kbauth.Principal.
func (c *JWTClaims) Principal() *Principal {
	if c == nil {
		return nil
	}
	pType := c.TokenType
	if pType == "" {
		pType = "user"
	}
	return &Principal{
		ID:        c.Sub,
		Type:      pType,
		TenantID:  c.TenantID,
		Role:      c.Role,
		Email:     c.Email,
		SessionID: c.SessionID,
	}
}

// JWKSOption configures a JWKSVerifier.
type JWKSOption func(*JWKSVerifier)

// WithJWKSIssuer overrides the expected JWT "iss" claim (defaults to DefaultJWTIssuer).
func WithJWKSIssuer(issuer string) JWKSOption {
	return func(v *JWKSVerifier) {
		if s := strings.TrimSpace(issuer); s != "" {
			v.issuer = s
		}
	}
}

// WithJWKSAudience overrides the expected JWT "aud" claim (defaults to DefaultJWTAudience).
func WithJWKSAudience(audience string) JWKSOption {
	return func(v *JWKSVerifier) {
		if s := strings.TrimSpace(audience); s != "" {
			v.audience = s
		}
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

// WithJWKSClock overrides the time source used for exp/nbf and cache expiry checks.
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

// JWKSVerifier verifies KnuBase Ed25519 (EdDSA) JWT access tokens locally using public keys
// fetched from GET /.well-known/jwks.json (or statically provided via WithStaticJWKS).
type JWKSVerifier struct {
	jwksURL    string
	issuer     string
	audience   string
	cacheTTL   time.Duration
	httpClient *http.Client
	clock      func() time.Time
	staticKeys map[string]ed25519.PublicKey

	mu            sync.RWMutex
	keys          map[string]ed25519.PublicKey
	fetchedAt     time.Time
	lastForcedRef time.Time
}

// NewJWKSVerifier creates a fail-closed Ed25519 JWKS verifier targeting baseURL.
// baseURL may be either the KnuBase origin (e.g. "https://dev.knubase.com") or a full
// "/.well-known/jwks.json" URL.
func NewJWKSVerifier(baseURL string, opts ...JWKSOption) *JWKSVerifier {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	jwksURL := trimmed
	if jwksURL != "" && !strings.HasSuffix(jwksURL, "/.well-known/jwks.json") {
		jwksURL += "/.well-known/jwks.json"
	}
	v := &JWKSVerifier{
		jwksURL:  jwksURL,
		issuer:   DefaultJWTIssuer,
		audience: DefaultJWTAudience,
		cacheTTL: DefaultJWKSCacheTTL,
		clock:    func() time.Time { return time.Now().UTC() },
		keys:     make(map[string]ed25519.PublicKey),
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
	if v == nil || v.jwksURL == "" {
		if v != nil && len(v.staticKeys) > 0 {
			return nil
		}
		return ErrUpstream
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
	v.mu.RUnlock()

	if (!hasKeys || expired) && v.jwksURL != "" {
		if err := v.Refresh(ctx); err != nil && !hasKeys {
			return nil, err
		}
		v.mu.RLock()
		pub, ok = v.keys[kid]
		v.mu.RUnlock()
	}

	if ok {
		return pub, nil
	}

	// Unknown kid: perform at most one cooldown-guarded forced refresh to handle key rotation.
	if v.jwksURL != "" && len(v.staticKeys) == 0 {
		shouldReload := false
		v.mu.Lock()
		if v.lastForcedRef.IsZero() || now.Sub(v.lastForcedRef) >= jwksUnknownKIDReloadCooldown {
			v.lastForcedRef = now
			shouldReload = true
		}
		v.mu.Unlock()

		if shouldReload {
			if err := v.Refresh(ctx); err == nil {
				v.mu.RLock()
				pub, ok = v.keys[kid]
				v.mu.RUnlock()
				if ok {
					return pub, nil
				}
			}
		}
	}

	return nil, fmt.Errorf("%w: %q", ErrUnknownKID, kid)
}

func validKnuBaseRole(role string) bool {
	switch role {
	case "owner", "admin", "member", "viewer", "auditor":
		return true
	default:
		return false
	}
}

// VerifyToken verifies a compact KnuBase EdDSA JWT (stripping an optional "Bearer " prefix)
// and validates its signature, kid, iss, aud, exp, nbf, and principal claims.
func (v *JWKSVerifier) VerifyToken(ctx context.Context, rawToken string) (*JWTClaims, error) {
	if v == nil {
		return nil, ErrUpstream
	}
	token := strings.TrimSpace(rawToken)
	if len(token) >= 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("%w: malformed compact jws", ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: decode header", ErrInvalidToken)
	}
	var hdr JWTHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: parse header", ErrInvalidToken)
	}
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlg, hdr.Alg)
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "JWT") {
		return nil, fmt.Errorf("%w: unsupported typ %q", ErrInvalidToken, hdr.Typ)
	}
	if strings.TrimSpace(hdr.KID) == "" {
		return nil, fmt.Errorf("%w: missing kid", ErrInvalidToken)
	}

	pub, err := v.lookupKey(ctx, hdr.KID)
	if err != nil {
		return nil, err
	}

	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalidToken)
	}

	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), sigBytes) {
		return nil, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decode payload", ErrInvalidToken)
	}
	var claims JWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: parse claims", ErrInvalidToken)
	}

	if subtle.ConstantTimeCompare([]byte(claims.Iss), []byte(v.issuer)) != 1 {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	if subtle.ConstantTimeCompare([]byte(claims.Aud), []byte(v.audience)) != 1 {
		return nil, fmt.Errorf("%w: audience mismatch", ErrInvalidToken)
	}

	nowUnix := v.now().Unix()
	if claims.Exp <= 0 || nowUnix >= claims.Exp {
		return nil, ErrTokenExpired
	}
	if claims.Nbf <= 0 || nowUnix < claims.Nbf {
		return nil, ErrTokenNotYetValid
	}
	if strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(claims.TenantID) == "" || !validKnuBaseRole(claims.Role) {
		return nil, fmt.Errorf("%w: missing or invalid principal claims", ErrInvalidToken)
	}
	if claims.TokenType == "app_user" && claims.Role != "member" && claims.Role != "viewer" {
		return nil, fmt.Errorf("%w: app_user token role must be member or viewer", ErrInvalidToken)
	}

	return &claims, nil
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
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), claims.Principal())))
	})
}
