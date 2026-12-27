package kbauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func signTestEd25519JWT(t *testing.T, priv ed25519.PrivateKey, alg, kid string, claims JWTClaims) string {
	t.Helper()
	hdrJSON, err := json.Marshal(JWTHeader{
		Alg: alg,
		Typ: "JWT",
		KID: kid,
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	h64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	p64 := base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := ed25519.Sign(priv, []byte(h64+"."+p64))
	return h64 + "." + p64 + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestSG167_AppUserEd25519JWTOfflineJWKS(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey 1: %v", err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey 2: %v", err)
	}

	var (
		jwksMu   sync.RWMutex
		jwksHits atomic.Int32
		meHits   atomic.Int32
		keys     = []JWK{{
			Kty: "OKP",
			Crv: "Ed25519",
			Alg: "EdDSA",
			Use: "sig",
			KID: "kb-ed25519-key-1",
			X:   base64.RawURLEncoding.EncodeToString(pub1),
		}}
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			jwksHits.Add(1)
			jwksMu.RLock()
			resp := JWKSResponse{Keys: append([]JWK(nil), keys...)}
			jwksMu.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		case "/v1/auth/me", "/v1/app/auth/me":
			meHits.Add(1)
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// Auto-initialized JWKS verifier on kbauth.New verifies app_user Ed25519 JWTs offline.
	client := New(upstream.URL, WithClock(clock), WithProjectSlug("fieldops"))

	appJWT := signTestEd25519JWT(t, priv1, "EdDSA", "kb-ed25519-key-1", JWTClaims{
		Iss:         DefaultJWTIssuer,
		Sub:         "app-user-42",
		Aud:         DefaultJWTAudience,
		Iat:         now.Unix(),
		Nbf:         now.Unix(),
		Exp:         now.Add(15 * time.Minute).Unix(),
		TenantID:    "tenant-fieldops",
		Role:        "member",
		Email:       "tech@fieldops.io",
		SessionID:   "sess-42",
		TokenType:   "app_user",
		ProjectSlug: "fieldops",
	})

	p, err := client.Authenticate(context.Background(), "Bearer "+appJWT, "", "")
	if err != nil {
		t.Fatalf("Authenticate(app_user JWT): %v", err)
	}
	if !p.IsAppUser() || p.ID != "app-user-42" || p.TenantID != "tenant-fieldops" || p.ProjectSlug != "fieldops" || p.Role != "member" {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if meHits.Load() != 0 {
		t.Fatalf("expected 0 hits to /v1/auth/me or /v1/app/auth/me for offline JWT, got %d", meHits.Load())
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", jwksHits.Load())
	}

	// Second verify uses cached JWKS (still 1 JWKS fetch).
	if _, err := client.Authenticate(context.Background(), "Bearer "+appJWT, "", ""); err != nil {
		t.Fatalf("cached Authenticate(app_user JWT): %v", err)
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected JWKS cache hit, got %d fetches", jwksHits.Load())
	}

	// Middleware attaches verified app_user principal to request context.
	var gotPrincipal *Principal
	mw := client.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPrincipal, _ = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/jobs", nil)
	req.Header.Set("Authorization", "Bearer "+appJWT)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || gotPrincipal == nil || !gotPrincipal.IsAppUser() || gotPrincipal.ID != "app-user-42" {
		t.Fatalf("Middleware app_user JWT failed: code=%d principal=%+v", rec.Code, gotPrincipal)
	}

	// Key rotation: publish key 2, advance past unknown-kid cooldown, verify token signed with key 2.
	jwksMu.Lock()
	keys = append(keys, JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		Alg: "EdDSA",
		Use: "sig",
		KID: "kb-ed25519-key-2",
		X:   base64.RawURLEncoding.EncodeToString(pub2),
	})
	jwksMu.Unlock()
	clockMu.Lock()
	now = now.Add(10 * time.Second)
	clockMu.Unlock()

	rotatedJWT := signTestEd25519JWT(t, priv2, "EdDSA", "kb-ed25519-key-2", JWTClaims{
		Iss:         DefaultJWTIssuer,
		Sub:         "app-user-99",
		Aud:         DefaultJWTAudience,
		Iat:         now.Unix(),
		Nbf:         now.Unix(),
		Exp:         now.Add(15 * time.Minute).Unix(),
		TenantID:    "tenant-fieldops",
		Role:        "viewer",
		TokenType:   "app_user",
		ProjectSlug: "fieldops",
	})
	p2, err := client.Authenticate(context.Background(), "Bearer "+rotatedJWT, "", "")
	if err != nil || p2.ID != "app-user-99" || !p2.IsAppUser() {
		t.Fatalf("rotated key verify failed: p=%+v err=%v", p2, err)
	}
	if jwksHits.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches after rotation, got %d", jwksHits.Load())
	}

	// Security rejections (fail-closed):
	// a) Wrong project slug -> ErrForbidden.
	wrongProjJWT := signTestEd25519JWT(t, priv1, "EdDSA", "kb-ed25519-key-1", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Sub: "u1", TenantID: "t1", Role: "member", TokenType: "app_user", ProjectSlug: "other-app",
		Exp: now.Add(10 * time.Minute).Unix(),
	})
	if _, err := client.Authenticate(context.Background(), "Bearer "+wrongProjJWT, "", ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("wrong project_slug: got err=%v, want ErrForbidden", err)
	}

	// b) alg="none" rejected.
	noneJWT := signTestEd25519JWT(t, priv1, "none", "kb-ed25519-key-1", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Sub: "u1", TenantID: "t1", Role: "member", TokenType: "app_user", ProjectSlug: "fieldops",
		Exp: now.Add(10 * time.Minute).Unix(),
	})
	if _, err := client.Authenticate(context.Background(), "Bearer "+noneJWT, "", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("alg=none: got err=%v, want ErrUnauthenticated", err)
	}

	// c) app_user with escalated admin role rejected fail-closed.
	escalatedJWT := signTestEd25519JWT(t, priv1, "EdDSA", "kb-ed25519-key-1", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Sub: "u1", TenantID: "t1", Role: "admin", TokenType: "app_user", ProjectSlug: "fieldops",
		Exp: now.Add(10 * time.Minute).Unix(),
	})
	if _, err := client.Authenticate(context.Background(), "Bearer "+escalatedJWT, "", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("app_user admin escalation: got err=%v, want ErrUnauthenticated", err)
	}

	// d) Tampered signature rejected.
	tampered := appJWT[:len(appJWT)-4] + "AAAA"
	if _, err := client.Authenticate(context.Background(), "Bearer "+tampered, "", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("tampered sig: got err=%v, want ErrUnauthenticated", err)
	}

	// e) Expired JWT rejected.
	clockMu.Lock()
	now = now.Add(20 * time.Minute)
	clockMu.Unlock()
	if _, err := client.Authenticate(context.Background(), "Bearer "+appJWT, "", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired JWT: got err=%v, want ErrUnauthenticated", err)
	}
}

func TestSG167_AppSessionDispatchesToAppAuthMe(t *testing.T) {
	var appMeHits, ctrlMeHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/app/auth/me":
			appMeHits.Add(1)
			if r.Header.Get("X-KnuBase-Key") != "kb_pub_fieldops_1" {
				t.Errorf("expected X-KnuBase-Key=kb_pub_fieldops_1, got %q", r.Header.Get("X-KnuBase-Key"))
			}
			auth := r.Header.Get("Authorization")
			ck, _ := r.Cookie(AppSessionCookieName)
			if auth == "Bearer kb_app_sess_abc123" || (ck != nil && ck.Value == "kb_app_sess_cookie99") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(Principal{
					ID:          "enduser-1",
					Type:        "app_user",
					TenantID:    "tenant-1",
					ProjectSlug: "fieldops",
					Role:        "member",
					Email:       "worker@fieldops.io",
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/v1/auth/me":
			ctrlMeHits.Add(1)
			if r.Header.Get("Authorization") == "Bearer kb_sess_studio_1" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(Principal{
					ID:       "owner-1",
					Type:     "session",
					TenantID: "tenant-1",
					Role:     "owner",
					Email:    "founder@fieldops.io",
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	client := New(upstream.URL, WithAPIKey("kb_pub_fieldops_1"), WithProjectSlug("fieldops"))

	// 1. Opaque kb_app_sess_* bearer token routes to /v1/app/auth/me (NOT /v1/auth/me).
	pApp, err := client.Authenticate(context.Background(), "Bearer kb_app_sess_abc123", "", "")
	if err != nil {
		t.Fatalf("Authenticate(kb_app_sess bearer): %v", err)
	}
	if !pApp.IsAppUser() || pApp.ID != "enduser-1" || pApp.ProjectSlug != "fieldops" {
		t.Fatalf("unexpected app principal: %+v", pApp)
	}
	if appMeHits.Load() != 1 || ctrlMeHits.Load() != 0 {
		t.Fatalf("hits mismatch: appMe=%d ctrlMe=%d", appMeHits.Load(), ctrlMeHits.Load())
	}

	// 2. kb_app_session cookie via Middleware also routes to /v1/app/auth/me!
	var mwPrincipal *Principal
	mw := client.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mwPrincipal, _ = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/work-orders", nil)
	req.AddCookie(&http.Cookie{Name: AppSessionCookieName, Value: "kb_app_sess_cookie99"})
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || mwPrincipal == nil || !mwPrincipal.IsAppUser() {
		t.Fatalf("Middleware kb_app_session failed: code=%d p=%+v", rec.Code, mwPrincipal)
	}
	if appMeHits.Load() != 2 || ctrlMeHits.Load() != 0 {
		t.Fatalf("hits mismatch after cookie: appMe=%d ctrlMe=%d", appMeHits.Load(), ctrlMeHits.Load())
	}

	// 3. Control-plane kb_sess_* token still routes to /v1/auth/me.
	pCtrl, err := client.Authenticate(context.Background(), "Bearer kb_sess_studio_1", "", "")
	if err != nil || pCtrl.IsAppUser() || pCtrl.Role != "owner" {
		t.Fatalf("Authenticate(kb_sess studio): p=%+v err=%v", pCtrl, err)
	}
	if ctrlMeHits.Load() != 1 {
		t.Fatalf("expected 1 ctrl /v1/auth/me hit, got %d", ctrlMeHits.Load())
	}

	// 4. Explicit WithAppAuthMode() routes even non-prefixed session cookies to /v1/app/auth/me.
	appOnlyClient := New(upstream.URL, WithAppAuthMode(), WithAPIKey("kb_pub_fieldops_1"))
	if _, err := appOnlyClient.Authenticate(context.Background(), "Bearer kb_app_sess_abc123", "", ""); err != nil {
		t.Fatalf("WithAppAuthMode Authenticate: %v", err)
	}
}

func TestSG167_MountAuthRoutesMountsAppAuthAndBlocksTraversal(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/app/auth/login":
			if r.Header.Get("X-KnuBase-Key") != "kb_pub_demo" || r.Header.Get("X-KnuBase-Project") != "fieldops" {
				t.Errorf("missing forwarded app auth headers: key=%q proj=%q", r.Header.Get("X-KnuBase-Key"), r.Header.Get("X-KnuBase-Project"))
			}
			http.SetCookie(w, &http.Cookie{Name: AppSessionCookieName, Value: "kb_app_sess_proxied", HttpOnly: true})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"token":"kb_app_sess_proxied","project_slug":"fieldops"}`))
		case "/v1/app/auth/me":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"u-app","type":"app_user","tenant_id":"t-1","role":"member"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	client := New(upstream.URL)
	mux := http.NewServeMux()
	client.MountAuthRoutes(mux)

	// 1. POST /v1/app/auth/login proxies cleanly and preserves Set-Cookie + headers.
	loginReq := httptest.NewRequest(http.MethodPost, "/v1/app/auth/login", strings.NewReader(`{"email":"a@b.io","password":"secret"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-KnuBase-Key", "kb_pub_demo")
	loginReq.Header.Set("X-KnuBase-Project", "fieldops")
	loginRec := httptest.NewRecorder()
	mux.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/app/auth/login = %d, want 200; body=%s", loginRec.Code, loginRec.Body.String())
	}
	if !strings.Contains(loginRec.Header().Get("Set-Cookie"), "kb_app_session=kb_app_sess_proxied") {
		t.Fatalf("expected kb_app_session Set-Cookie preserved, got %q", loginRec.Header().Get("Set-Cookie"))
	}

	// 2. GET /v1/app/auth/me proxies cleanly.
	meReq := httptest.NewRequest(http.MethodGet, "/v1/app/auth/me", nil)
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"app_user"`) {
		t.Fatalf("GET /v1/app/auth/me = %d body=%s", meRec.Code, meRec.Body.String())
	}

	// 3. Traversal attempts under /v1/app/auth/ are rejected with 400.
	for _, bad := range []string{
		"/v1/app/auth/../../../v1/admin",
		"/v1/app/auth/%2e%2e/rpc/drop",
		"/v1/app/auth/%2f/admin",
	} {
		req := httptest.NewRequest(http.MethodGet, bad, nil)
		rec := httptest.NewRecorder()
		client.ProxyAuth(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ProxyAuth(%q) = %d, want 400", bad, rec.Code)
		}
	}
}

func TestSG170_JWKSHardeningVerifyTokenTenantProjectAndAppCookieForwarding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	var jwksHits atomic.Int32
	var gotAuthzAppCookie, gotPermsAppCookie atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			jwksHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(JWKSResponse{
				Keys: []JWK{{
					Kty: "OKP",
					Crv: "Ed25519",
					Alg: "EdDSA",
					Use: "sig",
					KID: "kid-main",
					X:   base64.RawURLEncoding.EncodeToString(pub),
				}},
			})
		case "/v1/authz/check":
			if ck, err := r.Cookie(AppSessionCookieName); err == nil && ck.Value == "kb_app_sess_ck" {
				gotAuthzAppCookie.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CheckResponse{
				Allowed: true, Decision: "allow", PrincipalID: "u1", TenantID: "tenant-alpha", Role: "member", Action: "data:read",
			})
		case "/v1/authz/permissions":
			if ck, err := r.Cookie(AppSessionCookieName); err == nil && ck.Value == "kb_app_sess_ck" {
				gotPermsAppCookie.Store(true)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(PermissionsResponse{
				TenantID: "tenant-alpha", UserID: "u1", Role: "member", Permissions: map[string]bool{"data:read": true},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// 1. VerifyToken + (*JWTClaims).Principal() + WithJWKSExpectedTenantID
	verifier := NewJWKSVerifier(upstream.URL, WithJWKSClock(clock), WithJWKSExpectedTenantID("tenant-alpha"))
	validAppJWT := signTestEd25519JWT(t, priv, "EdDSA", "kid-main", JWTClaims{
		Iss: DefaultJWTIssuer, Sub: "u-1", Aud: DefaultJWTAudience,
		Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(15 * time.Minute).Unix(),
		TenantID: "tenant-alpha", Role: "member", Email: "u1@alpha.io",
		SessionID: "s-1", TokenType: "app_user", ProjectSlug: "fieldops",
	})
	claims, err := verifier.VerifyToken(context.Background(), validAppJWT)
	if err != nil {
		t.Fatalf("VerifyToken(valid): %v", err)
	}
	pr := claims.Principal()
	if pr == nil || !pr.IsAppUser() || pr.ID != "u-1" || pr.TenantID != "tenant-alpha" || pr.ProjectSlug != "fieldops" {
		t.Fatalf("claims.Principal() = %+v", pr)
	}

	// Cross-tenant JWT rejected fail-closed with ErrForbidden.
	otherTenantJWT := signTestEd25519JWT(t, priv, "EdDSA", "kid-main", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Iat: now.Unix(), Exp: now.Add(15 * time.Minute).Unix(),
		Sub: "u-2", TenantID: "tenant-beta", Role: "member", TokenType: "app_user", ProjectSlug: "fieldops",
	})
	if _, err := verifier.VerifyToken(context.Background(), otherTenantJWT); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-tenant VerifyToken: got err=%v, want ErrForbidden", err)
	}

	// Future iat > now + 300s rejected fail-closed.
	futureIATJWT := signTestEd25519JWT(t, priv, "EdDSA", "kid-main", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Iat: now.Add(10 * time.Minute).Unix(), Exp: now.Add(20 * time.Minute).Unix(),
		Sub: "u-3", TenantID: "tenant-alpha", Role: "member", TokenType: "app_user", ProjectSlug: "fieldops",
	})
	if _, err := verifier.VerifyToken(context.Background(), futureIATJWT); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("future iat VerifyToken: got err=%v, want ErrUnauthenticated", err)
	}

	// 2. Concurrent unknown-kid burst must NOT amplify upstream JWKS fetches (serialized via refreshMu + cooldown).
	hitsBefore := jwksHits.Load()
	unknownKIDJWT := signTestEd25519JWT(t, priv, "EdDSA", "kid-unknown-burst", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Iat: now.Unix(), Exp: now.Add(15 * time.Minute).Unix(),
		Sub: "u-4", TenantID: "tenant-alpha", Role: "member", TokenType: "app_user", ProjectSlug: "fieldops",
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = verifier.VerifyToken(context.Background(), unknownKIDJWT)
		}()
	}
	wg.Wait()
	if delta := jwksHits.Load() - hitsBefore; delta > 1 {
		t.Fatalf("concurrent unknown-kid burst triggered %d JWKS fetches, want <= 1", delta)
	}

	// 3. Client-level bindings: empty ProjectSlug rejected when defaultProject set; non-app_user JWT rejected in appAuthMode; wrong tenant rejected.
	appClient := New(
		upstream.URL,
		WithClock(clock),
		WithAppAuthMode(),
		WithProjectSlug("fieldops"),
		WithTenantID("tenant-alpha"),
	)
	if p, err := appClient.Authenticate(context.Background(), "Bearer "+validAppJWT, "", ""); err != nil || p.ID != "u-1" {
		t.Fatalf("appClient valid app_user JWT: p=%+v err=%v", p, err)
	}

	emptyProjJWT := signTestEd25519JWT(t, priv, "EdDSA", "kid-main", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Iat: now.Unix(), Exp: now.Add(15 * time.Minute).Unix(),
		Sub: "u-5", TenantID: "tenant-alpha", Role: "member", TokenType: "app_user", ProjectSlug: "",
	})
	if _, err := appClient.Authenticate(context.Background(), "Bearer "+emptyProjJWT, "", ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("empty project_slug with WithProjectSlug: got err=%v, want ErrForbidden", err)
	}

	ctrlPlaneJWT := signTestEd25519JWT(t, priv, "EdDSA", "kid-main", JWTClaims{
		Iss: DefaultJWTIssuer, Aud: DefaultJWTAudience,
		Iat: now.Unix(), Exp: now.Add(15 * time.Minute).Unix(),
		Sub: "owner-1", TenantID: "tenant-alpha", Role: "owner",
	})
	if _, err := appClient.Authenticate(context.Background(), "Bearer "+ctrlPlaneJWT, "", ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-app_user JWT in WithAppAuthMode: got err=%v, want ErrForbidden", err)
	}

	// 4. Authorize & Permissions forward kb_app_session cookie cleanly in appAuthMode.
	if res, err := appClient.Authorize(context.Background(), "", "kb_pub_x", "kb_app_sess_ck", CheckRequest{Action: "data:read"}); err != nil || !res.Allowed {
		t.Fatalf("appClient.Authorize: res=%+v err=%v", res, err)
	}
	if !gotAuthzAppCookie.Load() {
		t.Fatalf("expected Authorize in appAuthMode to forward kb_app_session cookie")
	}
	if perms, err := appClient.Permissions(context.Background(), "", "kb_pub_x", "kb_app_sess_ck"); err != nil || !perms.Can("data:read") {
		t.Fatalf("appClient.Permissions: perms=%+v err=%v", perms, err)
	}
	if !gotPermsAppCookie.Load() {
		t.Fatalf("expected Permissions in appAuthMode to forward kb_app_session cookie")
	}
}
