package kbauth

import (
	"bytes"
	"context"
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

func TestClientAuthenticateCachingAndExpiry(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/auth/me" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		auth := r.Header.Get("Authorization")
		apiKey := r.Header.Get("X-API-Key")
		ck, _ := r.Cookie(SessionCookieName)

		if auth == "Bearer kb_sess_valid" || apiKey == "kb_pub_valid" || (ck != nil && ck.Value == "kb_sess_cookie") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Principal{
				ID:         "user-1",
				Type:       "session",
				TenantID:   "tenant-1",
				TenantSlug: "grabir",
				TenantName: "Grabir",
				Role:       "admin",
				Email:      "ops@grabir.io",
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	client := New(upstream.URL, WithClock(clock), WithCacheTTL(30*time.Second))

	// Empty credentials fail immediately without hitting upstream.
	if _, err := client.Authenticate(context.Background(), "", "", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("want ErrUnauthenticated for empty creds, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits for empty creds, got %d", hits.Load())
	}

	// First call hits upstream.
	p1, err := client.Authenticate(context.Background(), "Bearer kb_sess_valid", "", "")
	if err != nil {
		t.Fatalf("Authenticate #1: %v", err)
	}
	if p1.ID != "user-1" || p1.TenantID != "tenant-1" || p1.Role != "admin" {
		t.Fatalf("unexpected principal: %+v", p1)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}

	// Mutating returned principal must not corrupt cache.
	p1.Role = "mutated"

	// Second call within TTL hits cache.
	p2, err := client.Authenticate(context.Background(), "Bearer kb_sess_valid", "", "")
	if err != nil {
		t.Fatalf("Authenticate #2: %v", err)
	}
	if p2.Role != "admin" {
		t.Fatalf("cache was mutated: got role=%q", p2.Role)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit (still 1 upstream hit), got %d", hits.Load())
	}

	// Advance past 30s TTL -> re-fetches upstream.
	clockMu.Lock()
	now = now.Add(31 * time.Second)
	clockMu.Unlock()

	if _, err := client.Authenticate(context.Background(), "Bearer kb_sess_valid", "", ""); err != nil {
		t.Fatalf("Authenticate #3 after TTL: %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits after TTL expiry, got %d", hits.Load())
	}

	// Cookie and API key credentials also work.
	if _, err := client.Authenticate(context.Background(), "", "kb_pub_valid", ""); err != nil {
		t.Fatalf("Authenticate apiKey: %v", err)
	}
	if _, err := client.Authenticate(context.Background(), "", "", "kb_sess_cookie"); err != nil {
		t.Fatalf("Authenticate sessionCookie: %v", err)
	}

	// Invalid credentials return ErrUnauthenticated and are not cached.
	if _, err := client.Authenticate(context.Background(), "Bearer bad", "", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("want ErrUnauthenticated, got %v", err)
	}
}

func TestClientAuthorizeFailClosed(t *testing.T) {
	var mode atomic.Int32 // 0=allow, 1=deny, 2=500, 3=redirect, 4=inconsistent
	var hits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/authz/check" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CheckResponse{
				Allowed:     true,
				Decision:    "allow",
				PrincipalID: "u-1",
				TenantID:    "t-1",
				Role:        "admin",
				Action:      "ops:manage",
				MinRole:     "admin",
				Reason:      "permitted_by_cedar_policy",
			})
		case 1:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CheckResponse{
				Allowed:     false,
				Decision:    "deny",
				PrincipalID: "u-2",
				TenantID:    "t-1",
				Role:        "viewer",
				Action:      "ops:manage",
				MinRole:     "admin",
				Reason:      "denied_by_cedar_policy",
			})
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		case 3:
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		case 4:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CheckResponse{
				Allowed:  true,
				Decision: "deny", // inconsistent!
			})
		}
	}))
	defer upstream.Close()

	client := New(upstream.URL, WithCacheTTL(30*time.Second))

	// Allow + cached on repeat.
	res, err := client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1", MinRole: "admin"})
	if err != nil || !res.Allowed || res.Decision != "allow" {
		t.Fatalf("expected allow, got res=%+v err=%v", res, err)
	}
	res2, err := client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1", MinRole: "admin"})
	if err != nil || !res2.Allowed || hits.Load() != 1 {
		t.Fatalf("expected cached allow with 1 hit, got hits=%d res=%+v err=%v", hits.Load(), res2, err)
	}

	// Explicit deny.
	client.InvalidateCache()
	mode.Store(1)
	res, err = client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1"})
	if err != nil || res.Allowed || res.Decision != "deny" {
		t.Fatalf("expected clean deny, got res=%+v err=%v", res, err)
	}

	// Upstream 500 -> strictly fail-closed.
	client.InvalidateCache()
	mode.Store(2)
	res, err = client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1"})
	if err == nil || res == nil || res.Allowed || res.Decision != "deny" {
		t.Fatalf("expected fail-closed on 500, got res=%+v err=%v", res, err)
	}

	// Redirect blocked -> strictly fail-closed.
	client.InvalidateCache()
	mode.Store(3)
	res, err = client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1"})
	if err == nil || res == nil || res.Allowed || res.Decision != "deny" {
		t.Fatalf("expected fail-closed on redirect, got res=%+v err=%v", res, err)
	}

	// Inconsistent Allowed/Decision -> strictly fail-closed.
	client.InvalidateCache()
	mode.Store(4)
	res, err = client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1"})
	if err != nil || res.Allowed || res.Decision != "deny" {
		t.Fatalf("expected fail-closed on inconsistent decision, got res=%+v err=%v", res, err)
	}

	// Network error -> strictly fail-closed.
	deadClient := New("http://127.0.0.1:1", WithTimeout(200*time.Millisecond))
	res, err = deadClient.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "ops:manage", ResourceID: "fleet:1"})
	if err == nil || res == nil || res.Allowed || res.Decision != "deny" {
		t.Fatalf("expected fail-closed on network error, got res=%+v err=%v", res, err)
	}
}

func TestClientPermissions(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/authz/permissions" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PermissionsResponse{
			TenantID:  "t-1",
			UserID:    "u-1",
			Email:     "member@grabir.io",
			Role:      "member",
			RoleLevel: 2,
			Permissions: map[string]bool{
				"data:read":       true,
				"data:write":      true,
				"billing:manage":  false,
			},
		})
	}))
	defer upstream.Close()

	client := New(upstream.URL)
	perms, err := client.Permissions(context.Background(), "Bearer tok", "", "")
	if err != nil {
		t.Fatalf("Permissions: %v", err)
	}
	if !perms.Can("data:read") || !perms.Can("data:write") || perms.Can("billing:manage") || perms.Can("unknown") {
		t.Fatalf("unexpected permissions: %+v", perms)
	}
}

func TestClientProxyAuth(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/login":
			http.SetCookie(w, &http.Cookie{
				Name:     SessionCookieName,
				Value:    "kb_sess_proxied",
				Path:     "/",
				HttpOnly: true,
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"kb_sess_proxied"}`))
		case "/v1/authz/permissions":
			if r.Header.Get("Authorization") != "Bearer tok1" ||
				r.Header.Get("X-API-Key") != "kb_pub_1" ||
				!strings.Contains(r.Header.Get("Cookie"), "kb_session=ck1") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"role":"owner"}`))
		default:
			t.Errorf("upstream should never receive path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	client := New(upstream.URL)

	t.Run("proxies /v1/auth/login and preserves Set-Cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", bytes.NewBufferString(`{"email":"a@b.com","password":"secret"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		client.ProxyAuth(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("want 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != SessionCookieName || cookies[0].Value != "kb_sess_proxied" {
			t.Fatalf("expected preserved Set-Cookie, got %+v", cookies)
		}
	})

	t.Run("proxies /v1/authz/permissions and preserves auth headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/authz/permissions", nil)
		req.Header.Set("Authorization", "Bearer tok1")
		req.Header.Set("X-API-Key", "kb_pub_1")
		req.Header.Set("Cookie", "kb_session=ck1")
		rec := httptest.NewRecorder()
		client.ProxyAuth(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("want 200, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	badPaths := []string{
		"/v1/auth/../sql/execute",
		"/v1/auth/%2e%2e/sql/execute",
		"/v1/authz/%2E%2E/tables",
		"/v1/auth/login%2f..%2fadmin",
		"/v1/auth/..\\admin",
		"/v1/tables",
		"/v1/auth",
		"/v1/authz",
	}
	for _, bp := range badPaths {
		t.Run("rejects_traversal_"+bp, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://app.local"+bp, nil)
			rec := httptest.NewRecorder()
			client.ProxyAuth(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("path %q: want 400, got %d", bp, rec.Code)
			}
		})
	}
}

func TestClientMiddlewareAndRequireAuthz(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/me":
			if r.Header.Get("Authorization") == "Bearer ok" {
				_ = json.NewEncoder(w).Encode(Principal{ID: "u-9", TenantID: "t-9", Role: "admin", Email: "a@grabir.io"})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/v1/authz/check":
			var req CheckRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			allowed := r.Header.Get("Authorization") == "Bearer ok" && req.Action == "ops:manage"
			decision := "deny"
			if allowed {
				decision = "allow"
			}
			_ = json.NewEncoder(w).Encode(CheckResponse{
				Allowed:     allowed,
				Decision:    decision,
				PrincipalID: "u-9",
				TenantID:    "t-9",
				Role:        "admin",
				Action:      req.Action,
				MinRole:     req.MinRole,
			})
		}
	}))
	defer upstream.Close()

	client := New(upstream.URL)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok || p.ID != "u-9" || p.TenantID != "t-9" {
			t.Fatalf("missing principal in context: ok=%v p=%+v", ok, p)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	mw := client.Middleware(client.RequireAuthz("ops:manage", "admin", inner))

	// Unauthenticated -> 401
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/fleet", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}

	// Authenticated + allowed -> 200
	req := httptest.NewRequest(http.MethodPost, "/api/fleet", nil)
	req.Header.Set("Authorization", "Bearer ok")
	rec = httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Authenticated + denied -> 403
	deniedMW := client.Middleware(client.RequireAuthz("billing:manage", "owner", inner))
	req = httptest.NewRequest(http.MethodPost, "/api/billing", nil)
	req.Header.Set("Authorization", "Bearer ok")
	rec = httptest.NewRecorder()
	deniedMW.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d", rec.Code)
	}
}

func TestClientConcurrentRaceSafety(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/me":
			_ = json.NewEncoder(w).Encode(Principal{ID: "u-1", TenantID: "t-1", Role: "member"})
		case "/v1/authz/check":
			_ = json.NewEncoder(w).Encode(CheckResponse{Allowed: true, Decision: "allow", PrincipalID: "u-1", TenantID: "t-1", Role: "member"})
		}
	}))
	defer upstream.Close()

	client := New(upstream.URL)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := client.Authenticate(context.Background(), "Bearer tok", "", ""); err != nil {
					t.Errorf("Authenticate: %v", err)
				}
				if res, err := client.Authorize(context.Background(), "Bearer tok", "", "", CheckRequest{Action: "data:read"}); err != nil || !res.Allowed {
					t.Errorf("Authorize: res=%+v err=%v", res, err)
				}
				if i%4 == 0 && j%10 == 0 {
					client.InvalidateCache()
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestHTTPSFailClosed_ClientAndJWKS(t *testing.T) {
	t.Parallel()

	// Negative controls: remote plaintext http:// fails closed across Authenticate, Authorize, Permissions, ProxyAuth, and JWKSVerifier.
	insecureClient := New("http://api.knubase.com")
	if _, err := insecureClient.Authenticate(context.Background(), "Bearer kb_sess_1", "", ""); !errors.Is(err, ErrUpstream) {
		t.Fatalf("Authenticate remote http:// = %v, want ErrUpstream", err)
	}
	if res, err := insecureClient.Authorize(context.Background(), "Bearer kb_sess_1", "", "", CheckRequest{Action: "data:read"}); !errors.Is(err, ErrUpstream) || res.Allowed {
		t.Fatalf("Authorize remote http:// = (%+v, %v), want denied + ErrUpstream", res, err)
	}
	if _, err := insecureClient.Permissions(context.Background(), "Bearer kb_sess_1", "", ""); !errors.Is(err, ErrUpstream) {
		t.Fatalf("Permissions remote http:// = %v, want ErrUpstream", err)
	}
	rec := httptest.NewRecorder()
	insecureClient.ProxyAuth(rec, httptest.NewRequest(http.MethodGet, "https://app.example/v1/auth/me", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("ProxyAuth remote http:// status = %d, want 502", rec.Code)
	}

	insecureJWKS := NewJWKSVerifier("http://api.knubase.com")
	if err := insecureJWKS.Refresh(context.Background()); !errors.Is(err, ErrUpstream) {
		t.Fatalf("JWKSVerifier.Refresh remote http:// = %v, want ErrUpstream", err)
	}

	// Embedded credentials in URL also fail closed.
	credClient := New("https://user:pass@api.knubase.com")
	if _, err := credClient.Authenticate(context.Background(), "Bearer kb_sess_1", "", ""); !errors.Is(err, ErrUpstream) {
		t.Fatalf("Authenticate embedded-creds URL = %v, want ErrUpstream", err)
	}

	// Positive control: loopback http://127.0.0.1 is permitted.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Principal{ID: "u-1", TenantID: "t-1", Role: "member"})
	}))
	defer upstream.Close()
	localClient := New(upstream.URL)
	if p, err := localClient.Authenticate(context.Background(), "Bearer kb_sess_1", "", ""); err != nil || p.ID != "u-1" {
		t.Fatalf("Authenticate loopback http:// failed: p=%+v err=%v", p, err)
	}
}

func TestProxyAuth_ForwardsCSRFAndClientIPHeaders(t *testing.T) {
	type capturedHeaders struct {
		Origin        string
		Referer       string
		SecFetchSite  string
		SecFetchMode  string
		SecFetchDest  string
		SecFetchUser  string
		XForwardedFor string
	}
	var got capturedHeaders

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = capturedHeaders{
			Origin:        r.Header.Get("Origin"),
			Referer:       r.Header.Get("Referer"),
			SecFetchSite:  r.Header.Get("Sec-Fetch-Site"),
			SecFetchMode:  r.Header.Get("Sec-Fetch-Mode"),
			SecFetchDest:  r.Header.Get("Sec-Fetch-Dest"),
			SecFetchUser:  r.Header.Get("Sec-Fetch-User"),
			XForwardedFor: r.Header.Get("X-Forwarded-For"),
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	client := New(upstream.URL)
	mux := http.NewServeMux()
	client.MountAuthRoutes(mux)

	t.Run("forwards Origin, Referer, Sec-Fetch-*, and direct RemoteAddr IP", func(t *testing.T) {
		got = capturedHeaders{}
		req := httptest.NewRequest(http.MethodPost, "https://app.customer.test/v1/app/auth/logout", strings.NewReader(`{}`))
		req.RemoteAddr = "198.51.100.42:54321"
		req.Header.Set("Origin", "https://evil.attacker.test")
		req.Header.Set("Referer", "https://evil.attacker.test/csrf.html")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Sec-Fetch-User", "?1")
		req.AddCookie(&http.Cookie{Name: AppSessionCookieName, Value: "kb_app_sess_csrf_test"})

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got.Origin != "https://evil.attacker.test" {
			t.Fatalf("Origin = %q, want %q", got.Origin, "https://evil.attacker.test")
		}
		if got.Referer != "https://evil.attacker.test/csrf.html" {
			t.Fatalf("Referer = %q, want %q", got.Referer, "https://evil.attacker.test/csrf.html")
		}
		if got.SecFetchSite != "cross-site" || got.SecFetchMode != "cors" || got.SecFetchDest != "empty" || got.SecFetchUser != "?1" {
			t.Fatalf("Sec-Fetch-* headers = %+v, want all forwarded", got)
		}
		if got.XForwardedFor != "198.51.100.42" {
			t.Fatalf("X-Forwarded-For = %q, want %q", got.XForwardedFor, "198.51.100.42")
		}
	})

	t.Run("preserves existing X-Forwarded-For chain and appends peer IP without collapsing clients", func(t *testing.T) {
		got = capturedHeaders{}
		req := httptest.NewRequest(http.MethodPost, "https://app.customer.test/v1/auth/login", strings.NewReader(`{}`))
		req.RemoteAddr = "10.0.0.5:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("Origin", "https://app.customer.test")

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got.XForwardedFor != "203.0.113.7, 10.0.0.5" {
			t.Fatalf("X-Forwarded-For = %q, want %q", got.XForwardedFor, "203.0.113.7, 10.0.0.5")
		}
	})
}

func TestProxyAuth_EvictsPrincipalAndAuthzCacheOnLogout(t *testing.T) {
	var mu sync.Mutex
	revoked := map[string]bool{}
	var meHits atomic.Int32
	var authzHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
		if token == "" {
			if ck, err := r.Cookie(AppSessionCookieName); err == nil {
				token = ck.Value
			} else if ck, err := r.Cookie(SessionCookieName); err == nil {
				token = ck.Value
			}
		}

		switch r.URL.Path {
		case "/v1/app/auth/me", "/v1/auth/me":
			meHits.Add(1)
			mu.Lock()
			isRevoked := revoked[token]
			mu.Unlock()
			if isRevoked || token == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Principal{
				ID:          "user-" + token,
				Type:        "app_user",
				TenantID:    "tenant-1",
				ProjectSlug: "shop",
				Role:        "member",
			})
		case "/v1/authz/check":
			authzHits.Add(1)
			mu.Lock()
			isRevoked := revoked[token]
			mu.Unlock()
			if isRevoked || token == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(CheckResponse{
				Allowed:     true,
				Decision:    "allow",
				PrincipalID: "user-" + token,
				TenantID:    "tenant-1",
				Role:        "member",
				Action:      "orders:write",
			})
		case "/v1/app/auth/logout", "/v1/auth/logout":
			if token != "" {
				mu.Lock()
				revoked[token] = true
				mu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	client := New(
		upstream.URL,
		WithCacheTTL(30*time.Second),
		WithAutoJWKS(false),
	)
	mux := http.NewServeMux()
	client.MountAuthRoutes(mux)

	ctx := context.Background()

	// 1. Warm principal + authz caches for User A (cookie) and User B (bearer).
	if pA, err := client.Authenticate(ctx, "", "kb_pub_shop", "kb_app_sess_userA"); err != nil || pA.ID != "user-kb_app_sess_userA" {
		t.Fatalf("Authenticate userA = %+v, %v", pA, err)
	}
	if _, err := client.Authorize(ctx, "", "kb_pub_shop", "kb_app_sess_userA", CheckRequest{Action: "orders:write"}); err != nil {
		t.Fatalf("Authorize userA = %v", err)
	}
	if pB, err := client.Authenticate(ctx, "Bearer kb_app_sess_userB", "kb_pub_shop", ""); err != nil || pB.ID != "user-kb_app_sess_userB" {
		t.Fatalf("Authenticate userB = %+v, %v", pB, err)
	}
	if meHits.Load() != 2 || authzHits.Load() != 1 {
		t.Fatalf("initial hits = me:%d authz:%d, want me:2 authz:1", meHits.Load(), authzHits.Load())
	}

	// Confirm both are served from the 30s cache before logout.
	if _, err := client.Authenticate(ctx, "", "kb_pub_shop", "kb_app_sess_userA"); err != nil {
		t.Fatalf("cached Authenticate userA = %v", err)
	}
	if _, err := client.Authenticate(ctx, "Bearer kb_app_sess_userB", "kb_pub_shop", ""); err != nil {
		t.Fatalf("cached Authenticate userB = %v", err)
	}
	if meHits.Load() != 2 {
		t.Fatalf("expected cache hit before logout, meHits = %d", meHits.Load())
	}

	// 2. Proxy POST /v1/app/auth/logout for User A -> immediately evicts User A's principal & authz cache!
	logoutReq := httptest.NewRequest(http.MethodPost, "https://app.customer.test/v1/app/auth/logout", strings.NewReader(`{}`))
	logoutReq.AddCookie(&http.Cookie{Name: AppSessionCookieName, Value: "kb_app_sess_userA"})
	logoutRec := httptest.NewRecorder()
	mux.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", logoutRec.Code)
	}

	// User A must immediately fail closed with ErrUnauthenticated (not served stale from 30s cache).
	if _, err := client.Authenticate(ctx, "", "kb_pub_shop", "kb_app_sess_userA"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("post-logout Authenticate userA err = %v, want ErrUnauthenticated", err)
	}
	if res, err := client.Authorize(ctx, "", "kb_pub_shop", "kb_app_sess_userA", CheckRequest{Action: "orders:write"}); !errors.Is(err, ErrUnauthenticated) || (res != nil && res.Allowed) {
		t.Fatalf("post-logout Authorize userA = (%+v, %v), want denied ErrUnauthenticated", res, err)
	}

	// User B's cache entry remains warm (zero extra upstream hit for User B).
	hitsBeforeB := meHits.Load()
	if pB, err := client.Authenticate(ctx, "Bearer kb_app_sess_userB", "kb_pub_shop", ""); err != nil || pB.ID != "user-kb_app_sess_userB" {
		t.Fatalf("userB Authenticate after userA logout = %+v, %v", pB, err)
	}
	if meHits.Load() != hitsBeforeB {
		t.Fatalf("userB cache was unexpectedly evicted: hits went from %d to %d", hitsBeforeB, meHits.Load())
	}

	// 3. Body-only logout (no Authorization or Cookie header) flushes cache fail-closed.
	mu.Lock()
	revoked["kb_app_sess_userB"] = true
	mu.Unlock()
	bodyOnlyLogout := httptest.NewRequest(http.MethodPost, "https://app.customer.test/v1/auth/logout", strings.NewReader(`{"refresh_token":"kb_ref_b"}`))
	bodyRec := httptest.NewRecorder()
	mux.ServeHTTP(bodyRec, bodyOnlyLogout)
	if bodyRec.Code != http.StatusOK {
		t.Fatalf("body-only logout status = %d, want 200", bodyRec.Code)
	}
	if _, err := client.Authenticate(ctx, "Bearer kb_app_sess_userB", "kb_pub_shop", ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("post body-only logout Authenticate userB err = %v, want ErrUnauthenticated", err)
	}
}
