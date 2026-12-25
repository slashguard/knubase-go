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
