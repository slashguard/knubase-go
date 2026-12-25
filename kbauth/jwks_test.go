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
	"sync/atomic"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv ed25519.PrivateKey, hdr JWTHeader, claims JWTClaims) string {
	t.Helper()
	hBytes, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	cBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hBytes)
	cEnc := base64.RawURLEncoding.EncodeToString(cBytes)
	input := hEnc + "." + cEnc
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeTestJWK(kid string, pub ed25519.PublicKey) JWK {
	return JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		Alg: "EdDSA",
		Use: "sig",
		KID: kid,
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
}

func TestJWKSVerifier_VerifyRotationAndMiddleware(t *testing.T) {
	t.Parallel()

	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key1: %v", err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key2: %v", err)
	}

	var rotated atomic.Bool
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		keys := []JWK{makeTestJWK("kid-1", pub1)}
		if rotated.Load() {
			keys = append(keys, makeTestJWK("kid-2", pub2))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(JWKSResponse{Keys: keys})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	verifier := NewJWKSVerifier(
		srv.URL,
		WithJWKSClock(func() time.Time { return now }),
		WithJWKSCacheTTL(5*time.Minute),
	)

	validClaims := JWTClaims{
		Iss:       DefaultJWTIssuer,
		Sub:       "user-123",
		Aud:       DefaultJWTAudience,
		Exp:       now.Add(10 * time.Minute).Unix(),
		Nbf:       now.Add(-1 * time.Minute).Unix(),
		Iat:       now.Unix(),
		Jti:       "jti-1",
		TenantID:  "tenant-abc",
		Role:      "member",
		Email:     "alice@example.com",
		SessionID: "sess-1",
		TokenType: "app_user",
	}

	tok1 := signTestJWT(t, priv1, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-1"}, validClaims)

	// Verify twice — second call should hit cache without another HTTP request.
	got, err := verifier.VerifyToken(context.Background(), "Bearer "+tok1)
	if err != nil {
		t.Fatalf("VerifyToken(tok1): %v", err)
	}
	if got.Sub != "user-123" || got.TenantID != "tenant-abc" || got.Role != "member" {
		t.Fatalf("unexpected claims: %+v", got)
	}
	if _, err := verifier.VerifyToken(context.Background(), tok1); err != nil {
		t.Fatalf("VerifyToken(tok1 cached): %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 jwks fetch (cached), got %d", hits.Load())
	}

	// Simulate key rotation to kid-2: unknown kid triggers cooldown-guarded refresh.
	rotated.Store(true)
	tok2 := signTestJWT(t, priv2, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-2"}, validClaims)
	got2, err := verifier.VerifyToken(context.Background(), tok2)
	if err != nil {
		t.Fatalf("VerifyToken(tok2 after rotation): %v", err)
	}
	if got2.Sub != "user-123" {
		t.Fatalf("unexpected rotated claims: %+v", got2)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 jwks fetches after rotation, got %d", hits.Load())
	}

	// Verify JWTMiddleware sets PrincipalFromContext.
	var captured *Principal
	mw := verifier.JWTMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok {
			t.Error("expected principal in context")
		}
		captured = p
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/items", nil)
	req.Header.Set("Authorization", "Bearer "+tok2)
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || captured == nil || captured.ID != "user-123" || captured.TenantID != "tenant-abc" || captured.Type != "app_user" {
		t.Fatalf("unexpected middleware result: status=%d principal=%+v", rec.Code, captured)
	}
}

func TestJWKSVerifier_RejectsInvalidTokens(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	verifier := NewJWKSVerifier(
		"",
		WithStaticJWKS(JWKSResponse{Keys: []JWK{makeTestJWK("kid-static", pub)}}),
		WithJWKSClock(func() time.Time { return now }),
	)

	base := JWTClaims{
		Iss:      DefaultJWTIssuer,
		Sub:      "user-1",
		Aud:      DefaultJWTAudience,
		Exp:      now.Add(5 * time.Minute).Unix(),
		Nbf:      now.Add(-1 * time.Minute).Unix(),
		Iat:      now.Unix(),
		TenantID: "tenant-1",
		Role:     "admin",
	}

	// 1. Algorithm downgrade ("none" / "HS256")
	algNone := signTestJWT(t, priv, JWTHeader{Alg: "none", Typ: "JWT", KID: "kid-static"}, base)
	if _, err := verifier.VerifyToken(context.Background(), algNone); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("expected ErrUnsupportedAlg, got %v", err)
	}

	// 2. Expired token
	expClaims := base
	expClaims.Exp = now.Add(-1 * time.Second).Unix()
	expTok := signTestJWT(t, priv, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-static"}, expClaims)
	if _, err := verifier.VerifyToken(context.Background(), expTok); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// 3. Not yet valid
	nbfClaims := base
	nbfClaims.Nbf = now.Add(2 * time.Minute).Unix()
	nbfTok := signTestJWT(t, priv, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-static"}, nbfClaims)
	if _, err := verifier.VerifyToken(context.Background(), nbfTok); !errors.Is(err, ErrTokenNotYetValid) {
		t.Fatalf("expected ErrTokenNotYetValid, got %v", err)
	}

	// 4. Wrong issuer
	badIss := base
	badIss.Iss = "evil-issuer"
	issTok := signTestJWT(t, priv, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-static"}, badIss)
	if _, err := verifier.VerifyToken(context.Background(), issTok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for bad issuer, got %v", err)
	}

	// 5. Escalated app_user role
	escApp := base
	escApp.TokenType = "app_user"
	escApp.Role = "owner"
	escTok := signTestJWT(t, priv, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-static"}, escApp)
	if _, err := verifier.VerifyToken(context.Background(), escTok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for app_user owner role, got %v", err)
	}

	// 6. Tampered signature (deterministically flip an interior signature byte)
	goodTok := signTestJWT(t, priv, JWTHeader{Alg: "EdDSA", Typ: "JWT", KID: "kid-static"}, base)
	parts := strings.Split(goodTok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		t.Fatalf("decode canonical signature: err=%v len=%d", err, len(sigBytes))
	}
	sigBytes[17] ^= 0xff
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
	if _, err := verifier.VerifyToken(context.Background(), tampered); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered signature, got %v", err)
	}

	// 7. Non-canonical trailing padding bits in Ed25519 signature (strict base64url malleability defense).
	// A 64-byte signature encodes to 86 base64url chars (86*6 = 516 bits), leaving 4 unused trailing bits
	// in the final char. Flipping bit 0 of that char produces a non-canonical encoding of the exact same
	// 64 bytes that lenient decoders accept, but Strict() MUST reject with ErrInvalidToken.
	const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastChar := parts[2][len(parts[2])-1]
	idx := strings.IndexByte(b64urlAlphabet, lastChar)
	if idx < 0 {
		t.Fatalf("unexpected base64url char %q", lastChar)
	}
	malleatedSig := parts[2][:len(parts[2])-1] + string(b64urlAlphabet[idx^0x01])
	if malleatedSig == parts[2] {
		t.Fatal("failed to construct distinct non-canonical signature encoding")
	}
	malleatedTok := parts[0] + "." + parts[1] + "." + malleatedSig
	if _, err := verifier.VerifyToken(context.Background(), malleatedTok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for non-canonical trailing-bit signature, got %v", err)
	}
}

func TestJWKSVerifier_BlocksRedirects(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://attacker.example/jwks.json", http.StatusFound)
	}))
	defer srv.Close()

	verifier := NewJWKSVerifier(srv.URL)
	if err := verifier.Refresh(context.Background()); !errors.Is(err, ErrUpstream) {
		t.Fatalf("expected ErrUpstream on redirect, got %v", err)
	}
}
