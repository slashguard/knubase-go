package knubase

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// HealthResponse represents the payload returned by GET /v1/health.
type HealthResponse struct {
	Status               string         `json:"status"`
	Service              string         `json:"service,omitempty"`
	Version              string         `json:"version,omitempty"`
	DB                   string         `json:"db,omitempty"`
	PostgRESTShimEnabled bool           `json:"postgrest_shim_enabled,omitempty"`
	Raw                  map[string]any `json:"-"`
}

// Health invokes GET /v1/health on the KnuBase API server.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/health", nil)
	if err != nil {
		return nil, fmt.Errorf("build health request: %w", err)
	}
	if err := c.applyHeaders(req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read health response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out HealthResponse
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("decode health response: %w", err)
		}
		var raw map[string]any
		if err := json.Unmarshal(body, &raw); err == nil {
			out.Raw = raw
		}
	}
	return &out, nil
}

// AppAuthClient provides hosted project end-user authentication helpers against /v1/app/auth/*,
// automatically honoring WithProjectSlug (X-KnuBase-Project) and client access tokens.
type AppAuthClient struct {
	client *Client
}

// AppAuth returns a hosted project end-user authentication client bound to c.
func (c *Client) AppAuth() *AppAuthClient {
	return &AppAuthClient{client: c}
}

// AppAuthSignUpRequest is the payload for POST /v1/app/auth/signup.
type AppAuthSignUpRequest struct {
	Email       string         `json:"email"`
	Password    string         `json:"password"`
	DisplayName string         `json:"display_name,omitempty"`
	ProjectSlug string         `json:"project_slug,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	TTLSeconds  int            `json:"ttl_seconds,omitempty"`
}

// AppAuthLoginRequest is the payload for POST /v1/app/auth/login.
type AppAuthLoginRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	ProjectSlug string `json:"project_slug,omitempty"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
}

// AppAuthResponse is returned by POST /v1/app/auth/signup and POST /v1/app/auth/login.
type AppAuthResponse struct {
	Token            string `json:"token,omitempty"`
	AccessToken      string `json:"access_token,omitempty"`
	TokenType        string `json:"token_type,omitempty"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresAt string `json:"refresh_expires_at,omitempty"`
	SessionID        string `json:"session_id,omitempty"`
	UserID           string `json:"user_id,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
	TenantSlug       string `json:"tenant_slug,omitempty"`
	ProjectSlug      string `json:"project_slug,omitempty"`
	Email            string `json:"email,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	Role             string `json:"role,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
}

// AppAuthUser describes an authenticated hosted project end-user.
type AppAuthUser struct {
	ID          string `json:"id"`
	Type        string `json:"type,omitempty"`
	TenantID    string `json:"tenant_id,omitempty"`
	TenantSlug  string `json:"tenant_slug,omitempty"`
	TenantName  string `json:"tenant_name,omitempty"`
	ProjectSlug string `json:"project_slug,omitempty"`
	Role        string `json:"role,omitempty"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
}

// AppAuthSessionResponse is returned by GET /v1/app/auth/session.
type AppAuthSessionResponse struct {
	Authenticated bool         `json:"authenticated"`
	User          *AppAuthUser `json:"user,omitempty"`
}

// AppAuthLogoutRequest is the optional payload for POST /v1/app/auth/logout.
type AppAuthLogoutRequest struct {
	RefreshToken string `json:"refresh_token,omitempty"`
}

// AppAuthLogoutResponse is returned by POST /v1/app/auth/logout.
type AppAuthLogoutResponse struct {
	Revoked bool `json:"revoked"`
}

func (a *AppAuthClient) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	if a == nil || a.client == nil {
		return fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	c := a.client
	if err := c.validateBase(); err != nil {
		return err
	}

	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal app auth request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build app auth request: %w", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.applyHeaders(req); err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read app auth response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp.StatusCode, body)
	}
	if out != nil && len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode app auth response: %w", err)
		}
	}
	return nil
}

// SignUp registers a hosted project end-user via POST /v1/app/auth/signup and attaches any
// returned access token to the client.
func (a *AppAuthClient) SignUp(ctx context.Context, req AppAuthSignUpRequest) (*AppAuthResponse, error) {
	if a == nil || a.client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	if strings.TrimSpace(req.Email) == "" || req.Password == "" {
		return nil, fmt.Errorf("%w: email and password are required", ErrInvalidConfig)
	}
	if strings.TrimSpace(req.ProjectSlug) == "" && a.client.projectSlug != "" {
		req.ProjectSlug = a.client.projectSlug
	}
	if hasControlChars(req.ProjectSlug) {
		return nil, fmt.Errorf("%w: project_slug contains control characters", ErrInvalidConfig)
	}
	var out AppAuthResponse
	if err := a.doJSON(ctx, http.MethodPost, "/v1/app/auth/signup", req, &out); err != nil {
		return nil, err
	}
	if tok := firstNonEmpty(out.AccessToken, out.Token); tok != "" {
		a.client.SetAccessToken(tok)
	}
	return &out, nil
}

// Login authenticates a hosted project end-user via POST /v1/app/auth/login and attaches any
// returned access token to the client.
func (a *AppAuthClient) Login(ctx context.Context, req AppAuthLoginRequest) (*AppAuthResponse, error) {
	if a == nil || a.client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	if strings.TrimSpace(req.Email) == "" || req.Password == "" {
		return nil, fmt.Errorf("%w: email and password are required", ErrInvalidConfig)
	}
	if strings.TrimSpace(req.ProjectSlug) == "" && a.client.projectSlug != "" {
		req.ProjectSlug = a.client.projectSlug
	}
	if hasControlChars(req.ProjectSlug) {
		return nil, fmt.Errorf("%w: project_slug contains control characters", ErrInvalidConfig)
	}
	var out AppAuthResponse
	if err := a.doJSON(ctx, http.MethodPost, "/v1/app/auth/login", req, &out); err != nil {
		return nil, err
	}
	if tok := firstNonEmpty(out.AccessToken, out.Token); tok != "" {
		a.client.SetAccessToken(tok)
	}
	return &out, nil
}

// Session checks the current hosted project end-user session via GET /v1/app/auth/session.
func (a *AppAuthClient) Session(ctx context.Context) (*AppAuthSessionResponse, error) {
	var out AppAuthSessionResponse
	if err := a.doJSON(ctx, http.MethodGet, "/v1/app/auth/session", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Me retrieves the authenticated hosted project end-user profile via GET /v1/app/auth/me.
func (a *AppAuthClient) Me(ctx context.Context) (*AppAuthUser, error) {
	var out AppAuthUser
	if err := a.doJSON(ctx, http.MethodGet, "/v1/app/auth/me", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Logout revokes the hosted project end-user session via POST /v1/app/auth/logout and clears
// the local bearer access token on the client.
func (a *AppAuthClient) Logout(ctx context.Context, req *AppAuthLogoutRequest) (*AppAuthLogoutResponse, error) {
	if a == nil || a.client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	payload := AppAuthLogoutRequest{}
	if req != nil {
		rt := strings.TrimSpace(req.RefreshToken)
		if hasControlChars(rt) {
			return nil, fmt.Errorf("%w: refresh_token contains control characters", ErrInvalidConfig)
		}
		payload.RefreshToken = rt
	}
	defer a.client.SetAccessToken("")

	var out AppAuthLogoutResponse
	if err := a.doJSON(ctx, http.MethodPost, "/v1/app/auth/logout", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
