package knubase

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
)

const (
	// MaxVectorSearchLimit is the maximum top-K limit accepted by POST /v1/vector/search.
	MaxVectorSearchLimit = 100
	// MaxVectorDimensions is the maximum vector length accepted by POST /v1/vector/search.
	MaxVectorDimensions = 4096
)

// PostgresExtension represents an allow-listed PostgreSQL extension entry from GET /v1/extensions.
type PostgresExtension struct {
	Name             string `json:"name"`
	DefaultVersion   string `json:"default_version"`
	InstalledVersion string `json:"installed_version"`
	Installed        bool   `json:"installed"`
	Comment          string `json:"comment"`
}

// ListExtensionsResponse is the JSON envelope returned by GET /v1/extensions.
type ListExtensionsResponse struct {
	Extensions []PostgresExtension `json:"extensions"`
}

// EnableExtensionResponse is the JSON payload returned by POST /v1/extensions/{name}/enable.
type EnableExtensionResponse struct {
	Name      string            `json:"name"`
	Installed bool              `json:"installed"`
	Extension PostgresExtension `json:"extension"`
}

// VectorSearchRequest is the JSON request body for POST /v1/vector/search.
//
// Schema and privilege requirements:
//   - POST /v1/vector/search executes inside a tenant-scoped READ ONLY transaction
//     under the least-privilege internal PostgreSQL role `knubase_user_sql` with
//     FORCE ROW LEVEL SECURITY enforced.
//   - Prefer placing tenant vector tables in the `app` schema (Schema: "app"),
//     where default privileges grant `knubase_app` and `knubase_user_sql` table access.
//   - Schema defaults to "app" when omitted in the Go SDK, matching Blueprint and
//     Studio tenant tables. If a vector table is migrated into `public` (or via
//     ADMIN_DATABASE_URL without default privileges), pass Schema: "public" and
//     explicitly grant read access to `knubase_user_sql` in your migration:
//     `GRANT SELECT ON TABLE public.<table_name> TO knubase_user_sql;`
type VectorSearchRequest struct {
	// Schema is the PostgreSQL schema containing Table ("app", "public", or "api").
	// Defaults to "app" when empty.
	Schema      string    `json:"schema,omitempty"`
	Table       string    `json:"table"`
	Column      string    `json:"column"`
	IDColumn    string    `json:"id_column,omitempty"`
	QueryVector []float64 `json:"query_vector"`
	Metric      string    `json:"metric,omitempty"`
	Limit       int       `json:"limit,omitempty"`
}

// VectorSearchHit represents a single nearest-neighbor row returned by POST /v1/vector/search.
type VectorSearchHit struct {
	ID       any     `json:"id"`
	Distance float64 `json:"distance"`
	Score    float64 `json:"score"`
}

// VectorSearchResponse is the JSON response returned by POST /v1/vector/search.
type VectorSearchResponse struct {
	Schema    string            `json:"schema"`
	Table     string            `json:"table"`
	Column    string            `json:"column"`
	IDColumn  string            `json:"id_column"`
	Metric    string            `json:"metric"`
	Limit     int               `json:"limit"`
	Results   []VectorSearchHit `json:"results"`
	ElapsedMS float64           `json:"elapsed_ms"`
}

// ListExtensions queries GET /v1/extensions and returns the allow-listed PostgreSQL extensions.
func (c *Client) ListExtensions(ctx context.Context) ([]PostgresExtension, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/extensions", nil)
	if err != nil {
		return nil, fmt.Errorf("build list extensions request: %w", err)
	}
	if err := c.applyHeaders(req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read list extensions response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out ListExtensionsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode list extensions response: %w", err)
	}
	if out.Extensions == nil {
		out.Extensions = []PostgresExtension{}
	}
	return out.Extensions, nil
}

// EnableExtension invokes POST /v1/extensions/{name}/enable to install an allow-listed PostgreSQL extension.
func (c *Client) EnableExtension(ctx context.Context, name string) (*EnableExtensionResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	safeName, err := validateSegment("extension name", name)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/v1/extensions/%s/enable", c.baseURL, url.PathEscape(safeName))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(`{}`)))
	if err != nil {
		return nil, fmt.Errorf("build enable extension request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.applyHeaders(req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read enable extension response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out EnableExtensionResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode enable extension response: %w", err)
	}
	return &out, nil
}

// VectorSearch invokes POST /v1/vector/search for parameterized pgvector similarity search.
//
// Queries execute under the least-privilege PostgreSQL role `knubase_user_sql` with
// tenant FORCE ROW LEVEL SECURITY enforced. If the server returns HTTP 403 (SQLSTATE 42501)
// on an admin-migrated table in `public`, either place tenant vector tables in the `app`
// schema (Schema: "app") or run `GRANT SELECT ON TABLE <table> TO knubase_user_sql;`.
func (c *Client) VectorSearch(ctx context.Context, searchReq VectorSearchRequest) (*VectorSearchResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(searchReq.Table) == "" {
		return nil, fmt.Errorf("%w: table is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(searchReq.Column) == "" {
		return nil, fmt.Errorf("%w: column is required", ErrInvalidConfig)
	}
	if len(searchReq.QueryVector) == 0 || len(searchReq.QueryVector) > MaxVectorDimensions {
		return nil, fmt.Errorf("%w: query_vector length must be between 1 and %d", ErrInvalidConfig, MaxVectorDimensions)
	}
	for i, v := range searchReq.QueryVector {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("%w: query_vector[%d] must be finite", ErrInvalidConfig, i)
		}
	}
	if searchReq.Limit < 0 || searchReq.Limit > MaxVectorSearchLimit {
		return nil, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidConfig, MaxVectorSearchLimit)
	}
	if m := strings.ToLower(strings.TrimSpace(searchReq.Metric)); m != "" && m != "cosine" && m != "l2" && m != "ip" {
		return nil, fmt.Errorf("%w: invalid metric %q (allowed: cosine, l2, ip)", ErrInvalidConfig, searchReq.Metric)
	}

	if strings.TrimSpace(searchReq.Schema) == "" {
		searchReq.Schema = "app"
	}

	encoded, err := json.Marshal(searchReq)
	if err != nil {
		return nil, fmt.Errorf("marshal vector search request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/vector/search", bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build vector search request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.applyHeaders(req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read vector search response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out VectorSearchResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode vector search response: %w", err)
	}
	if out.Results == nil {
		out.Results = []VectorSearchHit{}
	}
	return &out, nil
}
