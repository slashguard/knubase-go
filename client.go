// Package knubase provides the official zero-dependency Go SDK for the KnuBase HTTP API,
// including typed allowlisted RPCs, durable SSE streaming, realtime presence & broadcast,
// offline-first synchronization, pgvector search, and hosted MCP tool calls.
package knubase

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrInvalidConfig is returned when client configuration or arguments fail validation.
	ErrInvalidConfig = errors.New("knubaseclient: invalid configuration or argument")

	safeSegmentRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
)

// APIError represents an HTTP, RFC 7807/9457 Problem Details, or JSON-RPC error returned by KnuBase.
type APIError struct {
	StatusCode int
	Code       int
	Message    string
	Body       string
	Type       string
	Title      string
	Detail     string
	SQLState   string
	Instance   string
}

func (e *APIError) Error() string {
	if e.Code != 0 {
		return fmt.Sprintf("knubase api error (status=%d, code=%d): %s", e.StatusCode, e.Code, e.Message)
	}
	if e.SQLState != "" {
		return fmt.Sprintf("knubase api error (status=%d, sqlstate=%s): %s", e.StatusCode, e.SQLState, e.Message)
	}
	return fmt.Sprintf("knubase api error (status=%d): %s", e.StatusCode, e.Message)
}

// SSEEvent represents a single Server-Sent Event frame from GET /v1/sse/{channel}.
type SSEEvent struct {
	ID    string
	Event string
	Data  json.RawMessage
}

// MCPContent represents a content block returned by an MCP tool call.
type MCPContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// MCPToolResult represents the result payload of a JSON-RPC 2.0 tools/call response.
type MCPToolResult struct {
	Content []MCPContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

// MCPToolAnnotations describes optional behavioral hints for an MCP tool.
type MCPToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint,omitempty"`
	DestructiveHint bool `json:"destructiveHint,omitempty"`
	IdempotentHint  bool `json:"idempotentHint,omitempty"`
}

// MCPToolDefinition describes an available hosted MCP tool returned by tools/list.
type MCPToolDefinition struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	InputSchema map[string]any      `json:"inputSchema,omitempty"`
	Annotations *MCPToolAnnotations `json:"annotations,omitempty"`
}

// Option configures optional Client parameters.
type Option func(*Client)

func blockRedirects(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("%w: refusing HTTP redirect to %q to protect credentials", ErrInvalidConfig, req.URL.String())
}

// WithHTTPClient overrides the *http.Client used for RPC and MCP requests.
// SSE streaming clones the transport without a fixed request timeout.
// CheckRedirect is always enforced to prevent credential leakage on redirects.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			cp := *hc
			cp.CheckRedirect = blockRedirects
			c.httpClient = &cp
		}
	}
}

// WithTenantSlug sets an optional X-Tenant-Slug header on requests.
func WithTenantSlug(slug string) Option {
	return func(c *Client) {
		c.tenantSlug = strings.TrimSpace(slug)
	}
}

// WithProjectSlug sets an optional X-KnuBase-Project header on every project-scoped request
// (RPC, SSE, Realtime, Sync, VectorSearch, MCP).
func WithProjectSlug(slug string) Option {
	return func(c *Client) {
		c.projectSlug = strings.TrimSpace(slug)
	}
}

// WithRetryDelay overrides the reconnect backoff used by SubscribeSSE.
func WithRetryDelay(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.sseRetryDelay = d
		}
	}
}

// WithAccessToken configures an initial bearer session/JWT token on New(...).
// For multi-tenant servers sharing one base *Client across concurrent HTTP requests,
// call baseClient.WithAccessToken(userJWT) per request instead of mutating a shared client.
func WithAccessToken(token string) Option {
	return func(c *Client) {
		c.accessToken = strings.TrimSpace(token)
	}
}

// Client is a zero-dependency, concurrency-safe Go client for the KnuBase HTTP API.
type Client struct {
	baseURL       string
	apiKey        string
	tenantSlug    string
	projectSlug   string
	httpClient    *http.Client
	sseRetryDelay time.Duration

	mu          sync.RWMutex
	accessToken string

	mcpSeq atomic.Int64
}

// New constructs a KnuBase client targeting baseURL using apiKey (kb_pub_ or kb_sec_).
func New(baseURL, apiKey string, opts ...Option) *Client {
	c := &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		apiKey:  strings.TrimSpace(apiKey),
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: blockRedirects,
		},
		sseRetryDelay: 250 * time.Millisecond,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// SetAccessToken sets or clears a bearer session/JWT token that takes precedence over apiKey.
// For concurrent multi-tenant request handlers sharing a base *Client, prefer
// WithAccessToken(token) so per-request credentials cannot cross-contaminate goroutines.
func (c *Client) SetAccessToken(token string) {
	c.mu.Lock()
	c.accessToken = strings.TrimSpace(token)
	c.mu.Unlock()
}

// WithAccessToken returns a concurrency-safe shallow clone of c that shares the
// underlying *http.Client (preserving HTTP keep-alive connection pooling) and
// configuration (baseURL, apiKey, tenantSlug, sseRetryDelay), but carries its own
// independent bearer session/JWT token.
//
// Example multi-tenant HTTP handler pattern:
//
//	reqClient := baseClient.WithAccessToken(userJWT)
//	out, err := knubase.RPC[TransferResult](r.Context(), reqClient, "transfer_funds_v1", args)
//
// Passing an empty or whitespace-only token clears the bearer token on the clone
// (falling back to apiKey) without modifying c. Returns nil if c is nil.
func (c *Client) WithAccessToken(token string) *Client {
	if c == nil {
		return nil
	}
	return &Client{
		baseURL:       c.baseURL,
		apiKey:        c.apiKey,
		tenantSlug:    c.tenantSlug,
		projectSlug:   c.projectSlug,
		httpClient:    c.httpClient,
		sseRetryDelay: c.sseRetryDelay,
		accessToken:   strings.TrimSpace(token),
	}
}

// AccessToken returns the current bearer session/JWT token, if set.
func (c *Client) AccessToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accessToken
}

func isLoopbackHost(hostname string) bool {
	switch strings.ToLower(strings.TrimSpace(hostname)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func (c *Client) validateBase() error {
	if c == nil {
		return fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	u, err := url.Parse(c.baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: invalid baseURL %q", ErrInvalidConfig, c.baseURL)
	}
	if u.User != nil {
		return fmt.Errorf("%w: baseURL must not embed username/password credentials", ErrInvalidConfig)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: plaintext http:// baseURL is only allowed for localhost/loopback hosts (use https:// for %q)", ErrInvalidConfig, u.Hostname())
	}
	if hasControlChars(c.apiKey) || hasControlChars(c.tenantSlug) || hasControlChars(c.projectSlug) {
		return fmt.Errorf("%w: header value contains control characters", ErrInvalidConfig)
	}
	if c.apiKey != "" && !strings.HasPrefix(c.apiKey, "kb_pub_") && !strings.HasPrefix(c.apiKey, "kb_sec_") {
		return fmt.Errorf("%w: apiKey must start with kb_pub_ or kb_sec_", ErrInvalidConfig)
	}
	return nil
}

const maxSSERetryDelay = time.Hour

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func hasForbiddenSSEIDChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x1f || b == 0x7f {
			return true
		}
	}
	return false
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validateSegment(label, val string) (string, error) {
	v := strings.TrimSpace(val)
	if v == "" || strings.Contains(v, "..") || strings.ContainsAny(v, "/\\") || !safeSegmentRe.MatchString(v) {
		return "", fmt.Errorf("%w: invalid %s %q", ErrInvalidConfig, label, val)
	}
	return v, nil
}

func (c *Client) applyHeaders(req *http.Request) error {
	token := c.AccessToken()
	if hasControlChars(token) {
		return fmt.Errorf("%w: access token contains control characters", ErrInvalidConfig)
	}
	bearer := token
	if bearer == "" {
		bearer = c.apiKey
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if c.tenantSlug != "" {
		req.Header.Set("X-Tenant-Slug", c.tenantSlug)
	}
	if c.projectSlug != "" {
		req.Header.Set("X-KnuBase-Project", c.projectSlug)
	}
	return nil
}

// RPC invokes POST /v1/rpc/{fnName} with JSON-encoded args and decodes the JSON response into T.
func RPC[T any](ctx context.Context, c *Client, fnName string, args any) (T, error) {
	var zero T
	if err := c.validateBase(); err != nil {
		return zero, err
	}
	safeFn, err := validateSegment("rpc function name", fnName)
	if err != nil {
		return zero, err
	}

	var payload []byte
	if args == nil {
		payload = []byte(`{}`)
	} else {
		payload, err = json.Marshal(args)
		if err != nil {
			return zero, fmt.Errorf("marshal rpc args: %w", err)
		}
	}

	endpoint := fmt.Sprintf("%s/v1/rpc/%s", c.baseURL, url.PathEscape(safeFn))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return zero, fmt.Errorf("build rpc request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.applyHeaders(req); err != nil {
		return zero, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return zero, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return zero, fmt.Errorf("read rpc response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return zero, decodeAPIError(resp.StatusCode, body)
	}

	var out T
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			return zero, fmt.Errorf("decode rpc response: %w", err)
		}
	}
	return out, nil
}

// SubscribeSSE subscribes to GET /v1/sse/{channel}, forwarding Last-Event-ID and
// automatically reconnecting with the latest received event ID on disconnect until
// ctx is canceled or handler returns a non-nil error.
func (c *Client) SubscribeSSE(ctx context.Context, channel string, lastEventID string, handler func(SSEEvent) error) error {
	if err := c.validateBase(); err != nil {
		return err
	}
	if handler == nil {
		return fmt.Errorf("%w: SSE handler is nil", ErrInvalidConfig)
	}
	safeChannel, err := validateSegment("sse channel", channel)
	if err != nil {
		return err
	}
	cursor := strings.TrimSpace(lastEventID)
	if hasForbiddenSSEIDChars(cursor) {
		return fmt.Errorf("%w: lastEventID contains control characters", ErrInvalidConfig)
	}

	// Clone HTTP client without a fixed request timeout for long-lived SSE streams.
	streamClient := *c.httpClient
	streamClient.Timeout = 0

	retryDelay := c.sseRetryDelay
	endpoint := fmt.Sprintf("%s/v1/sse/%s", c.baseURL, url.PathEscape(safeChannel))

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return fmt.Errorf("build sse request: %w", err)
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Cache-Control", "no-cache")
		if cursor != "" {
			req.Header.Set("Last-Event-ID", cursor)
		}
		if err := c.applyHeaders(req); err != nil {
			return err
		}

		resp, err := streamClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !waitRetry(ctx, retryDelay) {
				return ctx.Err()
			}
			continue
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			apiErr := decodeAPIError(resp.StatusCode, body)
			// Fail fast on non-retryable 4xx errors.
			if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
				return apiErr
			}
			if !waitRetry(ctx, retryDelay) {
				return ctx.Err()
			}
			continue
		}

		nextCursor, nextRetry, handlerErr := readSSEStream(resp.Body, cursor, retryDelay, handler)
		resp.Body.Close()
		cursor = nextCursor
		retryDelay = nextRetry

		if handlerErr != nil {
			return handlerErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !waitRetry(ctx, retryDelay) {
			return ctx.Err()
		}
	}
}

func readSSEStream(
	r io.Reader,
	initialCursor string,
	initialRetry time.Duration,
	handler func(SSEEvent) error,
) (cursor string, retryDelay time.Duration, handlerErr error) {
	cursor = initialCursor
	retryDelay = initialRetry

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var (
		eventID      string
		hasEventID   bool
		eventType    string
		dataLines    []string
		pendingRetry time.Duration
		hasRetry     bool
	)

	dispatch := func() error {
		if hasRetry {
			retryDelay = pendingRetry
			hasRetry = false
		}
		if hasEventID {
			cursor = eventID
			eventID = ""
			hasEventID = false
		}
		if len(dataLines) == 0 {
			eventType = ""
			return nil
		}
		evType := eventType
		if evType == "" {
			evType = "message"
		}
		ev := SSEEvent{
			ID:    cursor,
			Event: evType,
			Data:  json.RawMessage(strings.Join(dataLines, "\n")),
		}
		eventType = ""
		dataLines = dataLines[:0]
		return handler(ev)
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := dispatch(); err != nil {
				return cursor, retryDelay, err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, found := strings.Cut(line, ":")
		if found && strings.HasPrefix(val, " ") {
			val = val[1:]
		}
		switch field {
		case "id":
			if !hasForbiddenSSEIDChars(val) {
				eventID = val
				hasEventID = true
			}
		case "event":
			eventType = val
		case "data":
			dataLines = append(dataLines, val)
		case "retry":
			if isASCIIDigits(val) {
				ms, err := strconv.ParseInt(val, 10, 64)
				if err != nil || ms > int64(maxSSERetryDelay/time.Millisecond) {
					pendingRetry = maxSSERetryDelay
				} else {
					pendingRetry = time.Duration(ms) * time.Millisecond
				}
				hasRetry = true
			}
		}
	}

	// KB-02: Discard any incomplete trailing frame at EOF (no blank-line terminator)
	// and do NOT advance cursor so reconnect replays the complete frame.
	return cursor, retryDelay, nil
}

func waitRetry(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type mcpRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  *MCPToolResult  `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func validateMCPRPCEnvelope(statusCode int, expectedID int64, jsonrpc string, rawID json.RawMessage, isError bool, body []byte) error {
	if jsonrpc != "2.0" {
		return &APIError{
			StatusCode: statusCode,
			Message:    fmt.Sprintf("invalid mcp jsonrpc version: %q", jsonrpc),
			Body:       string(body),
		}
	}
	trimmedID := bytes.TrimSpace(rawID)
	if len(trimmedID) == 0 {
		return &APIError{
			StatusCode: statusCode,
			Message:    "mcp response missing id",
			Body:       string(body),
		}
	}
	if isError && bytes.Equal(trimmedID, []byte("null")) {
		return nil
	}
	var gotID int64
	if err := json.Unmarshal(trimmedID, &gotID); err != nil || gotID != expectedID {
		return &APIError{
			StatusCode: statusCode,
			Message:    fmt.Sprintf("mcp response id mismatch: got %s, want %d", string(trimmedID), expectedID),
			Body:       string(body),
		}
	}
	return nil
}

// MCPCall invokes a hosted KnuBase MCP tool via JSON-RPC 2.0 POST /v1/mcp (method: "tools/call").
func (c *Client) MCPCall(ctx context.Context, tool string, args any) (*MCPToolResult, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	toolName := strings.TrimSpace(tool)
	if toolName == "" {
		return nil, fmt.Errorf("%w: tool name is required", ErrInvalidConfig)
	}
	if args == nil {
		args = map[string]any{}
	}

	reqID := c.mcpSeq.Add(1)
	reqBody := mcpRPCRequest{
		JSONRPC: "2.0",
		ID:      reqID,
		Method:  "tools/call",
		Params: map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	}

	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal mcp request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/mcp", bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build mcp request: %w", err)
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
		return nil, fmt.Errorf("read mcp response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var rpcResp mcpRPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode mcp response: %w", err)
	}
	if err := validateMCPRPCEnvelope(resp.StatusCode, reqID, rpcResp.JSONRPC, rpcResp.ID, rpcResp.Error != nil, body); err != nil {
		return nil, err
	}
	if rpcResp.Error != nil {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Code:       rpcResp.Error.Code,
			Message:    rpcResp.Error.Message,
			Body:       string(body),
		}
	}
	if rpcResp.Result == nil {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    "mcp response missing result",
			Body:       string(body),
		}
	}
	return rpcResp.Result, nil
}

type mcpListToolsRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  *struct {
		Tools []MCPToolDefinition `json:"tools"`
	} `json:"result,omitempty"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// MCPListTools lists available hosted KnuBase MCP tools via JSON-RPC 2.0 POST /v1/mcp (method: "tools/list").
func (c *Client) MCPListTools(ctx context.Context) ([]MCPToolDefinition, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}

	reqID := c.mcpSeq.Add(1)
	reqBody := mcpRPCRequest{
		JSONRPC: "2.0",
		ID:      reqID,
		Method:  "tools/list",
	}

	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal mcp request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/mcp", bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build mcp request: %w", err)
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
		return nil, fmt.Errorf("read mcp response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var rpcResp mcpListToolsRPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode mcp response: %w", err)
	}
	if err := validateMCPRPCEnvelope(resp.StatusCode, reqID, rpcResp.JSONRPC, rpcResp.ID, rpcResp.Error != nil, body); err != nil {
		return nil, err
	}
	if rpcResp.Error != nil {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Code:       rpcResp.Error.Code,
			Message:    rpcResp.Error.Message,
			Body:       string(body),
		}
	}
	if rpcResp.Result == nil {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    "mcp response missing result",
			Body:       string(body),
		}
	}
	if rpcResp.Result.Tools == nil {
		return []MCPToolDefinition{}, nil
	}
	return rpcResp.Result.Tools, nil
}

func decodeAPIError(status int, body []byte) *APIError {
	var parsed struct {
		Error    json.RawMessage `json:"error"`
		Type     string          `json:"type"`
		Title    string          `json:"title"`
		Detail   string          `json:"detail"`
		SQLState string          `json:"sqlstate"`
		Instance string          `json:"instance"`
	}
	apiErr := &APIError{
		StatusCode: status,
		Message:    http.StatusText(status),
		Body:       string(body),
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		apiErr.Type = strings.TrimSpace(parsed.Type)
		apiErr.Title = strings.TrimSpace(parsed.Title)
		apiErr.Detail = strings.TrimSpace(parsed.Detail)
		apiErr.SQLState = strings.TrimSpace(parsed.SQLState)
		apiErr.Instance = strings.TrimSpace(parsed.Instance)

		var errStr string
		if len(parsed.Error) > 0 {
			_ = json.Unmarshal(parsed.Error, &errStr)
			errStr = strings.TrimSpace(errStr)
		}

		switch {
		case apiErr.Detail != "":
			apiErr.Message = apiErr.Detail
		case errStr != "":
			apiErr.Message = errStr
		case apiErr.Title != "":
			apiErr.Message = apiErr.Title
		}
	}
	return apiErr
}
