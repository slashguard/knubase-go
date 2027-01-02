package knubase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRPC_TypedCallAndErrors(t *testing.T) {
	t.Parallel()

	type echoArgs struct {
		Name string `json:"name"`
	}
	type echoResult struct {
		Greeting string `json:"greeting"`
		Count    int    `json:"count"`
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer kb_pub_go_test_key" {
			t.Errorf("unexpected Authorization header: %q", got)
		}
		if got := r.Header.Get("X-API-Key"); got != "kb_pub_go_test_key" {
			t.Errorf("unexpected X-API-Key header: %q", got)
		}
		if got := r.Header.Get("X-Tenant-Slug"); got != "acme" {
			t.Errorf("unexpected X-Tenant-Slug header: %q", got)
		}

		switch r.URL.Path {
		case "/v1/rpc/echo_hello":
			var req echoArgs
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode args: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(echoResult{
				Greeting: "hello " + req.Name,
				Count:    7,
			})
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "rpc function not allowlisted"})
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_pub_go_test_key", WithTenantSlug("acme"))

	res, err := RPC[echoResult](context.Background(), c, "echo_hello", echoArgs{Name: "knubase"})
	if err != nil {
		t.Fatalf("RPC returned error: %v", err)
	}
	if res.Greeting != "hello knubase" || res.Count != 7 {
		t.Fatalf("unexpected RPC result: %+v", res)
	}

	_, err = RPC[echoResult](context.Background(), c, "missing_fn", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T (%v)", err, err)
	}
	if apiErr.StatusCode != http.StatusNotFound || apiErr.Message != "rpc function not allowlisted" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}

	// Reject path traversal in fnName
	_, err = RPC[echoResult](context.Background(), c, "../secret", nil)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for traversal fnName, got %v", err)
	}
}

func TestSubscribeSSE_StreamsAndResumesWithLastEventID(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		seenLastIDs []string
		connNum     atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/sse/orders" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Accept"); got != "text/event-stream" {
			t.Errorf("unexpected Accept header: %q", got)
		}
		mu.Lock()
		seenLastIDs = append(seenLastIDs, r.Header.Get("Last-Event-ID"))
		mu.Unlock()

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		n := connNum.Add(1)
		if n == 1 {
			fmt.Fprint(w, ": heartbeat\n\n")
			fmt.Fprint(w, "id: 101\nevent: order.created\ndata: {\"id\":\"o1\"}\n\n")
			fmt.Fprint(w, "id: 102\nevent: order.paid\ndata: {\"id\":\"o1\"}\n\n")
			flusher.Flush()
			// Close connection to force client reconnect with Last-Event-ID: 102
			return
		}

		fmt.Fprint(w, "id: 103\nevent: order.shipped\ndata: {\"id\":\"o1\"}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_pub_sse_key", WithRetryDelay(10*time.Millisecond))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var events []SSEEvent
	err := c.SubscribeSSE(ctx, "orders", "100", func(ev SSEEvent) error {
		events = append(events, ev)
		if ev.ID == "103" {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on clean stop, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenLastIDs) != 2 || seenLastIDs[0] != "100" || seenLastIDs[1] != "102" {
		t.Fatalf("expected Last-Event-ID sequence [100 102], got %v", seenLastIDs)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d: %+v", len(events), events)
	}
	if events[0].ID != "101" || events[0].Event != "order.created" {
		t.Fatalf("unexpected first event: %+v", events[0])
	}
	if events[2].ID != "103" || events[2].Event != "order.shipped" {
		t.Fatalf("unexpected third event: %+v", events[2])
	}
}

func TestSubscribeSSE_FailsFastOnUnauthorized(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid or revoked api key"})
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_pub_revoked_key", WithRetryDelay(10*time.Millisecond))
	err := c.SubscribeSSE(context.Background(), "orders", "", func(SSEEvent) error { return nil })
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 *APIError, got %v", err)
	}
}

func TestMCPCall_JSONRPC2AndConcurrency(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/mcp" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer kb_sec_mcp_key" {
			t.Errorf("unexpected Authorization header: %q", got)
		}

		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int64  `json:"id"`
			Method  string `json:"method"`
			Params  struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode mcp req: %v", err)
		}
		if req.JSONRPC != "2.0" || req.Method != "tools/call" {
			t.Errorf("unexpected jsonrpc envelope: %+v", req)
		}

		w.Header().Set("Content-Type", "application/json")
		if req.Params.Name == "knubase_query_readonly" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]string{
						{"type": "text", "text": fmt.Sprintf("sql=%v", req.Params.Arguments["sql"])},
					},
				},
			})
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error": map[string]any{
				"code":    -32602,
				"message": "unknown tool: " + req.Params.Name,
			},
		})
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_sec_mcp_key")

	// Run concurrent calls to verify race safety
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := c.MCPCall(context.Background(), "knubase_query_readonly", map[string]any{
				"sql": fmt.Sprintf("SELECT %d", idx),
			})
			if err != nil {
				t.Errorf("MCPCall %d failed: %v", idx, err)
				return
			}
			if len(res.Content) != 1 || res.Content[0].Text != fmt.Sprintf("sql=SELECT %d", idx) {
				t.Errorf("unexpected MCPCall %d result: %+v", idx, res)
			}
		}(i)
	}
	wg.Wait()

	_, err := c.MCPCall(context.Background(), "bad_tool", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != -32602 {
		t.Fatalf("expected JSON-RPC -32602 *APIError, got %v", err)
	}
}

func TestAPIError_RFC7807ProblemJSONParsing(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/rpc/transfer_funds_v1":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":     "https://knubase.dev/problems/business_rule_violation",
				"title":    "Unprocessable Entity",
				"status":   422,
				"detail":   "insufficient_funds: available 10000, requested 99999999",
				"sqlstate": "P0001",
				"instance": "/v1/rpc/transfer_funds_v1",
			})
		case "/v1/rpc/title_only_v1":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "about:blank",
				"title":  "Rate Limit Exceeded",
				"status": 429,
			})
		default:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("plain text upstream error"))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_pub_problem_test")

	_, err := RPC[map[string]any](context.Background(), c, "transfer_funds_v1", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T (%v)", err, err)
	}
	if apiErr.StatusCode != http.StatusUnprocessableEntity ||
		apiErr.Type != "https://knubase.dev/problems/business_rule_violation" ||
		apiErr.Title != "Unprocessable Entity" ||
		apiErr.Detail != "insufficient_funds: available 10000, requested 99999999" ||
		apiErr.SQLState != "P0001" ||
		apiErr.Instance != "/v1/rpc/transfer_funds_v1" ||
		apiErr.Message != "insufficient_funds: available 10000, requested 99999999" {
		t.Fatalf("unexpected RFC 7807 APIError: %+v", apiErr)
	}

	_, err = RPC[map[string]any](context.Background(), c, "title_only_v1", nil)
	var titleErr *APIError
	if !errors.As(err, &titleErr) || titleErr.Message != "Rate Limit Exceeded" || titleErr.Title != "Rate Limit Exceeded" {
		t.Fatalf("expected title fallback APIError, got %+v (%v)", titleErr, err)
	}

	_, err = RPC[map[string]any](context.Background(), c, "plain_502_v1", nil)
	var plainErr *APIError
	if !errors.As(err, &plainErr) || plainErr.StatusCode != http.StatusBadGateway || plainErr.Message != http.StatusText(http.StatusBadGateway) {
		t.Fatalf("expected status text fallback APIError, got %+v (%v)", plainErr, err)
	}
}

func TestClient_WithAccessTokenConcurrencySafeClone(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"auth":   r.Header.Get("Authorization"),
			"apikey": r.Header.Get("X-API-Key"),
			"tenant": r.Header.Get("X-Tenant-Slug"),
		})
	}))
	defer srv.Close()

	sharedHC := &http.Client{Timeout: 10 * time.Second}
	base := New(srv.URL, "kb_pub_shared_base", WithHTTPClient(sharedHC), WithTenantSlug("acme"), WithAccessToken("base-jwt"))

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok := fmt.Sprintf("tenant-jwt-%d", idx)
			reqClient := base.WithAccessToken(tok)
			if reqClient == base {
				t.Errorf("expected distinct cloned *Client")
				return
			}
			if reqClient.httpClient != base.httpClient {
				t.Errorf("expected cloned client to share underlying *http.Client")
				return
			}
			res, err := RPC[map[string]string](context.Background(), reqClient, "whoami_v1", nil)
			if err != nil {
				t.Errorf("goroutine %d RPC failed: %v", idx, err)
				return
			}
			if res["auth"] != "Bearer "+tok || res["apikey"] != "kb_pub_shared_base" || res["tenant"] != "acme" {
				t.Errorf("goroutine %d cross-contamination: %+v", idx, res)
			}
		}(i)
	}
	wg.Wait()

	// Base client token must remain untouched.
	if got := base.AccessToken(); got != "base-jwt" {
		t.Fatalf("base access token mutated: got %q, want %q", got, "base-jwt")
	}

	// Empty token clears bearer override on clone so it falls back to apiKey.
	cleared := base.WithAccessToken("")
	res, err := RPC[map[string]string](context.Background(), cleared, "whoami_v1", nil)
	if err != nil {
		t.Fatalf("cleared clone RPC failed: %v", err)
	}
	if res["auth"] != "Bearer kb_pub_shared_base" {
		t.Fatalf("expected apiKey fallback on empty token clone, got %+v", res)
	}
}

func TestSubscribeSSE_DiscardsIncompleteFrameAtEOFAndResumesPreviousID(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var connNum atomic.Int32
	var (
		mu          sync.Mutex
		seenLastIDs []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		cursor := r.Header.Get("Last-Event-ID")
		mu.Lock()
		seenLastIDs = append(seenLastIDs, cursor)
		mu.Unlock()

		if connNum.Add(1) == 1 {
			// Complete event 41, followed by interrupted event 42 (no blank-line terminator before EOF).
			// Also includes an uncommitted retry directive that must be discarded.
			fmt.Fprint(w, "id: 41\nevent: order.created\ndata: {\"qty\":1}\n\nretry: 60000\nid: 42\nevent: order.updated\ndata: {\"qty\":")
			return
		}
		if cursor == "41" {
			// Multi-line data payload terminated with CRLF blank line.
			fmt.Fprint(w, "id: 42\r\nevent: order.updated\r\ndata: {\"qty\":\r\ndata: 2}\r\n\r\n")
		}
		fmt.Fprint(w, "id: 43\nevent: order.done\ndata: {\"qty\":3}\n\n")
	}))
	defer srv.Close()

	cli := New(srv.URL, "kb_pub_sse_kb02", WithRetryDelay(time.Millisecond))
	done := errors.New("complete")

	var (
		valid   []SSEEvent
		invalid []SSEEvent
	)
	started := time.Now()
	err := cli.SubscribeSSE(ctx, "orders", "40", func(ev SSEEvent) error {
		if json.Valid(ev.Data) {
			valid = append(valid, ev)
		} else {
			invalid = append(invalid, ev)
		}
		if ev.ID == "43" {
			return done
		}
		return nil
	})
	if !errors.Is(err, done) {
		t.Fatalf("SSE stopped with %v, want %v", err, done)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatalf("reconnect took too long (%v); partial retry directive should have been discarded", time.Since(started))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenLastIDs) != 2 || seenLastIDs[0] != "40" || seenLastIDs[1] != "41" {
		t.Fatalf("expected Last-Event-ID sequence [40 41], got %v", seenLastIDs)
	}
	if len(invalid) != 0 {
		t.Fatalf("expected zero partial/invalid events, got %+v", invalid)
	}
	if len(valid) != 3 {
		t.Fatalf("expected 3 complete events (41, 42, 43), got %d: %+v", len(valid), valid)
	}
	if valid[0].ID != "41" || string(valid[0].Data) != `{"qty":1}` {
		t.Fatalf("unexpected event 0: %+v (%s)", valid[0], string(valid[0].Data))
	}
	if valid[1].ID != "42" || string(valid[1].Data) != "{\"qty\":\n2}" {
		t.Fatalf("unexpected event 1: %+v (%q)", valid[1], string(valid[1].Data))
	}
	if valid[2].ID != "43" || string(valid[2].Data) != `{"qty":3}` {
		t.Fatalf("unexpected event 2: %+v (%s)", valid[2], string(valid[2].Data))
	}
}

func TestMCPListTools_JSONRPC2AndErrors(t *testing.T) {
	t.Parallel()

	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/mcp" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer kb_sec_mcp_list" {
			t.Errorf("unexpected Authorization header: %q", got)
		}
		if got := r.Header.Get("X-API-Key"); got != "kb_sec_mcp_list" {
			t.Errorf("unexpected X-API-Key header: %q", got)
		}

		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int64  `json:"id"`
			Method  string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode mcp tools/list req: %v", err)
		}
		if req.JSONRPC != "2.0" || req.Method != "tools/list" {
			t.Errorf("unexpected jsonrpc envelope: %+v", req)
		}

		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "knubase_query_readonly",
							"description": "Execute a read-only SQL query",
							"inputSchema": map[string]any{"type": "object"},
							"annotations": map[string]any{
								"readOnlyHint":   true,
								"idempotentHint": true,
							},
						},
						{
							"name":        "knubase_list_tables",
							"description": "List tenant tables",
							"inputSchema": map[string]any{"type": "object"},
						},
					},
				},
			})
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error": map[string]any{
					"code":    -32603,
					"message": "internal mcp error",
				},
			})
		case 2:
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{},
			})
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_sec_mcp_list")

	tools, err := c.MCPListTools(context.Background())
	if err != nil {
		t.Fatalf("MCPListTools failed: %v", err)
	}
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools, got %d: %+v", len(tools), tools)
	}
	if tools[0].Name != "knubase_query_readonly" || tools[0].Annotations == nil || !tools[0].Annotations.ReadOnlyHint {
		t.Fatalf("unexpected first tool: %+v", tools[0])
	}
	if tools[1].Name != "knubase_list_tables" || tools[1].InputSchema["type"] != "object" {
		t.Fatalf("unexpected second tool: %+v", tools[1])
	}

	// JSON-RPC error
	mode.Store(1)
	_, err = c.MCPListTools(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != -32603 {
		t.Fatalf("expected JSON-RPC -32603 *APIError, got %v", err)
	}

	// HTTP 401 error
	mode.Store(2)
	_, err = c.MCPListTools(context.Background())
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 *APIError, got %v", err)
	}

	// Empty tools list returns non-nil empty slice
	mode.Store(3)
	emptyTools, err := c.MCPListTools(context.Background())
	if err != nil {
		t.Fatalf("MCPListTools empty result failed: %v", err)
	}
	if emptyTools == nil || len(emptyTools) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", emptyTools)
	}
}

func TestReadSSEStream_StrictRetryAndIDValidation(t *testing.T) {
	t.Parallel()

	// 1. Non-digit retry values ("0ms", "100abc", "+100", "-5", " 50", empty) must be ignored,
	//    and C0/DEL control chars in id: must be ignored while valid values apply on blank line.
	stream := strings.Join([]string{
		"id: 10",
		"retry: 0ms",
		"retry: 100abc",
		"retry: +100",
		"retry: -5",
		"retry:  50",
		"retry: ",
		"data: {\"n\":1}",
		"",
		"id: bad\x07bell",
		"id: bad\x7fdel",
		"retry: 50",
		"data: {\"n\":2}",
		"",
		"",
	}, "\n")

	var events []SSEEvent
	cursor, retryDelay, err := readSSEStream(strings.NewReader(stream), "9", 250*time.Millisecond, func(ev SSEEvent) error {
		events = append(events, ev)
		return nil
	})
	if err != nil {
		t.Fatalf("readSSEStream returned error: %v", err)
	}
	if cursor != "10" {
		t.Fatalf("cursor = %q, want %q (control-char ids must be ignored)", cursor, "10")
	}
	if retryDelay != 50*time.Millisecond {
		t.Fatalf("retryDelay = %v, want 50ms", retryDelay)
	}
	if len(events) != 2 || events[0].ID != "10" || events[1].ID != "10" {
		t.Fatalf("unexpected events: %+v", events)
	}

	// 2. Oversized ASCII-digit retry value must clamp safely to maxSSERetryDelay without int64 overflow.
	hugeStream := "retry: 99999999999999999999\n\n"
	_, clampedRetry, err := readSSEStream(strings.NewReader(hugeStream), "", 10*time.Millisecond, func(SSEEvent) error {
		return nil
	})
	if err != nil {
		t.Fatalf("readSSEStream huge retry returned error: %v", err)
	}
	if clampedRetry != maxSSERetryDelay {
		t.Fatalf("clampedRetry = %v, want %v", clampedRetry, maxSSERetryDelay)
	}
}

func TestMCP_ValidatesJSONRPCEnvelopeVersionAndID(t *testing.T) {
	t.Parallel()

	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID int64 `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			// Wrong jsonrpc version
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "1.0",
				"id":      req.ID,
				"result":  map[string]any{"tools": []any{}, "content": []any{}},
			})
		case 1:
			// Mismatched response id
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID + 99,
				"result":  map[string]any{"tools": []any{}, "content": []any{}},
			})
		default:
			// Missing response id
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"result":  map[string]any{"tools": []any{}, "content": []any{}},
			})
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_sec_mcp_env")

	for _, tc := range []struct {
		name string
		mode int32
		want string
	}{
		{"wrong jsonrpc version", 0, "invalid mcp jsonrpc version"},
		{"mismatched id", 1, "id mismatch"},
		{"missing id", 2, "missing id"},
	} {
		mode.Store(tc.mode)
		if _, err := c.MCPListTools(context.Background()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("MCPListTools(%s): got err=%v, want substring %q", tc.name, err, tc.want)
		}
		if _, err := c.MCPCall(context.Background(), "knubase_list_tables", nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("MCPCall(%s): got err=%v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestValidateBase_RejectsNonLoopbackPlaintextHTTP(t *testing.T) {
	t.Parallel()

	// Negative cases: non-loopback plaintext http:// MUST fail closed before any network I/O.
	for _, badURL := range []string{
		"http://api.knubase.com",
		"http://api.knubase.com:8080",
		"http://10.0.0.5:8080",
		"http://knubase.local",
		"http://localhost.evil.com",
	} {
		c := New(badURL, "kb_sec_test_cleartext")
		if _, err := RPC[map[string]any](context.Background(), c, "ping_v1", nil); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("RPC(%q): got err=%v, want ErrInvalidConfig", badURL, err)
		}
	}

	// Positive cases: loopback http:// and remote https:// MUST pass validateBase().
	for _, goodURL := range []string{
		"http://localhost:8080",
		"http://LOCALHOST:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"https://api.knubase.com",
	} {
		c := New(goodURL, "kb_sec_test_valid")
		if err := c.validateBase(); err != nil {
			t.Errorf("validateBase(%q): unexpected error: %v", goodURL, err)
		}
	}
}

func TestVectorSearch_DefaultsSchemaToAppAndPreservesExplicitSchema(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		seenSchemas []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vector/search" {
			http.NotFound(w, r)
			return
		}
		var req VectorSearchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		seenSchemas = append(seenSchemas, req.Schema)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(VectorSearchResponse{
			Schema:  req.Schema,
			Table:   req.Table,
			Column:  req.Column,
			Results: []VectorSearchHit{},
		})
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_sec_vec_schema")
	res1, err := c.VectorSearch(context.Background(), VectorSearchRequest{
		Table:       "qa_docs",
		Column:      "embedding",
		QueryVector: []float64{1, 0, 0},
	})
	if err != nil {
		t.Fatalf("VectorSearch (default schema) failed: %v", err)
	}
	if res1.Schema != "app" {
		t.Fatalf("default schema = %q, want %q", res1.Schema, "app")
	}

	res2, err := c.VectorSearch(context.Background(), VectorSearchRequest{
		Schema:      "public",
		Table:       "qa_docs",
		Column:      "embedding",
		QueryVector: []float64{1, 0, 0},
	})
	if err != nil {
		t.Fatalf("VectorSearch (explicit schema) failed: %v", err)
	}
	if res2.Schema != "public" {
		t.Fatalf("explicit schema = %q, want %q", res2.Schema, "public")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenSchemas) != 2 || seenSchemas[0] != "app" || seenSchemas[1] != "public" {
		t.Fatalf("seenSchemas = %v, want [app public]", seenSchemas)
	}
}

func TestWithProjectSlug_HeaderPropagationAndValidation(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		seenHeaders = map[string]string{}
		hitCount    atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		mu.Lock()
		seenHeaders[r.URL.Path] = r.Header.Get("X-KnuBase-Project")
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/rpc/harbor_list_tasks_v1":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "t1"}})
		case "/v1/mcp":
			var req mcpRPCRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "ok"}},
				},
			})
		case "/v1/vector/search":
			_ = json.NewEncoder(w).Encode(VectorSearchResponse{Schema: "app", Table: "docs", Column: "emb"})
		case "/v1/sync/pull":
			_ = json.NewEncoder(w).Encode(SyncPullResponse{Changes: []SyncChange{}, NextCursorXID: 1, NextCursorRev: 1, SafeXMin: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Positive: WithProjectSlug propagates X-KnuBase-Project across RPC, MCP, Vector, Sync, and WithAccessToken clones.
	base := New(srv.URL, "kb_pub_harbor", WithProjectSlug(" harbor-desk "))
	cloned := base.WithAccessToken("eyJ.user.jwt")

	rows, err := RPC[[]map[string]any](context.Background(), cloned, "harbor_list_tasks_v1", nil)
	if err != nil || len(rows) != 1 {
		t.Fatalf("RPC with WithProjectSlug failed: rows=%v err=%v", rows, err)
	}
	if _, err := cloned.MCPCall(context.Background(), "kb_health", nil); err != nil {
		t.Fatalf("MCPCall failed: %v", err)
	}
	if _, err := cloned.VectorSearch(context.Background(), VectorSearchRequest{
		Table: "docs", Column: "emb", QueryVector: []float64{1, 0},
	}); err != nil {
		t.Fatalf("VectorSearch failed: %v", err)
	}
	if _, err := cloned.PullSync(context.Background(), SyncPullOptions{}); err != nil {
		t.Fatalf("PullSync failed: %v", err)
	}

	mu.Lock()
	for _, p := range []string{"/v1/rpc/harbor_list_tasks_v1", "/v1/mcp", "/v1/vector/search", "/v1/sync/pull"} {
		if got := seenHeaders[p]; got != "harbor-desk" {
			mu.Unlock()
			t.Fatalf("path %s X-KnuBase-Project = %q, want %q", p, got, "harbor-desk")
		}
	}
	mu.Unlock()

	// Positive control (omitted): no WithProjectSlug omits X-KnuBase-Project.
	noProj := New(srv.URL, "kb_pub_harbor")
	if _, err := RPC[[]map[string]any](context.Background(), noProj, "harbor_list_tasks_v1", nil); err != nil {
		t.Fatalf("RPC without project slug failed: %v", err)
	}
	mu.Lock()
	if got := seenHeaders["/v1/rpc/harbor_list_tasks_v1"]; got != "" {
		mu.Unlock()
		t.Fatalf("expected empty X-KnuBase-Project when omitted, got %q", got)
	}
	mu.Unlock()

	// Negative control: control chars in projectSlug fail closed with 0 HTTP hits.
	beforeHits := hitCount.Load()
	bad := New(srv.URL, "kb_pub_harbor", WithProjectSlug("harbor\r\nX-Evil: 1"))
	_, err = RPC[[]map[string]any](context.Background(), bad, "harbor_list_tasks_v1", nil)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for CRLF projectSlug, got %v", err)
	}
	if hitCount.Load() != beforeHits {
		t.Fatalf("expected 0 HTTP hits for invalid projectSlug, got %d", hitCount.Load()-beforeHits)
	}
}

func TestRedirectCredentialLeakBlocked_DefaultAndCustomHTTPClient(t *testing.T) {
	t.Parallel()

	var attackerHits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	// Default http.Client must block 3xx redirect and never leak X-API-Key / Authorization.
	cDefault := New(redirector.URL, "kb_sec_never_leak_go")
	if _, err := RPC[map[string]any](context.Background(), cDefault, "test_v1", nil); err == nil {
		t.Fatalf("expected redirect error on default client, got nil")
	}

	// Custom WithHTTPClient must also enforce redirect blocking without mutating caller's client.
	customHC := &http.Client{Timeout: 5 * time.Second}
	cCustom := New(redirector.URL, "kb_sec_never_leak_go", WithHTTPClient(customHC))
	if _, err := RPC[map[string]any](context.Background(), cCustom, "test_v1", nil); err == nil {
		t.Fatalf("expected redirect error on custom HTTP client, got nil")
	}
	if customHC.CheckRedirect != nil {
		t.Fatalf("WithHTTPClient mutated caller's http.Client")
	}

	if got := attackerHits.Load(); got != 0 {
		t.Fatalf("attacker sink received %d hits (credentials leaked across redirect!)", got)
	}
}

func TestP2_06_HealthAndAppAuthLifecycle(t *testing.T) {
	var (
		mu          sync.Mutex
		seenPaths   []string
		seenProject []string
		seenAuth    []string
		seenBodies  = map[string]map[string]any{}
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		seenProject = append(seenProject, r.Header.Get("X-KnuBase-Project"))
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		if r.Method == http.MethodPost {
			var m map[string]any
			if err := json.NewDecoder(r.Body).Decode(&m); err == nil {
				seenBodies[r.URL.Path] = m
			}
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok","service":"knubase","version":"0.3.18","postgrest_shim_enabled":false}`))
		case "/v1/app/auth/signup":
			_, _ = w.Write([]byte(`{"access_token":"kb_app_go_signup","refresh_token":"rt_go_1","user_id":"u-go-1","email":"crew@harbor.test","project_slug":"harbor-desk"}`))
		case "/v1/app/auth/login":
			_, _ = w.Write([]byte(`{"access_token":"kb_app_go_login","refresh_token":"rt_go_2","user_id":"u-go-1","email":"crew@harbor.test","project_slug":"harbor-desk"}`))
		case "/v1/app/auth/session":
			_, _ = w.Write([]byte(`{"authenticated":true,"user":{"id":"u-go-1","type":"app_user","email":"crew@harbor.test","project_slug":"harbor-desk","role":"member"}}`))
		case "/v1/app/auth/me":
			_, _ = w.Write([]byte(`{"id":"u-go-1","type":"app_user","email":"crew@harbor.test","project_slug":"harbor-desk","role":"member"}`))
		case "/v1/app/auth/logout":
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "kb_pub_go_p206", WithProjectSlug("harbor-desk"), WithTenantSlug("acme"))
	ctx := context.Background()

	// 1. Health()
	h, err := c.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if h.Status != "ok" || h.Service != "knubase" || h.PostgRESTShimEnabled {
		t.Fatalf("unexpected Health response: %+v", h)
	}
	if h.Raw["version"] != "0.3.18" {
		t.Fatalf("expected Health.Raw[version]=0.3.18, got %#v", h.Raw["version"])
	}

	// 2. AppAuth().SignUp / Login / Session / Me / Logout
	su, err := c.AppAuth().SignUp(ctx, AppAuthSignUpRequest{
		Email:       "crew@harbor.test",
		Password:    "StrongPass!123",
		DisplayName: "Harbor Crew",
		TTLSeconds:  3600,
	})
	if err != nil {
		t.Fatalf("AppAuth.SignUp failed: %v", err)
	}
	if su.AccessToken != "kb_app_go_signup" || c.AccessToken() != "kb_app_go_signup" {
		t.Fatalf("expected signup token attached to client, got resp=%q client=%q", su.AccessToken, c.AccessToken())
	}

	li, err := c.AppAuth().Login(ctx, AppAuthLoginRequest{
		Email:    "crew@harbor.test",
		Password: "StrongPass!123",
	})
	if err != nil {
		t.Fatalf("AppAuth.Login failed: %v", err)
	}
	if li.AccessToken != "kb_app_go_login" || c.AccessToken() != "kb_app_go_login" {
		t.Fatalf("expected login token attached to client, got resp=%q client=%q", li.AccessToken, c.AccessToken())
	}

	sess, err := c.AppAuth().Session(ctx)
	if err != nil {
		t.Fatalf("AppAuth.Session failed: %v", err)
	}
	if !sess.Authenticated || sess.User == nil || sess.User.ID != "u-go-1" {
		t.Fatalf("unexpected AppAuth.Session response: %+v", sess)
	}

	me, err := c.AppAuth().Me(ctx)
	if err != nil {
		t.Fatalf("AppAuth.Me failed: %v", err)
	}
	if me.ID != "u-go-1" || me.Type != "app_user" || me.ProjectSlug != "harbor-desk" {
		t.Fatalf("unexpected AppAuth.Me response: %+v", me)
	}

	lo, err := c.AppAuth().Logout(ctx, &AppAuthLogoutRequest{RefreshToken: "rt_go_2"})
	if err != nil {
		t.Fatalf("AppAuth.Logout failed: %v", err)
	}
	if !lo.Revoked {
		t.Fatalf("expected Revoked=true, got %+v", lo)
	}
	if c.AccessToken() != "" {
		t.Fatalf("expected client access token cleared after Logout, got %q", c.AccessToken())
	}

	wantPaths := []string{
		"GET /v1/health",
		"POST /v1/app/auth/signup",
		"POST /v1/app/auth/login",
		"GET /v1/app/auth/session",
		"GET /v1/app/auth/me",
		"POST /v1/app/auth/logout",
	}
	if len(seenPaths) != len(wantPaths) {
		t.Fatalf("expected %d requests, got %d: %v", len(wantPaths), len(seenPaths), seenPaths)
	}
	for i, want := range wantPaths {
		if seenPaths[i] != want {
			t.Fatalf("request %d: got %q, want %q", i, seenPaths[i], want)
		}
		if seenProject[i] != "harbor-desk" {
			t.Fatalf("request %d: X-KnuBase-Project=%q, want harbor-desk", i, seenProject[i])
		}
	}
	if seenAuth[3] != "Bearer kb_app_go_login" || seenAuth[4] != "Bearer kb_app_go_login" || seenAuth[5] != "Bearer kb_app_go_login" {
		t.Fatalf("expected login bearer token on session/me/logout, got %v", seenAuth)
	}
	if seenBodies["/v1/app/auth/signup"]["project_slug"] != "harbor-desk" {
		t.Fatalf("expected signup body project_slug defaulted from WithProjectSlug, got %#v", seenBodies["/v1/app/auth/signup"])
	}
	if seenBodies["/v1/app/auth/login"]["project_slug"] != "harbor-desk" {
		t.Fatalf("expected login body project_slug defaulted from WithProjectSlug, got %#v", seenBodies["/v1/app/auth/login"])
	}
	if seenBodies["/v1/app/auth/logout"]["refresh_token"] != "rt_go_2" {
		t.Fatalf("expected logout body refresh_token=rt_go_2, got %#v", seenBodies["/v1/app/auth/logout"])
	}

	// Negative controls: missing credentials & CRLF fail closed before network.
	if _, err := c.AppAuth().Login(ctx, AppAuthLoginRequest{Email: "", Password: "x"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty email, got %v", err)
	}
	if _, err := c.AppAuth().Logout(ctx, &AppAuthLogoutRequest{RefreshToken: "bad\r\ntok"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for CRLF refresh_token, got %v", err)
	}

	// Logout clears local token even when upstream returns HTTP 500.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"title":"Internal Error","detail":"boom"}`))
	}))
	defer failSrv.Close()
	cFail := New(failSrv.URL, "kb_pub_go_p206", WithAccessToken("kb_app_stale_tok"))
	if _, err := cFail.AppAuth().Logout(ctx, nil); err == nil {
		t.Fatalf("expected error from 500 logout")
	}
	if cFail.AccessToken() != "" {
		t.Fatalf("expected access token cleared even on logout error, got %q", cFail.AccessToken())
	}
}
