package knubase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
			if reqClient.httpClient != sharedHC {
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
