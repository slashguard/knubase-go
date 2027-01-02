package knubase

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type handlerRoundTripper struct {
	h http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func TestV0313Lane1_K1217_PresenceTTL_ExpiresAt_BroadcastSeq_And_ReplayRecovery(t *testing.T) {
	t.Parallel()

	type storedBroadcast struct {
		seq       int64
		event     string
		payload   json.RawMessage
		createdAt string
	}

	var (
		mu             sync.Mutex
		nextSeq        int64
		broadcastLog   []storedBroadcast
		seenTrackReq   []map[string]any
		seenReplayURLs []string
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/room:dispatch/presence/track":
			var raw map[string]any
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			seenTrackReq = append(seenTrackReq, raw)
			mu.Unlock()

			expires := "2026-12-30T17:05:00Z"
			if ttlVal, ok := raw["ttl_seconds"]; ok && ttlVal.(float64) == 120 {
				expires = "2026-12-30T17:02:00Z"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"channel": "room:dispatch",
				"key":     raw["key"],
				"peers": []map[string]any{
					{
						"key":          raw["key"],
						"user_id":      "user-1",
						"email":        "ops@example.com",
						"state":        raw["state"],
						"joined_at":    "2026-12-30T17:00:00Z",
						"last_seen_at": "2026-12-30T17:00:00Z",
						"expires_at":   expires,
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/realtime/room:dispatch/presence":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"channel": "room:dispatch",
				"peers": []map[string]any{
					{
						"key":          "driver-7",
						"user_id":      "user-1",
						"state":        map[string]any{"status": "en-route"},
						"joined_at":    "2026-12-30T17:00:00Z",
						"last_seen_at": "2026-12-30T17:00:00Z",
						"expires_at":   "2026-12-30T17:02:00Z",
					},
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/room:dispatch/broadcast":
			var req struct {
				Event   string          `json:"event"`
				Payload json.RawMessage `json:"payload"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			nextSeq++
			seq := nextSeq
			broadcastLog = append(broadcastLog, storedBroadcast{
				seq:       seq,
				event:     req.Event,
				payload:   req.Payload,
				createdAt: "2026-12-30T17:00:00Z",
			})
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"channel":               "room:dispatch",
				"event":                 req.Event,
				"seq":                   seq,
				"delivered_subscribers": 1,
				"ephemeral":             true,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/realtime/room:dispatch/replay":
			mu.Lock()
			seenReplayURLs = append(seenReplayURLs, r.URL.RawQuery)
			var since int64
			if s := r.URL.Query().Get("since_seq"); s != "" {
				_ = json.Unmarshal([]byte(s), &since)
			}
			var limit int
			if l := r.URL.Query().Get("limit"); l != "" {
				_ = json.Unmarshal([]byte(l), &limit)
			}
			latest := nextSeq
			events := make([]map[string]any, 0)
			for _, ev := range broadcastLog {
				if ev.seq > since {
					events = append(events, map[string]any{
						"seq":        ev.seq,
						"channel":    "room:dispatch",
						"event":      ev.event,
						"payload":    ev.payload,
						"created_at": ev.createdAt,
					})
					if limit > 0 && len(events) >= limit {
						break
					}
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"channel":    "room:dispatch",
				"since_seq":  since,
				"latest_seq": latest,
				"events":     events,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/realtime/room:null-events/replay":
			_, _ = w.Write([]byte(`{"channel":"room:null-events","since_seq":0,"latest_seq":0,"events":null}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/realtime/private:denied/replay":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"status":403,"title":"Forbidden","detail":"channel subscription denied"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/realtime/room:bad-ttl/presence/track":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"status":400,"title":"Bad Request","detail":"ttl_seconds must be between 1 and 300"}`))

		default:
			http.NotFound(w, r)
		}
	})

	c := New("https://knubase.local", "kb_pub_k1217", WithHTTPClient(&http.Client{
		Transport: handlerRoundTripper{h: handler},
	}))
	ctx := context.Background()

	// 1. Default TrackPresence preserves backward compatibility (omits ttl_seconds) and decodes ExpiresAt.
	trackDefault, err := c.TrackPresence(ctx, "room:dispatch", "driver-7", map[string]any{"status": "ready"})
	if err != nil {
		t.Fatalf("TrackPresence: %v", err)
	}
	if len(trackDefault.Peers) != 1 || trackDefault.Peers[0].ExpiresAt != "2026-12-30T17:05:00Z" {
		t.Fatalf("TrackPresence missing decoded ExpiresAt: %+v", trackDefault.Peers)
	}

	// 2. TrackPresenceWithTTL serializes ttl_seconds and decodes updated ExpiresAt.
	trackTTL, err := c.TrackPresenceWithTTL(ctx, "room:dispatch", "driver-7", map[string]any{"status": "en-route"}, 120)
	if err != nil {
		t.Fatalf("TrackPresenceWithTTL: %v", err)
	}
	if len(trackTTL.Peers) != 1 || trackTTL.Peers[0].ExpiresAt != "2026-12-30T17:02:00Z" {
		t.Fatalf("TrackPresenceWithTTL missing decoded ExpiresAt: %+v", trackTTL.Peers)
	}

	mu.Lock()
	if len(seenTrackReq) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 presence track calls, got %d", len(seenTrackReq))
	}
	if _, hasTTL := seenTrackReq[0]["ttl_seconds"]; hasTTL {
		mu.Unlock()
		t.Fatalf("TrackPresence should omit ttl_seconds when not specified: %+v", seenTrackReq[0])
	}
	if gotTTL, ok := seenTrackReq[1]["ttl_seconds"].(float64); !ok || int(gotTTL) != 120 {
		mu.Unlock()
		t.Fatalf("TrackPresenceWithTTL sent ttl_seconds=%v, want 120", seenTrackReq[1]["ttl_seconds"])
	}
	mu.Unlock()

	// 3. ListPresence also decodes ExpiresAt cleanly.
	listed, err := c.ListPresence(ctx, "room:dispatch")
	if err != nil {
		t.Fatalf("ListPresence: %v", err)
	}
	if len(listed.Peers) != 1 || listed.Peers[0].ExpiresAt != "2026-12-30T17:02:00Z" {
		t.Fatalf("ListPresence missing decoded ExpiresAt: %+v", listed.Peers)
	}

	// 4. Broadcast returns monotonic Seq; simulate disconnect after seq 1 and recover seq 2..4 without duplicates.
	b1, err := c.Broadcast(ctx, "room:dispatch", "order.created", map[string]any{"id": 1})
	if err != nil {
		t.Fatalf("Broadcast 1: %v", err)
	}
	if b1.Seq != 1 {
		t.Fatalf("Broadcast 1 Seq = %d, want 1", b1.Seq)
	}
	savedCursor := b1.Seq

	for i := 2; i <= 4; i++ {
		b, err := c.Broadcast(ctx, "room:dispatch", "order.updated", map[string]any{"id": i})
		if err != nil {
			t.Fatalf("Broadcast %d: %v", i, err)
		}
		if b.Seq != int64(i) {
			t.Fatalf("Broadcast %d Seq = %d, want %d", i, b.Seq, i)
		}
	}

	var recovered []BroadcastReplayEvent
	seenSeqs := map[int64]bool{savedCursor: true}

	page1, err := c.ReplayChannel(ctx, "room:dispatch", savedCursor, 2)
	if err != nil {
		t.Fatalf("ReplayChannel page 1: %v", err)
	}
	if page1.Channel != "room:dispatch" || page1.SinceSeq != 1 || page1.LatestSeq != 4 || len(page1.Events) != 2 {
		t.Fatalf("unexpected page1 replay response: %+v", page1)
	}
	for _, ev := range page1.Events {
		if seenSeqs[ev.Seq] {
			t.Fatalf("duplicate seq %d in page 1", ev.Seq)
		}
		seenSeqs[ev.Seq] = true
		savedCursor = ev.Seq
		recovered = append(recovered, ev)
	}

	page2, err := c.ReplayChannel(ctx, "room:dispatch", savedCursor, 0)
	if err != nil {
		t.Fatalf("ReplayChannel page 2: %v", err)
	}
	if page2.SinceSeq != 3 || page2.LatestSeq != 4 || len(page2.Events) != 1 {
		t.Fatalf("unexpected page2 replay response: %+v", page2)
	}
	for _, ev := range page2.Events {
		if seenSeqs[ev.Seq] {
			t.Fatalf("duplicate seq %d in page 2", ev.Seq)
		}
		seenSeqs[ev.Seq] = true
		savedCursor = ev.Seq
		recovered = append(recovered, ev)
	}

	page3, err := c.ReplayChannel(ctx, "room:dispatch", savedCursor, 10)
	if err != nil {
		t.Fatalf("ReplayChannel page 3: %v", err)
	}
	if page3.Events == nil || len(page3.Events) != 0 || page3.LatestSeq != 4 {
		t.Fatalf("expected empty non-nil events at latest cursor, got %+v", page3)
	}

	if len(recovered) != 3 || recovered[0].Seq != 2 || recovered[1].Seq != 3 || recovered[2].Seq != 4 {
		t.Fatalf("expected recovered seqs [2 3 4] without duplicates, got %+v", recovered)
	}
	if recovered[0].Event != "order.updated" || recovered[0].CreatedAt != "2026-12-30T17:00:00Z" || string(recovered[0].Payload) != `{"id":2}` {
		t.Fatalf("unexpected recovered event[0]: %+v payload=%s", recovered[0], string(recovered[0].Payload))
	}

	mu.Lock()
	gotQueries := append([]string(nil), seenReplayURLs...)
	mu.Unlock()
	if len(gotQueries) != 3 || gotQueries[0] != "limit=2&since_seq=1" || gotQueries[1] != "since_seq=3" || gotQueries[2] != "limit=10&since_seq=4" {
		t.Fatalf("unexpected replay query strings: %v", gotQueries)
	}

	// 5. Null `events` array normalizes to non-nil empty slice.
	nullResp, err := c.ReplayChannel(ctx, "room:null-events", 0, 10)
	if err != nil {
		t.Fatalf("ReplayChannel(null-events): %v", err)
	}
	if nullResp.Events == nil || len(nullResp.Events) != 0 {
		t.Fatalf("expected non-nil empty Events slice when server returns events:null, got %#v", nullResp.Events)
	}

	// 6. HTTP 403 and 400 responses decode cleanly into *APIError.
	var apiErr *APIError
	if _, err := c.ReplayChannel(ctx, "private:denied", 0, 10); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 *APIError from ReplayChannel, got %v", err)
	}
	apiErr = nil
	if _, err := c.TrackPresenceWithTTL(ctx, "room:bad-ttl", "driver-7", map[string]any{}, 999); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 *APIError from TrackPresenceWithTTL, got %v", err)
	}

	// 7. Validation fail-closed checks (including single-dot "." channel rejection).
	if _, err := c.TrackPresenceWithTTL(ctx, "room:dispatch", "driver-7", map[string]any{}, 0); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for ttl=0, got %v", err)
	}
	if _, err := c.TrackPresenceWithTTL(ctx, "room:dispatch", "driver-7", map[string]any{}, -10); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative ttl, got %v", err)
	}
	if _, err := c.ReplayChannel(ctx, "room:dispatch", -1, 10); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative sinceSeq, got %v", err)
	}
	if _, err := c.ReplayChannel(ctx, "room:dispatch", 0, -5); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative limit, got %v", err)
	}
	for _, badChan := range []string{".", "../escape", "a..b", ""} {
		if _, err := c.ReplayChannel(ctx, badChan, 0, 10); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for ReplayChannel(%q), got %v", badChan, err)
		}
		if _, err := c.TrackPresence(ctx, badChan, "driver-7", map[string]any{}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for TrackPresence(%q), got %v", badChan, err)
		}
		if _, err := c.Broadcast(ctx, badChan, "ping", map[string]any{}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for Broadcast(%q), got %v", badChan, err)
		}
	}
}
