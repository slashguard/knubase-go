package knubase

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type k14MockRow struct {
	Table      string
	RecordID   string
	Count      int
	TxID       int64
	RevisionID int64
}

func startK14MultiFilterServer(t *testing.T, txOrder string, opaque bool) (*httptest.Server, func()) {
	t.Helper()

	initial := []k14MockRow{
		{Table: "north", RecordID: "r-north", Count: 1, TxID: 2, RevisionID: 1},
		{Table: "south", RecordID: "r-south", Count: 2, TxID: 2, RevisionID: 2},
	}
	var edits []k14MockRow
	if txOrder == "south_then_north" {
		edits = []k14MockRow{
			{Table: "south", RecordID: "r-south", Count: 10, TxID: 3, RevisionID: 3},
			{Table: "north", RecordID: "r-north", Count: 20, TxID: 4, RevisionID: 4},
		}
	} else {
		edits = []k14MockRow{
			{Table: "north", RecordID: "r-north", Count: 20, TxID: 3, RevisionID: 3},
			{Table: "south", RecordID: "r-south", Count: 10, TxID: 4, RevisionID: 4},
		}
	}

	var mu sync.Mutex
	committed := false

	tokenFor := func(rev int64) string {
		if !opaque {
			return ""
		}
		return fmt.Sprintf("kbcur.v1.go.%d.%d.sig", rev, rev)
	}
	parseFromRev := func(r *http.Request) int64 {
		if tok := strings.TrimSpace(r.URL.Query().Get("cursor")); strings.HasPrefix(tok, "kbcur.v1.go.") {
			parts := strings.Split(tok, ".")
			if len(parts) >= 4 {
				if v, err := strconv.ParseInt(parts[3], 10, 64); err == nil {
					return v
				}
			}
		}
		if v, err := strconv.ParseInt(r.URL.Query().Get("cursor_rev"), 10, 64); err == nil && v > 0 {
			return v
		}
		if v, err := strconv.ParseInt(r.URL.Query().Get("cursor_xid"), 10, 64); err == nil && v > 0 {
			return v
		}
		return 0
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		isCommitted := committed
		mu.Unlock()

		switch r.URL.Path {
		case "/v1/sync/push":
			_, _ = w.Write([]byte(`{"results":[],"server_now":"2026-12-31T03:00:00Z"}`))
		case "/v1/sync/pull":
			table := strings.TrimSpace(r.URL.Query().Get("table"))
			fromRev := parseFromRev(r)
			log := append([]k14MockRow(nil), initial...)
			if isCommitted {
				log = append(log, edits...)
			}
			changes := make([]SyncChange, 0)
			nextRev := fromRev
			for _, row := range log {
				if row.RevisionID <= fromRev {
					continue
				}
				if table != "" && row.Table != table {
					continue
				}
				changes = append(changes, SyncChange{
					RevisionID:   row.RevisionID,
					TxID:         row.TxID,
					TableName:    row.Table,
					RecordID:     row.RecordID,
					Op:           "update",
					RecordStatus: "active",
					ObservedAt:   "2026-12-31T03:00:00Z",
					Payload:      json.RawMessage(fmt.Sprintf(`{"count":%d}`, row.Count)),
				})
				nextRev = row.RevisionID
			}
			resp := SyncPullResponse{
				Changes:       changes,
				Cursor:        tokenFor(nextRev),
				NextCursorXID: nextRev,
				NextCursorRev: nextRev,
				SafeXMin:      1,
				HasMore:       false,
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	return srv, func() {
		mu.Lock()
		committed = true
		mu.Unlock()
	}
}

func TestK14_07_NormalizeSyncCursorScope(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   []string
		want string
	}{
		{nil, "*"},
		{[]string{""}, "*"},
		{[]string{"   "}, "*"},
		{[]string{"*"}, "*"},
		{[]string{" north "}, "north"},
		{[]string{"south", "north", "north"}, "north,south"},
		{[]string{" south , north "}, "north,south"},
		{[]string{"north", "*"}, "*"},
	}
	for _, tc := range cases {
		if got := NormalizeSyncCursorScope(tc.in...); got != tc.want {
			t.Errorf("NormalizeSyncCursorScope(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestK14_07_PerFilterScopedCursorsMatrix(t *testing.T) {
	t.Parallel()

	matrix := []struct {
		name        string
		txOrder     string
		filterOrder []string
		opaque      bool
	}{
		{"south_then_north__north_south_all__numeric", "south_then_north", []string{"north", "south", ""}, false},
		{"south_then_north__north_south_all__opaque", "south_then_north", []string{"north", "south", ""}, true},
		{"south_then_north__south_north_all__numeric", "south_then_north", []string{"south", "north", ""}, false},
		{"north_then_south__north_south_all__numeric", "north_then_south", []string{"north", "south", ""}, false},
		{"north_then_south__south_north_all__opaque", "north_then_south", []string{"south", "north", ""}, true},
	}

	readCount := func(t *testing.T, store *MemorySyncStore, table, recID string) int {
		t.Helper()
		rec, ok := store.Record(table, recID)
		if !ok {
			t.Fatalf("missing record %s/%s", table, recID)
		}
		var payload struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(rec.Payload, &payload); err != nil {
			t.Fatalf("unmarshal %s/%s payload: %v", table, recID, err)
		}
		return payload.Count
	}

	for _, tc := range matrix {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			srv, commitEdits := startK14MultiFilterServer(t, tc.txOrder, tc.opaque)
			client := New(srv.URL, "kb_sec_test")

			// Shared store bootstrapped at rev=2 (north=1, south=2).
			store := NewMemorySyncStore()
			bootCursor := SyncCursor{CursorXID: 2, CursorRev: 2}
			if tc.opaque {
				bootCursor.Cursor = "kbcur.v1.go.2.2.sig"
			}
			if err := store.SwapShadowSnapshot(ctx, []SyncChange{
				{RevisionID: 1, TxID: 2, TableName: "north", RecordID: "r-north", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"count":1}`)},
				{RevisionID: 2, TxID: 2, TableName: "south", RecordID: "r-south", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"count":2}`)},
			}, bootCursor); err != nil {
				t.Fatalf("SwapShadowSnapshot: %v", err)
			}

			commitEdits()

			// Run each filter client over the SAME shared store + empty repeat pull per filter.
			// Immediately assert Pulled == 1 AND updated row value BEFORE trailing unfiltered `*` pull!
			for _, tbl := range tc.filterOrder {
				sc, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
					DeviceID: "go-dev-shared",
					Table:    tbl,
				})
				if err != nil {
					t.Fatalf("NewOfflineSyncClient(%q): %v", tbl, err)
				}
				rep, err := sc.SyncOnce(ctx)
				if err != nil {
					t.Fatalf("SyncOnce(%q): %v", tbl, err)
				}
				switch tbl {
				case "north":
					if rep.Pulled != 1 {
						t.Fatalf("K14-07 REGRESSION: SyncOnce(north) pulled=%d, want 1", rep.Pulled)
					}
					if got := readCount(t, store, "north", "r-north"); got != 20 {
						t.Fatalf("K14-07 REGRESSION: immediate north count=%d, want 20", got)
					}
				case "south":
					if rep.Pulled != 1 {
						t.Fatalf("K14-07 REGRESSION: SyncOnce(south) pulled=%d, want 1", rep.Pulled)
					}
					if got := readCount(t, store, "south", "r-south"); got != 10 {
						t.Fatalf("K14-07 REGRESSION: immediate south count=%d, want 10", got)
					}
				}
				emptyRep, err := sc.SyncOnce(ctx)
				if err != nil {
					t.Fatalf("empty repeat SyncOnce(%q): %v", tbl, err)
				}
				if emptyRep.Pulled != 0 {
					t.Fatalf("empty repeat SyncOnce(%q) pulled=%d, want 0", tbl, emptyRep.Pulled)
				}
			}

			// Cache MUST match fresh snapshot (north=20, south=10).
			if got := readCount(t, store, "north", "r-north"); got != 20 {
				t.Fatalf("K14-07 REGRESSION: north count=%d, want 20", got)
			}
			if got := readCount(t, store, "south", "r-south"); got != 10 {
				t.Fatalf("K14-07 REGRESSION: south count=%d, want 10", got)
			}

			// Independent stores control.
			indNorth := NewMemorySyncStore()
			scNorth, _ := NewOfflineSyncClient(client, indNorth, OfflineSyncOptions{DeviceID: "ind-n", Table: "north"})
			if _, err := scNorth.SyncOnce(ctx); err != nil {
				t.Fatalf("indNorth SyncOnce: %v", err)
			}
			if got := readCount(t, indNorth, "north", "r-north"); got != 20 {
				t.Fatalf("indNorth count=%d, want 20", got)
			}

			indSouth := NewMemorySyncStore()
			scSouth, _ := NewOfflineSyncClient(client, indSouth, OfflineSyncOptions{DeviceID: "ind-s", Table: "south"})
			if _, err := scSouth.SyncOnce(ctx); err != nil {
				t.Fatalf("indSouth SyncOnce: %v", err)
			}
			if got := readCount(t, indSouth, "south", "r-south"); got != 10 {
				t.Fatalf("indSouth count=%d, want 10", got)
			}
		})
	}
}

func TestK14_07_PendingOutboxPreservedAcrossScopedCursorAndSnapshotReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := NewMemorySyncStore()
	if err := store.SaveCursor(ctx, SyncCursor{CursorXID: 2, CursorRev: 2}); err != nil {
		t.Fatalf("SaveCursor: %v", err)
	}
	if err := store.EnqueueMutation(ctx, SyncMutation{
		MutationID: "m-local-1",
		Table:      "drafts",
		RecordID:   "d-1",
		Op:         "insert",
		DeviceSeq:  1,
		Payload:    json.RawMessage(`{"note":"keep"}`),
	}); err != nil {
		t.Fatalf("EnqueueMutation: %v", err)
	}

	// Scoped save for north must NOT advance south or unfiltered (*), nor disturb outbox.
	if err := store.SaveCursorForScope(ctx, "north", SyncCursor{CursorXID: 4, CursorRev: 4}); err != nil {
		t.Fatalf("SaveCursorForScope(north): %v", err)
	}
	if got, _ := store.GetCursorForScope(ctx, "south"); got.CursorRev != 2 {
		t.Fatalf("south cursor = %+v, want rev 2", got)
	}
	if got, _ := store.GetCursor(ctx); got.CursorRev != 2 {
		t.Fatalf("unfiltered cursor = %+v, want rev 2", got)
	}
	if pending, _ := store.PendingMutations(ctx, 10); len(pending) != 1 {
		t.Fatalf("pending outbox count = %d, want 1", len(pending))
	}

	// SwapShadowSnapshot resets scoped cursors to new watermark while preserving pending outbox overlay.
	if err := store.SwapShadowSnapshot(ctx, nil, SyncCursor{CursorXID: 10, CursorRev: 10}); err != nil {
		t.Fatalf("SwapShadowSnapshot: %v", err)
	}
	if got, _ := store.GetCursorForScope(ctx, "north"); got.CursorRev != 10 {
		t.Fatalf("post-snapshot north cursor = %+v, want rev 10", got)
	}
	if pending, _ := store.PendingMutations(ctx, 10); len(pending) != 1 {
		t.Fatalf("post-snapshot pending outbox count = %d, want 1", len(pending))
	}
}
