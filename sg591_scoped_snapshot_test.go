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

type sg591RoundTripper struct {
	h http.HandlerFunc
}

func (rt sg591RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h(rec, req)
	return rec.Result(), nil
}

func TestSG591_ScopedShadowSnapshotPreservesUnrelatedTablesAndSiblingCursors(t *testing.T) {
	t.Parallel()

	// Verify ParseSyncScopeTables canonicalization.
	if got := ParseSyncScopeTables(); got != nil {
		t.Fatalf("ParseSyncScopeTables() = %v, want nil", got)
	}
	if got := ParseSyncScopeTables("*"); got != nil {
		t.Fatalf("ParseSyncScopeTables(*) = %v, want nil", got)
	}
	if got := ParseSyncScopeTables("north", "*"); got != nil {
		t.Fatalf("ParseSyncScopeTables(north, *) = %v, want nil", got)
	}
	gotTables := ParseSyncScopeTables("south", "north", "south")
	if len(gotTables) != 2 || gotTables[0] != "north" || gotTables[1] != "south" {
		t.Fatalf("ParseSyncScopeTables(south,north,south) = %v, want [north south]", gotTables)
	}

	type testCase struct {
		name         string
		primaryTable string
		siblingTable string
		opaque       bool
		emptyPrimary bool
	}

	matrix := []testCase{
		{name: "north_after_south_numeric", primaryTable: "north", siblingTable: "south", opaque: false, emptyPrimary: false},
		{name: "north_after_south_opaque", primaryTable: "north", siblingTable: "south", opaque: true, emptyPrimary: false},
		{name: "south_after_north_numeric", primaryTable: "south", siblingTable: "north", opaque: false, emptyPrimary: false},
		{name: "south_after_north_opaque_empty", primaryTable: "south", siblingTable: "north", opaque: true, emptyPrimary: true},
	}

	for _, tc := range matrix {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()

			var (
				mu            sync.Mutex
				lateSibling   bool
				armPrimary410 bool
			)
			tokenFor := func(xid, rev int64) string {
				if !tc.opaque {
					return ""
				}
				return fmt.Sprintf("kbcur.v1.gosg591.%d.%d.sig", xid, rev)
			}

			type row struct {
				table string
				id    string
				xid   int64
				rev   int64
				val   string
			}
			var baseRows []row
			for i := 1; i <= 6; i++ {
				baseRows = append(baseRows, row{
					table: tc.siblingTable,
					id:    fmt.Sprintf("%s-%d", tc.siblingTable, i),
					xid:   int64(100 + i),
					rev:   int64(i),
					val:   fmt.Sprintf("init-%d", i),
				})
			}
			baseRows = append(baseRows,
				row{table: "east", id: "east-1", xid: 110, rev: 7, val: "e1"},
				row{table: "east", id: "east-2", xid: 111, rev: 8, val: "e2"},
			)

			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/v1/sync/push" {
					var req SyncPushRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					results := make([]SyncPushResult, 0, len(req.Mutations))
					for i, m := range req.Mutations {
						results = append(results, SyncPushResult{
							MutationID: m.MutationID,
							Status:     "applied",
							RevisionID: int64(900 + i),
						})
					}
					_ = json.NewEncoder(w).Encode(SyncPushResponse{Results: results, ServerNow: "2026-12-31T04:00:00Z"})
					return
				}
				if r.URL.Path == "/v1/sync/pull" {
					tbl := strings.TrimSpace(r.URL.Query().Get("table"))
					mu.Lock()
					if armPrimary410 && tbl == tc.primaryTable {
						armPrimary410 = false
						mu.Unlock()
						w.WriteHeader(http.StatusGone)
						_ = json.NewEncoder(w).Encode(map[string]any{
							"error":                "resync_required",
							"min_valid_cursor_xid": 300,
						})
						return
					}
					hasLate := lateSibling
					mu.Unlock()

					var fromXID, fromRev int64
					if tok := r.URL.Query().Get("cursor"); strings.HasPrefix(tok, "kbcur.v1.gosg591.") {
						parts := strings.Split(tok, ".")
						if len(parts) >= 5 {
							fromXID, _ = strconv.ParseInt(parts[3], 10, 64)
							fromRev, _ = strconv.ParseInt(parts[4], 10, 64)
						}
					} else {
						fromXID, _ = strconv.ParseInt(r.URL.Query().Get("cursor_xid"), 10, 64)
						fromRev, _ = strconv.ParseInt(r.URL.Query().Get("cursor_rev"), 10, 64)
					}

					rows := append([]row(nil), baseRows...)
					if hasLate {
						rows = append(rows, row{
							table: tc.siblingTable,
							id:    tc.siblingTable + "-7",
							xid:   150, // strictly below primaryTable's 251 watermark!
							rev:   9,
							val:   "late-below-primary-xid",
						})
					}
					var changes []SyncChange
					nextXID, nextRev := fromXID, fromRev
					for _, rr := range rows {
						if tbl != "" && rr.table != tbl {
							continue
						}
						if rr.xid > fromXID || (rr.xid == fromXID && rr.rev > fromRev) {
							changes = append(changes, SyncChange{
								RevisionID:   rr.rev,
								TxID:         rr.xid,
								TableName:    rr.table,
								RecordID:     rr.id,
								Op:           "insert",
								RecordStatus: "active",
								Payload:      json.RawMessage(fmt.Sprintf(`{"val":%q}`, rr.val)),
							})
							nextXID, nextRev = rr.xid, rr.rev
						}
					}
					_ = json.NewEncoder(w).Encode(SyncPullResponse{
						Changes:       changes,
						Cursor:        tokenFor(nextXID, nextRev),
						NextCursorXID: nextXID,
						NextCursorRev: nextRev,
						SafeXMin:      1,
						HasMore:       false,
					})
					return
				}
				http.NotFound(w, r)
			})

			client := New("https://sync.sg591.test", "kb_sec_test", WithHTTPClient(&http.Client{
				Transport: sg591RoundTripper{h: handler},
			}))
			store := NewMemorySyncStore()

			// 1. Sibling syncs 6 rows into the shared store.
			siblingSync, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
				DeviceID: "go-sg591",
				Table:    tc.siblingTable,
			})
			if err != nil {
				t.Fatalf("NewOfflineSyncClient(sibling): %v", err)
			}
			rep1, err := siblingSync.SyncOnce(ctx)
			if err != nil || rep1.Pulled != 6 {
				t.Fatalf("sibling initial SyncOnce: rep=%+v err=%v", rep1, err)
			}
			if got := len(store.ListRecords(tc.siblingTable)); got != 6 {
				t.Fatalf("sibling initial row count = %d, want 6", got)
			}

			// Enqueue pending local edits on unrelated 'drafts' AND on primaryTable.
			_ = store.EnqueueMutation(ctx, SyncMutation{
				MutationID: "m-draft-1",
				Table:      "drafts",
				RecordID:   "d-1",
				Op:         "insert",
				DeviceSeq:  1,
				Payload:    json.RawMessage(`{"keep":true}`),
			})
			_ = store.EnqueueMutation(ctx, SyncMutation{
				MutationID: "m-prim-1",
				Table:      tc.primaryTable,
				RecordID:   "p-local-1",
				Op:         "insert",
				DeviceSeq:  2,
				Payload:    json.RawMessage(`{"keep_prim":true}`),
			})

			// 2. Filtered SwapShadowSnapshotForScope(primaryTable) at xid=251, rev=11.
			var primarySnap []SyncChange
			if !tc.emptyPrimary {
				primarySnap = []SyncChange{
					{RevisionID: 10, TxID: 250, TableName: tc.primaryTable, RecordID: tc.primaryTable + "-1", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"val":"p1"}`)},
					{RevisionID: 11, TxID: 251, TableName: tc.primaryTable, RecordID: tc.primaryTable + "-2", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"val":"p2"}`)},
				}
			}
			if err := store.SwapShadowSnapshotForScope(ctx, tc.primaryTable, primarySnap, SyncCursor{
				CursorXID: 251,
				CursorRev: 11,
				Cursor:    tokenFor(251, 11),
			}); err != nil {
				t.Fatalf("SwapShadowSnapshotForScope(%s): %v", tc.primaryTable, err)
			}

			// NEGATIVE MUTANT / REGRESSION ASSERTIONS:
			// (a) Sibling retains ALL 6 rows!
			if got := len(store.ListRecords(tc.siblingTable)); got != 6 {
				t.Fatalf("SG-591 REGRESSION: %s rows wiped to %d after filtered %s snapshot", tc.siblingTable, got, tc.primaryTable)
			}
			// (b) Both pending outbox edits (drafts & primaryTable) remain intact and visible!
			if pending, _ := store.PendingMutations(ctx, 10); len(pending) != 2 {
				t.Fatalf("pending outbox = %d, want 2", len(pending))
			}
			if _, ok := store.Record("drafts", "d-1"); !ok {
				t.Fatalf("unrelated drafts pending record lost")
			}
			if _, ok := store.Record(tc.primaryTable, "p-local-1"); !ok {
				t.Fatalf("primaryTable pending overlay lost")
			}
			// (c) Sibling cursor untouched (106), '*' untouched (0), unseen 'east' NOT poisoned (0)!
			if got, _ := store.GetCursorForScope(ctx, tc.siblingTable); got.CursorXID != 106 {
				t.Fatalf("sibling cursor poisoned: got %+v, want xid=106", got)
			}
			if got, _ := store.GetCursor(ctx); got.CursorXID != 0 {
				t.Fatalf("unfiltered '*' cursor polluted: got %+v, want xid=0", got)
			}
			if got, _ := store.GetCursorForScope(ctx, "east"); got.CursorXID != 0 {
				t.Fatalf("unseen 'east' cursor poisoned: got %+v, want xid=0", got)
			}
			if got, _ := store.GetCursorForScope(ctx, tc.primaryTable); got.CursorXID != 251 {
				t.Fatalf("primary cursor = %+v, want xid=251", got)
			}

			// 3. Commit late sibling row at xid=150 (< 251) -> sibling.SyncOnce() MUST receive it!
			mu.Lock()
			lateSibling = true
			mu.Unlock()
			rep2, err := siblingSync.SyncOnce(ctx)
			if err != nil || rep2.Pulled != 1 {
				t.Fatalf("late sibling SyncOnce: rep=%+v err=%v (want Pulled=1)", rep2, err)
			}
			if got := len(store.ListRecords(tc.siblingTable)); got != 7 {
				t.Fatalf("sibling row count after late pull = %d, want 7", got)
			}

			// Unseen 'east' pulls both rows from xid=0.
			eastSync, _ := NewOfflineSyncClient(client, store, OfflineSyncOptions{
				DeviceID: "go-sg591",
				Table:    "east",
			})
			eastRep, err := eastSync.SyncOnce(ctx)
			if err != nil || eastRep.Pulled != 2 {
				t.Fatalf("east SyncOnce: rep=%+v err=%v (want Pulled=2)", eastRep, err)
			}

			// 4. Filtered 410 Gone resync on primaryTable preserves sibling (7 rows) & east (2 rows)!
			mu.Lock()
			armPrimary410 = true
			mu.Unlock()
			primarySync, _ := NewOfflineSyncClient(client, store, OfflineSyncOptions{
				DeviceID: "go-sg591",
				Table:    tc.primaryTable,
				OnResyncRequired: func(_ context.Context, _ int64) (SyncSnapshot, error) {
					return SyncSnapshot{
						Changes: []SyncChange{
							{RevisionID: 20, TxID: 300, TableName: tc.primaryTable, RecordID: tc.primaryTable + "-resynced", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"val":"after410"}`)},
						},
						Cursor: SyncCursor{CursorXID: 300, CursorRev: 20, Cursor: tokenFor(300, 20)},
					}, nil
				},
			})
			resyncRep, err := primarySync.SyncOnce(ctx)
			if err != nil || !resyncRep.Resynced {
				t.Fatalf("primary 410 resync: rep=%+v err=%v", resyncRep, err)
			}
			if got := len(store.ListRecords(tc.siblingTable)); got != 7 {
				t.Fatalf("SG-591 REGRESSION: 410 resync on %s wiped %s rows to %d", tc.primaryTable, tc.siblingTable, got)
			}
			if got := len(store.ListRecords("east")); got != 2 {
				t.Fatalf("SG-591 REGRESSION: 410 resync on %s wiped east rows to %d", tc.primaryTable, got)
			}
			primaryRows := store.ListRecords(tc.primaryTable)
			if len(primaryRows) != 1 || primaryRows[0].RecordID != tc.primaryTable+"-resynced" {
				t.Fatalf("SG-591 REGRESSION: 410 resync did not replace stale %s rows: got %+v", tc.primaryTable, primaryRows)
			}
			if got, _ := store.GetCursorForScope(ctx, tc.siblingTable); got.CursorXID != 150 {
				t.Fatalf("sibling cursor altered by 410 resync: %+v", got)
			}
			if got, _ := store.GetCursorForScope(ctx, tc.primaryTable); got.CursorXID != 300 {
				t.Fatalf("primary cursor after 410 resync: %+v, want 300", got)
			}
			if got, _ := store.GetCursor(ctx); got.CursorXID != 0 {
				t.Fatalf("unfiltered '*' cursor polluted by 410 resync: %+v", got)
			}

			// 5. POSITIVE CONTROL: Unfiltered SwapShadowSnapshot ("*") resets all tables and updates "*".
			if err := store.SwapShadowSnapshot(ctx, []SyncChange{
				{RevisionID: 25, TxID: 400, TableName: "fresh_only", RecordID: "f-1", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"ok":true}`)},
			}, SyncCursor{CursorXID: 400, CursorRev: 25, Cursor: tokenFor(400, 25)}); err != nil {
				t.Fatalf("unfiltered SwapShadowSnapshot: %v", err)
			}
			if got := len(store.ListRecords(tc.siblingTable)); got != 0 {
				t.Fatalf("unfiltered SwapShadowSnapshot did not reset %s (remaining %d)", tc.siblingTable, got)
			}
			if got := len(store.ListRecords("fresh_only")); got != 1 {
				t.Fatalf("unfiltered SwapShadowSnapshot missing fresh_only row")
			}
			if got, _ := store.GetCursor(ctx); got.CursorXID != 400 {
				t.Fatalf("unfiltered cursor = %+v, want 400", got)
			}
			if got, _ := store.GetCursorForScope(ctx, "west"); got.CursorXID != 400 {
				t.Fatalf("unseen west after unfiltered reset = %+v, want 400", got)
			}
		})
	}
}

func TestSG591_LengthPrefixedBaselineRollbackAndOutOfScopeFilter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := NewMemorySyncStore()

	// Seed an existing row on unrelated 'south' and pending local inserts on BOTH 'north' (r-1) and 'south' (s-local).
	if err := store.ApplyRemoteChanges(ctx, []SyncChange{
		{RevisionID: 1, TxID: 10, TableName: "south", RecordID: "s-keep", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"keep"}`)},
	}); err != nil {
		t.Fatalf("seed south: %v", err)
	}
	if err := store.EnqueueMutation(ctx, SyncMutation{
		MutationID: "m-north-ins",
		Table:      "north",
		RecordID:   "r-1",
		Op:         "insert",
		DeviceSeq:  1,
		Payload:    json.RawMessage(`{"v":"local-insert"}`),
	}); err != nil {
		t.Fatalf("enqueue north insert: %v", err)
	}
	if err := store.EnqueueMutation(ctx, SyncMutation{
		MutationID: "m-south-ins",
		Table:      "south",
		RecordID:   "s-local",
		Op:         "insert",
		DeviceSeq:  2,
		Payload:    json.RawMessage(`{"v":"south-local"}`),
	}); err != nil {
		t.Fatalf("enqueue south insert: %v", err)
	}

	// Filtered 'north' snapshot contains ("north", "r-1") PLUS out-of-scope ("south", "s-keep") overwrite and empty keys.
	if err := store.SwapShadowSnapshotForScope(ctx, "north", []SyncChange{
		{RevisionID: 10, TxID: 50, TableName: "north", RecordID: "r-1", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"server-snapshot"}`)},
		{RevisionID: 99, TxID: 99, TableName: "south", RecordID: "s-keep", Op: "update", RecordStatus: "active", Payload: json.RawMessage(`{"v":"poisoned"}`)},
		{RevisionID: 99, TxID: 99, TableName: "", RecordID: "bad-1", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{}`)},
		{RevisionID: 99, TxID: 99, TableName: "north", RecordID: "", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{}`)},
	}, SyncCursor{CursorXID: 50, CursorRev: 10}); err != nil {
		t.Fatalf("SwapShadowSnapshotForScope(north): %v", err)
	}

	// Out-of-scope and empty-key rows MUST be ignored.
	if southKeep, ok := store.Record("south", "s-keep"); !ok || string(southKeep.Payload) != `{"v":"keep"}` {
		t.Fatalf("out-of-scope snapshot row overwrote south/s-keep: ok=%v rec=%+v", ok, southKeep)
	}
	if _, ok := store.Record("", "bad-1"); ok {
		t.Fatalf("empty table_name snapshot row was not skipped")
	}
	if _, ok := store.Record("north", ""); ok {
		t.Fatalf("empty record_id snapshot row was not skipped")
	}

	// Rejecting the pending local insert on ("north", "r-1") without WinningPayload MUST revert
	// to the refreshed snapshot row (NOT delete it!).
	evt, err := store.SettlePushResult(ctx, "m-north-ins", SyncPushResult{
		MutationID: "m-north-ins",
		Status:     "rejected_server_authoritative",
	})
	if err != nil || evt == nil {
		t.Fatalf("expected conflict event for rejected m-north-ins: evt=%+v err=%v", evt, err)
	}
	if evt.Resolution != "reverted" {
		t.Fatalf("unexpected resolution=%q, want reverted", evt.Resolution)
	}
	reverted, exists := store.Record("north", "r-1")
	if !exists || string(reverted.Payload) != `{"v":"server-snapshot"}` || reverted.RevisionID != 10 {
		t.Fatalf("SG-591 REGRESSION: rejected north/r-1 did not revert to snapshot row: exists=%v rec=%+v", exists, reverted)
	}

	// Unrelated pending insert on ("south", "s-local") kept its nil baseline, so rejection deletes it cleanly.
	if southEvt, southErr := store.SettlePushResult(ctx, "m-south-ins", SyncPushResult{
		MutationID: "m-south-ins",
		Status:     "rejected_server_authoritative",
	}); southErr != nil || southEvt == nil {
		t.Fatalf("expected conflict event for rejected m-south-ins: evt=%+v err=%v", southEvt, southErr)
	}
	if _, exists := store.Record("south", "s-local"); exists {
		t.Fatalf("unrelated south/s-local should be deleted on rejection of nil baseline")
	}
}

func TestSG591_MultiTableScopeSwap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := NewMemorySyncStore()
	_ = store.ApplyRemoteChanges(ctx, []SyncChange{
		{RevisionID: 1, TxID: 10, TableName: "north", RecordID: "n-old", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"old"}`)},
		{RevisionID: 2, TxID: 11, TableName: "south", RecordID: "s-old", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"old"}`)},
		{RevisionID: 3, TxID: 12, TableName: "east", RecordID: "e-keep", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"keep"}`)},
	})
	_ = store.SaveCursorForScope(ctx, "east", SyncCursor{CursorXID: 12, CursorRev: 3})

	if err := store.SwapShadowSnapshotForScope(ctx, "south,north", []SyncChange{
		{RevisionID: 20, TxID: 200, TableName: "north", RecordID: "n-new", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"new"}`)},
		{RevisionID: 21, TxID: 201, TableName: "south", RecordID: "s-new", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"new"}`)},
		{RevisionID: 22, TxID: 202, TableName: "east", RecordID: "e-poison", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"bad"}`)},
	}, SyncCursor{CursorXID: 201, CursorRev: 21}); err != nil {
		t.Fatalf("SwapShadowSnapshotForScope(south,north): %v", err)
	}

	if rows := store.ListRecords("north"); len(rows) != 1 || rows[0].RecordID != "n-new" {
		t.Fatalf("north rows = %+v, want [n-new]", rows)
	}
	if rows := store.ListRecords("south"); len(rows) != 1 || rows[0].RecordID != "s-new" {
		t.Fatalf("south rows = %+v, want [s-new]", rows)
	}
	if rows := store.ListRecords("east"); len(rows) != 1 || rows[0].RecordID != "e-keep" {
		t.Fatalf("east rows = %+v, want [e-keep]", rows)
	}
	if got, _ := store.GetCursorForScope(ctx, "north,south"); got.CursorXID != 201 {
		t.Fatalf("north,south cursor = %+v, want 201", got)
	}
	if got, _ := store.GetCursorForScope(ctx, "north"); got.CursorXID != 201 {
		t.Fatalf("north cursor = %+v, want 201", got)
	}
	if got, _ := store.GetCursorForScope(ctx, "south"); got.CursorXID != 201 {
		t.Fatalf("south cursor = %+v, want 201", got)
	}
	if got, _ := store.GetCursorForScope(ctx, "east"); got.CursorXID != 12 {
		t.Fatalf("east cursor = %+v, want 12", got)
	}
	if got, _ := store.GetCursor(ctx); got.CursorXID != 0 {
		t.Fatalf("unfiltered * cursor = %+v, want 0", got)
	}
}
