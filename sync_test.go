package knubase

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var uuidv7Regexp = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func extractUUIDv7UnixMs(t *testing.T, id string) int64 {
	t.Helper()
	hexTs := strings.ReplaceAll(id[:13], "-", "")
	ms, err := strconv.ParseInt(hexTs, 16, 64)
	if err != nil {
		t.Fatalf("parse UUIDv7 timestamp from %q: %v", id, err)
	}
	return ms
}

func TestGenerateUUIDv7_RFC9562FormatMonotonicAndTimestamp(t *testing.T) {
	t.Parallel()

	beforeMs := time.Now().UnixMilli()
	const sequentialCount = 10_000
	seen := make(map[string]struct{}, sequentialCount)
	prev := ""
	for i := 0; i < sequentialCount; i++ {
		id, err := GenerateUUIDv7()
		if err != nil {
			t.Fatalf("GenerateUUIDv7()[%d] failed: %v", i, err)
		}
		if !uuidv7Regexp.MatchString(id) {
			t.Fatalf("expected RFC 9562 UUIDv7 format, got %q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate UUIDv7 generated at index %d: %q", i, id)
		}
		seen[id] = struct{}{}
		if prev != "" && id <= prev {
			t.Fatalf("UUIDv7 not strictly monotonically increasing at index %d: prev=%q cur=%q", i, prev, id)
		}
		prev = id
	}
	afterMs := time.Now().UnixMilli()

	// Verify timestamp extractability (allowing small +ms rollover headroom for 10k calls).
	lastMs := extractUUIDv7UnixMs(t, prev)
	if lastMs < beforeMs || lastMs > afterMs+20 {
		t.Fatalf("extracted UUIDv7 timestamp %d outside expected window [%d, %d]", lastMs, beforeMs, afterMs+20)
	}

	// Verify deterministic 12-bit counter wrap at 4095 increments timestamp by +1ms (matching PG18).
	frozenMs := int64(1_765_000_000_000)
	gen := &uuidv7Generator{
		nowMs:  func() int64 { return frozenMs },
		randFn: rand.Read,
	}
	firstFrozen, err := gen.generate()
	if err != nil {
		t.Fatalf("frozen generate #0: %v", err)
	}
	prevFrozen := firstFrozen
	for i := 1; i < 5000; i++ {
		cur, err := gen.generate()
		if err != nil {
			t.Fatalf("frozen generate #%d: %v", i, err)
		}
		if !uuidv7Regexp.MatchString(cur) {
			t.Fatalf("frozen UUIDv7 invalid format: %q", cur)
		}
		if cur <= prevFrozen {
			t.Fatalf("frozen UUIDv7 not strictly increasing at %d: prev=%q cur=%q", i, prevFrozen, cur)
		}
		prevFrozen = cur
	}
	wrappedMs := extractUUIDv7UnixMs(t, prevFrozen)
	if wrappedMs <= frozenMs {
		t.Fatalf("expected 12-bit counter wrap across 5000 same-ms calls to advance timestamp past %d, got %d", frozenMs, wrappedMs)
	}

	// Verify concurrency safety across 10,000 parallel calls (uniqueness + valid RFC 9562 format).
	const workers = 10
	const perWorker = 1000
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		all = make(map[string]struct{}, workers*perWorker)
	)
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			local := make([]string, 0, perWorker)
			for i := 0; i < perWorker; i++ {
				id, err := GenerateUUIDv7()
				if err != nil {
					t.Errorf("concurrent GenerateUUIDv7: %v", err)
					return
				}
				if !uuidv7Regexp.MatchString(id) {
					t.Errorf("concurrent UUIDv7 invalid format: %q", id)
					return
				}
				local = append(local, id)
			}
			mu.Lock()
			for _, id := range local {
				if _, dup := all[id]; dup {
					t.Errorf("concurrent duplicate UUIDv7: %q", id)
				}
				all[id] = struct{}{}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(all) != workers*perWorker {
		t.Fatalf("expected %d unique concurrent UUIDv7s, got %d", workers*perWorker, len(all))
	}
}

func TestOfflineSyncClient_EnqueueDefaultsToUUIDv7(t *testing.T) {
	t.Parallel()

	store := NewMemorySyncStore()
	client := New("http://127.0.0.1:1", "kb_pub_uuidv7_default")
	syncClient, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
		DeviceID: "scanner-uuidv7-01",
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient: %v", err)
	}

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := syncClient.EnqueueLocalMutation(ctx, SyncMutation{
			Table:      "tools",
			NaturalKey: fmt.Sprintf("EPC-AUTO-%d", i),
			Op:         "insert",
			Payload:    json.RawMessage(`{"auto":true}`),
		}); err != nil {
			t.Fatalf("EnqueueLocalMutation #%d: %v", i, err)
		}
	}

	pending, err := store.PendingMutations(ctx, 10)
	if err != nil {
		t.Fatalf("PendingMutations: %v", err)
	}
	if len(pending) != 3 {
		t.Fatalf("expected 3 pending mutations, got %d", len(pending))
	}
	for i, m := range pending {
		if !uuidv7Regexp.MatchString(m.MutationID) {
			t.Fatalf("pending[%d].MutationID = %q, want RFC 9562 UUIDv7", i, m.MutationID)
		}
		if !uuidv7Regexp.MatchString(m.RecordID) {
			t.Fatalf("pending[%d].RecordID = %q, want RFC 9562 UUIDv7", i, m.RecordID)
		}
		if i > 0 && m.RecordID <= pending[i-1].RecordID {
			t.Fatalf("expected monotonic default RecordID: %q <= %q", m.RecordID, pending[i-1].RecordID)
		}
	}
}

func TestSQLCipherHelpers_RawKeyInitPragmasAndCrashSafeRotate(t *testing.T) {
	t.Parallel()

	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(i + 1)
	}
	expectedHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

	// FormatSQLCipherRawKey
	pragma, err := FormatSQLCipherRawKey(dek)
	if err != nil {
		t.Fatalf("FormatSQLCipherRawKey failed: %v", err)
	}
	wantKeyPragma := fmt.Sprintf(`PRAGMA key = "x'%s'";`, expectedHex)
	if pragma != wantKeyPragma {
		t.Fatalf("unexpected raw key pragma:\n got: %s\nwant: %s", pragma, wantKeyPragma)
	}

	// Reject wrong lengths and all-zero DEK
	for _, bad := range [][]byte{nil, make([]byte, 16), make([]byte, 31), make([]byte, 33), make([]byte, 32)} {
		if _, err := FormatSQLCipherRawKey(bad); !errors.Is(err, ErrInvalidSQLCipherKey) {
			t.Fatalf("expected ErrInvalidSQLCipherKey for len=%d, got %v", len(bad), err)
		}
	}

	// SQLCipherInitPragmas
	pragmas, err := SQLCipherInitPragmas(dek)
	if err != nil {
		t.Fatalf("SQLCipherInitPragmas failed: %v", err)
	}
	wantPragmas := []string{
		wantKeyPragma,
		"PRAGMA cipher_compatibility = 4;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = FULL;",
		"PRAGMA foreign_keys = ON;",
	}
	if len(pragmas) != len(wantPragmas) {
		t.Fatalf("expected %d init pragmas, got %d", len(wantPragmas), len(pragmas))
	}
	for i := range wantPragmas {
		if pragmas[i] != wantPragmas[i] {
			t.Fatalf("pragma[%d] mismatch:\n got: %s\nwant: %s", i, pragmas[i], wantPragmas[i])
		}
	}

	// SQLCipherCrashSafeRotateSQL (2-arg form emits explicit user_version & application_id pragmas)
	rotateSQL, err := SQLCipherCrashSafeRotateSQL("/var/lib/knubase/it's-new.db", dek)
	if err != nil {
		t.Fatalf("SQLCipherCrashSafeRotateSQL failed: %v", err)
	}
	if strings.Contains(strings.ToLower(rotateSQL), "pragma rekey ") || strings.Contains(strings.ToLower(rotateSQL), "pragma rekey=") {
		t.Fatalf("rotation SQL must never use power-loss-unsafe PRAGMA rekey: %s", rotateSQL)
	}
	wantRotate := strings.Join([]string{
		fmt.Sprintf(`ATTACH DATABASE '/var/lib/knubase/it''s-new.db' AS rekeyed KEY "x'%s'";`, expectedHex),
		"SELECT sqlcipher_export('rekeyed');",
		"PRAGMA rekeyed.user_version = 0;",
		"PRAGMA rekeyed.application_id = 0;",
		"DETACH DATABASE rekeyed;",
	}, "\n")
	if rotateSQL != wantRotate {
		t.Fatalf("unexpected rotation SQL:\n got:\n%s\nwant:\n%s", rotateSQL, wantRotate)
	}

	// SQLCipherCrashSafeRotateSQL (3-arg form preserves explicit non-zero SQLite header markers, L33)
	rotateWithMarkers, err := SQLCipherCrashSafeRotateSQL("/var/lib/knubase/rotated.db", dek, SQLCipherDatabaseMarkers{
		UserVersion:   14,
		ApplicationID: 0x4b4e5542,
	})
	if err != nil {
		t.Fatalf("SQLCipherCrashSafeRotateSQL(markers) failed: %v", err)
	}
	wantMarkers := strings.Join([]string{
		fmt.Sprintf(`ATTACH DATABASE '/var/lib/knubase/rotated.db' AS rekeyed KEY "x'%s'";`, expectedHex),
		"SELECT sqlcipher_export('rekeyed');",
		"PRAGMA rekeyed.user_version = 14;",
		"PRAGMA rekeyed.application_id = 1263424834;",
		"DETACH DATABASE rekeyed;",
	}, "\n")
	if rotateWithMarkers != wantMarkers {
		t.Fatalf("unexpected marker rotation SQL:\n got:\n%s\nwant:\n%s", rotateWithMarkers, wantMarkers)
	}

	// Reject multiple marker structs fail-closed
	if _, err := SQLCipherCrashSafeRotateSQL("/tmp/a.db", dek, SQLCipherDatabaseMarkers{}, SQLCipherDatabaseMarkers{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for >1 markers, got %v", err)
	}

	// Reject empty or control-char path
	if _, err := SQLCipherCrashSafeRotateSQL("", dek); !errors.Is(err, ErrInvalidSQLCipherPath) {
		t.Fatalf("expected ErrInvalidSQLCipherPath for empty path, got %v", err)
	}
	if _, err := SQLCipherCrashSafeRotateSQL("/tmp/evil\n.db", dek); !errors.Is(err, ErrInvalidSQLCipherPath) {
		t.Fatalf("expected ErrInvalidSQLCipherPath for control-char path, got %v", err)
	}
}

func TestOfflineSyncClient_PushBatchingCanonicalRemapAndIdempotency(t *testing.T) {
	t.Parallel()

	canonicalID, err := GenerateUUIDv7()
	if err != nil {
		t.Fatalf("GenerateUUIDv7(canonical): %v", err)
	}
	provisionalID, err := GenerateUUIDv7()
	if err != nil {
		t.Fatalf("GenerateUUIDv7(provisional): %v", err)
	}

	var (
		mu         sync.Mutex
		batchSizes []int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sync/push":
			var req SyncPushRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode push request: %v", err)
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			batchSizes = append(batchSizes, len(req.Mutations))
			mu.Unlock()

			results := make([]SyncPushResult, 0, len(req.Mutations))
			for i, m := range req.Mutations {
				switch m.MutationID {
				case "mut-0":
					results = append(results, SyncPushResult{
						MutationID:  m.MutationID,
						Status:      "merged_into_canonical",
						CanonicalID: canonicalID,
						RevisionID:  int64(i + 1),
					})
				case "mut-1":
					results = append(results, SyncPushResult{
						MutationID:  m.MutationID,
						Status:      "already_applied",
						CanonicalID: m.RecordID,
						RevisionID:  int64(i + 1),
					})
				default:
					results = append(results, SyncPushResult{
						MutationID:  m.MutationID,
						Status:      "applied",
						CanonicalID: m.RecordID,
						RevisionID:  int64(i + 1),
					})
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncPushResponse{
				Results:   results,
				ServerNow: time.Now().UTC().Format(time.RFC3339),
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync/pull":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncPullResponse{
				Changes:       []SyncChange{},
				NextCursorXID: 100,
				NextCursorRev: 205,
				SafeXMin:      101,
				HasMore:       false,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := New(srv.URL, "kb_pub_sync_test_key", WithTenantSlug("itsware"))
	store := NewMemorySyncStore()
	syncClient, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
		DeviceID:     "cabinet-01",
		DeviceBootID: "boot-abc",
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient failed: %v", err)
	}

	ctx := context.Background()
	for i := 0; i < 205; i++ {
		recID, err := GenerateUUIDv7()
		if err != nil {
			t.Fatalf("GenerateUUIDv7(%d): %v", i, err)
		}
		naturalKey := fmt.Sprintf("EPC-%04d", i)
		if i == 0 {
			recID = provisionalID
			naturalKey = "EPC-9901"
		}
		err = syncClient.EnqueueLocalMutation(ctx, SyncMutation{
			MutationID:   fmt.Sprintf("mut-%d", i),
			Table:        "tools",
			RecordID:     recID,
			NaturalKey:   naturalKey,
			Op:           "insert",
			RecordStatus: "active",
			Payload:      json.RawMessage(fmt.Sprintf(`{"epc":%q,"checked_out":true}`, naturalKey)),
		})
		if err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}

	report, err := syncClient.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce failed: %v", err)
	}

	mu.Lock()
	gotBatches := append([]int(nil), batchSizes...)
	mu.Unlock()
	if len(gotBatches) != 2 || gotBatches[0] != 200 || gotBatches[1] != 5 {
		t.Fatalf("expected push batches [200 5], got %v", gotBatches)
	}
	if report.Pushed != 205 || report.Merged != 1 || report.AlreadyApplied != 1 || report.Applied != 203 {
		t.Fatalf("unexpected sync report: %+v", report)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("expected empty outbox, got %d pending", store.PendingCount())
	}

	// Verify provisional PK was remapped to canonicalID in local store.
	if _, ok := store.Record("tools", provisionalID); ok {
		t.Fatalf("expected provisional record ID %s to be removed after canonical remap", provisionalID)
	}
	rec, ok := store.Record("tools", canonicalID)
	if !ok {
		t.Fatalf("expected remapped canonical record %s to exist in local store", canonicalID)
	}
	if rec.NaturalKey != "EPC-9901" {
		t.Fatalf("unexpected natural key on remapped record: %+v", rec)
	}
}

func TestOfflineSyncClient_PullCursorAdvancementAndPagination(t *testing.T) {
	t.Parallel()

	var pullCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/sync/pull" {
			http.NotFound(w, r)
			return
		}
		call := pullCalls.Add(1)
		q := r.URL.Query()
		if q.Get("table") != "tools" {
			t.Errorf("expected table=tools, got %q", q.Get("table"))
		}

		w.Header().Set("Content-Type", "application/json")
		switch call {
		case 1:
			if q.Get("cursor_xid") != "0" || q.Get("cursor_rev") != "0" {
				t.Errorf("unexpected initial cursor: xid=%s rev=%s", q.Get("cursor_xid"), q.Get("cursor_rev"))
			}
			_ = json.NewEncoder(w).Encode(SyncPullResponse{
				Changes: []SyncChange{
					{
						RevisionID:   10,
						TxID:         500,
						TableName:    "tools",
						RecordID:     "01951111-1111-7111-8111-111111111111",
						NaturalKey:   "EPC-1001",
						Op:           "insert",
						RecordStatus: "active",
						Payload:      json.RawMessage(`{"location":"bay-1"}`),
					},
				},
				NextCursorXID: 500,
				NextCursorRev: 10,
				SafeXMin:      505,
				HasMore:       true,
			})
		case 2:
			if q.Get("cursor_xid") != "500" || q.Get("cursor_rev") != "10" {
				t.Errorf("unexpected second page cursor: xid=%s rev=%s", q.Get("cursor_xid"), q.Get("cursor_rev"))
			}
			_ = json.NewEncoder(w).Encode(SyncPullResponse{
				Changes: []SyncChange{
					{
						RevisionID:   11,
						TxID:         502,
						TableName:    "tools",
						RecordID:     "01952222-2222-7222-8222-222222222222",
						NaturalKey:   "EPC-1002",
						Op:           "update",
						RecordStatus: "active",
						Payload:      json.RawMessage(`{"location":"bay-2"}`),
					},
				},
				NextCursorXID: 502,
				NextCursorRev: 11,
				SafeXMin:      505,
				HasMore:       false,
			})
		default:
			t.Errorf("unexpected extra pull call %d", call)
			http.Error(w, "too many calls", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := New(srv.URL, "kb_pub_pull_test_key")
	store := NewMemorySyncStore()
	syncClient, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
		DeviceID:  "android-01",
		Table:     "tools",
		PullLimit: 1,
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient failed: %v", err)
	}

	report, err := syncClient.SyncOnce(context.Background())
	if err != nil {
		t.Fatalf("SyncOnce failed: %v", err)
	}
	if report.Pulled != 2 || report.Cursor.CursorXID != 502 || report.Cursor.CursorRev != 11 || report.SafeXMin != 505 {
		t.Fatalf("unexpected pull report: %+v", report)
	}
	savedScopedCursor, _ := store.GetCursorForScope(context.Background(), "tools")
	if savedScopedCursor != (SyncCursor{CursorXID: 502, CursorRev: 11}) {
		t.Fatalf("unexpected saved scoped cursor for tools: %+v", savedScopedCursor)
	}
	unfilteredCursor, _ := store.GetCursor(context.Background())
	if unfilteredCursor != (SyncCursor{}) {
		t.Fatalf("K14-07 REGRESSION: filtered pull for tools advanced unfiltered cursor to %+v", unfilteredCursor)
	}
	if _, ok := store.Record("tools", "01951111-1111-7111-8111-111111111111"); !ok {
		t.Fatalf("expected first pulled record in local store")
	}
	if _, ok := store.Record("tools", "01952222-2222-7222-8222-222222222222"); !ok {
		t.Fatalf("expected second pulled record in local store")
	}
}

func TestOfflineSyncClient_410GoneDrainsOutboxBeforeShadowResync(t *testing.T) {
	t.Parallel()

	scanID, err := GenerateUUIDv7()
	if err != nil {
		t.Fatalf("GenerateUUIDv7(scanID): %v", err)
	}
	snapRec, err := GenerateUUIDv7()
	if err != nil {
		t.Fatalf("GenerateUUIDv7(snapRec): %v", err)
	}
	var (
		mu     sync.Mutex
		events []string
		pushed []string
		store  = NewMemorySyncStore()
		ctx    = context.Background()
	)

	// Start with an old cursor that has been garbage-collected on the server.
	_ = store.SaveCursor(ctx, SyncCursor{CursorXID: 100, CursorRev: 5})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync/pull":
			// Simulate a new offline RFID cabinet scan arriving right as 410 Gone is returned!
			_ = store.EnqueueMutation(ctx, SyncMutation{
				MutationID:   "mut-late-cabinet-scan",
				Table:        "tools",
				RecordID:     scanID,
				NaturalKey:   "EPC-OFFLINE-SCAN",
				Op:           "insert",
				RecordStatus: "active",
				ObservedAt:   time.Now().UTC().Format(time.RFC3339),
				EventMonoMs:  4200,
				DeviceSeq:    99,
				Payload:      json.RawMessage(`{"scanned_by":"cabinet-07"}`),
			})
			mu.Lock()
			events = append(events, "pull:410")
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":                "resync_required",
				"min_valid_cursor_xid": 5000,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/sync/push":
			var req SyncPushRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			results := make([]SyncPushResult, 0, len(req.Mutations))
			mu.Lock()
			for _, m := range req.Mutations {
				events = append(events, "push:"+m.MutationID)
				pushed = append(pushed, m.MutationID)
				results = append(results, SyncPushResult{
					MutationID:  m.MutationID,
					Status:      "applied",
					CanonicalID: m.RecordID,
					RevisionID:  5001,
				})
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncPushResponse{
				Results:   results,
				ServerNow: time.Now().UTC().Format(time.RFC3339),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := New(srv.URL, "kb_pub_resync_test_key")
	syncClient, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
		DeviceID: "cabinet-07",
		OnResyncRequired: func(_ context.Context, minValidCursorXID int64) (SyncSnapshot, error) {
			if minValidCursorXID != 5000 {
				t.Errorf("expected minValidCursorXID=5000, got %d", minValidCursorXID)
			}
			mu.Lock()
			events = append(events, "resync:shadow_snapshot")
			mu.Unlock()

			return SyncSnapshot{
				Cursor: SyncCursor{CursorXID: 5001, CursorRev: 5001},
				Changes: []SyncChange{
					{
						RevisionID:   5000,
						TxID:         5000,
						TableName:    "tools",
						RecordID:     snapRec,
						NaturalKey:   "EPC-SNAPSHOT-01",
						Op:           "insert",
						RecordStatus: "active",
						Payload:      json.RawMessage(`{"source":"shadow_snapshot"}`),
					},
					{
						RevisionID:   5001,
						TxID:         5001,
						TableName:    "tools",
						RecordID:     scanID,
						NaturalKey:   "EPC-OFFLINE-SCAN",
						Op:           "insert",
						RecordStatus: "active",
						Payload:      json.RawMessage(`{"scanned_by":"cabinet-07"}`),
					},
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient failed: %v", err)
	}

	report, err := syncClient.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce failed on 410 recovery: %v", err)
	}
	if !report.Resynced {
		t.Fatalf("expected report.Resynced=true, got %+v", report)
	}
	if report.Cursor != (SyncCursor{CursorXID: 5001, CursorRev: 5001}) {
		t.Fatalf("unexpected post-resync cursor: %+v", report.Cursor)
	}

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	gotPushed := append([]string(nil), pushed...)
	mu.Unlock()

	wantEvents := []string{"pull:410", "push:mut-late-cabinet-scan", "resync:shadow_snapshot"}
	if strings.Join(gotEvents, " -> ") != strings.Join(wantEvents, " -> ") {
		t.Fatalf("expected outbox drain BEFORE shadow resync:\n got: %v\nwant: %v", gotEvents, wantEvents)
	}
	if len(gotPushed) != 1 || gotPushed[0] != "mut-late-cabinet-scan" {
		t.Fatalf("expected late cabinet scan to be pushed before resync, got %v", gotPushed)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("expected empty outbox after 410 recovery, got %d", store.PendingCount())
	}
	if _, ok := store.Record("tools", snapRec); !ok {
		t.Fatalf("expected shadow snapshot record in local store")
	}
	if _, ok := store.Record("tools", scanID); !ok {
		t.Fatalf("expected preserved offline cabinet scan record in local store")
	}
}

func TestOfflineSyncClient_410GoneWithoutCallbackReturnsResyncRequiredError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":                "resync_required",
			"min_valid_cursor_xid": 9001,
		})
	}))
	defer srv.Close()

	client := New(srv.URL, "kb_pub_resync_err_key")
	store := NewMemorySyncStore()
	_ = store.SaveCursor(context.Background(), SyncCursor{CursorXID: 1, CursorRev: 1})

	syncClient, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
		DeviceID: "android-02",
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient failed: %v", err)
	}

	_, err = syncClient.SyncOnce(context.Background())
	if !errors.Is(err, ErrResyncRequired) {
		t.Fatalf("expected ErrResyncRequired, got %v", err)
	}
	var resyncErr *ResyncRequiredError
	if !errors.As(err, &resyncErr) || resyncErr.MinValidCursorXID != 9001 {
		t.Fatalf("expected MinValidCursorXID=9001, got %+v", resyncErr)
	}
}

// plainLocalSyncStore wraps MemorySyncStore without exposing DeviceSeqStore so tests
// can verify OfflineSyncOptions.InitialDeviceSeq independently of DeviceSeqStore.
type plainLocalSyncStore struct {
	inner *MemorySyncStore
}

func (p *plainLocalSyncStore) GetCursor(ctx context.Context) (SyncCursor, error) {
	return p.inner.GetCursor(ctx)
}
func (p *plainLocalSyncStore) SaveCursor(ctx context.Context, c SyncCursor) error {
	return p.inner.SaveCursor(ctx, c)
}
func (p *plainLocalSyncStore) EnqueueMutation(ctx context.Context, m SyncMutation) error {
	return p.inner.EnqueueMutation(ctx, m)
}
func (p *plainLocalSyncStore) PendingMutations(ctx context.Context, limit int) ([]SyncMutation, error) {
	return p.inner.PendingMutations(ctx, limit)
}
func (p *plainLocalSyncStore) MarkApplied(ctx context.Context, id string, res SyncPushResult) error {
	return p.inner.MarkApplied(ctx, id, res)
}
func (p *plainLocalSyncStore) RemapCanonicalID(ctx context.Context, table, oldID, canonicalID string) error {
	return p.inner.RemapCanonicalID(ctx, table, oldID, canonicalID)
}
func (p *plainLocalSyncStore) ApplyRemoteChanges(ctx context.Context, changes []SyncChange) error {
	return p.inner.ApplyRemoteChanges(ctx, changes)
}
func (p *plainLocalSyncStore) SwapShadowSnapshot(ctx context.Context, snap []SyncChange, c SyncCursor) error {
	return p.inner.SwapShadowSnapshot(ctx, snap, c)
}

func TestOfflineSyncClient_InitialDeviceSeqAndRestartPersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	client := New("http://127.0.0.1:1", "kb_pub_deviceseq_test")

	t.Run("InitialDeviceSeq continues monotonically N+1 N+2 across restart", func(t *testing.T) {
		t.Parallel()
		backed := NewMemorySyncStore()
		store := &plainLocalSyncStore{inner: backed}

		// First process lifetime: enqueue 3 mutations (seq 1, 2, 3).
		sc1, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
			DeviceID: "fleet-tablet-01",
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient #1: %v", err)
		}
		for i := 1; i <= 3; i++ {
			if err := sc1.EnqueueLocalMutation(ctx, SyncMutation{
				MutationID: fmt.Sprintf("pre-restart-%d", i),
				Table:      "deliveries",
				RecordID:   fmt.Sprintf("rec-%d", i),
				Op:         "insert",
			}); err != nil {
				t.Fatalf("enqueue pre-restart %d: %v", i, err)
			}
		}
		if got := sc1.DeviceSeq(); got != 3 {
			t.Fatalf("sc1.DeviceSeq() = %d, want 3", got)
		}

		// Simulate process restart: reconstruct OfflineSyncClient with InitialDeviceSeq = 3.
		sc2, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
			DeviceID:         "fleet-tablet-01",
			InitialDeviceSeq: sc1.DeviceSeq(),
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient #2: %v", err)
		}
		for i := 1; i <= 2; i++ {
			if err := sc2.EnqueueLocalMutation(ctx, SyncMutation{
				MutationID: fmt.Sprintf("post-restart-%d", i),
				Table:      "deliveries",
				RecordID:   fmt.Sprintf("rec-post-%d", i),
				Op:         "update",
			}); err != nil {
				t.Fatalf("enqueue post-restart %d: %v", i, err)
			}
		}

		pending, err := store.PendingMutations(ctx, 20)
		if err != nil {
			t.Fatalf("PendingMutations: %v", err)
		}
		wantSeqs := []int64{1, 2, 3, 4, 5}
		if len(pending) != len(wantSeqs) {
			t.Fatalf("pending len = %d, want %d", len(pending), len(wantSeqs))
		}
		for i, want := range wantSeqs {
			if pending[i].DeviceSeq != want {
				t.Fatalf("pending[%d].DeviceSeq = %d, want %d (all=%+v)", i, pending[i].DeviceSeq, want, pending)
			}
		}
		if got := sc2.DeviceSeq(); got != 5 {
			t.Fatalf("sc2.DeviceSeq() = %d, want 5", got)
		}
	})

	t.Run("DeviceSeqStore automatically restores high-water mark on restart", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()

		sc1, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
			DeviceID:         "fleet-tablet-02",
			InitialDeviceSeq: 40,
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient #1: %v", err)
		}
		if err := sc1.EnqueueLocalMutation(ctx, SyncMutation{
			MutationID: "m-41",
			Table:      "deliveries",
			RecordID:   "r-41",
			Op:         "insert",
		}); err != nil {
			t.Fatalf("enqueue m-41: %v", err)
		}
		if err := sc1.EnqueueLocalMutation(ctx, SyncMutation{
			MutationID: "m-42",
			Table:      "deliveries",
			RecordID:   "r-42",
			Op:         "insert",
		}); err != nil {
			t.Fatalf("enqueue m-42: %v", err)
		}

		// Reconstruct without InitialDeviceSeq: DeviceSeqStore restores 42 automatically.
		sc2, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
			DeviceID: "fleet-tablet-02",
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient #2: %v", err)
		}
		if err := sc2.EnqueueLocalMutation(ctx, SyncMutation{
			MutationID: "m-43",
			Table:      "deliveries",
			RecordID:   "r-43",
			Op:         "update",
		}); err != nil {
			t.Fatalf("enqueue m-43: %v", err)
		}

		pending, _ := store.PendingMutations(ctx, 10)
		wantSeqs := []int64{41, 42, 43}
		if len(pending) != len(wantSeqs) {
			t.Fatalf("pending len = %d, want %d", len(pending), len(wantSeqs))
		}
		for i, want := range wantSeqs {
			if pending[i].DeviceSeq != want {
				t.Fatalf("pending[%d].DeviceSeq = %d, want %d", i, pending[i].DeviceSeq, want)
			}
		}
	})

	t.Run("rejects negative InitialDeviceSeq", func(t *testing.T) {
		t.Parallel()
		_, err := NewOfflineSyncClient(client, NewMemorySyncStore(), OfflineSyncOptions{
			DeviceID:         "fleet-tablet-neg",
			InitialDeviceSeq: -1,
		})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for negative InitialDeviceSeq, got %v", err)
		}
	})
}

func TestOfflineSyncClient_OpaqueSignedCursorRoundTrip(t *testing.T) {
	t.Parallel()

	const (
		cursor1 = "kbcur.v1.aabbccddee.500.10.0123456789abcdef0123456789abcdef"
		cursor2 = "kbcur.v1.aabbccddee.501.11.fedcba9876543210fedcba9876543210"
	)

	var seenQueries []string
	pullPage := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sync/pull" {
			http.NotFound(w, r)
			return
		}
		seenQueries = append(seenQueries, r.URL.RawQuery)
		pullPage++
		w.Header().Set("Content-Type", "application/json")
		if pullPage == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"changes": []map[string]any{{
					"revision_id":   10,
					"tx_id":         500,
					"table_name":    "equipment",
					"record_id":     "0195f020-0000-7000-8000-000000000001",
					"op":            "insert",
					"record_status": "active",
					"observed_at":   "2026-12-28T00:00:00Z",
					"payload":       map[string]any{"tag": "PUMP-47"},
				}},
				"cursor":          cursor1,
				"next_cursor_xid": 500,
				"next_cursor_rev": 10,
				"safe_xmin":       502,
				"has_more":        true,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"changes":         []any{},
			"cursor":          cursor2,
			"next_cursor_xid": 501,
			"next_cursor_rev": 11,
			"safe_xmin":       503,
			"has_more":        false,
		})
	}))
	defer srv.Close()

	client := New(srv.URL, "kb_pub_cursor_test")
	store := NewMemorySyncStore()
	sc, err := NewOfflineSyncClient(client, store, OfflineSyncOptions{
		DeviceID: "cursor-device-1",
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient: %v", err)
	}

	rep, err := sc.SyncOnce(context.Background())
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if len(seenQueries) != 2 {
		t.Fatalf("expected 2 pull calls, got %d (%v)", len(seenQueries), seenQueries)
	}
	if !strings.Contains(seenQueries[0], "cursor_xid=0") || !strings.Contains(seenQueries[0], "cursor_rev=0") {
		t.Fatalf("initial pull should start from (0,0), got %q", seenQueries[0])
	}
	if !strings.Contains(seenQueries[1], "cursor="+cursor1) {
		t.Fatalf("second pull must pass opaque signed cursor verbatim, got %q", seenQueries[1])
	}
	if strings.Contains(seenQueries[1], "cursor_xid=") || strings.Contains(seenQueries[1], "cursor_rev=") {
		t.Fatalf("second pull must not send bare numeric cursor_xid/cursor_rev when signed cursor is present: %q", seenQueries[1])
	}
	if rep.Cursor.Cursor != cursor2 || rep.Cursor.CursorXID != 501 || rep.Cursor.CursorRev != 11 {
		t.Fatalf("unexpected final persisted cursor: %+v", rep.Cursor)
	}
}

func TestMemorySyncStore_SwapShadowSnapshotPreservesPendingOutboxOverlay(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemorySyncStore()
	pendingID, err := GenerateUUIDv7()
	if err != nil {
		t.Fatalf("GenerateUUIDv7(record): %v", err)
	}
	mutID, err := GenerateUUIDv7()
	if err != nil {
		t.Fatalf("GenerateUUIDv7(mutation): %v", err)
	}

	if err := store.EnqueueMutation(ctx, SyncMutation{
		MutationID: mutID,
		Table:      "notes",
		RecordID:   pendingID,
		Op:         "insert",
		ObservedAt: "2026-12-28T00:00:00Z",
		DeviceSeq:  1,
		Payload:    json.RawMessage(`{"title":"on-site note"}`),
	}); err != nil {
		t.Fatalf("EnqueueMutation: %v", err)
	}

	if err := store.SwapShadowSnapshot(ctx, nil, SyncCursor{CursorXID: 42, CursorRev: 1}); err != nil {
		t.Fatalf("SwapShadowSnapshot: %v", err)
	}

	if got := store.PendingCount(); got != 1 {
		t.Fatalf("PendingCount = %d, want 1", got)
	}
	rec, ok := store.Record("notes", pendingID)
	if !ok {
		t.Fatalf("expected pending record %s to remain visible after SwapShadowSnapshot", pendingID)
	}
	if string(rec.Payload) != `{"title":"on-site note"}` {
		t.Fatalf("unexpected overlaid payload: %s", string(rec.Payload))
	}
}

func TestL37_RejectedMutationsReconcileAcrossSyncs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("rejected insert on server_authoritative disappears immediately and across second sync", func(t *testing.T) {
		t.Parallel()

		var pushCalls, pullCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/sync/push":
				pushCalls.Add(1)
				var req SyncPushRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				results := make([]SyncPushResult, 0, len(req.Mutations))
				for _, m := range req.Mutations {
					results = append(results, SyncPushResult{
						MutationID: m.MutationID,
						Status:     "rejected_server_authoritative",
						ConflictID: "conf-l37-insert",
						Detail:     "server_authoritative policy rejected insert",
					})
				}
				_ = json.NewEncoder(w).Encode(SyncPushResponse{
					Results:   results,
					ServerNow: time.Now().UTC().Format(time.RFC3339),
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/sync/pull":
				pullCalls.Add(1)
				_ = json.NewEncoder(w).Encode(SyncPullResponse{
					Changes:       []SyncChange{},
					Cursor:        "kbcur.v1.t1.10.0.sig",
					NextCursorXID: 10,
					NextCursorRev: 0,
					SafeXMin:      10,
					HasMore:       false,
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		store := NewMemorySyncStore()
		var observed []SyncConflictEvent
		sc, err := NewOfflineSyncClient(New(srv.URL, "kb_pub_l37"), store, OfflineSyncOptions{
			DeviceID: "audit-go",
			Table:    "approvals",
			OnConflict: func(_ context.Context, evt SyncConflictEvent) {
				observed = append(observed, evt)
			},
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient: %v", err)
		}

		recID, err := GenerateUUIDv7()
		if err != nil {
			t.Fatalf("GenerateUUIDv7: %v", err)
		}
		if err := sc.EnqueueLocalMutation(ctx, SyncMutation{
			Table:    "approvals",
			RecordID: recID,
			Op:       "insert",
			Payload:  json.RawMessage(`{"quantity":3}`),
		}); err != nil {
			t.Fatalf("EnqueueLocalMutation: %v", err)
		}
		if _, visible := store.Record("approvals", recID); !visible {
			t.Fatalf("expected optimistic local insert to be visible before sync")
		}

		rep1, err := sc.SyncOnce(ctx)
		if err != nil {
			t.Fatalf("first SyncOnce: %v", err)
		}
		if rep1.Rejected != 1 || store.PendingCount() != 0 {
			t.Fatalf("expected rejected=1 pending=0, got rep=%+v pending=%d", rep1, store.PendingCount())
		}
		if rec, visible := store.Record("approvals", recID); visible {
			t.Fatalf("L37 regression: rejected insert remained visible in local store: %+v", rec)
		}
		conflicts := store.Conflicts("approvals")
		if len(conflicts) != 1 || conflicts[0].Result.Status != "rejected_server_authoritative" || conflicts[0].CurrentRecord != nil {
			t.Fatalf("expected recorded conflict with CurrentRecord=nil, got %+v", conflicts)
		}
		if len(observed) != 1 || observed[0].Result.ConflictID != "conf-l37-insert" {
			t.Fatalf("expected OnConflict callback with conf-l37-insert, got %+v", observed)
		}

		// Second ordinary sync (0 pulled changes) must keep rejected insert absent.
		rep2, err := sc.SyncOnce(ctx)
		if err != nil {
			t.Fatalf("second SyncOnce: %v", err)
		}
		if rep2.Pulled != 0 {
			t.Fatalf("expected pulled=0 on second sync, got %d", rep2.Pulled)
		}
		if rec, visible := store.Record("approvals", recID); visible {
			t.Fatalf("L37 regression: rejected insert visible after second sync: %+v", rec)
		}
		if pushCalls.Load() != 1 || pullCalls.Load() != 2 {
			t.Fatalf("unexpected call counts: push=%d pull=%d", pushCalls.Load(), pullCalls.Load())
		}
	})

	t.Run("rejected update and delete restore server baseline and preserve later queued edits", func(t *testing.T) {
		t.Parallel()

		updID := "01950000-0000-7000-8000-000000000001"
		delID := "01950000-0000-7000-8000-000000000002"
		seqID := "01950000-0000-7000-8000-000000000003"
		accRejID := "01950000-0000-7000-8000-000000000004"

		store := NewMemorySyncStore()
		// Seed authoritative server baselines.
		if err := store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 10, TxID: 50, TableName: "items", RecordID: updID, Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"qty":10}`)},
			{RevisionID: 11, TxID: 50, TableName: "items", RecordID: delID, Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"qty":20}`)},
			{RevisionID: 12, TxID: 50, TableName: "items", RecordID: seqID, Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"qty":30}`)},
			{RevisionID: 13, TxID: 50, TableName: "items", RecordID: accRejID, Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"qty":40}`)},
		}); err != nil {
			t.Fatalf("ApplyRemoteChanges seed: %v", err)
		}

		// Queue rejected update + rejected delete.
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-upd-rej", Table: "items", RecordID: updID, Op: "update", Payload: json.RawMessage(`{"qty":999}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-del-rej", Table: "items", RecordID: delID, Op: "delete", Payload: json.RawMessage(`{}`)})

		// Queue two sequential edits on seqID: first will be rejected while second is still pending.
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-seq-1", Table: "items", RecordID: seqID, Op: "update", Payload: json.RawMessage(`{"qty":31}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-seq-2", Table: "items", RecordID: seqID, Op: "update", Payload: json.RawMessage(`{"qty":32}`)})

		// Queue two sequential edits on accRejID: first accepted, second rejected -> must roll back to first accepted (41)!
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-ar-1", Table: "items", RecordID: accRejID, Op: "update", Payload: json.RawMessage(`{"qty":41}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-ar-2", Table: "items", RecordID: accRejID, Op: "update", Payload: json.RawMessage(`{"qty":42}`)})

		// Reject update and delete via plain MarkApplied (also verifies wrappers without MutationReverter!).
		_ = store.MarkApplied(ctx, "m-upd-rej", SyncPushResult{MutationID: "m-upd-rej", Status: "rejected_server_authoritative"})
		_ = store.MarkApplied(ctx, "m-del-rej", SyncPushResult{MutationID: "m-del-rej", Status: "rejected_server_authoritative"})

		recUpd, ok := store.Record("items", updID)
		if !ok || string(recUpd.Payload) != `{"qty":10}` || recUpd.RecordStatus != "active" {
			t.Fatalf("expected rejected update to restore server baseline qty=10, got ok=%v rec=%+v", ok, recUpd)
		}
		recDel, ok := store.Record("items", delID)
		if !ok || recDel.RecordStatus != "active" || string(recDel.Payload) != `{"qty":20}` {
			t.Fatalf("expected rejected delete to restore active server baseline qty=20, got ok=%v rec=%+v", ok, recDel)
		}

		// Reject m-seq-1 while m-seq-2 is STILL pending -> m-seq-2 overlay (32) must remain visible!
		_, _ = store.RevertMutation(ctx, "m-seq-1", SyncPushResult{MutationID: "m-seq-1", Status: "stale_event_rejected"})
		_ = store.MarkApplied(ctx, "m-seq-1", SyncPushResult{MutationID: "m-seq-1", Status: "stale_event_rejected"})
		recSeq, ok := store.Record("items", seqID)
		if !ok || string(recSeq.Payload) != `{"qty":32}` {
			t.Fatalf("expected later still-pending edit m-seq-2 (qty=32) to stay visible after m-seq-1 rejection, got ok=%v rec=%+v", ok, recSeq)
		}
		// Now reject m-seq-2 too -> must restore original server baseline (30)!
		_, _ = store.RevertMutation(ctx, "m-seq-2", SyncPushResult{MutationID: "m-seq-2", Status: "stale_event_rejected"})
		_ = store.MarkApplied(ctx, "m-seq-2", SyncPushResult{MutationID: "m-seq-2", Status: "stale_event_rejected"})
		recSeq, ok = store.Record("items", seqID)
		if !ok || string(recSeq.Payload) != `{"qty":30}` {
			t.Fatalf("expected rejecting final pending edit m-seq-2 to restore server baseline qty=30, got ok=%v rec=%+v", ok, recSeq)
		}

		// Accept m-ar-1 (41), then reject m-ar-2 (42) -> must roll back to accepted m-ar-1 (41), NOT original 40!
		_ = store.MarkApplied(ctx, "m-ar-1", SyncPushResult{MutationID: "m-ar-1", Status: "applied", RevisionID: 14})
		recAR, ok := store.Record("items", accRejID)
		if !ok || string(recAR.Payload) != `{"qty":42}` {
			t.Fatalf("expected pending m-ar-2 (qty=42) to stay overlaid while queued, got ok=%v rec=%+v", ok, recAR)
		}
		_, _ = store.RevertMutation(ctx, "m-ar-2", SyncPushResult{MutationID: "m-ar-2", Status: "rejected_server_authoritative"})
		_ = store.MarkApplied(ctx, "m-ar-2", SyncPushResult{MutationID: "m-ar-2", Status: "rejected_server_authoritative"})
		recAR, ok = store.Record("items", accRejID)
		if !ok || string(recAR.Payload) != `{"qty":41}` || recAR.RevisionID != 14 {
			t.Fatalf("expected rejecting m-ar-2 to restore accepted m-ar-1 (qty=41, rev=14), got ok=%v rec=%+v", ok, recAR)
		}
	})

	t.Run("pull while local edit pending updates baseline without clobbering accepted edit", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()
		recID := "01950000-0000-7000-8000-000000000099"
		_ = store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 1, TxID: 10, TableName: "counts", RecordID: recID, Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"count":1}`)},
		})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-local-2", Table: "counts", RecordID: recID, Op: "update", Payload: json.RawMessage(`{"count":2}`)})
		// Peer writes 3 and we pull before pushing.
		_ = store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 2, TxID: 11, TableName: "counts", RecordID: recID, Op: "update", RecordStatus: "active", Payload: json.RawMessage(`{"count":3}`)},
		})
		// Pending local edit 2 stays visible until settled.
		if rec, ok := store.Record("counts", recID); !ok || string(rec.Payload) != `{"count":2}` {
			t.Fatalf("expected pending local edit 2 to remain overlaid after pull, got ok=%v rec=%+v", ok, rec)
		}
		// Acceptance commits 2 cleanly.
		_ = store.MarkApplied(ctx, "m-local-2", SyncPushResult{MutationID: "m-local-2", Status: "applied", RevisionID: 3})
		if rec, ok := store.Record("counts", recID); !ok || string(rec.Payload) != `{"count":2}` || rec.RevisionID != 3 {
			t.Fatalf("expected accepted edit 2 (rev 3) after push, got ok=%v rec=%+v", ok, rec)
		}
	})
}

func TestWave2Remediation_FailClosedNullGuardRemapAtomicBoundedAndHardening(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("fail-closed acceptance allowlist and rejected_deleted normalization", func(t *testing.T) {
		t.Parallel()
		for _, accepted := range []string{"applied", "already_applied", "merged_into_canonical"} {
			if !IsAcceptedSyncStatus(accepted) || IsRejectedSyncStatus(accepted) {
				t.Fatalf("expected %q to be accepted", accepted)
			}
		}
		for _, rejected := range []string{
			"stale_event_rejected",
			"rejected_deleted",
			"rejected_server_authoritative",
			"rejected_constraint",
			"rejected_unique_conflict",
			"conflict",
			"custom_rejected",
			"forbidden",
			"denied",
			"unauthorized",
			"error",
			"",
			"APPLIED",
			" applied ",
		} {
			if IsAcceptedSyncStatus(rejected) || !IsRejectedSyncStatus(rejected) {
				t.Fatalf("expected %q to fail closed as rejected", rejected)
			}
		}

		store := NewMemorySyncStore()
		_ = store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 5, TxID: 10, TableName: "docs", RecordID: "r1", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":1}`)},
			{RevisionID: 6, TxID: 10, TableName: "docs", RecordID: "r2", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":2}`)},
		})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-forb", Table: "docs", RecordID: "r1", Op: "update", Payload: json.RawMessage(`{"v":99}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-delnorm", Table: "docs", RecordID: "r2", Op: "update", Payload: json.RawMessage(`{"v":88}`)})

		evt1, err := store.SettlePushResult(ctx, "m-forb", SyncPushResult{MutationID: "m-forb", Status: "forbidden"})
		if err != nil || evt1 == nil || evt1.Resolution != "reverted" {
			t.Fatalf("expected forbidden to fail closed and revert, got evt=%+v err=%v", evt1, err)
		}
		if rec, ok := store.Record("docs", "r1"); !ok || string(rec.Payload) != `{"v":1}` {
			t.Fatalf("expected r1 reverted to baseline, got ok=%v rec=%+v", ok, rec)
		}

		evt2, err := store.SettlePushResult(ctx, "m-delnorm", SyncPushResult{MutationID: "m-delnorm", Status: " REJECTED_DELETED ", RevisionID: 9})
		if err != nil || evt2 == nil || evt2.Resolution != "deleted" {
			t.Fatalf("expected normalized rejected_deleted tombstone, got evt=%+v err=%v", evt2, err)
		}
		if rec, ok := store.Record("docs", "r2"); !ok || rec.RecordStatus != "deleted" || rec.RevisionID != 9 {
			t.Fatalf("expected r2 tombstoned at rev 9, got ok=%v rec=%+v", ok, rec)
		}
	})

	t.Run("revertMutationLocked ignores JSON null winning_payload and server_payload", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()
		// Case A: winning_payload is JSON "null" -> falls back to server_payload.
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-null-fallback", Table: "t", RecordID: "r1", Op: "insert", Payload: json.RawMessage(`{"v":1}`)})
		evtA, err := store.SettlePushResult(ctx, "m-null-fallback", SyncPushResult{
			MutationID:     "m-null-fallback",
			Status:         "conflict",
			WinningPayload: json.RawMessage("null"),
			ServerPayload:  json.RawMessage(`{"v":42}`),
			RevisionID:     7,
		})
		if err != nil || evtA == nil || evtA.Resolution != "server_payload" {
			t.Fatalf("expected fallback to server_payload, got evt=%+v err=%v", evtA, err)
		}
		if rec, ok := store.Record("t", "r1"); !ok || string(rec.Payload) != `{"v":42}` {
			t.Fatalf("expected server_payload {v:42}, got ok=%v rec=%+v", ok, rec)
		}

		// Case B: both winning_payload and server_payload are JSON "null" on rejected insert -> deletes record!
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-null-both", Table: "t", RecordID: "r2", Op: "insert", Payload: json.RawMessage(`{"v":1}`)})
		evtB, err := store.SettlePushResult(ctx, "m-null-both", SyncPushResult{
			MutationID:     "m-null-both",
			Status:         "rejected_server_authoritative",
			WinningPayload: json.RawMessage(" null "),
			ServerPayload:  json.RawMessage("null"),
		})
		if err != nil || evtB == nil || evtB.Resolution != "reverted" || evtB.CurrentRecord != nil {
			t.Fatalf("expected rejected insert with null payloads to delete record, got evt=%+v err=%v", evtB, err)
		}
		if rec, ok := store.Record("t", "r2"); ok {
			t.Fatalf("expected r2 deleted, got %+v", rec)
		}
	})

	t.Run("already_applied canonical remap preserves follow-up queued edits and newer peer baseline", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-ins", Table: "items", RecordID: "prov-1", Op: "insert", Payload: json.RawMessage(`{"sku":"A"}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-upd", Table: "items", RecordID: "prov-1", Op: "update", Payload: json.RawMessage(`{"sku":"B"}`)})

		// Lost-ack retry returns already_applied with distinct canonical_id -> follow-up m-upd must remap to canon-1!
		if _, err := store.SettlePushResult(ctx, "m-ins", SyncPushResult{
			MutationID:  "m-ins",
			Status:      "already_applied",
			CanonicalID: "canon-1",
			RevisionID:  10,
		}); err != nil {
			t.Fatalf("SettlePushResult m-ins: %v", err)
		}
		pending, _ := store.PendingMutations(ctx, 10)
		if len(pending) != 1 || pending[0].RecordID != "canon-1" {
			t.Fatalf("expected follow-up m-upd remapped to canon-1, got %+v", pending)
		}
		if _, oldVisible := store.Record("items", "prov-1"); oldVisible {
			t.Fatalf("provisional record prov-1 should be removed after canonical remap")
		}
		if rec, ok := store.Record("items", "canon-1"); !ok || string(rec.Payload) != `{"sku":"B"}` {
			t.Fatalf("expected follow-up edit B visible at canon-1, got ok=%v rec=%+v", ok, rec)
		}

		// Peer pushes rev 20 to canon-1; we pull it while m-upd is still pending; then m-upd retries with already_applied & RevisionID=0 -> must NOT clobber peer!
		_ = store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 20, TxID: 80, TableName: "items", RecordID: "canon-1", Op: "update", RecordStatus: "active", Payload: json.RawMessage(`{"sku":"PEER-NEW"}`)},
		})
		if _, err := store.SettlePushResult(ctx, "m-upd", SyncPushResult{
			MutationID: "m-upd",
			Status:     "already_applied",
			RevisionID: 0,
		}); err != nil {
			t.Fatalf("SettlePushResult m-upd: %v", err)
		}
		if rec, ok := store.Record("items", "canon-1"); !ok || string(rec.Payload) != `{"sku":"PEER-NEW"}` || rec.RevisionID != 20 {
			t.Fatalf("expected already_applied with rev=0 to preserve newer pulled peer edit, got ok=%v rec=%+v", ok, rec)
		}
	})

	t.Run("bounded FIFO conflicts & applied, conflictOrder pruning, orphaned baseline cleanup, injective keys, and slice isolation", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStoreWithOptions(MemorySyncStoreOptions{
			MaxConflicts:      3,
			MaxAppliedHistory: 4,
		})

		// 1. Injective recordKey: ("a:b", "c") vs ("a", "b:c") must never collide.
		if syncRecordKey("a:b", "c") == syncRecordKey("a", "b:c") {
			t.Fatalf("syncRecordKey collided across colon boundary")
		}
		_ = store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 1, TxID: 1, TableName: "a:b", RecordID: "c", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"src":"ab"}`)},
			{RevisionID: 1, TxID: 1, TableName: "a", RecordID: "b:c", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"src":"a"}`)},
		})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-col-1", Table: "a:b", RecordID: "c", Op: "update", Payload: json.RawMessage(`{"src":"mut1"}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-col-2", Table: "a", RecordID: "b:c", Op: "update", Payload: json.RawMessage(`{"src":"mut2"}`)})
		_, _ = store.SettlePushResult(ctx, "m-col-1", SyncPushResult{MutationID: "m-col-1", Status: "conflict"})
		_, _ = store.SettlePushResult(ctx, "m-col-2", SyncPushResult{MutationID: "m-col-2", Status: "conflict"})
		if rec, _ := store.Record("a:b", "c"); string(rec.Payload) != `{"src":"ab"}` {
			t.Fatalf("table a:b record c corrupted: %+v", rec)
		}
		if rec, _ := store.Record("a", "b:c"); string(rec.Payload) != `{"src":"a"}` {
			t.Fatalf("table a record b:c corrupted: %+v", rec)
		}

		// 2. Bounded FIFO conflicts (cap=3) & applied (cap=4) + DismissConflict prunes conflictOrder.
		for i := 1; i <= 5; i++ {
			id := fmt.Sprintf("m-fifo-%d", i)
			_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: id, Table: "t", RecordID: fmt.Sprintf("r-%d", i), Op: "insert", Payload: json.RawMessage(`{"i":1}`)})
			_, _ = store.SettlePushResult(ctx, id, SyncPushResult{
				MutationID:     id,
				Status:         "rejected_server_authoritative",
				WinningPayload: json.RawMessage(`{"server":true}`),
			})
		}
		conflicts := store.Conflicts("")
		if len(conflicts) != 3 {
			t.Fatalf("expected FIFO conflicts capped at 3, got %d", len(conflicts))
		}
		if conflicts[0].Mutation.MutationID != "m-fifo-3" || conflicts[2].Mutation.MutationID != "m-fifo-5" {
			t.Fatalf("expected FIFO eviction to keep m-fifo-3..5, got %s..%s", conflicts[0].Mutation.MutationID, conflicts[2].Mutation.MutationID)
		}
		store.DismissConflict("m-fifo-4")
		if len(store.conflictOrder) != 2 {
			t.Fatalf("expected DismissConflict to prune conflictOrder to 2, got %d (%v)", len(store.conflictOrder), store.conflictOrder)
		}
		if len(store.applied) != 4 || len(store.appliedOrder) != 4 {
			t.Fatalf("expected applied history capped at 4, got map=%d order=%d", len(store.applied), len(store.appliedOrder))
		}

		// 3. Slice isolation on AppliedResult.
		resCopy, ok := store.AppliedResult("m-fifo-5")
		if !ok {
			t.Fatalf("expected m-fifo-5 in AppliedResult")
		}
		resCopy.WinningPayload[0] = 'X'
		resAgain, _ := store.AppliedResult("m-fifo-5")
		if string(resAgain.WinningPayload) != `{"server":true}` {
			t.Fatalf("AppliedResult aliased internal slice: got %q", string(resAgain.WinningPayload))
		}

		// 4. Orphaned baseline cleanup on distinct canonical_id revert.
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m-canon-rej", Table: "t", RecordID: "prov-x", Op: "insert", Payload: json.RawMessage(`{"x":1}`)})
		_, _ = store.SettlePushResult(ctx, "m-canon-rej", SyncPushResult{
			MutationID:     "m-canon-rej",
			Status:         "conflict",
			CanonicalID:    "canon-x",
			WinningPayload: json.RawMessage(`{"x":9}`),
		})
		if len(store.baselines) != 0 {
			t.Fatalf("expected zero orphaned baselines after distinct canonical_id revert, got %+v", store.baselines)
		}

		// 5. SQLCipher path rejects trailing newline/whitespace.
		dek := bytes.Repeat([]byte{0x11}, 32)
		for _, badPath := range []string{"/tmp/a.db\n", " /tmp/a.db", "/tmp/a.db ", "/tmp/a\x00.db"} {
			if _, err := SQLCipherCrashSafeRotateSQL(badPath, dek); !errors.Is(err, ErrInvalidSQLCipherPath) {
				t.Fatalf("expected ErrInvalidSQLCipherPath for %q, got %v", badPath, err)
			}
		}
	})

	t.Run("custom store without MutationReverter or PushResultSettler emits unreverted", func(t *testing.T) {
		t.Parallel()
		// Wrap MemorySyncStore in plainLocalSyncStore (which implements ONLY LocalSyncStore).
		inner := NewMemorySyncStore()
		plain := &plainLocalSyncStore{inner: inner}
		var gotEvents []SyncConflictEvent

		mockClient := New("http://127.0.0.1:1", "kb_pub_mock")
		mockClient.httpClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/sync/push" {
					body := `{"results":[{"mutation_id":"m-plain-1","status":"forbidden","clock_skew_corrected":false}],"server_now":"2026-12-29T18:00:00Z"}`
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				}
				body := `{"changes":[],"cursor":"kbcur.v1.t1.1.0.sig","next_cursor_xid":1,"next_cursor_rev":0,"safe_xmin":1,"has_more":false}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}

		sc, err := NewOfflineSyncClient(mockClient, plain, OfflineSyncOptions{
			DeviceID: "dev-plain",
			OnConflict: func(_ context.Context, evt SyncConflictEvent) {
				gotEvents = append(gotEvents, evt)
			},
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient: %v", err)
		}
		if err := sc.EnqueueLocalMutation(ctx, SyncMutation{
			MutationID: "m-plain-1",
			Table:      "items",
			RecordID:   "r-plain-1",
			Op:         "insert",
			Payload:    json.RawMessage(`{"x":1}`),
		}); err != nil {
			t.Fatalf("EnqueueLocalMutation: %v", err)
		}
		rep, err := sc.SyncOnce(ctx)
		if err != nil {
			t.Fatalf("SyncOnce: %v", err)
		}
		if rep.Rejected != 1 {
			t.Fatalf("expected rejected=1, got %+v", rep)
		}
		if len(gotEvents) != 1 || gotEvents[0].Resolution != "unreverted" {
			t.Fatalf("expected custom store without MutationReverter to emit resolution=unreverted, got %+v", gotEvents)
		}
	})

	t.Run("queued m1 applied rev=11 then m2 already_applied rev=0 commits m2 cleanly without reverting to m1", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()
		_ = store.ApplyRemoteChanges(ctx, []SyncChange{
			{RevisionID: 10, TxID: 50, TableName: "items", RecordID: "r-seq", Op: "insert", RecordStatus: "active", Payload: json.RawMessage(`{"v":"base-10"}`)},
		})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m1", Table: "items", RecordID: "r-seq", Op: "update", Payload: json.RawMessage(`{"v":"m1-v1"}`)})
		_ = store.EnqueueMutation(ctx, SyncMutation{MutationID: "m2", Table: "items", RecordID: "r-seq", Op: "update", Payload: json.RawMessage(`{"v":"m2-v2"}`)})

		if _, err := store.SettlePushResult(ctx, "m1", SyncPushResult{MutationID: "m1", Status: "applied", RevisionID: 11}); err != nil {
			t.Fatalf("SettlePushResult m1: %v", err)
		}
		if _, err := store.SettlePushResult(ctx, "m2", SyncPushResult{MutationID: "m2", Status: "already_applied", RevisionID: 0}); err != nil {
			t.Fatalf("SettlePushResult m2: %v", err)
		}
		rec, ok := store.Record("items", "r-seq")
		if !ok || string(rec.Payload) != `{"v":"m2-v2"}` || rec.RevisionID != 11 {
			t.Fatalf("expected m2 payload committed cleanly at rev 11, got ok=%v rec=%+v", ok, rec)
		}
	})

	t.Run("push loop returns error without spinning when server returns only unknown mutation_ids", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()
		var pushCalls atomic.Int32
		mockClient := New("http://127.0.0.1:1", "kb_pub_mock")
		mockClient.httpClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/sync/push" {
					pushCalls.Add(1)
					body := `{"results":[{"mutation_id":"unknown-server-id","status":"applied","clock_skew_corrected":false}],"server_now":"2026-12-29T18:00:00Z"}`
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				}
				body := `{"changes":[],"cursor":"kbcur.v1.t1.1.0.sig","next_cursor_xid":1,"next_cursor_rev":0,"safe_xmin":1,"has_more":false}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}
		sc, err := NewOfflineSyncClient(mockClient, store, OfflineSyncOptions{DeviceID: "dev-nospin"})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient: %v", err)
		}
		_ = sc.EnqueueLocalMutation(ctx, SyncMutation{MutationID: "m-real", Table: "items", RecordID: "r-1", Op: "insert", Payload: json.RawMessage(`{"x":1}`)})
		rep, err := sc.SyncOnce(ctx)
		if err == nil || !strings.Contains(err.Error(), "did not match any pending mutation") {
			t.Fatalf("expected error when push results match zero pending mutations, got err=%v rep=%+v", err, rep)
		}
		if pushCalls.Load() != 1 || rep.Pushed != 0 || store.PendingCount() != 1 {
			t.Fatalf("expected push loop to fail after 1 call with 0 settled, got calls=%d rep=%+v pending=%d", pushCalls.Load(), rep, store.PendingCount())
		}
	})

	t.Run("duplicate mutation_id in push response is settled once and onConflict fires once", func(t *testing.T) {
		t.Parallel()
		store := NewMemorySyncStore()
		var conflicts []SyncConflictEvent
		mockClient := New("http://127.0.0.1:1", "kb_pub_mock")
		mockClient.httpClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/sync/push" {
					body := `{"results":[{"mutation_id":"m-dup","status":"rejected_constraint","conflict_id":"c-dup","error_code":"not_null_violation","clock_skew_corrected":false},{"mutation_id":"m-dup","status":"rejected_constraint","conflict_id":"c-dup","error_code":"not_null_violation","clock_skew_corrected":false},{"mutation_id":"unknown-foreign","status":"applied","clock_skew_corrected":false}],"server_now":"2026-12-31T00:10:00Z"}`
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
					}, nil
				}
				body := `{"changes":[],"cursor":"kbcur.v1.t1.1.0.sig","next_cursor_xid":1,"next_cursor_rev":0,"safe_xmin":1,"has_more":false}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}
		sc, err := NewOfflineSyncClient(mockClient, store, OfflineSyncOptions{
			DeviceID: "dev-dup",
			OnConflict: func(_ context.Context, evt SyncConflictEvent) {
				conflicts = append(conflicts, evt)
			},
		})
		if err != nil {
			t.Fatalf("NewOfflineSyncClient: %v", err)
		}
		_ = sc.EnqueueLocalMutation(ctx, SyncMutation{MutationID: "m-dup", Table: "tasks", RecordID: "r-dup", Op: "insert", Payload: json.RawMessage(`{"title":null}`)})
		rep, err := sc.SyncOnce(ctx)
		if err != nil {
			t.Fatalf("SyncOnce: %v", err)
		}
		if rep.Pushed != 1 || rep.Rejected != 1 || len(conflicts) != 1 || store.PendingCount() != 0 {
			t.Fatalf("expected duplicate mutation_id settled once, got rep=%+v conflicts=%d pending=%d", rep, len(conflicts), store.PendingCount())
		}
		if _, found := store.AppliedResult("unknown-foreign"); found {
			t.Fatalf("expected unknown-foreign mutation_id not recorded in applied store")
		}
	})
}

func TestSG602_RejectedConstraintMixedBatchNoOutboxWedge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if IsAcceptedSyncStatus("rejected_constraint") || !IsRejectedSyncStatus("rejected_constraint") {
		t.Fatalf("expected rejected_constraint to be classified as terminal rejected")
	}
	if IsAcceptedSyncStatus("rejected_unique_conflict") || !IsRejectedSyncStatus("rejected_unique_conflict") {
		t.Fatalf("expected rejected_unique_conflict to be classified as terminal rejected")
	}

	store := NewMemorySyncStore()
	if err := store.ApplyRemoteChanges(ctx, []SyncChange{
		{
			RevisionID:   10,
			TxID:         100,
			TableName:    "tasks",
			RecordID:     "rec-existing-bad",
			Op:           "insert",
			RecordStatus: "active",
			Payload:      json.RawMessage(`{"title":"Original Valid Title"}`),
		},
	}); err != nil {
		t.Fatalf("ApplyRemoteChanges seed: %v", err)
	}

	var conflicts []SyncConflictEvent
	var pullCalls atomic.Int32
	mockClient := New("http://127.0.0.1:1", "kb_pub_mock")
	mockClient.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/v1/sync/push" {
				var req SyncPushRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatalf("decode push req: %v", err)
				}
				results := make([]SyncPushResult, 0, len(req.Mutations))
				for _, m := range req.Mutations {
					if m.MutationID == "mut-bad-not-null" {
						results = append(results, SyncPushResult{
							MutationID:         m.MutationID,
							Status:             "rejected_constraint",
							ConflictID:         "conf-sg602-go",
							ErrorCode:          "not_null_violation",
							Detail:             `required column "title" cannot be null`,
							ClockSkewCorrected: false,
						})
					} else {
						results = append(results, SyncPushResult{
							MutationID:         m.MutationID,
							Status:             "applied",
							CanonicalID:        m.RecordID,
							RevisionID:         11,
							ClockSkewCorrected: false,
						})
					}
				}
				b, _ := json.Marshal(SyncPushResponse{
					Results:   results,
					ServerNow: "2026-12-31T00:10:00Z",
				})
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(string(b))),
				}, nil
			}
			n := pullCalls.Add(1)
			body := `{"changes":[],"cursor":"kbcur.v1.t1.120.12.sig","next_cursor_xid":120,"next_cursor_rev":12,"safe_xmin":120,"has_more":false}`
			if n == 1 {
				body = `{"changes":[{"revision_id":12,"tx_id":120,"table_name":"tasks","record_id":"rec-peer-go","op":"insert","record_status":"active","observed_at":"2026-12-31T00:10:01Z","payload":{"title":"Peer Synced Row"}}],"cursor":"kbcur.v1.t1.120.12.sig","next_cursor_xid":120,"next_cursor_rev":12,"safe_xmin":120,"has_more":false}`
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	sc, err := NewOfflineSyncClient(mockClient, store, OfflineSyncOptions{
		DeviceID: "dev-sg602-go",
		OnConflict: func(_ context.Context, evt SyncConflictEvent) {
			conflicts = append(conflicts, evt)
		},
	})
	if err != nil {
		t.Fatalf("NewOfflineSyncClient: %v", err)
	}

	_ = sc.EnqueueLocalMutation(ctx, SyncMutation{
		MutationID: "mut-valid-go",
		Table:      "tasks",
		RecordID:   "rec-valid-go",
		Op:         "insert",
		Payload:    json.RawMessage(`{"title":"Valid Go Task"}`),
	})
	_ = sc.EnqueueLocalMutation(ctx, SyncMutation{
		MutationID: "mut-bad-not-null",
		Table:      "tasks",
		RecordID:   "rec-existing-bad",
		Op:         "update",
		Payload:    json.RawMessage(`{"title":null}`),
	})

	rep, err := sc.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce mixed batch: %v", err)
	}
	if rep.Pushed != 2 || rep.Applied != 1 || rep.Rejected != 1 || rep.Pulled != 1 {
		t.Fatalf("unexpected mixed-batch report: %+v", rep)
	}
	if store.PendingCount() != 0 {
		t.Fatalf("expected empty outbox after rejected_constraint reconciliation, got %d", store.PendingCount())
	}
	if rec, ok := store.Record("tasks", "rec-valid-go"); !ok || string(rec.Payload) != `{"title":"Valid Go Task"}` {
		t.Fatalf("expected valid sibling mutation applied, got ok=%v rec=%+v", ok, rec)
	}
	if rec, ok := store.Record("tasks", "rec-existing-bad"); !ok || string(rec.Payload) != `{"title":"Original Valid Title"}` {
		t.Fatalf("expected rejected_constraint mutation reverted to baseline, got ok=%v rec=%+v", ok, rec)
	}
	if len(conflicts) != 1 || conflicts[0].Result.Status != "rejected_constraint" || conflicts[0].Result.ConflictID != "conf-sg602-go" || conflicts[0].Result.ErrorCode != "not_null_violation" {
		t.Fatalf("expected OnConflict with rejected_constraint metadata, got %+v", conflicts)
	}

	// Follow-up sync continues cleanly without wedging.
	_ = sc.EnqueueLocalMutation(ctx, SyncMutation{
		MutationID: "mut-followup-go",
		Table:      "tasks",
		RecordID:   "rec-followup-go",
		Op:         "insert",
		Payload:    json.RawMessage(`{"title":"Followup Clean"}`),
	})
	rep2, err := sc.SyncOnce(ctx)
	if err != nil || rep2.Applied != 1 || store.PendingCount() != 0 {
		t.Fatalf("expected clean follow-up sync, got rep2=%+v err=%v pending=%d", rep2, err, store.PendingCount())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
