package knubase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var uuidv5Regexp = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestDeterministicRecordID_UUIDv5Convergence(t *testing.T) {
	t.Parallel()

	tenant := "11111111-2222-3333-4444-555555555555"
	cabinetID := DeterministicRecordID(tenant, "tools", "EPC-9901")
	androidID := DeterministicRecordID(" 11111111-2222-3333-4444-555555555555 ", "TOOLS", " epc-9901 ")

	if !uuidv5Regexp.MatchString(cabinetID) {
		t.Fatalf("expected RFC 4122 UUIDv5 format, got %q", cabinetID)
	}
	if cabinetID != androidID {
		t.Fatalf("expected RFID cabinet and Android scanner to converge on identical UUIDv5: %q != %q", cabinetID, androidID)
	}
	// Cross-SDK golden vector verified against sdks/js/src/sync.ts DeterministicRecordID.
	const wantGolden = "af90c4c2-5796-59f3-9996-e09484bb528d"
	if cabinetID != wantGolden {
		t.Fatalf("cross-SDK UUIDv5 golden mismatch: got %q, want %q", cabinetID, wantGolden)
	}

	diffTenant := DeterministicRecordID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "tools", "EPC-9901")
	diffTable := DeterministicRecordID(tenant, "assets", "EPC-9901")
	diffKey := DeterministicRecordID(tenant, "tools", "EPC-9902")

	if cabinetID == diffTenant || cabinetID == diffTable || cabinetID == diffKey {
		t.Fatalf("expected distinct UUIDs for different tenant/table/key inputs")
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

	// SQLCipherCrashSafeRotateSQL
	rotateSQL, err := SQLCipherCrashSafeRotateSQL("/var/lib/knubase/it's-new.db", dek)
	if err != nil {
		t.Fatalf("SQLCipherCrashSafeRotateSQL failed: %v", err)
	}
	if strings.Contains(strings.ToLower(rotateSQL), "pragma rekey") {
		t.Fatalf("rotation SQL must never use power-loss-unsafe PRAGMA rekey: %s", rotateSQL)
	}
	wantRotate := strings.Join([]string{
		fmt.Sprintf(`ATTACH DATABASE '/var/lib/knubase/it''s-new.db' AS rekeyed KEY "x'%s'";`, expectedHex),
		"SELECT sqlcipher_export('rekeyed');",
		"DETACH DATABASE rekeyed;",
	}, "\n")
	if rotateSQL != wantRotate {
		t.Fatalf("unexpected rotation SQL:\n got:\n%s\nwant:\n%s", rotateSQL, wantRotate)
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

	canonicalID := DeterministicRecordID("tenant-1", "tools", "EPC-9901")
	provisionalID := "aaaaaaaa-0000-4000-8000-000000000001"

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
		recID := fmt.Sprintf("bbbbbbbb-0000-4000-8000-%012d", i)
		naturalKey := fmt.Sprintf("EPC-%04d", i)
		if i == 0 {
			recID = provisionalID
			naturalKey = "EPC-9901"
		}
		err := syncClient.EnqueueLocalMutation(ctx, SyncMutation{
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
						RecordID:     "11111111-1111-5111-8111-111111111111",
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
						RecordID:     "22222222-2222-5222-8222-222222222222",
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
	savedCursor, _ := store.GetCursor(context.Background())
	if savedCursor != (SyncCursor{CursorXID: 502, CursorRev: 11}) {
		t.Fatalf("unexpected saved cursor: %+v", savedCursor)
	}
	if _, ok := store.Record("tools", "11111111-1111-5111-8111-111111111111"); !ok {
		t.Fatalf("expected first pulled record in local store")
	}
	if _, ok := store.Record("tools", "22222222-2222-5222-8222-222222222222"); !ok {
		t.Fatalf("expected second pulled record in local store")
	}
}

func TestOfflineSyncClient_410GoneDrainsOutboxBeforeShadowResync(t *testing.T) {
	t.Parallel()

	var (
		mu      sync.Mutex
		events  []string
		pushed  []string
		store   = NewMemorySyncStore()
		ctx     = context.Background()
		scanID  = DeterministicRecordID("tenant-1", "tools", "EPC-OFFLINE-SCAN")
		snapRec = DeterministicRecordID("tenant-1", "tools", "EPC-SNAPSHOT-01")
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
