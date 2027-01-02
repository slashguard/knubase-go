package knubase

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxSyncPushBatchSize is the maximum number of mutations sent per POST /v1/sync/push request.
	MaxSyncPushBatchSize = 200

	// DefaultSyncPullLimit is the default page size for GET /v1/sync/pull.
	DefaultSyncPullLimit = 100

	// MaxSyncPullLimit is the maximum page size for GET /v1/sync/pull.
	MaxSyncPullLimit = 500

	// SyncCursorScopeAll is the canonical cursor scope key for unfiltered multi-table pulls (K14-07).
	SyncCursorScopeAll = "*"

	// DefaultMaxSyncConflicts is the default FIFO cap on recorded conflict events in MemorySyncStore.
	DefaultMaxSyncConflicts = 200

	// DefaultMaxAppliedHistory is the default FIFO cap on settled mutation receipts in MemorySyncStore.
	DefaultMaxAppliedHistory = 1000
)

var (
	// ErrInvalidSQLCipherKey is returned when a SQLCipher raw DEK is not 32 non-zero bytes.
	ErrInvalidSQLCipherKey = errors.New("knubaseclient: SQLCipher DEK must be exactly 32 non-zero bytes")

	// ErrInvalidSQLCipherPath is returned when a SQLCipher target database path is empty or unsafe.
	ErrInvalidSQLCipherPath = errors.New("knubaseclient: invalid SQLCipher file path")

	// ErrResyncRequired is returned (wrapped by *ResyncRequiredError) when GET /v1/sync/pull returns HTTP 410 Gone
	// and no OnResyncRequired shadow-snapshot callback is configured.
	ErrResyncRequired = errors.New("knubaseclient: sync cursor expired; full resync required")
)

// ResyncRequiredError represents an HTTP 410 Gone response from GET /v1/sync/pull.
type ResyncRequiredError struct {
	MinValidCursorXID int64
}

func (e *ResyncRequiredError) Error() string {
	return fmt.Sprintf("knubaseclient: resync_required (min_valid_cursor_xid=%d)", e.MinValidCursorXID)
}

func (e *ResyncRequiredError) Unwrap() error {
	return ErrResyncRequired
}

type uuidv7Generator struct {
	mu     sync.Mutex
	lastMs int64
	seq    uint16 // 12-bit monotonic counter (0..4095)
	nowMs  func() int64
	randFn func([]byte) (int, error)
}

var defaultUUIDv7Gen = &uuidv7Generator{
	nowMs:  func() int64 { return time.Now().UnixMilli() },
	randFn: rand.Read,
}

func (g *uuidv7Generator) generate() (string, error) {
	var rb [10]byte
	if _, err := g.randFn(rb[:]); err != nil {
		return "", fmt.Errorf("knubaseclient: generate uuidv7 entropy: %w", err)
	}

	g.mu.Lock()
	now := g.nowMs()
	if now < 0 {
		now = 0
	}
	if now > g.lastMs {
		g.lastMs = now
		// Seed 12-bit monotonic sequence with 11-bit CSPRNG value (MSB=0 guard bit per RFC 9562 §6.2).
		g.seq = (uint16(rb[0]&0x07) << 8) | uint16(rb[1])
	} else {
		g.seq++
		if g.seq > 0x0fff {
			g.lastMs++
			g.seq = 0
		}
	}
	ts := uint64(g.lastMs)
	seq := g.seq
	g.mu.Unlock()

	var u [16]byte
	// 48-bit big-endian Unix epoch milliseconds (bytes 0..5).
	u[0] = byte(ts >> 40)
	u[1] = byte(ts >> 32)
	u[2] = byte(ts >> 24)
	u[3] = byte(ts >> 16)
	u[4] = byte(ts >> 8)
	u[5] = byte(ts)
	// Version 7 (0111) + 12-bit monotonic sub-ms sequence (rand_a, bytes 6..7).
	u[6] = byte((seq>>8)&0x0f) | 0x70
	u[7] = byte(seq & 0xff)
	// RFC 9562 variant 10xx + 62 bits of CSPRNG (rand_b, bytes 8..15).
	u[8] = (rb[2] & 0x3f) | 0x80
	copy(u[9:16], rb[3:10])

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16],
	), nil
}

// GenerateUUIDv7 generates a concurrency-safe, strictly monotonic RFC 9562 Section 5.7 UUIDv7
// matching PostgreSQL 18 uuidv7() semantics: 48-bit big-endian Unix epoch ms, version 7 +
// 12-bit monotonic counter (advancing timestamp +1ms on 4095 wrap), variant 10, and 62 bits
// of crypto/rand entropy.
//
// Offline devices generate local UUIDv7 record_ids independently and include natural_key so
// KnuBase converges duplicates canonically via merged_into_canonical + RemapCanonicalID.
func GenerateUUIDv7() (string, error) {
	return defaultUUIDv7Gen.generate()
}

func validateDEK32(dek32Bytes []byte) (string, error) {
	if len(dek32Bytes) != 32 {
		return "", fmt.Errorf("%w: got %d bytes", ErrInvalidSQLCipherKey, len(dek32Bytes))
	}
	var nonZero byte
	for _, b := range dek32Bytes {
		nonZero |= b
	}
	if nonZero == 0 {
		return "", fmt.Errorf("%w: all-zero key rejected", ErrInvalidSQLCipherKey)
	}
	return hex.EncodeToString(dek32Bytes), nil
}

// FormatSQLCipherRawKey validates a 32-byte (256-bit) raw DEK and emits a zero-PBKDF2
// SQLCipher raw-key PRAGMA suitable for keys wrapped by Android Keystore or Linux TPM 2.0.
func FormatSQLCipherRawKey(dek32Bytes []byte) (string, error) {
	hexKey, err := validateDEK32(dek32Bytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`PRAGMA key = "x'%s'";`, hexKey), nil
}

// SQLCipherInitPragmas returns the ordered SQLCipher AES-256 initialization pragmas
// for crash-safe WAL mode with full durability and foreign-key enforcement.
func SQLCipherInitPragmas(dek32Bytes []byte) ([]string, error) {
	keyPragma, err := FormatSQLCipherRawKey(dek32Bytes)
	if err != nil {
		return nil, err
	}
	return []string{
		keyPragma,
		"PRAGMA cipher_compatibility = 4;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = FULL;",
		"PRAGMA foreign_keys = ON;",
	}, nil
}

// SQLCipherDatabaseMarkers carries the source SQLite header pragmas
// (`PRAGMA user_version` and `PRAGMA application_id`) that `sqlcipher_export()`
// does not copy automatically and that must be preserved across key rotation (L33).
type SQLCipherDatabaseMarkers struct {
	UserVersion   int32
	ApplicationID int32
}

// SQLCipherCrashSafeRotateSQL emits a power-loss-safe SQLCipher key rotation script using
// ATTACH DATABASE + sqlcipher_export('rekeyed') + explicit PRAGMA rekeyed.user_version &
// PRAGMA rekeyed.application_id preservation + DETACH DATABASE (L33), explicitly avoiding
// in-place PRAGMA rekey which can corrupt the database on power loss.
func SQLCipherCrashSafeRotateSQL(newFilePath string, newDEK32Bytes []byte, markers ...SQLCipherDatabaseMarkers) (string, error) {
	if newFilePath == "" || hasControlChars(newFilePath) || strings.TrimSpace(newFilePath) != newFilePath {
		return "", fmt.Errorf("%w: %q", ErrInvalidSQLCipherPath, newFilePath)
	}
	if len(markers) > 1 {
		return "", fmt.Errorf("%w: at most one SQLCipherDatabaseMarkers argument is allowed", ErrInvalidConfig)
	}
	hexKey, err := validateDEK32(newDEK32Bytes)
	if err != nil {
		return "", err
	}
	var m SQLCipherDatabaseMarkers
	if len(markers) == 1 {
		m = markers[0]
	}
	escapedPath := strings.ReplaceAll(newFilePath, "'", "''")
	return strings.Join([]string{
		fmt.Sprintf(`ATTACH DATABASE '%s' AS rekeyed KEY "x'%s'";`, escapedPath, hexKey),
		"SELECT sqlcipher_export('rekeyed');",
		fmt.Sprintf("PRAGMA rekeyed.user_version = %d;", m.UserVersion),
		fmt.Sprintf("PRAGMA rekeyed.application_id = %d;", m.ApplicationID),
		"DETACH DATABASE rekeyed;",
	}, "\n"), nil
}

// SyncMutation is a single offline client mutation sent in POST /v1/sync/push.
type SyncMutation struct {
	MutationID   string          `json:"mutation_id"`
	Table        string          `json:"table"`
	RecordID     string          `json:"record_id"`
	NaturalKey   string          `json:"natural_key,omitempty"`
	Op           string          `json:"op"`
	RecordStatus string          `json:"record_status,omitempty"`
	ObservedAt   string          `json:"observed_at"`
	EventMonoMs  int64           `json:"event_mono_ms"`
	DeviceSeq    int64           `json:"device_seq"`
	Payload      json.RawMessage `json:"payload"`
}

// SyncPushRequest is the wire payload for POST /v1/sync/push.
type SyncPushRequest struct {
	DeviceID     string         `json:"device_id"`
	DeviceBootID string         `json:"device_boot_id"`
	DeviceNow    string         `json:"device_now"`
	DeviceMonoMs int64          `json:"device_mono_ms"`
	SameBoot     bool           `json:"same_boot"`
	Mutations    []SyncMutation `json:"mutations"`
}

// SyncPushResult is the per-mutation outcome returned by POST /v1/sync/push.
type SyncPushResult struct {
	MutationID         string          `json:"mutation_id"`
	Status             string          `json:"status"`
	CanonicalID        string          `json:"canonical_id,omitempty"`
	RevisionID         int64           `json:"revision_id,omitempty"`
	ClockSkewCorrected bool            `json:"clock_skew_corrected"`
	ConflictID         string          `json:"conflict_id,omitempty"`
	ErrorCode          string          `json:"error_code,omitempty"`
	WinningPayload     json.RawMessage `json:"winning_payload,omitempty"`
	ServerPayload      json.RawMessage `json:"server_payload,omitempty"`
	Detail             string          `json:"detail,omitempty"`
}

// IsAcceptedSyncStatus reports whether a POST /v1/sync/push per-mutation status is in the
// explicit exact-match acceptance allowlist ("applied", "already_applied", "merged_into_canonical").
func IsAcceptedSyncStatus(status string) bool {
	return status == "applied" ||
		status == "already_applied" ||
		status == "merged_into_canonical"
}

// IsRejectedSyncStatus reports whether a POST /v1/sync/push per-mutation status represents
// a terminal server-side rejection/conflict (including "rejected_constraint",
// "rejected_unique_conflict", "rejected_server_authoritative", "rejected_deleted",
// "stale_event_rejected", "conflict") that must be reconciled locally rather than left active.
// Fail-closed: any status outside IsAcceptedSyncStatus is treated as rejected.
func IsRejectedSyncStatus(status string) bool {
	if status == "rejected_constraint" || status == "rejected_unique_conflict" {
		return true
	}
	return !IsAcceptedSyncStatus(status)
}

func isDeletedRejectionStatus(status string) bool {
	return strings.ToLower(strings.TrimSpace(status)) == "rejected_deleted"
}

// SyncConflictEvent captures an actionable record of a rejected offline mutation and
// the local state transition performed during reconciliation (L37).
type SyncConflictEvent struct {
	Mutation       SyncMutation
	Result         SyncPushResult
	Resolution     string // "reverted", "server_payload", "deleted", or "unreverted"
	PreviousRecord *LocalRecord
	CurrentRecord  *LocalRecord
}

// SyncPushResponse is the response envelope from POST /v1/sync/push.
type SyncPushResponse struct {
	Results   []SyncPushResult `json:"results"`
	ServerNow string           `json:"server_now"`
}

// SyncChange is a single replicated change returned by GET /v1/sync/pull.
type SyncChange struct {
	RevisionID          int64           `json:"revision_id"`
	TxID                int64           `json:"tx_id"`
	TableName           string          `json:"table_name"`
	RecordID            string          `json:"record_id"`
	NaturalKey          string          `json:"natural_key,omitempty"`
	Op                  string          `json:"op"`
	RecordStatus        string          `json:"record_status"`
	ObservedAt          string          `json:"observed_at"`
	EffectiveObservedAt string          `json:"effective_observed_at,omitempty"`
	ClockSkewCorrected  bool            `json:"clock_skew_corrected,omitempty"`
	SourceDeviceID      string          `json:"source_device_id,omitempty"`
	DeviceSeq           int64           `json:"device_seq,omitempty"`
	Payload             json.RawMessage `json:"payload"`
	CreatedAt           string          `json:"created_at,omitempty"`
}

// SyncCursor tracks the MVCC-safe pull watermark and signed opaque tenant-bound cursor token.
type SyncCursor struct {
	Cursor    string `json:"cursor,omitempty"`
	CursorXID int64  `json:"cursor_xid"`
	CursorRev int64  `json:"cursor_rev"`
}

// SyncPullOptions configures GET /v1/sync/pull query parameters.
type SyncPullOptions struct {
	Cursor    string
	CursorXID int64
	CursorRev int64
	Table     string
	Limit     int
}

// SyncPullResponse is the 200 OK response envelope from GET /v1/sync/pull.
type SyncPullResponse struct {
	Changes       []SyncChange `json:"changes"`
	Cursor        string       `json:"cursor,omitempty"`
	NextCursorXID int64        `json:"next_cursor_xid"`
	NextCursorRev int64        `json:"next_cursor_rev"`
	SafeXMin      int64        `json:"safe_xmin"`
	HasMore       bool         `json:"has_more"`
}

// SyncSnapshot represents a full shadow-table snapshot returned by an OnResyncRequired callback.
type SyncSnapshot struct {
	Changes []SyncChange
	Cursor  SyncCursor
}

// SyncReport summarizes the work completed during a single OfflineSyncClient.SyncOnce call.
type SyncReport struct {
	Pushed         int
	Applied        int
	AlreadyApplied int
	Merged         int
	Rejected       int
	Pulled         int
	Resynced       bool
	SafeXMin       int64
	Cursor         SyncCursor
}

// PushSync sends a batch of offline mutations to POST /v1/sync/push.
func (c *Client) PushSync(ctx context.Context, reqBody SyncPushRequest) (*SyncPushResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	if len(reqBody.Mutations) > MaxSyncPushBatchSize {
		return nil, fmt.Errorf("%w: sync push batch exceeds %d mutations", ErrInvalidConfig, MaxSyncPushBatchSize)
	}
	for i := range reqBody.Mutations {
		if len(bytes.TrimSpace(reqBody.Mutations[i].Payload)) == 0 {
			reqBody.Mutations[i].Payload = json.RawMessage(`{}`)
		}
	}

	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal sync push request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/sync/push", bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build sync push request: %w", err)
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

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read sync push response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out SyncPushResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode sync push response: %w", err)
	}
	return &out, nil
}

// PullSync fetches MVCC-ordered delta changes from GET /v1/sync/pull.
// On HTTP 410 Gone (resync_required), it returns a *ResyncRequiredError wrapping ErrResyncRequired.
func (c *Client) PullSync(ctx context.Context, opts SyncPullOptions) (*SyncPullResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	q := url.Values{}
	if opaqueCursor := strings.TrimSpace(opts.Cursor); opaqueCursor != "" {
		q.Set("cursor", opaqueCursor)
	} else {
		if opts.CursorXID < 0 || opts.CursorRev < 0 {
			return nil, fmt.Errorf("%w: negative sync cursor", ErrInvalidConfig)
		}
		q.Set("cursor_xid", strconv.FormatInt(opts.CursorXID, 10))
		q.Set("cursor_rev", strconv.FormatInt(opts.CursorRev, 10))
	}
	if table := strings.TrimSpace(opts.Table); table != "" {
		safeTable, err := validateSegment("table", table)
		if err != nil {
			return nil, err
		}
		q.Set("table", safeTable)
	}
	if opts.Limit > 0 {
		limit := opts.Limit
		if limit > MaxSyncPullLimit {
			limit = MaxSyncPullLimit
		}
		q.Set("limit", strconv.Itoa(limit))
	}

	endpoint := fmt.Sprintf("%s/v1/sync/pull?%s", c.baseURL, q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build sync pull request: %w", err)
	}
	if err := c.applyHeaders(req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("read sync pull response: %w", err)
	}

	if resp.StatusCode == http.StatusGone {
		var gone struct {
			Error             string `json:"error"`
			MinValidCursorXID int64  `json:"min_valid_cursor_xid"`
		}
		_ = json.Unmarshal(body, &gone)
		return nil, &ResyncRequiredError{MinValidCursorXID: gone.MinValidCursorXID}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out SyncPullResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode sync pull response: %w", err)
	}
	return &out, nil
}

// LocalSyncStore abstracts local encrypted storage (e.g. SQLCipher on Android/Linux edge devices)
// for OfflineSyncClient.
//
// DeviceSeq persistence across process restarts:
// Durable implementations should either implement the optional DeviceSeqStore interface
// (automatically detected by NewOfflineSyncClient via type assertion) or pass the last
// durable sequence number via OfflineSyncOptions.InitialDeviceSeq on startup so newly
// enqueued mutations continue monotonically (N+1, N+2, ...) instead of reusing 1, 2, 3....
type LocalSyncStore interface {
	GetCursor(ctx context.Context) (SyncCursor, error)
	SaveCursor(ctx context.Context, cursor SyncCursor) error
	EnqueueMutation(ctx context.Context, m SyncMutation) error
	PendingMutations(ctx context.Context, limit int) ([]SyncMutation, error)
	MarkApplied(ctx context.Context, mutationID string, res SyncPushResult) error
	RemapCanonicalID(ctx context.Context, table, oldRecordID, canonicalID string) error
	ApplyRemoteChanges(ctx context.Context, changes []SyncChange) error
	SwapShadowSnapshot(ctx context.Context, snapshot []SyncChange, cursor SyncCursor) error
}

// NormalizeSyncCursorScope computes a deterministic canonical cursor scope key (K14-07).
// Empty/unfiltered inputs or "*" return "*"; filtered table names are trimmed, split on commas,
// deduplicated, sorted ascending, and joined with "," (e.g. "north" or "north,south").
func NormalizeSyncCursorScope(tables ...string) string {
	seen := make(map[string]struct{}, len(tables))
	for _, raw := range tables {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			if trimmed == SyncCursorScopeAll {
				return SyncCursorScopeAll
			}
			seen[trimmed] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return SyncCursorScopeAll
	}
	ordered := make([]string, 0, len(seen))
	for name := range seen {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	return strings.Join(ordered, ",")
}

// ParseSyncScopeTables parses a normalized sync cursor scope into its sorted, deduplicated
// table names. Returns nil for unfiltered ("*") scopes.
func ParseSyncScopeTables(tables ...string) []string {
	scope := NormalizeSyncCursorScope(tables...)
	if scope == SyncCursorScopeAll {
		return nil
	}
	return strings.Split(scope, ",")
}

// ScopedCursorStore is an optional interface that a LocalSyncStore may implement
// to persist independent MVCC sync cursors per table filter scope (K14-07).
// Scope "*" denotes the unfiltered stream; filtered pulls use canonical scope keys
// from NormalizeSyncCursorScope so a filtered pull never advances another table's
// or the unfiltered stream's cursor.
type ScopedCursorStore interface {
	GetCursorForScope(ctx context.Context, scope string) (SyncCursor, error)
	SaveCursorForScope(ctx context.Context, scope string, cursor SyncCursor) error
}

// ScopedShadowSnapshotStore is an optional interface that a LocalSyncStore may implement
// to atomically replace ONLY local rows/baselines/cursors belonging to a filtered snapshot
// scope (SG-591). When scope normalizes to "*" (unfiltered), it performs a full reset
// identical to SwapShadowSnapshot. When scope is filtered (e.g. "north" or "north,south"),
// unrelated tables, sibling cursors, and the unfiltered "*" cursor are preserved untouched.
type ScopedShadowSnapshotStore interface {
	SwapShadowSnapshotForScope(ctx context.Context, scope string, snapshot []SyncChange, cursor SyncCursor) error
}

// DeviceSeqStore is an optional interface that a durable LocalSyncStore may implement
// to persist and restore OfflineSyncClient's monotonic per-device DeviceSeq counter
// across process restarts.
//
// When NewOfflineSyncClient detects that store implements DeviceSeqStore, it invokes
// LoadDeviceSeq once at startup and seeds the counter to max(loaded, InitialDeviceSeq).
// Whenever EnqueueLocalMutation allocates or observes a higher DeviceSeq, it persists
// the new high-water mark via SaveDeviceSeq.
type DeviceSeqStore interface {
	LoadDeviceSeq(ctx context.Context) (int64, error)
	SaveDeviceSeq(ctx context.Context, seq int64) error
}

// MutationReverter is an optional interface that a LocalSyncStore may implement to roll
// back or reconcile optimistic local mutations when POST /v1/sync/push rejects them (L37).
// When implemented (and PushResultSettler is not), OfflineSyncClient invokes RevertMutation
// before MarkApplied.
type MutationReverter interface {
	RevertMutation(ctx context.Context, mutationID string, res SyncPushResult) (SyncConflictEvent, error)
}

// PushResultSettler is an optional interface that a LocalSyncStore may implement to
// atomically settle a single POST /v1/sync/push result (reconciling acceptance, canonical
// ID remap, or rejection rollback + conflict recording AND removing the outbox entry) under
// a single lock or transaction (L37).
// When implemented, OfflineSyncClient prefers SettlePushResult over separate RemapCanonicalID /
// RevertMutation + MarkApplied calls.
type PushResultSettler interface {
	SettlePushResult(ctx context.Context, mutationID string, res SyncPushResult) (*SyncConflictEvent, error)
}

// OfflineSyncOptions configures OfflineSyncClient.
type OfflineSyncOptions struct {
	DeviceID      string
	DeviceBootID  string
	SameBoot      *bool
	Table         string
	PushBatchSize int
	PullLimit     int
	// InitialDeviceSeq seeds the per-device monotonic DeviceSeq counter used by
	// EnqueueLocalMutation when SyncMutation.DeviceSeq == 0. Durable offline workers
	// that do not implement DeviceSeqStore should persist OfflineSyncClient.DeviceSeq()
	// (or MAX(device_seq) from their local SQLCipher outbox/meta table) and pass it here
	// on restart so new mutations continue at InitialDeviceSeq+1, InitialDeviceSeq+2, ...
	// rather than resetting to 1. If store also implements DeviceSeqStore, the higher of
	// InitialDeviceSeq and LoadDeviceSeq is used. Must be >= 0.
	InitialDeviceSeq int64
	Now              func() time.Time
	MonoMs           func() int64
	// OnResyncRequired is invoked after draining any remaining local outbox when
	// GET /v1/sync/pull returns HTTP 410 Gone (resync_required).
	OnResyncRequired func(ctx context.Context, minValidCursorXID int64) (SyncSnapshot, error)
	// OnConflict is invoked after a rejected mutation is reconciled locally and removed
	// from the outbox (L37).
	OnConflict func(ctx context.Context, event SyncConflictEvent)
}

// OfflineSyncClient orchestrates offline-first push/pull synchronization against KnuBase.
type OfflineSyncClient struct {
	client              *Client
	store               LocalSyncStore
	scopedCursorStore   ScopedCursorStore
	scopedSnapshotStore ScopedShadowSnapshotStore
	seqStore            DeviceSeqStore
	reverter            MutationReverter
	settler             PushResultSettler
	deviceID            string
	deviceBootID        string
	sameBoot            bool
	table               string
	pushBatchSize       int
	pullLimit           int
	nowFn               func() time.Time
	monoMsFn            func() int64
	onResync            func(ctx context.Context, minValidCursorXID int64) (SyncSnapshot, error)
	onConflict          func(ctx context.Context, event SyncConflictEvent)

	startedAt    time.Time
	deviceSeq    atomic.Int64
	seqPersistMu sync.Mutex
	lastSavedSeq int64
}

// NewOfflineSyncClient constructs an OfflineSyncClient backed by client and store.
func NewOfflineSyncClient(client *Client, store LocalSyncStore, opts OfflineSyncOptions) (*OfflineSyncClient, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	if store == nil {
		return nil, fmt.Errorf("%w: local sync store is nil", ErrInvalidConfig)
	}
	deviceID := strings.TrimSpace(opts.DeviceID)
	if deviceID == "" {
		return nil, fmt.Errorf("%w: device_id is required", ErrInvalidConfig)
	}
	if opts.InitialDeviceSeq < 0 {
		return nil, fmt.Errorf("%w: initial_device_seq must be >= 0", ErrInvalidConfig)
	}
	bootID := strings.TrimSpace(opts.DeviceBootID)
	if bootID == "" {
		bootID = "boot-1"
	}
	sameBoot := true
	if opts.SameBoot != nil {
		sameBoot = *opts.SameBoot
	}
	batchSize := opts.PushBatchSize
	if batchSize <= 0 || batchSize > MaxSyncPushBatchSize {
		batchSize = MaxSyncPushBatchSize
	}
	pullLimit := opts.PullLimit
	if pullLimit <= 0 {
		pullLimit = DefaultSyncPullLimit
	} else if pullLimit > MaxSyncPullLimit {
		pullLimit = MaxSyncPullLimit
	}

	initialSeq := opts.InitialDeviceSeq
	seqStore, _ := store.(DeviceSeqStore)
	if seqStore != nil {
		loadedSeq, err := seqStore.LoadDeviceSeq(context.Background())
		if err != nil {
			return nil, fmt.Errorf("load initial device_seq: %w", err)
		}
		if loadedSeq < 0 {
			return nil, fmt.Errorf("%w: stored device_seq must be >= 0 (got %d)", ErrInvalidConfig, loadedSeq)
		}
		if loadedSeq > initialSeq {
			initialSeq = loadedSeq
		}
	}

	startedAt := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	monoMsFn := opts.MonoMs
	if monoMsFn == nil {
		monoMsFn = func() int64 { return time.Since(startedAt).Milliseconds() }
	}

	reverter, _ := store.(MutationReverter)
	settler, _ := store.(PushResultSettler)
	scopedCursorStore, _ := store.(ScopedCursorStore)
	scopedSnapshotStore, _ := store.(ScopedShadowSnapshotStore)

	sc := &OfflineSyncClient{
		client:              client,
		store:               store,
		scopedCursorStore:   scopedCursorStore,
		scopedSnapshotStore: scopedSnapshotStore,
		seqStore:            seqStore,
		reverter:            reverter,
		settler:             settler,
		deviceID:            deviceID,
		deviceBootID:        bootID,
		sameBoot:            sameBoot,
		table:               strings.TrimSpace(opts.Table),
		pushBatchSize:       batchSize,
		pullLimit:           pullLimit,
		nowFn:               nowFn,
		monoMsFn:            monoMsFn,
		onResync:            opts.OnResyncRequired,
		onConflict:          opts.OnConflict,
		startedAt:           startedAt,
		lastSavedSeq:        initialSeq,
	}
	sc.deviceSeq.Store(initialSeq)
	return sc, nil
}

// DeviceSeq returns the current monotonic per-device sequence high-water mark.
// Callers that do not implement DeviceSeqStore can persist this value and pass it
// back into OfflineSyncOptions.InitialDeviceSeq on restart.
func (s *OfflineSyncClient) DeviceSeq() int64 {
	if s == nil {
		return 0
	}
	return s.deviceSeq.Load()
}

func (s *OfflineSyncClient) advanceDeviceSeq(seq int64) {
	for {
		cur := s.deviceSeq.Load()
		if seq <= cur {
			return
		}
		if s.deviceSeq.CompareAndSwap(cur, seq) {
			return
		}
	}
}

// EnqueueLocalMutation populates missing UUIDv7 IDs, timestamp/monotonic/sequence fields and
// persists the mutation in the local outbox. If store implements DeviceSeqStore,
// the monotonic DeviceSeq high-water mark is persisted via SaveDeviceSeq.
func (s *OfflineSyncClient) EnqueueLocalMutation(ctx context.Context, m SyncMutation) error {
	if m.DeviceSeq < 0 {
		return fmt.Errorf("%w: device_seq must be >= 0", ErrInvalidConfig)
	}
	if strings.TrimSpace(m.MutationID) == "" {
		id, err := GenerateUUIDv7()
		if err != nil {
			return fmt.Errorf("generate mutation_id: %w", err)
		}
		m.MutationID = id
	}
	if strings.TrimSpace(m.RecordID) == "" {
		id, err := GenerateUUIDv7()
		if err != nil {
			return fmt.Errorf("generate record_id: %w", err)
		}
		m.RecordID = id
	}
	if strings.TrimSpace(m.ObservedAt) == "" {
		m.ObservedAt = s.nowFn().UTC().Format(time.RFC3339Nano)
	}
	if m.EventMonoMs == 0 {
		m.EventMonoMs = s.monoMsFn()
	}
	if m.DeviceSeq == 0 {
		m.DeviceSeq = s.deviceSeq.Add(1)
	} else {
		s.advanceDeviceSeq(m.DeviceSeq)
	}
	if len(bytes.TrimSpace(m.Payload)) == 0 {
		m.Payload = json.RawMessage(`{}`)
	}
	if err := s.store.EnqueueMutation(ctx, m); err != nil {
		return err
	}
	if s.seqStore != nil {
		s.seqPersistMu.Lock()
		highWater := s.deviceSeq.Load()
		if m.DeviceSeq > highWater {
			highWater = m.DeviceSeq
		}
		if highWater > s.lastSavedSeq {
			err := s.seqStore.SaveDeviceSeq(ctx, highWater)
			if err == nil {
				s.lastSavedSeq = highWater
			}
			s.seqPersistMu.Unlock()
			if err != nil {
				return fmt.Errorf("save device_seq: %w", err)
			}
		} else {
			s.seqPersistMu.Unlock()
		}
	}
	return nil
}

func (s *OfflineSyncClient) drainOutbox(ctx context.Context, report *SyncReport) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := s.store.PendingMutations(ctx, s.pushBatchSize)
		if err != nil {
			return fmt.Errorf("read pending mutations: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}
		if len(batch) > MaxSyncPushBatchSize {
			batch = batch[:MaxSyncPushBatchSize]
		}

		byID := make(map[string]SyncMutation, len(batch))
		for _, m := range batch {
			byID[m.MutationID] = m
		}

		pushResp, err := s.client.PushSync(ctx, SyncPushRequest{
			DeviceID:     s.deviceID,
			DeviceBootID: s.deviceBootID,
			DeviceNow:    s.nowFn().UTC().Format(time.RFC3339Nano),
			DeviceMonoMs: s.monoMsFn(),
			SameBoot:     s.sameBoot,
			Mutations:    batch,
		})
		if err != nil {
			return err
		}
		if len(pushResp.Results) == 0 {
			return errors.New("knubaseclient: sync push returned empty results for non-empty batch")
		}

		settledInBatch := 0
		for _, res := range pushResp.Results {
			orig, known := byID[res.MutationID]
			if !known {
				continue
			}
			delete(byID, res.MutationID)
			settledInBatch++
			report.Pushed++
			rejected := IsRejectedSyncStatus(res.Status)
			switch res.Status {
			case "applied":
				report.Applied++
			case "already_applied":
				report.AlreadyApplied++
			case "merged_into_canonical":
				report.Merged++
			default:
				report.Rejected++
			}

			var conflictEvt *SyncConflictEvent
			if s.settler != nil {
				evt, err := s.settler.SettlePushResult(ctx, res.MutationID, res)
				if err != nil {
					return fmt.Errorf("settle push result %s: %w", res.MutationID, err)
				}
				conflictEvt = evt
			} else {
				if !rejected {
					if res.CanonicalID != "" && orig.RecordID != res.CanonicalID {
						if err := s.store.RemapCanonicalID(ctx, orig.Table, orig.RecordID, res.CanonicalID); err != nil {
							return fmt.Errorf("remap canonical id %s -> %s: %w", orig.RecordID, res.CanonicalID, err)
						}
					}
				} else if s.reverter != nil {
					evt, err := s.reverter.RevertMutation(ctx, res.MutationID, res)
					if err != nil {
						return fmt.Errorf("revert rejected mutation %s: %w", res.MutationID, err)
					}
					conflictEvt = &evt
				} else {
					evt := SyncConflictEvent{
						Mutation:   cloneSyncMutation(orig),
						Result:     cloneSyncPushResult(res),
						Resolution: "unreverted",
					}
					conflictEvt = &evt
				}

				if err := s.store.MarkApplied(ctx, res.MutationID, res); err != nil {
					return fmt.Errorf("mark mutation %s applied: %w", res.MutationID, err)
				}
			}

			if rejected && conflictEvt != nil && s.onConflict != nil {
				s.onConflict(ctx, *conflictEvt)
			}
		}
		if settledInBatch == 0 {
			return errors.New("knubaseclient: sync push results did not match any pending mutation in batch")
		}
	}
}

// SyncOnce executes one full offline-first synchronization cycle:
//  1. Drains pending local mutations in batches of <=200 via POST /v1/sync/push,
//     handling merged_into_canonical via RemapCanonicalID and already_applied idempotently.
//  2. Pulls MVCC-ordered deltas via GET /v1/sync/pull until has_more is false.
//  3. On HTTP 410 Gone (resync_required): drains any remaining local outbox first so zero
//     offline scans are lost, then invokes OnResyncRequired and SwapShadowSnapshot.
func (s *OfflineSyncClient) SyncOnce(ctx context.Context) (*SyncReport, error) {
	report := &SyncReport{}

	// Phase 1: Drain local outbox in batches of <=200.
	if err := s.drainOutbox(ctx, report); err != nil {
		return report, err
	}

	// Phase 2: Pull remote deltas using the MVCC-safe (cursor_xid, cursor_rev) watermark
	// scoped strictly to this client's table filter (K14-07).
	scope := NormalizeSyncCursorScope(s.table)
	var (
		cursor SyncCursor
		err    error
	)
	if s.scopedCursorStore != nil {
		cursor, err = s.scopedCursorStore.GetCursorForScope(ctx, scope)
	} else {
		cursor, err = s.store.GetCursor(ctx)
	}
	if err != nil {
		return report, fmt.Errorf("get sync cursor: %w", err)
	}
	report.Cursor = cursor

	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}

		pullResp, err := s.client.PullSync(ctx, SyncPullOptions{
			Cursor:    cursor.Cursor,
			CursorXID: cursor.CursorXID,
			CursorRev: cursor.CursorRev,
			Table:     s.table,
			Limit:     s.pullLimit,
		})
		if err != nil {
			var resyncErr *ResyncRequiredError
			if errors.As(err, &resyncErr) {
				// Phase 3: 410 Gone — drain any remaining local outbox BEFORE replacing local state!
				if drainErr := s.drainOutbox(ctx, report); drainErr != nil {
					return report, fmt.Errorf("drain outbox before shadow resync: %w", drainErr)
				}
				if s.onResync == nil {
					return report, resyncErr
				}
				snap, resyncCbErr := s.onResync(ctx, resyncErr.MinValidCursorXID)
				if resyncCbErr != nil {
					return report, fmt.Errorf("shadow snapshot callback: %w", resyncCbErr)
				}
				var swapErr error
				if s.scopedSnapshotStore != nil {
					swapErr = s.scopedSnapshotStore.SwapShadowSnapshotForScope(ctx, scope, snap.Changes, snap.Cursor)
				} else {
					swapErr = s.store.SwapShadowSnapshot(ctx, snap.Changes, snap.Cursor)
				}
				if swapErr != nil {
					return report, fmt.Errorf("swap shadow snapshot: %w", swapErr)
				}
				report.Resynced = true
				report.Cursor = snap.Cursor
				return report, nil
			}
			return report, err
		}

		if len(pullResp.Changes) > 0 {
			if err := s.store.ApplyRemoteChanges(ctx, pullResp.Changes); err != nil {
				return report, fmt.Errorf("apply remote changes: %w", err)
			}
			report.Pulled += len(pullResp.Changes)
		}

		nextToken := strings.TrimSpace(pullResp.Cursor)
		if nextToken == "" && cursor.Cursor != "" &&
			pullResp.NextCursorXID == cursor.CursorXID &&
			pullResp.NextCursorRev == cursor.CursorRev {
			nextToken = cursor.Cursor
		}
		cursor = SyncCursor{
			Cursor:    nextToken,
			CursorXID: pullResp.NextCursorXID,
			CursorRev: pullResp.NextCursorRev,
		}
		if s.scopedCursorStore != nil {
			err = s.scopedCursorStore.SaveCursorForScope(ctx, scope, cursor)
		} else {
			err = s.store.SaveCursor(ctx, cursor)
		}
		if err != nil {
			return report, fmt.Errorf("save sync cursor: %w", err)
		}
		report.Cursor = cursor
		report.SafeXMin = pullResp.SafeXMin

		if !pullResp.HasMore {
			break
		}
	}

	return report, nil
}

// LocalRecord represents a locally materialized row inside MemorySyncStore.
type LocalRecord struct {
	Table        string
	RecordID     string
	NaturalKey   string
	RecordStatus string
	Payload      json.RawMessage
	RevisionID   int64
	TxID         int64
}

// MemorySyncStoreOptions configures FIFO history limits for MemorySyncStore.
type MemorySyncStoreOptions struct {
	MaxConflicts      int
	MaxAppliedHistory int
}

type outboxEntryMeta struct {
	enqueueBaselineRev        int64
	remoteUpdatedAfterEnqueue bool
}

// MemorySyncStore is a concurrency-safe in-memory reference implementation of LocalSyncStore
// (and optional DeviceSeqStore / MutationReverter / PushResultSettler) intended for tests and
// lightweight clients.
type MemorySyncStore struct {
	mu                sync.RWMutex
	cursor            SyncCursor
	scopedCursors     map[string]SyncCursor
	deviceSeq         int64
	outbox            []SyncMutation
	outboxMeta        map[string]outboxEntryMeta
	applied           map[string]SyncPushResult
	appliedOrder      []string
	records           map[string]map[string]LocalRecord // table -> recordID -> LocalRecord
	baselines         map[string]*LocalRecord           // syncRecordKey(table, recordID) -> pre-outbox server record (nil if absent on server)
	conflicts         map[string]SyncConflictEvent      // mutationID -> conflict event
	conflictOrder     []string
	remaps            map[string]string // syncRecordKey(table, oldID) -> canonicalID
	maxConflicts      int
	maxAppliedHistory int
}

// NewMemorySyncStore constructs an empty MemorySyncStore with default bounded FIFO limits.
func NewMemorySyncStore() *MemorySyncStore {
	return NewMemorySyncStoreWithOptions(MemorySyncStoreOptions{})
}

// NewMemorySyncStoreWithOptions constructs an empty MemorySyncStore with custom FIFO bounds.
func NewMemorySyncStoreWithOptions(opts MemorySyncStoreOptions) *MemorySyncStore {
	maxConflicts := opts.MaxConflicts
	if maxConflicts <= 0 {
		maxConflicts = DefaultMaxSyncConflicts
	}
	maxApplied := opts.MaxAppliedHistory
	if maxApplied <= 0 {
		maxApplied = DefaultMaxAppliedHistory
	}
	return &MemorySyncStore{
		scopedCursors:     make(map[string]SyncCursor),
		outboxMeta:        make(map[string]outboxEntryMeta),
		applied:           make(map[string]SyncPushResult),
		records:           make(map[string]map[string]LocalRecord),
		baselines:         make(map[string]*LocalRecord),
		conflicts:         make(map[string]SyncConflictEvent),
		remaps:            make(map[string]string),
		maxConflicts:      maxConflicts,
		maxAppliedHistory: maxApplied,
	}
}

func syncRecordKey(table, recordID string) string {
	return strconv.Itoa(len(table)) + ":" + table + ":" + recordID
}

func parseSyncRecordKeyTable(rk string) (string, bool) {
	colon := strings.IndexByte(rk, ':')
	if colon <= 0 {
		return "", false
	}
	n, err := strconv.Atoi(rk[:colon])
	if err != nil || n < 0 {
		return "", false
	}
	start := colon + 1
	if n > len(rk)-start-1 {
		return "", false
	}
	end := start + n
	if rk[end] != ':' {
		return "", false
	}
	return rk[start:end], true
}

func cloneLocalRecord(rec LocalRecord) LocalRecord {
	rec.Payload = append(json.RawMessage(nil), rec.Payload...)
	return rec
}

func cloneLocalRecordPtr(rec *LocalRecord) *LocalRecord {
	if rec == nil {
		return nil
	}
	cp := cloneLocalRecord(*rec)
	return &cp
}

func cloneSyncMutation(mut SyncMutation) SyncMutation {
	mut.Payload = append(json.RawMessage(nil), mut.Payload...)
	return mut
}

func cloneSyncPushResult(res SyncPushResult) SyncPushResult {
	if res.WinningPayload != nil {
		res.WinningPayload = append(json.RawMessage(nil), res.WinningPayload...)
	}
	if res.ServerPayload != nil {
		res.ServerPayload = append(json.RawMessage(nil), res.ServerPayload...)
	}
	return res
}

func cloneSyncConflictEvent(evt SyncConflictEvent) SyncConflictEvent {
	evt.Mutation = cloneSyncMutation(evt.Mutation)
	evt.Result = cloneSyncPushResult(evt.Result)
	evt.PreviousRecord = cloneLocalRecordPtr(evt.PreviousRecord)
	evt.CurrentRecord = cloneLocalRecordPtr(evt.CurrentRecord)
	return evt
}

func isEmptyJSONPayload(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}"))
}

func nonNullJSONPayload(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return trimmed
}

func (m *MemorySyncStore) setRecordLocked(rec LocalRecord) {
	tbl := m.records[rec.Table]
	if tbl == nil {
		tbl = make(map[string]LocalRecord)
		m.records[rec.Table] = tbl
	}
	tbl[rec.RecordID] = cloneLocalRecord(rec)
}

func (m *MemorySyncStore) deleteRecordLocked(table, recordID string) {
	if tbl := m.records[table]; tbl != nil {
		delete(tbl, recordID)
	}
}

func (m *MemorySyncStore) applyMutationOverlayLocked(mut SyncMutation) LocalRecord {
	var existing LocalRecord
	var hasExisting bool
	if tbl := m.records[mut.Table]; tbl != nil {
		existing, hasExisting = tbl[mut.RecordID]
	}
	status := mut.RecordStatus
	if status == "" {
		if mut.Op == "delete" {
			status = "deleted"
		} else {
			status = "active"
		}
	}
	nk := mut.NaturalKey
	if nk == "" && hasExisting {
		nk = existing.NaturalKey
	}
	payload := append(json.RawMessage(nil), mut.Payload...)
	if mut.Op == "delete" && isEmptyJSONPayload(payload) && hasExisting {
		payload = append(json.RawMessage(nil), existing.Payload...)
	}
	if len(bytes.TrimSpace(payload)) == 0 {
		payload = json.RawMessage(`{}`)
	}
	rec := LocalRecord{
		Table:        mut.Table,
		RecordID:     mut.RecordID,
		NaturalKey:   nk,
		RecordStatus: status,
		Payload:      payload,
		RevisionID:   existing.RevisionID,
		TxID:         existing.TxID,
	}
	m.setRecordLocked(rec)
	return rec
}

func (m *MemorySyncStore) pendingForRecordLocked(table, recordID string) []SyncMutation {
	var out []SyncMutation
	for _, item := range m.outbox {
		if item.Table == table && item.RecordID == recordID {
			out = append(out, item)
		}
	}
	return out
}

func (m *MemorySyncStore) hasOtherPendingForRecordLocked(table, recordID, excludeMutationID string) bool {
	for _, item := range m.outbox {
		if item.MutationID != excludeMutationID && item.Table == table && item.RecordID == recordID {
			return true
		}
	}
	return false
}

func (m *MemorySyncStore) recordAppliedLocked(mutationID string, res SyncPushResult) {
	if _, existed := m.applied[mutationID]; !existed {
		m.appliedOrder = append(m.appliedOrder, mutationID)
	}
	m.applied[mutationID] = cloneSyncPushResult(res)
	limit := m.maxAppliedHistory
	if limit <= 0 {
		limit = DefaultMaxAppliedHistory
	}
	for len(m.appliedOrder) > limit {
		oldest := m.appliedOrder[0]
		m.appliedOrder = m.appliedOrder[1:]
		delete(m.applied, oldest)
	}
}

func (m *MemorySyncStore) recordConflictLocked(mutationID string, evt SyncConflictEvent) {
	if _, existed := m.conflicts[mutationID]; !existed {
		m.conflictOrder = append(m.conflictOrder, mutationID)
	}
	m.conflicts[mutationID] = cloneSyncConflictEvent(evt)
	limit := m.maxConflicts
	if limit <= 0 {
		limit = DefaultMaxSyncConflicts
	}
	for len(m.conflictOrder) > limit {
		oldest := m.conflictOrder[0]
		m.conflictOrder = m.conflictOrder[1:]
		delete(m.conflicts, oldest)
	}
}

func (m *MemorySyncStore) remapCanonicalIDLocked(table, oldRecordID, canonicalID string) {
	if oldRecordID == canonicalID || oldRecordID == "" || canonicalID == "" {
		return
	}
	oldKey := syncRecordKey(table, oldRecordID)
	newKey := syncRecordKey(table, canonicalID)
	m.remaps[oldKey] = canonicalID

	var existingNew LocalRecord
	var hasExistingNew bool
	if tbl := m.records[table]; tbl != nil {
		existingNew, hasExistingNew = tbl[canonicalID]
		if rec, ok := tbl[oldRecordID]; ok {
			if !hasExistingNew {
				rec.RecordID = canonicalID
				tbl[canonicalID] = rec
			}
			delete(tbl, oldRecordID)
		}
	}
	if base, hasBase := m.baselines[oldKey]; hasBase {
		if _, hasNewBase := m.baselines[newKey]; !hasNewBase {
			if base != nil {
				cp := cloneLocalRecord(*base)
				cp.RecordID = canonicalID
				m.baselines[newKey] = &cp
			} else if hasExistingNew {
				cp := cloneLocalRecord(existingNew)
				m.baselines[newKey] = &cp
			} else {
				m.baselines[newKey] = nil
			}
		}
		delete(m.baselines, oldKey)
	}
	// Also remap any still-pending outbox mutations referencing the old provisional PK.
	for i := range m.outbox {
		if m.outbox[i].Table == table && m.outbox[i].RecordID == oldRecordID {
			m.outbox[i].RecordID = canonicalID
		}
	}
}

func (m *MemorySyncStore) revertMutationLocked(mutationID string, res SyncPushResult) (SyncConflictEvent, bool) {
	var orig SyncMutation
	found := false
	for _, item := range m.outbox {
		if item.MutationID == mutationID {
			orig = cloneSyncMutation(item)
			found = true
			break
		}
	}
	if !found {
		if existingEvt, ok := m.conflicts[mutationID]; ok {
			return cloneSyncConflictEvent(existingEvt), true
		}
		return SyncConflictEvent{Result: cloneSyncPushResult(res), Resolution: "reverted"}, false
	}

	rk := syncRecordKey(orig.Table, orig.RecordID)
	var prevPtr *LocalRecord
	if tbl := m.records[orig.Table]; tbl != nil {
		if rec, ok := tbl[orig.RecordID]; ok {
			prevPtr = cloneLocalRecordPtr(&rec)
		}
	}
	baseline := m.baselines[rk]

	serverPayload := nonNullJSONPayload(res.WinningPayload)
	if len(serverPayload) == 0 {
		serverPayload = nonNullJSONPayload(res.ServerPayload)
	}
	deletedRejection := isDeletedRejectionStatus(res.Status)

	var resolution string
	var currentPtr *LocalRecord

	switch {
	case len(serverPayload) > 0:
		targetID := orig.RecordID
		if res.CanonicalID != "" {
			targetID = res.CanonicalID
		}
		status := "active"
		if deletedRejection {
			status = "deleted"
		} else if baseline != nil && baseline.RecordStatus != "" {
			status = baseline.RecordStatus
		}
		nk := orig.NaturalKey
		if baseline != nil && baseline.NaturalKey != "" {
			nk = baseline.NaturalKey
		}
		revID := res.RevisionID
		var txID int64
		if baseline != nil {
			if revID == 0 {
				revID = baseline.RevisionID
			}
			txID = baseline.TxID
		}
		reconciled := LocalRecord{
			Table:        orig.Table,
			RecordID:     targetID,
			NaturalKey:   nk,
			RecordStatus: status,
			Payload:      append(json.RawMessage(nil), serverPayload...),
			RevisionID:   revID,
			TxID:         txID,
		}
		m.setRecordLocked(reconciled)
		targetKey := syncRecordKey(orig.Table, targetID)
		if m.hasOtherPendingForRecordLocked(orig.Table, targetID, orig.MutationID) {
			m.baselines[targetKey] = cloneLocalRecordPtr(&reconciled)
		} else {
			delete(m.baselines, targetKey)
		}
		if targetID != orig.RecordID {
			m.deleteRecordLocked(orig.Table, orig.RecordID)
		}
		resolution = "server_payload"
		currentPtr = cloneLocalRecordPtr(&reconciled)

	case deletedRejection && baseline != nil:
		reconciled := cloneLocalRecord(*baseline)
		reconciled.RecordStatus = "deleted"
		if res.RevisionID > 0 {
			reconciled.RevisionID = res.RevisionID
		}
		m.setRecordLocked(reconciled)
		if m.hasOtherPendingForRecordLocked(orig.Table, orig.RecordID, orig.MutationID) {
			m.baselines[rk] = cloneLocalRecordPtr(&reconciled)
		} else {
			delete(m.baselines, rk)
		}
		resolution = "deleted"
		currentPtr = cloneLocalRecordPtr(&reconciled)

	case baseline != nil:
		restored := cloneLocalRecord(*baseline)
		m.setRecordLocked(restored)
		resolution = "reverted"
		currentPtr = cloneLocalRecordPtr(&restored)

	default:
		// No prior server baseline (e.g., rejected local insert): remove from active local view.
		m.deleteRecordLocked(orig.Table, orig.RecordID)
		resolution = "reverted"
		currentPtr = nil
	}

	evt := SyncConflictEvent{
		Mutation:       cloneSyncMutation(orig),
		Result:         cloneSyncPushResult(res),
		Resolution:     resolution,
		PreviousRecord: prevPtr,
		CurrentRecord:  currentPtr,
	}
	m.recordConflictLocked(mutationID, evt)
	return evt, true
}

func (m *MemorySyncStore) settlePushResultLocked(mutationID string, res SyncPushResult) (*SyncConflictEvent, bool) {
	var orig SyncMutation
	foundOrig := false
	for _, item := range m.outbox {
		if item.MutationID == mutationID {
			orig = cloneSyncMutation(item)
			foundOrig = true
			break
		}
	}
	if !foundOrig {
		return nil, false
	}

	meta := m.outboxMeta[mutationID]
	rejected := IsRejectedSyncStatus(res.Status)
	origRecordID := orig.RecordID

	if !rejected && res.CanonicalID != "" && origRecordID != res.CanonicalID {
		m.remapCanonicalIDLocked(orig.Table, origRecordID, res.CanonicalID)
	}

	var conflictEvt *SyncConflictEvent
	if rejected {
		if existingEvt, alreadyReverted := m.conflicts[mutationID]; alreadyReverted {
			cp := cloneSyncConflictEvent(existingEvt)
			conflictEvt = &cp
		} else {
			evt, _ := m.revertMutationLocked(mutationID, res)
			cp := cloneSyncConflictEvent(evt)
			conflictEvt = &cp
		}
	}

	m.recordAppliedLocked(mutationID, res)
	filtered := m.outbox[:0]
	for _, item := range m.outbox {
		if item.MutationID != mutationID {
			filtered = append(filtered, item)
		}
	}
	m.outbox = filtered
	delete(m.outboxMeta, mutationID)

	origKey := syncRecordKey(orig.Table, origRecordID)

	if rejected {
		remainingOrig := m.pendingForRecordLocked(orig.Table, origRecordID)
		if len(remainingOrig) == 0 {
			delete(m.baselines, origKey)
		} else {
			for _, pending := range remainingOrig {
				m.applyMutationOverlayLocked(pending)
			}
		}
		reconciledID := ""
		if conflictEvt != nil && conflictEvt.CurrentRecord != nil {
			reconciledID = conflictEvt.CurrentRecord.RecordID
		} else if res.CanonicalID != "" {
			reconciledID = res.CanonicalID
		}
		if reconciledID != "" && reconciledID != origRecordID {
			reconciledKey := syncRecordKey(orig.Table, reconciledID)
			remainingReconciled := m.pendingForRecordLocked(orig.Table, reconciledID)
			if len(remainingReconciled) == 0 {
				delete(m.baselines, reconciledKey)
			} else {
				for _, pending := range remainingReconciled {
					m.applyMutationOverlayLocked(pending)
				}
			}
		}
		return conflictEvt, true
	}

	// Accepted mutation ("applied", "already_applied", "merged_into_canonical"):
	// materialize the accepted value atomically with outbox removal and preserve any later queued edits.
	targetRecordID := origRecordID
	if res.CanonicalID != "" {
		targetRecordID = res.CanonicalID
	}
	targetKey := syncRecordKey(orig.Table, targetRecordID)
	remaining := m.pendingForRecordLocked(orig.Table, targetRecordID)

	base, hasBase := m.baselines[targetKey]
	if !hasBase {
		if tbl := m.records[orig.Table]; tbl != nil {
			if existing, ok := tbl[targetRecordID]; ok {
				base = cloneLocalRecordPtr(&existing)
			}
		}
	}
	baselineAdvanced := meta.remoteUpdatedAfterEnqueue ||
		(base != nil && base.RevisionID > 0 && (meta.enqueueBaselineRev == 0 || base.RevisionID > meta.enqueueBaselineRev))
	keepBaselineForAlreadyApplied := res.Status == "already_applied" && base != nil &&
		((res.RevisionID > 0 && base.RevisionID > res.RevisionID) ||
			(res.RevisionID <= 0 && baselineAdvanced))

	var acceptedRec LocalRecord
	if keepBaselineForAlreadyApplied {
		acceptedRec = cloneLocalRecord(*base)
	} else {
		acceptedMut := orig
		acceptedMut.RecordID = targetRecordID
		if base != nil {
			m.setRecordLocked(*base)
		} else {
			m.deleteRecordLocked(orig.Table, targetRecordID)
		}
		acceptedRec = m.applyMutationOverlayLocked(acceptedMut)
		if res.RevisionID > 0 {
			acceptedRec.RevisionID = res.RevisionID
		}
	}
	m.setRecordLocked(acceptedRec)
	if targetRecordID != origRecordID {
		m.deleteRecordLocked(orig.Table, origRecordID)
		delete(m.baselines, origKey)
	}

	if len(remaining) == 0 {
		delete(m.baselines, targetKey)
	} else {
		m.baselines[targetKey] = cloneLocalRecordPtr(&acceptedRec)
		for _, pending := range remaining {
			if !keepBaselineForAlreadyApplied {
				m.outboxMeta[pending.MutationID] = outboxEntryMeta{
					enqueueBaselineRev:        acceptedRec.RevisionID,
					remoteUpdatedAfterEnqueue: false,
				}
			}
			m.applyMutationOverlayLocked(pending)
		}
	}
	return nil, true
}

func (m *MemorySyncStore) GetCursor(_ context.Context) (SyncCursor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cursor, nil
}

func (m *MemorySyncStore) SaveCursor(_ context.Context, cursor SyncCursor) error {
	m.mu.Lock()
	m.cursor = cursor
	if m.scopedCursors == nil {
		m.scopedCursors = make(map[string]SyncCursor)
	}
	m.scopedCursors[SyncCursorScopeAll] = cursor
	m.mu.Unlock()
	return nil
}

// GetCursorForScope implements ScopedCursorStore (K14-07).
func (m *MemorySyncStore) GetCursorForScope(_ context.Context, scope string) (SyncCursor, error) {
	key := NormalizeSyncCursorScope(scope)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if key == SyncCursorScopeAll {
		return m.cursor, nil
	}
	if scoped, ok := m.scopedCursors[key]; ok {
		return scoped, nil
	}
	return m.cursor, nil
}

// SaveCursorForScope implements ScopedCursorStore (K14-07).
func (m *MemorySyncStore) SaveCursorForScope(_ context.Context, scope string, cursor SyncCursor) error {
	key := NormalizeSyncCursorScope(scope)
	m.mu.Lock()
	if m.scopedCursors == nil {
		m.scopedCursors = make(map[string]SyncCursor)
	}
	if key == SyncCursorScopeAll {
		m.cursor = cursor
		m.scopedCursors[SyncCursorScopeAll] = cursor
	} else {
		m.scopedCursors[key] = cursor
	}
	m.mu.Unlock()
	return nil
}

// LoadDeviceSeq implements DeviceSeqStore, returning the persisted monotonic DeviceSeq high-water mark.
func (m *MemorySyncStore) LoadDeviceSeq(_ context.Context) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.deviceSeq, nil
}

// SaveDeviceSeq implements DeviceSeqStore, monotonically advancing the persisted DeviceSeq high-water mark.
func (m *MemorySyncStore) SaveDeviceSeq(_ context.Context, seq int64) error {
	m.mu.Lock()
	if seq > m.deviceSeq {
		m.deviceSeq = seq
	}
	m.mu.Unlock()
	return nil
}

func (m *MemorySyncStore) EnqueueMutation(_ context.Context, mut SyncMutation) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, done := m.applied[mut.MutationID]; done {
		return nil
	}
	for _, existing := range m.outbox {
		if existing.MutationID == mut.MutationID {
			return nil
		}
	}

	cp := cloneSyncMutation(mut)
	m.outbox = append(m.outbox, cp)

	rk := syncRecordKey(cp.Table, cp.RecordID)
	var baseRev int64
	if existingBase, hasBaseline := m.baselines[rk]; !hasBaseline {
		if tbl := m.records[cp.Table]; tbl != nil {
			if existing, ok := tbl[cp.RecordID]; ok {
				m.baselines[rk] = cloneLocalRecordPtr(&existing)
				baseRev = existing.RevisionID
			} else {
				m.baselines[rk] = nil
			}
		} else {
			m.baselines[rk] = nil
		}
	} else if existingBase != nil {
		baseRev = existingBase.RevisionID
	}
	m.outboxMeta[cp.MutationID] = outboxEntryMeta{
		enqueueBaselineRev:        baseRev,
		remoteUpdatedAfterEnqueue: false,
	}

	m.applyMutationOverlayLocked(cp)
	return nil
}

func (m *MemorySyncStore) PendingMutations(_ context.Context, limit int) ([]SyncMutation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	n := len(m.outbox)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]SyncMutation, n)
	for i := 0; i < n; i++ {
		out[i] = cloneSyncMutation(m.outbox[i])
	}
	return out, nil
}

// RevertMutation implements MutationReverter, rolling back a rejected optimistic mutation
// to the last known server baseline (or deleting it if no server baseline existed) and
// recording an actionable SyncConflictEvent (L37).
func (m *MemorySyncStore) RevertMutation(_ context.Context, mutationID string, res SyncPushResult) (SyncConflictEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	evt, _ := m.revertMutationLocked(mutationID, res)
	return evt, nil
}

// SettlePushResult implements PushResultSettler, atomically reconciling acceptance,
// canonical ID remapping, or rejection rollback + conflict recording AND outbox removal
// under a single mutex acquisition (L37).
func (m *MemorySyncStore) SettlePushResult(_ context.Context, mutationID string, res SyncPushResult) (*SyncConflictEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	evt, _ := m.settlePushResultLocked(mutationID, res)
	return evt, nil
}

func (m *MemorySyncStore) MarkApplied(_ context.Context, mutationID string, res SyncPushResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settlePushResultLocked(mutationID, res)
	return nil
}

func (m *MemorySyncStore) RemapCanonicalID(_ context.Context, table, oldRecordID, canonicalID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remapCanonicalIDLocked(table, oldRecordID, canonicalID)
	return nil
}

func (m *MemorySyncStore) ApplyRemoteChanges(_ context.Context, changes []SyncChange) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, ch := range changes {
		rec := LocalRecord{
			Table:        ch.TableName,
			RecordID:     ch.RecordID,
			NaturalKey:   ch.NaturalKey,
			RecordStatus: ch.RecordStatus,
			Payload:      append(json.RawMessage(nil), ch.Payload...),
			RevisionID:   ch.RevisionID,
			TxID:         ch.TxID,
		}
		rk := syncRecordKey(ch.TableName, ch.RecordID)
		pending := m.pendingForRecordLocked(ch.TableName, ch.RecordID)
		if len(pending) > 0 {
			m.baselines[rk] = cloneLocalRecordPtr(&rec)
			m.setRecordLocked(rec)
			for _, mut := range pending {
				meta := m.outboxMeta[mut.MutationID]
				meta.remoteUpdatedAfterEnqueue = true
				m.outboxMeta[mut.MutationID] = meta
				m.applyMutationOverlayLocked(mut)
			}
		} else {
			m.setRecordLocked(rec)
			delete(m.baselines, rk)
		}
	}
	return nil
}

func (m *MemorySyncStore) SwapShadowSnapshot(ctx context.Context, snapshot []SyncChange, cursor SyncCursor) error {
	return m.SwapShadowSnapshotForScope(ctx, SyncCursorScopeAll, snapshot, cursor)
}

// SwapShadowSnapshotForScope implements ScopedShadowSnapshotStore (SG-591).
func (m *MemorySyncStore) SwapShadowSnapshotForScope(_ context.Context, scope string, snapshot []SyncChange, cursor SyncCursor) error {
	scopeKey := NormalizeSyncCursorScope(scope)
	m.mu.Lock()
	defer m.mu.Unlock()

	if scopeKey == SyncCursorScopeAll {
		fresh := make(map[string]map[string]LocalRecord)
		for _, ch := range snapshot {
			if ch.TableName == "" || ch.RecordID == "" {
				continue
			}
			tbl := fresh[ch.TableName]
			if tbl == nil {
				tbl = make(map[string]LocalRecord)
				fresh[ch.TableName] = tbl
			}
			tbl[ch.RecordID] = LocalRecord{
				Table:        ch.TableName,
				RecordID:     ch.RecordID,
				NaturalKey:   ch.NaturalKey,
				RecordStatus: ch.RecordStatus,
				Payload:      append(json.RawMessage(nil), ch.Payload...),
				RevisionID:   ch.RevisionID,
				TxID:         ch.TxID,
			}
		}
		m.records = fresh
		nextBaselines := make(map[string]*LocalRecord)
		for _, mut := range m.outbox {
			rk := syncRecordKey(mut.Table, mut.RecordID)
			if _, captured := nextBaselines[rk]; !captured {
				if tbl := m.records[mut.Table]; tbl != nil {
					if existing, ok := tbl[mut.RecordID]; ok {
						nextBaselines[rk] = cloneLocalRecordPtr(&existing)
					} else {
						nextBaselines[rk] = nil
					}
				} else {
					nextBaselines[rk] = nil
				}
			}
			if base := nextBaselines[rk]; base != nil {
				meta := m.outboxMeta[mut.MutationID]
				if base.RevisionID > meta.enqueueBaselineRev || meta.enqueueBaselineRev == 0 {
					meta.remoteUpdatedAfterEnqueue = true
					m.outboxMeta[mut.MutationID] = meta
				}
			}
			m.applyMutationOverlayLocked(mut)
		}
		m.baselines = nextBaselines
		m.cursor = cursor
		m.scopedCursors = map[string]SyncCursor{
			SyncCursorScopeAll: cursor,
		}
		return nil
	}

	// SG-591: Filtered scope swap — replace ONLY target tables' rows & baselines and update
	// ONLY matching scoped cursor(s), keeping unrelated tables, "*", and sibling cursors intact.
	targetList := ParseSyncScopeTables(scopeKey)
	targetTables := make(map[string]struct{}, len(targetList))
	for _, tableName := range targetList {
		targetTables[tableName] = struct{}{}
		delete(m.records, tableName)
	}
	if m.records == nil {
		m.records = make(map[string]map[string]LocalRecord)
	}
	for _, ch := range snapshot {
		if ch.TableName == "" || ch.RecordID == "" {
			continue
		}
		if _, ok := targetTables[ch.TableName]; !ok {
			continue
		}
		tbl := m.records[ch.TableName]
		if tbl == nil {
			tbl = make(map[string]LocalRecord)
			m.records[ch.TableName] = tbl
		}
		tbl[ch.RecordID] = LocalRecord{
			Table:        ch.TableName,
			RecordID:     ch.RecordID,
			NaturalKey:   ch.NaturalKey,
			RecordStatus: ch.RecordStatus,
			Payload:      append(json.RawMessage(nil), ch.Payload...),
			RevisionID:   ch.RevisionID,
			TxID:         ch.TxID,
		}
	}
	for rk, base := range m.baselines {
		var baseTable string
		if base != nil {
			baseTable = base.Table
		} else if parsed, ok := parseSyncRecordKeyTable(rk); ok {
			baseTable = parsed
		}
		if _, ok := targetTables[baseTable]; ok {
			delete(m.baselines, rk)
		}
	}
	for _, mut := range m.outbox {
		if _, ok := targetTables[mut.Table]; !ok {
			continue
		}
		rk := syncRecordKey(mut.Table, mut.RecordID)
		if _, captured := m.baselines[rk]; !captured {
			if tbl := m.records[mut.Table]; tbl != nil {
				if existing, ok := tbl[mut.RecordID]; ok {
					m.baselines[rk] = cloneLocalRecordPtr(&existing)
				} else {
					m.baselines[rk] = nil
				}
			} else {
				m.baselines[rk] = nil
			}
		}
		if base := m.baselines[rk]; base != nil {
			meta := m.outboxMeta[mut.MutationID]
			if base.RevisionID > meta.enqueueBaselineRev || meta.enqueueBaselineRev == 0 {
				meta.remoteUpdatedAfterEnqueue = true
				m.outboxMeta[mut.MutationID] = meta
			}
		}
		m.applyMutationOverlayLocked(mut)
	}
	if m.scopedCursors == nil {
		m.scopedCursors = make(map[string]SyncCursor)
	}
	m.scopedCursors[scopeKey] = cursor
	for _, tableName := range targetList {
		m.scopedCursors[tableName] = cursor
	}
	return nil
}

// Conflicts returns recorded conflict events (optionally filtered by table) in deterministic order.
func (m *MemorySyncStore) Conflicts(table string) []SyncConflictEvent {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SyncConflictEvent, 0, len(m.conflictOrder))
	for _, id := range m.conflictOrder {
		evt, ok := m.conflicts[id]
		if !ok {
			continue
		}
		if table != "" && evt.Mutation.Table != table {
			continue
		}
		out = append(out, cloneSyncConflictEvent(evt))
	}
	return out
}

// DismissConflict removes a previously recorded conflict event by mutationID and prunes conflictOrder.
func (m *MemorySyncStore) DismissConflict(mutationID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.conflicts, mutationID)
	pruned := m.conflictOrder[:0]
	for _, id := range m.conflictOrder {
		if id != mutationID {
			pruned = append(pruned, id)
		}
	}
	m.conflictOrder = pruned
}

// Record returns the locally materialized record for (table, recordID), if present.
func (m *MemorySyncStore) Record(table, recordID string) (LocalRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tbl := m.records[table]
	if tbl == nil {
		return LocalRecord{}, false
	}
	rec, ok := tbl[recordID]
	if !ok {
		return LocalRecord{}, false
	}
	rec.Payload = append(json.RawMessage(nil), rec.Payload...)
	return rec, true
}

// ListRecords returns defensive copies of all locally materialized records,
// optionally filtered to a single table when table is non-empty.
func (m *MemorySyncStore) ListRecords(table string) []LocalRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []LocalRecord
	if table != "" {
		tbl := m.records[table]
		out = make([]LocalRecord, 0, len(tbl))
		for _, rec := range tbl {
			rec.Payload = append(json.RawMessage(nil), rec.Payload...)
			out = append(out, rec)
		}
		return out
	}
	for _, tbl := range m.records {
		for _, rec := range tbl {
			rec.Payload = append(json.RawMessage(nil), rec.Payload...)
			out = append(out, rec)
		}
	}
	return out
}

// PendingCount returns the number of mutations currently waiting in the local outbox.
func (m *MemorySyncStore) PendingCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.outbox)
}

// AppliedResult returns a defensive copy of the recorded SyncPushResult for mutationID, if applied.
func (m *MemorySyncStore) AppliedResult(mutationID string) (SyncPushResult, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res, ok := m.applied[mutationID]
	if !ok {
		return SyncPushResult{}, false
	}
	return cloneSyncPushResult(res), true
}
