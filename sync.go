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

// SQLCipherCrashSafeRotateSQL emits a power-loss-safe SQLCipher key rotation script using
// ATTACH DATABASE + sqlcipher_export('rekeyed') + DETACH DATABASE, explicitly avoiding
// in-place PRAGMA rekey which can corrupt the database on power loss.
func SQLCipherCrashSafeRotateSQL(newFilePath string, newDEK32Bytes []byte) (string, error) {
	trimmedPath := strings.TrimSpace(newFilePath)
	if trimmedPath == "" || hasControlChars(trimmedPath) {
		return "", fmt.Errorf("%w: %q", ErrInvalidSQLCipherPath, newFilePath)
	}
	hexKey, err := validateDEK32(newDEK32Bytes)
	if err != nil {
		return "", err
	}
	escapedPath := strings.ReplaceAll(trimmedPath, "'", "''")
	return strings.Join([]string{
		fmt.Sprintf(`ATTACH DATABASE '%s' AS rekeyed KEY "x'%s'";`, escapedPath, hexKey),
		"SELECT sqlcipher_export('rekeyed');",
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
	MutationID         string `json:"mutation_id"`
	Status             string `json:"status"`
	CanonicalID        string `json:"canonical_id,omitempty"`
	RevisionID         int64  `json:"revision_id,omitempty"`
	ClockSkewCorrected bool   `json:"clock_skew_corrected"`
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
}

// OfflineSyncClient orchestrates offline-first push/pull synchronization against KnuBase.
type OfflineSyncClient struct {
	client        *Client
	store         LocalSyncStore
	seqStore      DeviceSeqStore
	deviceID      string
	deviceBootID  string
	sameBoot      bool
	table         string
	pushBatchSize int
	pullLimit     int
	nowFn         func() time.Time
	monoMsFn      func() int64
	onResync      func(ctx context.Context, minValidCursorXID int64) (SyncSnapshot, error)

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

	sc := &OfflineSyncClient{
		client:        client,
		store:         store,
		seqStore:      seqStore,
		deviceID:      deviceID,
		deviceBootID:  bootID,
		sameBoot:      sameBoot,
		table:         strings.TrimSpace(opts.Table),
		pushBatchSize: batchSize,
		pullLimit:     pullLimit,
		nowFn:         nowFn,
		monoMsFn:      monoMsFn,
		onResync:      opts.OnResyncRequired,
		startedAt:     startedAt,
		lastSavedSeq:  initialSeq,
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

		for _, res := range pushResp.Results {
			report.Pushed++
			switch res.Status {
			case "applied":
				report.Applied++
			case "already_applied":
				report.AlreadyApplied++
			case "merged_into_canonical":
				report.Merged++
				if m, ok := byID[res.MutationID]; ok && res.CanonicalID != "" && m.RecordID != res.CanonicalID {
					if err := s.store.RemapCanonicalID(ctx, m.Table, m.RecordID, res.CanonicalID); err != nil {
						return fmt.Errorf("remap canonical id %s -> %s: %w", m.RecordID, res.CanonicalID, err)
					}
				}
			default:
				if strings.HasPrefix(res.Status, "rejected_") || res.Status == "stale_event_rejected" {
					report.Rejected++
				}
			}

			if err := s.store.MarkApplied(ctx, res.MutationID, res); err != nil {
				return fmt.Errorf("mark mutation %s applied: %w", res.MutationID, err)
			}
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

	// Phase 2: Pull remote deltas using the MVCC-safe (cursor_xid, cursor_rev) watermark.
	cursor, err := s.store.GetCursor(ctx)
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
				if swapErr := s.store.SwapShadowSnapshot(ctx, snap.Changes, snap.Cursor); swapErr != nil {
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

		cursor = SyncCursor{
			Cursor:    strings.TrimSpace(pullResp.Cursor),
			CursorXID: pullResp.NextCursorXID,
			CursorRev: pullResp.NextCursorRev,
		}
		if err := s.store.SaveCursor(ctx, cursor); err != nil {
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

// MemorySyncStore is a concurrency-safe in-memory reference implementation of LocalSyncStore
// (and optional DeviceSeqStore) intended for tests and lightweight clients.
type MemorySyncStore struct {
	mu        sync.RWMutex
	cursor    SyncCursor
	deviceSeq int64
	outbox    []SyncMutation
	applied   map[string]SyncPushResult
	records   map[string]map[string]LocalRecord // table -> recordID -> LocalRecord
	remaps    map[string]string                 // "table:oldID" -> canonicalID
}

// NewMemorySyncStore constructs an empty MemorySyncStore.
func NewMemorySyncStore() *MemorySyncStore {
	return &MemorySyncStore{
		applied: make(map[string]SyncPushResult),
		records: make(map[string]map[string]LocalRecord),
		remaps:  make(map[string]string),
	}
}

func (m *MemorySyncStore) GetCursor(_ context.Context) (SyncCursor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cursor, nil
}

func (m *MemorySyncStore) SaveCursor(_ context.Context, cursor SyncCursor) error {
	m.mu.Lock()
	m.cursor = cursor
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

	cp := mut
	cp.Payload = append(json.RawMessage(nil), mut.Payload...)
	m.outbox = append(m.outbox, cp)

	// Optimistically materialize local write in the local table map.
	tbl := m.records[mut.Table]
	if tbl == nil {
		tbl = make(map[string]LocalRecord)
		m.records[mut.Table] = tbl
	}
	status := mut.RecordStatus
	if status == "" {
		if mut.Op == "delete" {
			status = "deleted"
		} else {
			status = "active"
		}
	}
	tbl[mut.RecordID] = LocalRecord{
		Table:        mut.Table,
		RecordID:     mut.RecordID,
		NaturalKey:   mut.NaturalKey,
		RecordStatus: status,
		Payload:      append(json.RawMessage(nil), mut.Payload...),
	}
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
		out[i] = m.outbox[i]
		out[i].Payload = append(json.RawMessage(nil), m.outbox[i].Payload...)
	}
	return out, nil
}

func (m *MemorySyncStore) MarkApplied(_ context.Context, mutationID string, res SyncPushResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.applied[mutationID] = res
	filtered := m.outbox[:0]
	for _, item := range m.outbox {
		if item.MutationID != mutationID {
			filtered = append(filtered, item)
		}
	}
	m.outbox = filtered
	return nil
}

func (m *MemorySyncStore) RemapCanonicalID(_ context.Context, table, oldRecordID, canonicalID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if oldRecordID == canonicalID || oldRecordID == "" || canonicalID == "" {
		return nil
	}
	m.remaps[table+":"+oldRecordID] = canonicalID

	if tbl := m.records[table]; tbl != nil {
		if rec, ok := tbl[oldRecordID]; ok {
			rec.RecordID = canonicalID
			tbl[canonicalID] = rec
			delete(tbl, oldRecordID)
		}
	}
	// Also remap any still-pending outbox mutations referencing the old provisional PK.
	for i := range m.outbox {
		if m.outbox[i].Table == table && m.outbox[i].RecordID == oldRecordID {
			m.outbox[i].RecordID = canonicalID
		}
	}
	return nil
}

func (m *MemorySyncStore) ApplyRemoteChanges(_ context.Context, changes []SyncChange) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, ch := range changes {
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
	return nil
}

func (m *MemorySyncStore) SwapShadowSnapshot(_ context.Context, snapshot []SyncChange, cursor SyncCursor) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	fresh := make(map[string]map[string]LocalRecord)
	for _, ch := range snapshot {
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
	for _, mut := range m.outbox {
		tbl := fresh[mut.Table]
		if tbl == nil {
			tbl = make(map[string]LocalRecord)
			fresh[mut.Table] = tbl
		}
		existing, hasExisting := tbl[mut.RecordID]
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
		tbl[mut.RecordID] = LocalRecord{
			Table:        mut.Table,
			RecordID:     mut.RecordID,
			NaturalKey:   nk,
			RecordStatus: status,
			Payload:      append(json.RawMessage(nil), mut.Payload...),
		}
	}
	m.records = fresh
	m.cursor = cursor
	return nil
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

// PendingCount returns the number of mutations currently waiting in the local outbox.
func (m *MemorySyncStore) PendingCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.outbox)
}

// AppliedResult returns the recorded SyncPushResult for mutationID, if applied.
func (m *MemorySyncStore) AppliedResult(mutationID string) (SyncPushResult, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res, ok := m.applied[mutationID]
	return res, ok
}
