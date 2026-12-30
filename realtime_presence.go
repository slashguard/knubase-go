package knubase

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MaxPresencePayloadBytes is the 64 KiB cap enforced on presence state and broadcast payloads.
	MaxPresencePayloadBytes = 64 * 1024
)

var (
	validRealtimeChannelRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,80}$`)
	validRealtimeEventRe   = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,80}$`)
)

// PresencePeer represents an active ephemeral peer tracked on a realtime channel.
type PresencePeer struct {
	Key        string          `json:"key"`
	UserID     string          `json:"user_id"`
	Email      string          `json:"email,omitempty"`
	State      json.RawMessage `json:"state"`
	JoinedAt   string          `json:"joined_at"`
	LastSeenAt string          `json:"last_seen_at"`
	ExpiresAt  string          `json:"expires_at,omitempty"`
}

// PresenceTrackRequest is the JSON request body for POST /v1/realtime/{channel}/presence/track.
type PresenceTrackRequest struct {
	Key        string `json:"key,omitempty"`
	State      any    `json:"state"`
	TTLSeconds *int   `json:"ttl_seconds,omitempty"`
}

// PresenceTrackResponse is the JSON response returned by POST /v1/realtime/{channel}/presence/track.
type PresenceTrackResponse struct {
	Channel string         `json:"channel"`
	Key     string         `json:"key"`
	Peers   []PresencePeer `json:"peers"`
}

// PresenceUntrackRequest is the JSON request body for POST /v1/realtime/{channel}/presence/untrack.
type PresenceUntrackRequest struct {
	Key string `json:"key,omitempty"`
}

// PresenceUntrackResponse is the JSON response returned by POST /v1/realtime/{channel}/presence/untrack.
type PresenceUntrackResponse struct {
	Channel string         `json:"channel"`
	Key     string         `json:"key"`
	Peers   []PresencePeer `json:"peers"`
}

// PresenceListResponse is the JSON response returned by GET /v1/realtime/{channel}/presence.
type PresenceListResponse struct {
	Channel string         `json:"channel"`
	Peers   []PresencePeer `json:"peers"`
}

// BroadcastRequest is the JSON request body for POST /v1/realtime/{channel}/broadcast.
type BroadcastRequest struct {
	Event   string `json:"event"`
	Payload any    `json:"payload"`
}

// BroadcastResponse is the JSON response returned by POST /v1/realtime/{channel}/broadcast.
type BroadcastResponse struct {
	Channel              string `json:"channel"`
	Event                string `json:"event"`
	Seq                  int64  `json:"seq,omitempty"`
	DeliveredSubscribers int    `json:"delivered_subscribers"`
	Ephemeral            bool   `json:"ephemeral"`
}

// BroadcastReplayEvent represents a single buffered broadcast event returned by
// GET /v1/realtime/{channel}/replay.
type BroadcastReplayEvent struct {
	Seq       int64           `json:"seq"`
	Channel   string          `json:"channel"`
	Event     string          `json:"event"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt string          `json:"created_at"`
}

// BroadcastReplayResponse is the JSON response returned by
// GET /v1/realtime/{channel}/replay?since_seq=N.
type BroadcastReplayResponse struct {
	Channel   string                 `json:"channel"`
	SinceSeq  int64                  `json:"since_seq"`
	LatestSeq int64                  `json:"latest_seq"`
	Events    []BroadcastReplayEvent `json:"events"`
}

func validateRealtimeChannel(channel string) (string, error) {
	trimmed := strings.TrimSpace(channel)
	if trimmed == "." || strings.Contains(trimmed, "..") || !validRealtimeChannelRe.MatchString(trimmed) {
		return "", fmt.Errorf("%w: invalid realtime channel %q", ErrInvalidConfig, channel)
	}
	return trimmed, nil
}

func validateRealtimeEvent(event string) (string, error) {
	trimmed := strings.TrimSpace(event)
	if !validRealtimeEventRe.MatchString(trimmed) {
		return "", fmt.Errorf("%w: invalid realtime event %q", ErrInvalidConfig, event)
	}
	return trimmed, nil
}

func marshalObjectPayload(label string, v any) (json.RawMessage, error) {
	if v == nil {
		return json.RawMessage(`{}`), nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", label, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	if len(trimmed) > MaxPresencePayloadBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidConfig, label, MaxPresencePayloadBytes)
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%w: %s must serialize to a JSON object", ErrInvalidConfig, label)
	}
	return trimmed, nil
}

// TrackPresence registers or refreshes ephemeral peer presence on POST /v1/realtime/{channel}/presence/track
// using the server's default presence TTL.
func (c *Client) TrackPresence(ctx context.Context, channel, key string, state any) (*PresenceTrackResponse, error) {
	return c.trackPresence(ctx, channel, key, state, nil)
}

// TrackPresenceWithTTL registers or refreshes ephemeral peer presence on POST /v1/realtime/{channel}/presence/track
// with an explicit positive ttl_seconds override (subject to server-enforced bounds).
func (c *Client) TrackPresenceWithTTL(ctx context.Context, channel, key string, state any, ttlSeconds int) (*PresenceTrackResponse, error) {
	if ttlSeconds <= 0 {
		return nil, fmt.Errorf("%w: ttl_seconds must be positive", ErrInvalidConfig)
	}
	return c.trackPresence(ctx, channel, key, state, &ttlSeconds)
}

func (c *Client) trackPresence(ctx context.Context, channel, key string, state any, ttlSeconds *int) (*PresenceTrackResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	safeChannel, err := validateRealtimeChannel(channel)
	if err != nil {
		return nil, err
	}
	stateRaw, err := marshalObjectPayload("presence state", state)
	if err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(struct {
		Key        string          `json:"key,omitempty"`
		State      json.RawMessage `json:"state"`
		TTLSeconds *int            `json:"ttl_seconds,omitempty"`
	}{
		Key:        strings.TrimSpace(key),
		State:      stateRaw,
		TTLSeconds: ttlSeconds,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal presence track request: %w", err)
	}

	endpoint := fmt.Sprintf("%s/v1/realtime/%s/presence/track", c.baseURL, url.PathEscape(safeChannel))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build presence track request: %w", err)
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
		return nil, fmt.Errorf("read presence track response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out PresenceTrackResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode presence track response: %w", err)
	}
	if out.Peers == nil {
		out.Peers = []PresencePeer{}
	}
	return &out, nil
}

// UntrackPresence removes ephemeral peer presence on POST /v1/realtime/{channel}/presence/untrack.
func (c *Client) UntrackPresence(ctx context.Context, channel, key string) (*PresenceUntrackResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	safeChannel, err := validateRealtimeChannel(channel)
	if err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(PresenceUntrackRequest{
		Key: strings.TrimSpace(key),
	})
	if err != nil {
		return nil, fmt.Errorf("marshal presence untrack request: %w", err)
	}

	endpoint := fmt.Sprintf("%s/v1/realtime/%s/presence/untrack", c.baseURL, url.PathEscape(safeChannel))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build presence untrack request: %w", err)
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
		return nil, fmt.Errorf("read presence untrack response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out PresenceUntrackResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode presence untrack response: %w", err)
	}
	if out.Peers == nil {
		out.Peers = []PresencePeer{}
	}
	return &out, nil
}

// ListPresence queries active ephemeral peers on GET /v1/realtime/{channel}/presence.
func (c *Client) ListPresence(ctx context.Context, channel string) (*PresenceListResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	safeChannel, err := validateRealtimeChannel(channel)
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/v1/realtime/%s/presence", c.baseURL, url.PathEscape(safeChannel))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build presence list request: %w", err)
	}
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
		return nil, fmt.Errorf("read presence list response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out PresenceListResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode presence list response: %w", err)
	}
	if out.Peers == nil {
		out.Peers = []PresencePeer{}
	}
	return &out, nil
}

// Broadcast sends an ephemeral in-memory broadcast event via POST /v1/realtime/{channel}/broadcast.
func (c *Client) Broadcast(ctx context.Context, channel, event string, payload any) (*BroadcastResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	safeChannel, err := validateRealtimeChannel(channel)
	if err != nil {
		return nil, err
	}
	safeEvent, err := validateRealtimeEvent(event)
	if err != nil {
		return nil, err
	}
	payloadRaw, err := marshalObjectPayload("broadcast payload", payload)
	if err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(struct {
		Event   string          `json:"event"`
		Payload json.RawMessage `json:"payload"`
	}{
		Event:   safeEvent,
		Payload: payloadRaw,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal broadcast request: %w", err)
	}

	endpoint := fmt.Sprintf("%s/v1/realtime/%s/broadcast", c.baseURL, url.PathEscape(safeChannel))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("build broadcast request: %w", err)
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
		return nil, fmt.Errorf("read broadcast response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out BroadcastResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode broadcast response: %w", err)
	}
	return &out, nil
}

// ReplayChannel fetches buffered broadcast events strictly after sinceSeq on
// GET /v1/realtime/{channel}/replay?since_seq=<sinceSeq>[&limit=<limit>].
// Pass limit == 0 to use the server's default page size.
func (c *Client) ReplayChannel(ctx context.Context, channel string, sinceSeq int64, limit int) (*BroadcastReplayResponse, error) {
	if err := c.validateBase(); err != nil {
		return nil, err
	}
	safeChannel, err := validateRealtimeChannel(channel)
	if err != nil {
		return nil, err
	}
	if sinceSeq < 0 {
		return nil, fmt.Errorf("%w: since_seq must be non-negative", ErrInvalidConfig)
	}
	if limit < 0 {
		return nil, fmt.Errorf("%w: limit must be non-negative", ErrInvalidConfig)
	}

	q := url.Values{}
	q.Set("since_seq", strconv.FormatInt(sinceSeq, 10))
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}

	endpoint := fmt.Sprintf("%s/v1/realtime/%s/replay?%s", c.baseURL, url.PathEscape(safeChannel), q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build realtime replay request: %w", err)
	}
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
		return nil, fmt.Errorf("read realtime replay response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, body)
	}

	var out BroadcastReplayResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode realtime replay response: %w", err)
	}
	if out.Events == nil {
		out.Events = []BroadcastReplayEvent{}
	}
	return &out, nil
}
