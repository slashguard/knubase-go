package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const maxStdinBytes = 4 * 1024 * 1024 // 4 MiB

// Request is the JSON payload delivered to a KnuBase Edge Function on os.Stdin.
type Request struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    json.RawMessage   `json:"body"`
}

// Response is the JSON payload emitted by a KnuBase Edge Function on os.Stdout.
type Response struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers"`
	Body       any               `json:"body"`
}

// SQLResult is the result of a tenant-scoped SQL query executed via the host.
type SQLResult struct {
	Columns []string         `json:"columns"`
	Rows    []map[string]any `json:"rows"`
}

// FetchResult is the result of an SSRF-safe outbound HTTP request executed via the host.
type FetchResult struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

type hostCallEnvelope struct {
	Op      string `json:"op"`
	Level   string `json:"level,omitempty"`
	Message string `json:"message,omitempty"`
	Name    string `json:"name,omitempty"`
	Query   string `json:"query,omitempty"`
	Method  string `json:"method,omitempty"`
	URL     string `json:"url,omitempty"`
	Body    string `json:"body,omitempty"`
}

type hostSecretResp struct {
	OK    bool   `json:"ok"`
	Value string `json:"value"`
	Error string `json:"error"`
}

type hostSQLResp struct {
	OK      bool             `json:"ok"`
	Columns []string         `json:"columns"`
	Rows    []map[string]any `json:"rows"`
	Error   string           `json:"error"`
}

type hostFetchResp struct {
	OK     bool   `json:"ok"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	Error  string `json:"error"`
}

// JSON builds a Response with Content-Type: application/json.
func JSON(status int, v any) Response {
	if status <= 0 {
		status = 200
	}
	return Response{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       v,
	}
}

// Text builds a Response with Content-Type: text/plain; charset=utf-8.
func Text(status int, s string) Response {
	if status <= 0 {
		status = 200
	}
	return Response{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": "text/plain; charset=utf-8"},
		Body:       s,
	}
}

// Serve reads a Request JSON document from os.Stdin, invokes handler, and writes
// the resulting Response JSON document to os.Stdout.
func Serve(handler func(Request) Response) {
	_ = serveIO(os.Stdin, os.Stdout, handler)
}

func serveIO(r io.Reader, w io.Writer, handler func(Request) Response) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxStdinBytes+1))
	if err != nil {
		return writeResponse(w, JSON(500, map[string]any{"error": "failed to read request: " + err.Error()}))
	}
	if len(raw) > maxStdinBytes {
		return writeResponse(w, JSON(413, map[string]any{"error": "request body exceeds maximum size"}))
	}

	var req Request
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &req); err != nil {
			return writeResponse(w, JSON(400, map[string]any{"error": "invalid request JSON: " + err.Error()}))
		}
	}
	if req.Headers == nil {
		req.Headers = map[string]string{}
	}

	if handler == nil {
		return writeResponse(w, JSON(500, map[string]any{"error": "edge handler is nil"}))
	}

	resp := handler(req)
	if resp.StatusCode <= 0 {
		resp.StatusCode = 200
	}
	if resp.Headers == nil {
		resp.Headers = map[string]string{}
	}
	return writeResponse(w, resp)
}

func writeResponse(w io.Writer, resp Response) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(resp)
}

// Log emits a structured log line to the KnuBase Edge runtime.
func Log(level, msg string) {
	lvl := strings.TrimSpace(level)
	if lvl == "" {
		lvl = "info"
	}
	payload, err := json.Marshal(hostCallEnvelope{
		Op:      "log",
		Level:   lvl,
		Message: msg,
	})
	if err != nil {
		return
	}
	_, _ = hostCall(payload)
}

// Secret retrieves a tenant-scoped Vault secret by name from the KnuBase host.
func Secret(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("edge: secret name is required")
	}
	payload, err := json.Marshal(hostCallEnvelope{
		Op:   "secret",
		Name: name,
	})
	if err != nil {
		return "", fmt.Errorf("edge: marshal secret request: %w", err)
	}
	raw, err := hostCall(payload)
	if err != nil {
		return "", err
	}
	var resp hostSecretResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("edge: decode secret response: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return "", errors.New(resp.Error)
		}
		return "", errors.New("edge: secret lookup failed")
	}
	return resp.Value, nil
}

// SQL executes a tenant-scoped SQL query via the KnuBase host under knubase_user_sql + FORCE RLS.
func SQL(query string) (*SQLResult, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, errors.New("edge: sql query is required")
	}
	payload, err := json.Marshal(hostCallEnvelope{
		Op:    "sql",
		Query: query,
	})
	if err != nil {
		return nil, fmt.Errorf("edge: marshal sql request: %w", err)
	}
	raw, err := hostCall(payload)
	if err != nil {
		return nil, err
	}
	var resp hostSQLResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("edge: decode sql response: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return nil, errors.New("edge: sql query failed")
	}
	cols := resp.Columns
	if cols == nil {
		cols = make([]string, 0)
	}
	rows := resp.Rows
	if rows == nil {
		rows = make([]map[string]any, 0)
	}
	return &SQLResult{
		Columns: cols,
		Rows:    rows,
	}, nil
}

// Fetch performs an SSRF-safe outbound HTTP request via the KnuBase host.
func Fetch(method, url, body string) (*FetchResult, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	url = strings.TrimSpace(url)
	if url == "" {
		return nil, errors.New("edge: fetch url is required")
	}
	payload, err := json.Marshal(hostCallEnvelope{
		Op:     "fetch",
		Method: method,
		URL:    url,
		Body:   body,
	})
	if err != nil {
		return nil, fmt.Errorf("edge: marshal fetch request: %w", err)
	}
	raw, err := hostCall(payload)
	if err != nil {
		return nil, err
	}
	var resp hostFetchResp
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("edge: decode fetch response: %w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return nil, errors.New("edge: fetch failed")
	}
	return &FetchResult{
		Status: resp.Status,
		Body:   resp.Body,
	}, nil
}
