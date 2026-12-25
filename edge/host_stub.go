//go:build !wasm

package edge

import (
	"errors"
	"sync"
)

var (
	mockHostCallMu sync.RWMutex
	mockHostCallFn func(payload []byte) ([]byte, error)
)

// SetMockHostCall installs a mock handler for hostCall on native (non-WASM) builds
// so packages importing github.com/slashguard/knubase-go/edge can be unit-tested with `go test ./...`.
// Passing nil clears the mock and restores the default error behavior.
func SetMockHostCall(fn func(payload []byte) ([]byte, error)) {
	mockHostCallMu.Lock()
	mockHostCallFn = fn
	mockHostCallMu.Unlock()
}

func hostCall(payload []byte) ([]byte, error) {
	mockHostCallMu.RLock()
	fn := mockHostCallFn
	mockHostCallMu.RUnlock()
	if fn != nil {
		return fn(payload)
	}
	return nil, errors.New("edge: host calls are only available inside the KnuBase WASM runtime")
}
