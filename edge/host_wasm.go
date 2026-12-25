//go:build wasm

package edge

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

const (
	maxHostReqBytes  = 64 * 1024  // 64 KiB
	maxHostRespBytes = 128 * 1024 // 128 KiB
)

//go:wasmimport knubase kb_call
func kbCall(reqPtr, reqLen, respPtr, respCap uint32) int32

func hostCall(payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("edge: empty host call payload")
	}
	if len(payload) > maxHostReqBytes {
		return nil, fmt.Errorf("edge: host call payload exceeds %d bytes", maxHostReqBytes)
	}

	respBuf := make([]byte, maxHostRespBytes)
	reqPtr := uint32(uintptr(unsafe.Pointer(&payload[0])))
	reqLen := uint32(len(payload))
	respPtr := uint32(uintptr(unsafe.Pointer(&respBuf[0])))
	respCap := uint32(len(respBuf))

	n := kbCall(reqPtr, reqLen, respPtr, respCap)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(respBuf)

	if n == -2 {
		return nil, errors.New("edge: host response exceeded 128 KiB buffer")
	}
	if n < 0 {
		return nil, fmt.Errorf("edge: host call failed (code=%d)", n)
	}
	if int(n) > len(respBuf) {
		return nil, fmt.Errorf("edge: host returned invalid length %d > %d", n, len(respBuf))
	}

	out := make([]byte, n)
	copy(out, respBuf[:n])
	return out, nil
}
