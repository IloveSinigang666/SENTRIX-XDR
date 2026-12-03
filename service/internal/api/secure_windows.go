//go:build windows

package api

// DPAPI (CryptProtectData) at-rest protection for dashboard-entered TI keys:
// blobs decrypt only under the same Windows user account, so the SQLite file
// alone does not reveal them.

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dpapiPrefix = "dpapi:"

func crypt(protect bool, data []byte) ([]byte, error) {
	const CRYPTPROTECT_UI_FORBIDDEN = 0x1
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	dll := windows.NewLazySystemDLL("crypt32.dll")
	var proc = dll.NewProc("CryptProtectData")
	if !protect {
		proc = dll.NewProc("CryptUnprotectData")
	}
	r1, _, err := proc.Call(
		uintptr(unsafe.Pointer(&in)),
		0, // description
		0, // optional entropy
		0, // reserved
		0, // prompt struct
		CRYPTPROTECT_UI_FORBIDDEN,
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		if err != windows.ERROR_SUCCESS && err.Error() != "The operation completed successfully." {
			return nil, fmt.Errorf("dpapi: %w", err)
		}
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := make([]byte, out.Size)
	copy(buf, unsafe.Slice(out.Data, out.Size))
	return buf, nil
}

// EncryptKey wraps a key with DPAPI and prefixes the marker.
func EncryptKey(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	blob, err := crypt(true, []byte(plain))
	if err != nil {
		return "", err
	}
	return dpapiPrefix + fmt.Sprintf("%x", blob), nil
}

// DecryptKey unwraps a dpapi:-prefixed value; non-prefixed values pass through
// (defensive: no legacy plaintext rows are expected).
func DecryptKey(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if len(stored) < len(dpapiPrefix) || stored[:len(dpapiPrefix)] != dpapiPrefix {
		return stored, nil
	}
	hexPart := stored[len(dpapiPrefix):]
	blob := make([]byte, len(hexPart)/2)
	for i := 0; i < len(blob); i++ {
		hi := hexVal(hexPart[i*2])
		lo := hexVal(hexPart[i*2+1])
		if hi < 0 || lo < 0 {
			return "", fmt.Errorf("dpapi: malformed blob")
		}
		blob[i] = byte(hi<<4 | lo)
	}
	plain, err := crypt(false, blob)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
