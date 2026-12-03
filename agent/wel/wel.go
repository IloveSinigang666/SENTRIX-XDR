// Package wel reads the Windows Event Log through wevtapi.dll (EvtQuery /
// EvtNext / EvtRender). No cgo: lazy syscalls only.
package wel

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi          = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery     = wevtapi.NewProc("EvtQuery")
	procEvtNext      = wevtapi.NewProc("EvtNext")
	procEvtRender    = wevtapi.NewProc("EvtRender")
	procEvtClose     = wevtapi.NewProc("EvtClose")
	procEvtGetStatus = wevtapi.NewProc("EvtGetQueryStatus")
)

const (
	evtQueryChannelPath      = 1
	evtQueryReverseDirection = 0x200 // EvtQueryReverseDirection (SDK value)
	evtRenderEventXml        = 1
)

// Query is a handle to an active event query.
type EvtHandle syscall.Handle

// Query opens a channel with an optional XPath filter. reverse=false reads
// oldest-first (normal ingest order).
func Query(channel, xpath string, reverse bool) (EvtHandle, error) {
	pathPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	var queryPtr *uint16
	if xpath != "" {
		if queryPtr, err = syscall.UTF16PtrFromString(xpath); err != nil {
			return 0, err
		}
	}
	flags := uintptr(evtQueryChannelPath)
	if reverse {
		flags |= evtQueryReverseDirection
	}
	h, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(queryPtr)), flags)
	if h == 0 {
		return 0, fmt.Errorf("EvtQuery(%s): %v", channel, err)
	}
	return EvtHandle(h), nil
}

// Next returns up to max event handles (call Free on the batch afterwards).
func (q EvtHandle) Next(max uint32) ([]syscall.Handle, error) {
	if max == 0 {
		return nil, nil
	}
	handles := make([]syscall.Handle, max)
	var returned uint32
	r, _, err := procEvtNext.Call(
		uintptr(q), uintptr(max), uintptr(unsafe.Pointer(&handles[0])),
		0xFFFFFFFF, 0, uintptr(unsafe.Pointer(&returned)),
	)
	if r == 0 {
		// end-of-stream variants: ERROR_NO_MORE_FILES (38) and
		// ERROR_NO_MORE_ITEMS (259) both mean the cursor is exhausted.
		if e, ok := err.(syscall.Errno); ok && (e == 38 || e == windows.ERROR_NO_MORE_ITEMS) {
			return nil, nil
		}
		return nil, fmt.Errorf("EvtNext: %v", err)
	}
	return handles[:returned], nil
}

// RenderXML renders one event handle to its full XML representation.
func RenderXML(h syscall.Handle) (string, error) {
	var used, props uint32
	r, _, err := procEvtRender.Call(0, uintptr(h), evtRenderEventXml, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r != 0 {
		return "", fmt.Errorf("EvtRender(size): unexpected success")
	}
	if used == 0 {
		return "", fmt.Errorf("EvtRender(size): %v", err)
	}
	buf := make([]uint16, used/2)
	r, _, err = procEvtRender.Call(0, uintptr(h), evtRenderEventXml, uintptr(used), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if r == 0 {
		return "", fmt.Errorf("EvtRender: %v", err)
	}
	return windows.UTF16ToString(buf), nil
}

// Close releases a query handle.
func (q EvtHandle) Close() {
	if q != 0 {
		_, _, _ = procEvtClose.Call(uintptr(q))
	}
}

// Free releases a batch of event handles.
func Free(handles []syscall.Handle) {
	for _, h := range handles {
		if h != 0 {
			_, _, _ = procEvtClose.Call(uintptr(h))
		}
	}
}

// ChannelExists reports whether a channel can be opened for reading.
func ChannelExists(channel string) bool {
	q, err := Query(channel, "", true)
	if err != nil {
		return false
	}
	q.Close()
	return true
}
