package agent

import (
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows TCP table constants (iphlpapi.h). x/sys/windows does not bind
// GetExtendedTcpTable, so the call and the two row layouts live here.
const (
	afInet              = 2
	afInet6             = 23
	tcpTableOwnerPidAll = 5
	mibTCPStateEstab    = 5
	rowTCP4Size         = 24
	rowTCP6Size         = 56
)

var (
	iphlpapiDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiDLL.NewProc("GetExtendedTcpTable")
)

// ConnInfo is one established TCP connection and the process that owns it.
type ConnInfo struct {
	PID        uint32
	Proto      string
	LocalIP    string
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
	State      uint32
}

// mibTCPRowOwnerPID mirrors MIB_TCPROW_OWNER_PID.
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// mibTCP6RowOwnerPID mirrors MIB_TCP6ROW_OWNER_PID.
type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

// SnapshotTCP enumerates the IPv4 and IPv6 TCP tables with the owning PID.
// It needs no elevation for connections owned by the current user; system
// connections are skipped by Windows, which is fine for an EDR view.
func SnapshotTCP() ([]ConnInfo, error) {
	out, err := tcpTable(afInet)
	if err != nil {
		return nil, err
	}
	if v6, err6 := tcpTable(afInet6); err6 == nil {
		out = append(out, v6...)
	}
	return out, nil
}

func tcpTable(af uint32) ([]ConnInfo, error) {
	var size uint32
	const errInsufficientBuffer = 122
	r, _, _ := procGetExtendedTcpTable.Call(0,
		uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tcpTableOwnerPidAll, 0)
	if r == 0 {
		return nil, nil
	}
	if r != errInsufficientBuffer || size == 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable(size): status %d", r)
	}
	buf := make([]byte, size)
	r, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tcpTableOwnerPidAll, 0)
	if r != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable: status %d", r)
	}
	return parseTCPTable(buf, af), nil
}

func parseTCPTable(buf []byte, af uint32) []ConnInfo {
	if len(buf) < 4 {
		return nil
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	if af == afInet {
		out := make([]ConnInfo, 0, n)
		for i := uint32(0); i < n; i++ {
			off := 4 + int(i)*rowTCP4Size
			if off+rowTCP4Size > len(buf) {
				break
			}
			row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
			out = append(out, ConnInfo{
				PID:        row.OwningPID,
				Proto:      "TCP",
				LocalIP:    ipv4String(row.LocalAddr),
				LocalPort:  ntohs(row.LocalPort),
				RemoteIP:   ipv4String(row.RemoteAddr),
				RemotePort: ntohs(row.RemotePort),
				State:      row.State,
			})
		}
		return out
	}
	out := make([]ConnInfo, 0, n)
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*rowTCP6Size
		if off+rowTCP6Size > len(buf) {
			break
		}
		row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[off]))
		out = append(out, ConnInfo{
			PID:        row.OwningPID,
			Proto:      "TCP6",
			LocalIP:    net.IP(row.LocalAddr[:]).String(),
			LocalPort:  ntohs(row.LocalPort),
			RemoteIP:   net.IP(row.RemoteAddr[:]).String(),
			RemotePort: ntohs(row.RemotePort),
			State:      row.State,
		})
	}
	return out
}

// ipv4String converts the network-order DWORD in a TCP row to dotted quad.
func ipv4String(a uint32) string {
	return net.IPv4(byte(a), byte(a>>8), byte(a>>16), byte(a>>24)).String()
}

// ntohs converts the network-order port stored in a DWORD to host order.
func ntohs(p uint32) uint16 {
	return uint16(p&0xff)<<8 | uint16((p>>8)&0xff)
}

// ConnTracker diffs successive TCP snapshots and emits a net_connect event for
// each newly established connection. The current set is kept (not accumulated)
// so a closed and reopened socket reports again.
type ConnTracker struct {
	seen map[string]bool
}

// Scan returns net_connect events for connections that were not present in the
// previous snapshot. images maps a PID to its image path, so the event can be
// tied back to a process node.
func (t *ConnTracker) Scan(images map[uint32]string) []InEvent {
	conns, err := SnapshotTCP()
	if err != nil {
		return nil
	}
	if t.seen == nil {
		t.seen = make(map[string]bool, len(conns))
	}
	now := time.Now()
	current := make(map[string]bool, len(conns))
	events := make([]InEvent, 0, 16)
	for _, c := range conns {
		if c.State != mibTCPStateEstab || c.RemotePort == 0 {
			continue
		}
		if c.RemoteIP == "" || c.RemoteIP == "0.0.0.0" || c.RemoteIP == "::" {
			continue
		}
		if isLoopback(c.RemoteIP) {
			continue // local IPC is noise in a process-centric network view
		}
		key := fmt.Sprintf("%d|%s|%s|%d|%s|%d",
			c.PID, c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort)
		current[key] = true
		if t.seen[key] {
			continue
		}
		img := images[c.PID]
		events = append(events, InEvent{
			TS:    &now,
			Type:  "net_connect",
			Label: fmt.Sprintf("%s -> %s:%d", img, c.RemoteIP, c.RemotePort),
			Payload: map[string]any{
				"Image":           img,
				"Pid":             c.PID,
				"Protocol":        c.Proto,
				"SourceIp":        c.LocalIP,
				"SourcePort":      c.LocalPort,
				"DestinationIp":   c.RemoteIP,
				"DestinationPort": c.RemotePort,
				"State":           "ESTABLISHED",
				"source":          "tcp_snapshot",
			},
		})
	}
	t.seen = current
	return events
}

func isLoopback(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLoopback()
}
