//go:build windows

package harness

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var (
	modIPHlpAPI             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
)

const (
	tcpTableOwnerPIDListener = 3
	mibTCPStateListen        = 2
	maxTCPTableBytes         = 64 << 20 // 64 MiB upper bound on table allocation
	mibTCP4RowSize           = 24       // sizeof(MIB_TCPROW_OWNER_PID)
	mibTCP6RowSize           = 56       // sizeof(MIB_TCP6ROW_OWNER_PID)
)

// peerTCPListenerOwnedByUs verifies via iphlpapi.dll GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)
// that the remote loopback TCP listener on ip:port (127.0.0.1 or ::1) is owned by a single PID
// whose process token user SID equals pf.UserSID() (via EqualSid). Fails closed on any error,
// missing listener, ambiguous multi-PID listener, or SID mismatch.
func peerTCPListenerOwnedByUs(ip net.IP, port uint16) bool {
	if port == 0 || ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if !ip4.Equal(net.IPv4(127, 0, 0, 1)) {
			return false
		}
		buf4, err := getExtendedTCPTable(windows.AF_INET)
		if err != nil {
			return false
		}
		pids4, ok := parseWinTCP4Listeners(buf4, port)
		if !ok {
			return false
		}
		if len(pids4) > 0 {
			if len(pids4) != 1 {
				return false
			}
			return winProcessOwnedByCurrentUser(pids4[0])
		}
		// Fallback for dual-stack IPv6 wildcard/v4-mapped listener serving 127.0.0.1 when no AF_INET listener exists.
		buf6, err := getExtendedTCPTable(windows.AF_INET6)
		if err != nil {
			return false
		}
		pids6, ok := parseWinTCP6Listeners(buf6, port, true)
		if !ok || len(pids6) != 1 {
			return false
		}
		return winProcessOwnedByCurrentUser(pids6[0])
	}
	if !ip.Equal(net.IPv6loopback) {
		return false
	}
	buf6, err := getExtendedTCPTable(windows.AF_INET6)
	if err != nil {
		return false
	}
	pids6, ok := parseWinTCP6Listeners(buf6, port, false)
	if !ok || len(pids6) != 1 {
		return false
	}
	return winProcessOwnedByCurrentUser(pids6[0])
}

func getExtendedTCPTable(af uint32) ([]byte, error) {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		tcpTableOwnerPIDListener,
		0,
	)
	if r != 0 && r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, windows.Errno(r)
	}
	if size == 0 || size > maxTCPTableBytes {
		return nil, windows.ERROR_INVALID_DATA
	}
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		sz := size
		r, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&sz)),
			0,
			uintptr(af),
			tcpTableOwnerPIDListener,
			0,
		)
		if r == 0 {
			if int(sz) > len(buf) {
				sz = uint32(len(buf))
			}
			return buf[:sz], nil
		}
		if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			if sz == 0 || sz > maxTCPTableBytes {
				return nil, windows.ERROR_INVALID_DATA
			}
			size = sz
			continue
		}
		return nil, windows.Errno(r)
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// parseWinTCP4Listeners returns the deduplicated list of PIDs in MIB_TCPTABLE_OWNER_PID listening on
// 127.0.0.1:port or 0.0.0.0:port. Returns ok=false if the table buffer is malformed or any matching row has PID 0.
func parseWinTCP4Listeners(buf []byte, port uint16) ([]uint32, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	n := binary.LittleEndian.Uint32(buf[:4])
	if uint64(4)+uint64(n)*mibTCP4RowSize > uint64(len(buf)) {
		return nil, false
	}
	seen := make(map[uint32]struct{})
	var pids []uint32
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*mibTCP4RowSize
		state := binary.LittleEndian.Uint32(buf[off : off+4])
		if state != mibTCPStateListen {
			continue
		}
		lport := uint16(buf[off+8])<<8 | uint16(buf[off+9])
		if lport != port {
			continue
		}
		a := buf[off+4 : off+8]
		isLoopback := a[0] == 127 && a[1] == 0 && a[2] == 0 && a[3] == 1
		isWildcard := a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0
		if !isLoopback && !isWildcard {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
		if pid == 0 {
			return nil, false
		}
		if _, dup := seen[pid]; !dup {
			seen[pid] = struct{}{}
			pids = append(pids, pid)
		}
	}
	return pids, true
}

// parseWinTCP6Listeners returns the deduplicated list of PIDs in MIB_TCP6TABLE_OWNER_PID listening on
// [::1]:port or [::]:port (when dualStackV4 is false), or [::]:port / [::ffff:127.0.0.1]:port (when dualStackV4 is true).
// Returns ok=false if the table buffer is malformed or any matching row has PID 0.
func parseWinTCP6Listeners(buf []byte, port uint16, dualStackV4 bool) ([]uint32, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	n := binary.LittleEndian.Uint32(buf[:4])
	if uint64(4)+uint64(n)*mibTCP6RowSize > uint64(len(buf)) {
		return nil, false
	}
	seen := make(map[uint32]struct{})
	var pids []uint32
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*mibTCP6RowSize
		state := binary.LittleEndian.Uint32(buf[off+48 : off+52])
		if state != mibTCPStateListen {
			continue
		}
		lport := uint16(buf[off+20])<<8 | uint16(buf[off+21])
		if lport != port {
			continue
		}
		addr := net.IP(buf[off : off+16])
		var match bool
		if dualStackV4 {
			match = addr.Equal(net.IPv6unspecified) || isIPv4MappedLoopback(buf[off:off+16])
		} else {
			match = addr.Equal(net.IPv6loopback) || addr.Equal(net.IPv6unspecified)
		}
		if !match {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+52 : off+56])
		if pid == 0 {
			return nil, false
		}
		if _, dup := seen[pid]; !dup {
			seen[pid] = struct{}{}
			pids = append(pids, pid)
		}
	}
	return pids, true
}

func isIPv4MappedLoopback(b []byte) bool {
	if len(b) != 16 {
		return false
	}
	for i := 0; i < 10; i++ {
		if b[i] != 0 {
			return false
		}
	}
	return b[10] == 0xff && b[11] == 0xff && b[12] == 127 && b[13] == 0 && b[14] == 0 && b[15] == 1
}

func winProcessOwnedByCurrentUser(pid uint32) bool {
	if pid == 0 {
		return false
	}
	meStr, err := pf.UserSID()
	if err != nil || meStr == "" {
		return false
	}
	meSID, err := windows.StringToSid(meStr)
	if err != nil || meSID == nil {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return false
	}
	return u.User.Sid.Equals(meSID)
}
