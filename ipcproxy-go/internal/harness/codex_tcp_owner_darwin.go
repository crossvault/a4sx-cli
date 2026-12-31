//go:build darwin

package harness

import (
	"encoding/binary"
	"net"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// macOS <sys/proc_info.h> syscall constants and 64-bit struct offsets (arm64 and amd64).
const (
	macProcInfoCallListPIDs  = 1 // PROC_INFO_CALL_LISTPIDS
	macProcInfoCallPIDInfo   = 2 // PROC_INFO_CALL_PIDINFO
	macProcInfoCallPIDFDInfo = 3 // PROC_INFO_CALL_PIDFDINFO

	macProcAllPIDs         = 1 // PROC_ALL_PIDS
	macProcPIDListFDs      = 1 // PROC_PIDLISTFDS
	macProcPIDFDSocketInfo = 3 // PROC_PIDFDSOCKETINFO
	macProxFDTypeSocket    = 2 // PROX_FDTYPE_SOCKET
	macProcFDInfoSize      = 8 // sizeof(struct proc_fdinfo)
	macSocketFDInfoSize    = 792
	macSockInfoTCP         = 2 // SOCKINFO_TCP
	macTSIStateListen      = 1 // TSI_S_LISTEN
	macINIIPv4             = 1 // INI_IPV4
	macINIIPv6             = 2 // INI_IPV6
	macOffSOIKind          = 256
	macOffTCPLPort         = 268
	macOffTCPVFlag         = 288
	macOffTCPLAddr         = 312
	macOffTCPLAddrV4       = 324
	macOffTCPState         = 344
	macMaxProcInfoBufBytes = 16 << 20
)

// peerTCPListenerOwnedByUs verifies via macOS SYS_PROC_INFO (PROC_INFO_CALL_LISTPIDS +
// PROC_PIDLISTFDS + PROC_PIDFDSOCKETINFO) and kern.proc.pid UID verification that a process
// running as os.Geteuid() owns an exact loopback TCP_LISTEN socket on ip:port (127.0.0.1 or ::1).
// Fails closed on any syscall error or if no matching listener owned by our effective UID exists.
func peerTCPListenerOwnedByUs(ip net.IP, port uint16) bool {
	if port == 0 || ip == nil {
		return false
	}
	wantV4 := false
	if ip4 := ip.To4(); ip4 != nil {
		if !ip4.Equal(net.IPv4(127, 0, 0, 1)) {
			return false
		}
		wantV4 = true
	} else if !ip.Equal(net.IPv6loopback) {
		return false
	}
	me := os.Geteuid()
	if me < 0 {
		return false
	}
	pids, ok := macListAllPIDs()
	if !ok {
		return false
	}
	for _, pid := range pids {
		if pid <= 0 {
			continue
		}
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || kp == nil || int(kp.Proc.P_pid) != pid {
			continue
		}
		if int(kp.Eproc.Ucred.Uid) != me {
			continue
		}
		if macPIDHasLoopbackListener(pid, wantV4, port) {
			return true
		}
	}
	return false
}

func macListAllPIDs() ([]int, bool) {
	r1, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, macProcInfoCallListPIDs, macProcAllPIDs, 0, 0, 0, 0)
	if errno != 0 || int64(r1) <= 0 {
		return nil, false
	}
	sz := int(r1) * 2
	if sz < 4096 {
		sz = 4096
	}
	if sz > macMaxProcInfoBufBytes {
		return nil, false
	}
	buf := make([]byte, sz)
	r1, _, errno = unix.Syscall6(
		unix.SYS_PROC_INFO,
		macProcInfoCallListPIDs,
		macProcAllPIDs,
		0,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if errno != 0 || int64(r1) <= 0 || int(r1) > len(buf) {
		return nil, false
	}
	count := int(r1) / 4
	pids := make([]int, 0, count)
	for i := 0; i < count; i++ {
		p := int(int32(binary.LittleEndian.Uint32(buf[i*4 : i*4+4])))
		if p > 0 {
			pids = append(pids, p)
		}
	}
	return pids, true
}

func macPIDHasLoopbackListener(pid int, wantV4 bool, port uint16) bool {
	r1, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, macProcInfoCallPIDInfo, uintptr(pid), macProcPIDListFDs, 0, 0, 0)
	if errno != 0 || int64(r1) <= 0 {
		return false
	}
	sz := int(r1) + 64*macProcFDInfoSize
	if sz > macMaxProcInfoBufBytes {
		return false
	}
	fdBuf := make([]byte, sz)
	r1, _, errno = unix.Syscall6(
		unix.SYS_PROC_INFO,
		macProcInfoCallPIDInfo,
		uintptr(pid),
		macProcPIDListFDs,
		0,
		uintptr(unsafe.Pointer(&fdBuf[0])),
		uintptr(len(fdBuf)),
	)
	if errno != 0 || int64(r1) <= 0 || int(r1) > len(fdBuf) {
		return false
	}
	count := int(r1) / macProcFDInfoSize
	var sockBuf [macSocketFDInfoSize]byte
	for i := 0; i < count; i++ {
		off := i * macProcFDInfoSize
		fd := int32(binary.LittleEndian.Uint32(fdBuf[off : off+4]))
		fdType := binary.LittleEndian.Uint32(fdBuf[off+4 : off+8])
		if fd < 0 || fdType != macProxFDTypeSocket {
			continue
		}
		n, _, errno := unix.Syscall6(
			unix.SYS_PROC_INFO,
			macProcInfoCallPIDFDInfo,
			uintptr(pid),
			macProcPIDFDSocketInfo,
			uintptr(uint64(fd)),
			uintptr(unsafe.Pointer(&sockBuf[0])),
			uintptr(len(sockBuf)),
		)
		if errno != 0 || int(n) < macOffTCPState+4 {
			continue
		}
		if macSocketFDInfoMatchesLoopback(sockBuf[:n], wantV4, port) {
			return true
		}
	}
	return false
}

func macSocketFDInfoMatchesLoopback(b []byte, wantV4 bool, port uint16) bool {
	if len(b) < macOffTCPState+4 {
		return false
	}
	if int32(binary.LittleEndian.Uint32(b[macOffSOIKind:macOffSOIKind+4])) != macSockInfoTCP {
		return false
	}
	if int32(binary.LittleEndian.Uint32(b[macOffTCPState:macOffTCPState+4])) != macTSIStateListen {
		return false
	}
	lport := uint16(b[macOffTCPLPort])<<8 | uint16(b[macOffTCPLPort+1])
	if lport != port {
		return false
	}
	vflag := b[macOffTCPVFlag]
	if wantV4 {
		if vflag&macINIIPv4 != 0 {
			a := b[macOffTCPLAddrV4 : macOffTCPLAddrV4+4]
			return a[0] == 127 && a[1] == 0 && a[2] == 0 && a[3] == 1
		}
		if vflag&macINIIPv6 != 0 {
			a := b[macOffTCPLAddr : macOffTCPLAddr+16]
			for i := 0; i < 10; i++ {
				if a[i] != 0 {
					return false
				}
			}
			return a[10] == 0xff && a[11] == 0xff && a[12] == 127 && a[13] == 0 && a[14] == 0 && a[15] == 1
		}
		return false
	}
	if vflag&macINIIPv6 != 0 {
		return net.IP(b[macOffTCPLAddr : macOffTCPLAddr+16]).Equal(net.IPv6loopback)
	}
	return false
}
