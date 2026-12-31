//go:build linux

package harness

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
)

const maxProcNetTCPBytes = 16 << 20 // 16 MiB cap on /proc/net/tcp* read

// peerTCPListenerOwnedByUs verifies via /proc/net/tcp and /proc/net/tcp6 that the remote loopback
// TCP listener on ip:port (127.0.0.1 or ::1) in state 0A (TCP_LISTEN) belongs exclusively to
// os.Geteuid(). Fails closed if missing, unparseable, or any matching listener has a different UID.
func peerTCPListenerOwnedByUs(ip net.IP, port uint16) bool {
	if port == 0 || ip == nil {
		return false
	}
	me := os.Geteuid()
	if me < 0 {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if !ip4.Equal(net.IPv4(127, 0, 0, 1)) {
			return false
		}
		m4, ok4 := checkProcNetTCPFile("/proc/net/tcp", false, port, func(a net.IP) bool {
			return a.Equal(net.IPv4(127, 0, 0, 1)) || a.Equal(net.IPv4zero)
		}, me)
		if !ok4 {
			return false
		}
		// Also inspect /proc/net/tcp6 for dual-stack [::] or [::ffff:127.0.0.1] listeners on the same port.
		m6, ok6 := checkProcNetTCPFileOptional("/proc/net/tcp6", true, port, func(a net.IP) bool {
			return a.Equal(net.IPv6unspecified) || isIPv4MappedLoopbackIP(a)
		}, me)
		if !ok6 {
			return false
		}
		return m4 || m6
	}
	if !ip.Equal(net.IPv6loopback) {
		return false
	}
	m6, ok6 := checkProcNetTCPFile("/proc/net/tcp6", true, port, func(a net.IP) bool {
		return a.Equal(net.IPv6loopback) || a.Equal(net.IPv6unspecified)
	}, me)
	return ok6 && m6
}

func isIPv4MappedLoopbackIP(a net.IP) bool {
	if len(a) != 16 {
		return false
	}
	for i := 0; i < 10; i++ {
		if a[i] != 0 {
			return false
		}
	}
	return a[10] == 0xff && a[11] == 0xff && a[12] == 127 && a[13] == 0 && a[14] == 0 && a[15] == 1
}

func checkProcNetTCPFile(path string, isV6 bool, wantPort uint16, matchAddr func(net.IP) bool, wantUID int) (bool, bool) {
	f, err := os.Open(path)
	if err != nil {
		return false, false
	}
	defer f.Close()
	return parseProcNetTCP(io.LimitReader(f, maxProcNetTCPBytes), isV6, wantPort, matchAddr, wantUID)
}

func checkProcNetTCPFileOptional(path string, isV6 bool, wantPort uint16, matchAddr func(net.IP) bool, wantUID int) (bool, bool) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, true
		}
		return false, false
	}
	defer f.Close()
	return parseProcNetTCP(io.LimitReader(f, maxProcNetTCPBytes), isV6, wantPort, matchAddr, wantUID)
}

// parseProcNetTCP scans /proc/net/tcp or /proc/net/tcp6 lines for TCP_LISTEN (0A) sockets matching
// wantPort and matchAddr. Returns (matched, ok): ok is false (fail closed) on malformed input or
// if any matching listener is owned by a UID != wantUID.
func parseProcNetTCP(r io.Reader, isV6 bool, wantPort uint16, matchAddr func(net.IP) bool, wantUID int) (bool, bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 8192), 64*1024)
	if !sc.Scan() {
		return false, false // missing header
	}
	matched := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return false, false
		}
		if !strings.EqualFold(fields[3], "0A") {
			continue
		}
		ipHex, portHex, ok := strings.Cut(fields[1], ":")
		if !ok || len(portHex) != 4 {
			return false, false
		}
		pv, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			return false, false
		}
		if uint16(pv) != wantPort {
			continue
		}
		addr, ok := parseProcNetIP(ipHex, isV6)
		if !ok {
			return false, false
		}
		if !matchAddr(addr) {
			continue
		}
		uid, err := strconv.Atoi(fields[7])
		if err != nil || uid < 0 || uid != wantUID {
			return false, false
		}
		matched = true
	}
	if err := sc.Err(); err != nil {
		return false, false
	}
	return matched, true
}

func parseProcNetIP(ipHex string, isV6 bool) (net.IP, bool) {
	if !isV6 {
		if len(ipHex) != 8 {
			return nil, false
		}
		raw, err := hex.DecodeString(ipHex)
		if err != nil || len(raw) != 4 {
			return nil, false
		}
		var out [4]byte
		binary.NativeEndian.PutUint32(out[:], binary.BigEndian.Uint32(raw))
		return net.IPv4(out[0], out[1], out[2], out[3]), true
	}
	if len(ipHex) != 32 {
		return nil, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	out := make(net.IP, 16)
	for i := 0; i < 16; i += 4 {
		binary.NativeEndian.PutUint32(out[i:i+4], binary.BigEndian.Uint32(raw[i:i+4]))
	}
	return out, true
}
