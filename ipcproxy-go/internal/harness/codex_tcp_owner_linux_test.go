//go:build linux

package harness

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
)

func procHexV4(a, b, c, d byte) string {
	var raw [4]byte
	raw[0], raw[1], raw[2], raw[3] = a, b, c, d
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(raw[:]))
}

func procHexV6(ip net.IP) string {
	ip16 := ip.To16()
	var sb strings.Builder
	for i := 0; i < 16; i += 4 {
		fmt.Fprintf(&sb, "%08X", binary.NativeEndian.Uint32(ip16[i:i+4]))
	}
	return sb.String()
}

func TestParseProcNetTCP(t *testing.T) {
	const hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	loop4 := procHexV4(127, 0, 0, 1)
	wild4 := procHexV4(0, 0, 0, 0)
	other4 := procHexV4(10, 0, 0, 1)
	loop6 := procHexV6(net.IPv6loopback)
	wild6 := procHexV6(net.IPv6unspecified)

	matchV4 := func(a net.IP) bool { return a.Equal(net.IPv4(127, 0, 0, 1)) || a.Equal(net.IPv4zero) }
	matchV6 := func(a net.IP) bool { return a.Equal(net.IPv6loopback) || a.Equal(net.IPv6unspecified) }

	// Exact IPv4 listener owned by UID 1000 passes.
	body := hdr + fmt.Sprintf("   0: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n", loop4)
	if matched, ok := parseProcNetTCP(strings.NewReader(body), false, 8080, matchV4, 1000); !matched || !ok {
		t.Fatalf("own IPv4 listener: matched=%v ok=%v, want true, true", matched, ok)
	}

	// Foreign UID on exact IPv4 listener fails closed.
	bodyForeign := hdr + fmt.Sprintf("   0: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 111 1 0\n", loop4)
	if matched, ok := parseProcNetTCP(strings.NewReader(bodyForeign), false, 8080, matchV4, 1000); ok || matched {
		t.Fatalf("foreign IPv4 listener: matched=%v ok=%v, want false, false", matched, ok)
	}

	// Mixed owner (our exact + foreign wildcard on same port) fails closed.
	bodyMixed := hdr +
		fmt.Sprintf("   0: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n", loop4) +
		fmt.Sprintf("   1: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 112 1 0\n", wild4)
	if _, ok := parseProcNetTCP(strings.NewReader(bodyMixed), false, 8080, matchV4, 1000); ok {
		t.Fatal("mixed-owner listeners must fail closed")
	}

	// Non-LISTEN state (01 ESTABLISHED) does not count as listener.
	bodyEst := hdr + fmt.Sprintf("   0: %s:1F90 %s:C001 01 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n", loop4, loop4)
	if matched, ok := parseProcNetTCP(strings.NewReader(bodyEst), false, 8080, matchV4, 1000); matched || !ok {
		t.Fatalf("established socket: matched=%v ok=%v, want false, true", matched, ok)
	}

	// Non-loopback IP listener ignored.
	bodyOther := hdr + fmt.Sprintf("   0: %s:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 111 1 0\n", other4)
	if matched, ok := parseProcNetTCP(strings.NewReader(bodyOther), false, 8080, matchV4, 1000); matched || !ok {
		t.Fatalf("non-loopback IP: matched=%v ok=%v, want false, true", matched, ok)
	}

	// Exact IPv6 and wildcard IPv6 owned by UID 1000 pass; foreign fails closed.
	body6 := hdr + fmt.Sprintf("   0: %s:2329 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 201 1 0\n", loop6)
	if matched, ok := parseProcNetTCP(strings.NewReader(body6), true, 9001, matchV6, 1000); !matched || !ok {
		t.Fatalf("own IPv6 listener: matched=%v ok=%v, want true, true", matched, ok)
	}
	body6WildForeign := hdr + fmt.Sprintf("   0: %s:2329 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 202 1 0\n", wild6)
	if _, ok := parseProcNetTCP(strings.NewReader(body6WildForeign), true, 9001, matchV6, 1000); ok {
		t.Fatal("foreign IPv6 wildcard listener must fail closed")
	}

	// Malformed/empty input fails closed.
	for _, bad := range []string{"", hdr + "truncated line\n", hdr + "0: BADADDR 00000000:0000 0A 0:0 0:0 0 1000 0 1\n"} {
		if _, ok := parseProcNetTCP(strings.NewReader(bad), false, 8080, matchV4, 1000); ok {
			t.Errorf("malformed input %q unexpectedly returned ok=true", bad)
		}
	}
}
