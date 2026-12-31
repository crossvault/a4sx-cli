//go:build windows

package ccplugin

import (
	"math"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestClampWinArgc(t *testing.T) {
	const winMaxArgv = 8192
	cases := []struct {
		name string
		argc int32
		max  int
		want int
	}{
		{"negative argc", -5, winMaxArgv, 0},
		{"zero argc", 0, winMaxArgv, 0},
		{"one arg", 1, winMaxArgv, 1},
		{"typical argc", 42, winMaxArgv, 42},
		{"just under bound", winMaxArgv - 1, winMaxArgv, winMaxArgv - 1},
		{"exact bound", winMaxArgv, winMaxArgv, winMaxArgv},
		{"over bound by one", winMaxArgv + 1, winMaxArgv, winMaxArgv},
		{"32k command line", 32767, winMaxArgv, winMaxArgv},
		{"max int32", math.MaxInt32, winMaxArgv, winMaxArgv},
		{"zero max", 10, 0, 0},
		{"negative max", 10, -1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := clampWinArgc(tc.argc, tc.max); got != tc.want {
				t.Fatalf("clampWinArgc(%d, %d) = %d, want %d", tc.argc, tc.max, got, tc.want)
			}
		})
	}
}

func TestValidWinPID(t *testing.T) {
	if validWinPID(0) || validWinPID(-1) || validWinPID(math.MinInt) {
		t.Fatal("expected <= 0 PIDs to be rejected")
	}
	if !validWinPID(1) || !validWinPID(math.MaxUint32) {
		t.Fatal("expected valid uint32 PIDs to be accepted")
	}
	if uint64(math.MaxInt) > math.MaxUint32 {
		if validWinPID(int(uint64(math.MaxUint32) + 1)) {
			t.Fatal("expected > MaxUint32 PID to be rejected (64-bit truncation guard)")
		}
		if validWinPID(int(uint64(1)<<32 | 4)) {
			t.Fatal("expected PID aliasing 4 after uint32 cast to be rejected")
		}
	}
}

func TestDecodeUnicodeStringBuf(t *testing.T) {
	minUS := uint32(unsafe.Sizeof(unicodeString{}))

	t.Run("short_buffer_and_needed_rejected", func(t *testing.T) {
		short := make([]byte, minUS-1)
		if _, ok := decodeUnicodeStringBuf(short, minUS-1); ok {
			t.Fatal("expected short buffer to be rejected")
		}
		okBuf := make([]byte, minUS+16)
		if _, ok := decodeUnicodeStringBuf(okBuf, minUS-1); ok {
			t.Fatal("expected needed < sizeof(unicodeString) to be rejected")
		}
		if _, ok := decodeUnicodeStringBuf(okBuf, maxCmdLineBuf+1); ok {
			t.Fatal("expected needed > maxCmdLineBuf to be rejected")
		}
	})

	t.Run("odd_length_and_nil_buffer_rejected", func(t *testing.T) {
		buf := make([]byte, minUS+16)
		us := (*unicodeString)(unsafe.Pointer(&buf[0]))
		us.Length = 3
		us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS]))
		if _, ok := decodeUnicodeStringBuf(buf, uint32(len(buf))); ok {
			t.Fatal("expected odd Length to be rejected")
		}
		us.Length = 4
		us.Buffer = nil
		if _, ok := decodeUnicodeStringBuf(buf, uint32(len(buf))); ok {
			t.Fatal("expected nil Buffer with nonzero Length to be rejected")
		}
		us.Length = 0
		us.Buffer = nil
		if s, ok := decodeUnicodeStringBuf(buf, uint32(len(buf))); !ok || s != "" {
			t.Fatalf("expected empty string on zero Length, got (%q, %v)", s, ok)
		}
	})

	t.Run("misaligned_and_oob_buffer_rejected", func(t *testing.T) {
		buf := make([]byte, minUS+16)
		us := (*unicodeString)(unsafe.Pointer(&buf[0]))
		// Misaligned by 1 byte inside buf.
		us.Length = 4
		us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS+1]))
		if _, ok := decodeUnicodeStringBuf(buf, uint32(len(buf))); ok {
			t.Fatal("expected unaligned Buffer pointer to be rejected")
		}
		// Extends past len(buf).
		us.Length = 18
		us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS]))
		if _, ok := decodeUnicodeStringBuf(buf, uint32(len(buf))); ok {
			t.Fatal("expected out-of-bounds Length to be rejected")
		}
		// Extends past reported needed size even when buf is larger.
		us.Length = 8
		us.Buffer = (*uint16)(unsafe.Pointer(&buf[minUS]))
		if _, ok := decodeUnicodeStringBuf(buf, minUS+4); ok {
			t.Fatal("expected Length past needed to be rejected")
		}
		// Points outside buf altogether.
		var outside [4]uint16
		us.Length = 4
		us.Buffer = &outside[0]
		if _, ok := decodeUnicodeStringBuf(buf, uint32(len(buf))); ok {
			t.Fatal("expected external Buffer pointer to be rejected")
		}
	})

	t.Run("valid_string_decoded", func(t *testing.T) {
		want := "a4sx.exe --flag"
		u16, err := windows.UTF16FromString(want)
		if err != nil {
			t.Fatal(err)
		}
		u16 = u16[:len(u16)-1] // no trailing NUL, matching NT
		buf := make([]byte, int(minUS)+len(u16)*2)
		dst := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[minUS])), len(u16))
		copy(dst, u16)
		us := (*unicodeString)(unsafe.Pointer(&buf[0]))
		us.Length = uint16(len(u16) * 2)
		us.MaximumLength = us.Length
		us.Buffer = &dst[0]
		got, ok := decodeUnicodeStringBuf(buf, uint32(len(buf)))
		if !ok || got != want {
			t.Fatalf("decodeUnicodeStringBuf = (%q, %v), want (%q, true)", got, ok, want)
		}
	})
}

func TestCollectArgvPtrs(t *testing.T) {
	if _, ok := collectArgvPtrs(nil, 1); ok {
		t.Fatal("expected nil argvPtr to be rejected")
	}
	var arr [8192]*[8192]uint16
	if _, ok := collectArgvPtrs(&arr, 0); ok {
		t.Fatal("expected argc == 0 to be rejected")
	}
	if _, ok := collectArgvPtrs(&arr, -3); ok {
		t.Fatal("expected argc < 0 to be rejected")
	}
	// Nil slot inside argvPtr must fail closed.
	var arg0 [8192]uint16
	arg0[0], arg0[1], arg0[2] = 'o', 'k', 0
	arr[0] = &arg0
	arr[1] = nil
	if _, ok := collectArgvPtrs(&arr, 2); ok {
		t.Fatal("expected nil slot in argvPtr to be rejected")
	}
	// Clamp argc > 8192 to 8192 without panicking.
	for i := range arr {
		arr[i] = &arg0
	}
	got, ok := collectArgvPtrs(&arr, 9000)
	if !ok || len(got) != 8192 {
		t.Fatalf("collectArgvPtrs(argc=9000) = (len=%d, ok=%v), want (8192, true)", len(got), ok)
	}
	if got[0] != "ok" || got[8191] != "ok" {
		t.Fatalf("unexpected decoded values: first=%q last=%q", got[0], got[8191])
	}
}

func TestIsSymlinkOrReparseFailsClosedOnInvalidUTF16Path(t *testing.T) {
	if !isSymlinkOrReparse("bad\x00path", nil) {
		t.Fatal("expected isSymlinkOrReparse to fail closed (return true) on path with embedded NUL")
	}
}
