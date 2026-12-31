//go:build windows

package install

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzNormalizeTaskXMLUTF16LE(f *testing.F) {
	validXML := `<?xml version="1.0" encoding="UTF-16"?><Task version="1.2"><Actions><Exec><Command>C:\Program Files\a4sx\a4sx.exe</Command></Exec></Actions></Task>`
	f.Add([]byte(validXML))
	f.Add(EncodeUTF16LE(validXML))
	f.Add([]byte{0xFF, 0xFE})
	f.Add([]byte{0xFF, 0xFE, ' ', 0, '\r', 0, '\n', 0})
	f.Add([]byte{0xFF, 0xFE, 0x3C})             // odd-length BOM
	f.Add([]byte{0xFF, 0xFE, 0x00, 0xD8})       // lone UTF-16 surrogate
	f.Add([]byte{0x80, 0x81, 0x82, 0xFE, 0xFF}) // invalid UTF-8 / OEM bytes
	f.Add([]byte("junk before <Task><Actions><Exec><Command>x</Command></Exec></Actions></Task>"))
	f.Add([]byte("\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"UTF-8\"?><Task/>"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		out := normalizeTaskXMLUTF16LE(raw)
		if len(out) > 0 {
			if len(out) < 4 {
				t.Fatalf("normalizeTaskXMLUTF16LE returned too-short non-empty output: %x", out)
			}
			if len(out)%2 != 0 {
				t.Fatalf("normalizeTaskXMLUTF16LE returned odd-length UTF-16LE (%d bytes)", len(out))
			}
			if out[0] != 0xFF || out[1] != 0xFE {
				t.Fatalf("normalizeTaskXMLUTF16LE missing UTF-16LE BOM: %x", out[:2])
			}
			if strings.TrimSpace(decodeTaskXMLToUTF8(out)) == "" {
				t.Fatalf("normalizeTaskXMLUTF16LE returned whitespace-only UTF-16LE")
			}
			// Idempotence: normalizing already-normalized output must return identical bytes.
			again := normalizeTaskXMLUTF16LE(out)
			if !bytes.Equal(out, again) {
				t.Fatalf("normalizeTaskXMLUTF16LE not idempotent: %d bytes vs %d bytes", len(out), len(again))
			}
		}

		// Exercise readTaskIdentity and OEM helpers without touching the OS task scheduler.
		_, _ = readTaskIdentity(raw)
		if len(out) > 0 {
			_, _ = readTaskIdentity(out)
		}
		if len(raw) <= 4096 {
			_ = decodeOEM(raw)
		}
	})
}
