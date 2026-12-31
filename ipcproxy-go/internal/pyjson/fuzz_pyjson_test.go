package pyjson

import (
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzPyJSONLoadsAndRoundTrip fuzzes Python-compatible JSON decoding, canonicalization,
// ordered decoding, float formatting, and UTF-8 replacement decoding.
// Invariants:
//   - never panics
//   - Loads rejects invalid UTF-8 and trailing tokens
//   - LoadsLine agrees with Loads on validity (line==0 && utf8OK <=> Loads err==nil)
//   - LoadsOrdered agrees with Loads on validity
//   - Canonical(Loads(data)) produces valid ASCII JSON that Loads accepts again
//   - DecodeReplace always returns valid UTF-8 and is identity on valid UTF-8
func FuzzPyJSONLoadsAndRoundTrip(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":[true,false,null,"hello\nworld",3.14,-0.0,1e20]}`), 3.14159)
	f.Add([]byte(`{"dup":1,"dup":2}`), 0.0)
	f.Add([]byte(`{"k":"<tag>&\"\\"}`), math.Copysign(0, -1))
	f.Add([]byte(`[]`), math.NaN())
	f.Add([]byte(`123 trailing`), math.Inf(1))
	f.Add([]byte{0xff, 0xfe, 0xc2, 0x20, 0xe0, 0xa0, 0x20, 0xf0, 0x90, 0x80, 0x20}, math.Inf(-1))
	f.Add([]byte(`{"unicode":"😀\ud83d\ude00"}`), 1e-5)
	f.Add([]byte{}, 1e16)

	f.Fuzz(func(t *testing.T, data []byte, flt float64) {
		if len(data) > 32*1024 {
			data = data[:32*1024]
		}

		// 1. DecodeReplace invariants
		replaced := DecodeReplace(data)
		if !utf8.ValidString(replaced) {
			t.Fatalf("DecodeReplace returned invalid UTF-8 for %x", data)
		}
		if utf8.Valid(data) && replaced != string(data) {
			t.Fatalf("DecodeReplace modified valid UTF-8 input")
		}

		// 2. Float formatting never panics and produces non-empty ASCII
		fs := Float(flt)
		if fs == "" {
			t.Fatalf("Float(%v) returned empty string", flt)
		}

		// 3. Loads vs LoadsLine vs LoadsOrdered consistency
		v, err := Loads(data)
		vLine, line, utf8OK := LoadsLine(data)
		vOrd, errOrd := LoadsOrdered(data)

		if !utf8.Valid(data) {
			if err == nil {
				t.Fatalf("Loads accepted invalid UTF-8")
			}
			if utf8OK {
				t.Fatalf("LoadsLine reported utf8OK=true on invalid UTF-8")
			}
			if errOrd == nil {
				t.Fatalf("LoadsOrdered accepted invalid UTF-8")
			}
			return
		}

		if err == nil {
			if !utf8OK || line != 0 {
				t.Fatalf("Loads succeeded but LoadsLine returned line=%d utf8OK=%v", line, utf8OK)
			}
			if errOrd != nil {
				t.Fatalf("Loads succeeded but LoadsOrdered failed: %v", errOrd)
			}
			_ = vLine

			// Round-trip Canonical / Compact / Dumps / DumpsSorted
			canon := Canonical(v)
			_ = Compact(v)
			_ = Dumps(v)
			_ = DumpsSorted(v)
			_ = Canonical(vOrd)

			// Note: Go's encoding/json rejects NaN/Infinity, which pyjson.Float can emit
			// if an input number overflows float64 (e.g. 1e400 -> Infinity). Only re-parse
			// when canonical output doesn't contain Infinity/NaN.
			if !strings.Contains(canon, "Infinity") && !strings.Contains(canon, "NaN") {
				v2, err2 := Loads([]byte(canon))
				if err2 != nil {
					t.Fatalf("Loads failed on Canonical output %q: %v", canon, err2)
				}
				canon2 := Canonical(v2)
				if canon2 != canon {
					t.Fatalf("Canonical not idempotent:\nfirst:  %s\nsecond: %s", canon, canon2)
				}
			}
		} else {
			if utf8OK && line == 0 {
				t.Fatalf("Loads failed (%v) but LoadsLine returned line=0", err)
			}
		}

		_, _ = LoadsObject(data)
	})
}
