package pyjson

import (
	"encoding/json"
	"strings"
	"testing"
)

// The expected strings are what CPython 3's json.dumps prints for the same values.
func TestDumpsMatchesPython(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{Obj{{"b", 1}, {"a", []any{true, false, nil}}}, `{"b": 1, "a": [true, false, null]}`},
		{"<tag> & \"q\" \\ /", `"<tag> & \"q\" \\ /"`},
		{"«ü» 😀\n\t\x01\x7f", bs(`"BSu00abBSu00fcBSu00bb BSud83dBSude00\n\t\u0001` + "\x7f" + `"`)},
		{Obj{}, `{}`},
		{[]any{}, `[]`},
		{json.Number("12"), `12`},
		{json.Number("1.50"), `1.5`},
		{json.Number("1e3"), `1000.0`},
		{1795120709.3770001, `1795120709.377`},
	}
	for _, c := range cases {
		if got := Dumps(c.v); got != c.want {
			t.Errorf("Dumps(%#v) = %s, want %s", c.v, got, c.want)
		}
	}
	if got := Compact(Obj{{"b", 1}, {"a", "x"}}); got != `{"b":1,"a":"x"}` {
		t.Errorf("Compact = %s", got)
	}
	if got := Canonical(Obj{{"b", 1}, {"a", Obj{{"z", 1}, {"y", 2}}}}); got != `{"a":{"y":2,"z":1},"b":1}` {
		t.Errorf("Canonical = %s", got)
	}
}

// bs writes a backslash for each "BS" (keeps the expected escapes readable in the source).
func bs(s string) string { return strings.ReplaceAll(s, "BS", "\\") }

func TestFloatIsPythonRepr(t *testing.T) {
	cases := map[float64]string{
		0: "0.0", 1: "1.0", 0.1: "0.1", 1.5e-5: "1.5e-05", 0.0001: "0.0001", 1e16: "1e+16", 123456789012345678: "1.2345678901234568e+17",
		-2.5: "-2.5", 120: "120.0", 1e15: "1000000000000000.0", 3.0e-310: "3e-310",
	}
	for f, want := range cases {
		if got := Float(f); got != want {
			t.Errorf("Float(%v) = %s, want %s", f, got, want)
		}
	}
}

func TestLoadsRefusesWhatJsonLoadsRefuses(t *testing.T) {
	for _, bad := range []string{"", "{", "{} {}", "{} garbage", "{},", "{}]", "\xff", "[1,]"} {
		if _, err := Loads([]byte(bad)); err == nil {
			t.Errorf("Loads(%q) accepted", bad)
		}
		if _, err := LoadsOrdered([]byte(bad)); err == nil {
			t.Errorf("LoadsOrdered(%q) accepted", bad)
		}
	}
	if _, ok := LoadsObject([]byte("{} trailing")); ok {
		t.Error("LoadsObject accepted trailing garbage")
	}
	v, err := Loads([]byte(` {"a": 1, "b": 1.0, "c": true} `))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if n, ok := Int(m["a"]); !ok || n != 1 {
		t.Error("int")
	}
	if _, ok := Int(m["b"]); ok {
		t.Error("a float is not an int")
	}
	if _, ok := Int(m["c"]); ok {
		t.Error("a bool is not an int here")
	}
	if !EqInt(m["b"], 1) || !EqInt(m["c"], 1) || EqInt("1", 1) {
		t.Error("EqInt is Python ==")
	}
}

func TestLoadsOrderedKeepsTheOrder(t *testing.T) {
	v, err := LoadsOrdered([]byte(`{"z": 1, "a": {"y": 2, "b": 3}, "z": 4}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Dumps(v); got != `{"z": 4, "a": {"y": 2, "b": 3}}` {
		t.Errorf("got %s", got)
	}
}

// bytes.decode("utf-8", "replace") in CPython for each input.
func TestDecodeReplaceIsCPython(t *testing.T) {
	cases := map[string]string{
		"ok":                       "ok",
		"\xe2\x82a":                "\ufffda",
		"\xff\xfe":                 "\ufffd\ufffd",
		"a\xf0\x9f\x98":            "a\ufffd",
		"\xed\xa0\x80":             "\ufffd\ufffd\ufffd",
		"\xe0\x80\x80":             "\ufffd\ufffd\ufffd",
		"\xc3\xbc\xc3":             "\u00fc\ufffd",
		"\xf4\x90\x80\x80x":        "\ufffd\ufffd\ufffd\ufffdx",
		"\xf1\x80\x80\xe2\x82\xac": "\ufffd\u20ac",
	}
	for in, want := range cases {
		if got := DecodeReplace([]byte(in)); got != want {
			t.Errorf("DecodeReplace(%q) = %q, want %q", in, got, want)
		}
	}
}
