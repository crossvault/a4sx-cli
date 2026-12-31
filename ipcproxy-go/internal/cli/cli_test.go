package cli

import (
	"strings"
	"testing"
)

func TestFormatIsStrFormat(t *testing.T) {
	cases := [][3]string{
		{"a {x} b", "x=1", "a 1 b"},
		{"{{x}} {x}", "x=2", "{x} 2"},
		{"{missing} {x}", "x=3", "{missing} 3"},
		{"no fields", "", "no fields"},
		{"{x", "x=4", "{x"},
	}
	for _, c := range cases {
		var kv []string
		if c[1] != "" {
			p := strings.SplitN(c[1], "=", 2)
			kv = []string{p[0], p[1]}
		}
		if got := Format(c[0], kv...); got != c[2] {
			t.Errorf("Format(%q) = %q, want %q", c[0], got, c[2])
		}
	}
}

func TestParseIsArgparse(t *testing.T) {
	spec := Spec{Prog: "a4sx mesh list", Bools: []string{"--json", "--mine"}, Vals: []string{"--protocol",
		"--protocol-version"}, Pos: []string{"query?"}}
	a, err := Parse(spec, []string{"q", "--jso", "--protocol=r", "--mi"})
	if err != nil || !a.Bool("--json") || !a.Bool("--mine") || *a.Val("--protocol") != "r" || *a.P("query") != "q" {
		t.Fatalf("parse: %v %+v", err, a)
	}
	for _, bad := range [][]string{{"--protocol"}, {"--prot", "x"}, {"a", "b"}, {"--json=1"}, {"--nope"}} {
		if _, err := Parse(spec, bad); err == nil {
			t.Errorf("%v: no error", bad)
		} else if _, ok := err.(*UsageError); !ok {
			t.Errorf("%v: %T", bad, err)
		}
	}
	if _, err := Parse(Spec{Prog: "p", Pos: []string{"mesh"}}, nil); err == nil ||
		!strings.Contains(err.Error(), "the following arguments are required: mesh") {
		t.Fatalf("required: %v", err)
	}
}

func TestBaseHostRules(t *testing.T) {
	ok := map[string]string{"": DefaultBase, "https://h.example/x": "h.example", "h:8080": "h:8080",
		"[::1]:9": "[::1]:9", "collector_1:80": "collector_1:80"}
	for in, want := range ok {
		if got, why := BaseHost(in); got != want || why != "" {
			t.Errorf("BaseHost(%q) = %q %q", in, got, why)
		}
	}
	bad := map[string]string{"u@h": "userinfo", "http://": "no_host", ":80": "no_host", "h:0": "bad_host",
		"h:70000": "bad_host", "ftp://h": "bad_host", "h?q": "bad_host", "a..b": "bad_host", "-a": "bad_host",
		"hé": "bad_host", "a b": "bad_host", "[::1": "bad_host", "[::1]x": "bad_host", "a:b:c": "bad_host"}
	for in, want := range bad {
		if _, why := BaseHost(in); why != want {
			t.Errorf("BaseHost(%q) why %q, want %q", in, why, want)
		}
	}
	if SchemeFor("127.0.0.1:9") != "http" || SchemeFor("[::1]:9") != "http" ||
		SchemeFor("LOCALHOST:8080") != "http" || SchemeFor("Localhost") != "http" ||
		SchemeFor("[0:0:0:0:0:0:0:1]:8080") != "http" ||
		SchemeFor("h.example") != "https" || SchemeFor("H.EXAMPLE:443") != "https" {
		t.Fatal("SchemeFor")
	}
}

func TestQAndShowAndClean(t *testing.T) {
	if Q("a b/ü~") != "a%20b%2F%C3%BC~" {
		t.Fatalf("Q: %s", Q("a b/ü~"))
	}
	if got := Show("a\u202eb\u3164", 64); got != "a⟦U+202E⟧b⟦U+3164⟧" {
		t.Fatalf("Show: %s", got)
	}
	if got := Show(strings.Repeat("x", 10), 5); got != "xxxx…" {
		t.Fatalf("Show cut: %s", got)
	}
	if got := Show("abc", 0); got != "" {
		t.Fatalf("Show(0): %q, want empty", got)
	}
	if got := Show("abc", -3); got != "" {
		t.Fatalf("Show(-3): %q, want empty", got)
	}
	if got := Clean("a\x07b\u200bc d", 64); got != "abc d" {
		t.Fatalf("Clean: %q", got)
	}
}

func TestDumpsPyShapes(t *testing.T) {
	v, err := LoadsOrdered([]byte(`{"b": 1, "a": [1.0, 2e3, "é", null, true], "c": {}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := DumpsPy(v, -1); got != `{"b": 1, "a": [1.0, 2000.0, "\u00e9", null, true], "c": {}}` {
		t.Fatalf("dumps: %s", got)
	}
	if got := DumpsPy(v, 1); got != "{\n \"b\": 1,\n \"a\": [\n  1.0,\n  2000.0,\n  \"\\u00e9\",\n  null,\n  true\n ],\n \"c\": {}\n}" {
		t.Fatalf("indent: %q", got)
	}
}

func TestArgvIsCellLaunch(t *testing.T) {
	yes := [][]string{{"a4sx", "launch", "--cell"}, {"/usr/bin/python3", "-I", "/x/amdx.py", "launch", "--cell=x"},
		{`C:\a4sx.exe`, "launch", "--new-cell"}, {"python", "-X", "utf8", "a4sx.py", "launch", "--join"}}
	no := [][]string{{"a4sx", "launch"}, {"a4sx", "launch", "--", "--cell"}, {"bash", "launch", "--cell"}, {}}
	for _, a := range yes {
		if !ArgvIsCellLaunch(a) {
			t.Errorf("%v: no", a)
		}
	}
	for _, a := range no {
		if ArgvIsCellLaunch(a) {
			t.Errorf("%v: yes", a)
		}
	}
}
