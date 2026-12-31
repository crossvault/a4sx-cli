package status

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Hidden and control characters go; everything a person can see, and the line breaks, stay.
func TestPlainChars(t *testing.T) {
	for in, want := range map[string]string{
		"abc\u202etxt.exe":                              "abctxt.exe",
		"a\u200bb\u200dc\u2060d\ufeffe\u00adf":          "abcdef",
		"\u2066ab\u2069 \u061cx\u200e\u200f":            "ab x",
		"bell\a nul\x00 esc\x1b del\x7f c1\u0085\u009b": "bell nul esc del c1",
		"tag\U000E0041\U000E0042":                       "tag",
		"one\u2028two\rthree\r\nfour":                   "one\ntwo\nthree\nfour",
		"flag \U0001F3F4\U000E0068\U000E0069\U000E0064\U000E0064\U000E0065\U000E006E\U000E0021": "flag \U0001F3F4",
		"x\u3164y": "xy",
	} {
		if got := plainChars(in); got != want {
			t.Errorf("%+q: got %+q, want %+q", in, got, want)
		}
	}
	for _, same := range []string{
		"Größe, naïve, Übung, Straße – „so“ … →", "日本語 한국어 العربية עברית हिन्दी", "می\u200cخواهم", "क्\u200dष",
		"👍🏽 ❤\ufe0f 1\ufe0f⃣ 🇩🇪", "👨\u200d👩\u200d👧", "🏳\ufe0f\u200d🌈", "❤\ufe0f\u200d🔥", "🏴\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F",
		"cafe\u0301", "two\nlines\n\n\tand a tab",
	} {
		if got := plainChars(same); got != same {
			t.Errorf("%+q became %+q", same, got)
		}
	}
}

// Every way a4sx's words reach the window: results of calls, the snapshot, a cell's own status and its log.
func TestA4sxWordsAreShownPlain(t *testing.T) {
	const raw = `{"v":1,"name":"m\u00fcller\u202egnp \ud83d\udc4d\u200b","n":12345678901,"list":["a\u0007b","one\ntwo"]}`
	want := map[string]any{"v": 1.0, "name": "müllergnp 👍", "n": 12345678901.0, "list": []any{"ab", "one\ntwo"}}
	if got, err := decodeCLIJSON("a4sx", nil, []byte(raw)); err != nil || !reflect.DeepEqual(got, any(want)) {
		t.Errorf("snapshot: %+q %v", got, err)
	}
	if got, err := decodeSanitizedJSONObject([]byte(raw)); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("result: %+q %v", got, err)
	}
	if _, err := decodeCLIJSON("a4sx", nil, []byte(`{"error":{"message":"not\u202e allowed\u200b"}}`)); err == nil || err.Error() != "not allowed" {
		t.Errorf("error: %+q", err)
	}
	ps, err := DecodeProxyStatus([]byte(`{"cell":"c\u200b1","mesh_name":"te\u202eam","watchers":3}`))
	if err != nil || ps.Cell != "c1" || ps.MeshName != "team" || ps.Watchers != 3 {
		t.Errorf("cell status: %+v %v", ps, err)
	}
	if got := clip("pe\u202eer", 64); got != "peer" {
		t.Errorf("log: %+q", got)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "attach"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attach", "bindings.json"),
		[]byte(`{"sessions":{"s1":{"cell":"c\u200b1","instance_id":"ins_1","mesh_name":"te\u202eam"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := SessionsInDir(dir, t.TempDir()); len(got) != 1 || got[0].Cell != "c1" || got[0].Mesh != "team" {
		t.Errorf("sessions: %+v", got)
	}
	flows := ParseFlows("  c\u200b1  p-1  pid 42  running\n    mesh links: 3\n")
	if f := flows["c1"]; f.PID != 42 || f.Links != 3 {
		t.Errorf("running cells: %+v", flows)
	}
	r := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
		return CommandOutput{Stdout: []byte("Renamed \u202ecell\u200b\nto über 👍\n")}, nil
	}}
	if res := r.RenameCell(context.Background(), "c1", "c2", ""); res.Output != "Renamed cell\nto über 👍" {
		t.Errorf("output: %+q", res.Output)
	}
	// a word can't be hidden from the search for keys either
	if got := SanitizeOutput("tok\u200ben=abcdef"); strings.Contains(got, "abcdef") {
		t.Errorf("a key is shown: %q", got)
	}
}

func TestPlainJSONKeepsTheRest(t *testing.T) {
	in := `{"big":12345678901234567890,"f":0.1,"s":"a\\b\"c","nil":null,"b":true,"u":"ü"}`
	var a, b map[string]any
	if json.Unmarshal([]byte(in), &a) != nil || json.Unmarshal(plainJSON([]byte(in)), &b) != nil || !reflect.DeepEqual(a, b) {
		t.Errorf("%v became %v", a, b)
	}
	if got := string(plainJSON([]byte(`{"a":"\u202e"`))); got != `{"a":"\u202e"` {
		t.Errorf("broken JSON became %s", got)
	}
	big, t0 := `["`+strings.Repeat("ü👍 abc ", 1<<18)+`"]`, time.Now()
	plainJSON([]byte(big))
	t.Logf("%d KB in %v", len(big)>>10, time.Since(t0))
}

// All texts of a session's row, for one a4sx knows and one it doesn't; the folder stays as it is, because the app opens it.
func TestSessionRowIsShownPlain(t *testing.T) {
	orig := procAliveFn
	t.Cleanup(func() { procAliveFn = orig })
	procAliveFn = func(int, string) bool { return true }
	dir, cc := t.TempDir(), t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const folder = "/w/pro\u202eject \u200bü"
	record := func(id, pid string) string {
		return `{"sessionId":"` + id + `","pid":` + pid + `,"name":"na\u202eme \u200bü","status":"bu\u200bsy","entrypoint":"new-\u202ecli","cwd":"/w/pro\u202eject \u200b\u00fc"}`
	}
	write(filepath.Join(dir, "attach", "sessions.json"), `{"regs":[{"host_pid":41,"session_id":"known","cwd":"/w/pro\u202eject \u200b\u00fc"}]}`)
	write(filepath.Join(dir, "attach", "bindings.json"), `{"sessions":{"bound":{"cell":"c1","cc_entrypoint":"new-\u202ecli","harness":"o\u200bther","cwd":"/w/pro\u202eject \u200b\u00fc"}}}`)
	write(filepath.Join(cc, "41.json"), record("known", "41"))
	write(filepath.Join(cc, "42.json"), record("unknown", "42"))
	rows := SessionsInDir(dir, cc)
	if len(rows) != 3 {
		t.Fatalf("rows: %+v", rows)
	}
	for _, s := range rows {
		if s.SessionID != "bound" && (s.Name != "name ü" || s.Status != "busy") {
			t.Errorf("%s: name %+q, status %+q", s.SessionID, s.Name, s.Status)
		}
		if s.Entrypoint != "new-cli" || s.Harness != plainChars(s.Harness) {
			t.Errorf("%s: entrypoint %+q, harness %+q", s.SessionID, s.Entrypoint, s.Harness)
		}
		if s.Cwd != folder || s.CwdShown != "/w/project ü" {
			t.Errorf("%s: folder %+q, shown %+q", s.SessionID, s.Cwd, s.CwdShown)
		}
	}
}
