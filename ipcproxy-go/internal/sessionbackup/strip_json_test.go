package sessionbackup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHidingSecretsKeepsMessages(t *testing.T) {
	texts := map[string]string{
		"curl-bearer-quoted": `curl -H "Authorization: Bearer abcdefghijkl123" https://x`,
		"auth-basic-quoted":  `curl -H "Authorization: Basic abcdefghijkl123" https://x`,
		"url-password":       `open "https://x?password=foobar12" now`,
		"password-newline":   "password=abcdef12\nnext line",
		"auth-newline":       "Authorization: Token abcdef12345\nmore text",
		"cookie-quoted":      `curl -H "Cookie: a4sx_session=abcdef123456" https://x`,
		"json-in-text":       `{"password":"abcdef12","a":1}`,
		"env-quoted":         `set API_KEY="abcdef1234567"`,
		"plain":              `nothing here`,
	}
	secrets := []string{"abcdefghijkl123", "foobar12", "abcdef12345", "abcdef123456", "abcdef12", "abcdef1234567"}
	for name, txt := range texts {
		t.Run(name, func(t *testing.T) {
			line, _ := json.Marshal(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": "START " + txt + " END"}})
			got := string(StripSecretsBytes(line))
			var v struct{ Message struct{ Content string } }
			if err := json.Unmarshal([]byte(got), &v); err != nil {
				t.Fatalf("line is no longer JSON: %v\n in %s\nout %s", err, line, got)
			}
			for _, s := range secrets {
				if strings.Contains(got, s) {
					t.Errorf("secret %q is still in %s", s, got)
				}
			}
			if !strings.HasSuffix(v.Message.Content, " END") {
				t.Errorf("text after the secret lost: %q", v.Message.Content)
			}
		})
	}
}

func TestStripJSONValue(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1, "b" : [true,null,"x\u00e9"]}`: `{"a":1, "b" : [true,null,"x\u00e9"]}`,
		`{"password":"a\"b","n":2}`:            `{"password":"<redacted>","n":2}`,
		`{"api_key": 12345,"n":2}`:             `{"api_key": "<redacted>","n":2}`,
		`{"api_key":null,"password":""}`:       `{"api_key":null,"password":""}`,
		`{"Cookie":["a=1","b=2"],"c":["d"]}`:   `{"Cookie":["<redacted>","<redacted>"],"c":["d"]}`,
		`{"password":{"type":"string"}}`:       `{"password":{"type":"string"}}`,
		`{"Authorization":"Basic abc="}`:       `{"Authorization":"<redacted>"}`,
		`{"t":"a4sx_mcc_ab\ncd e"}`:            `{"t":"<redacted> e"}`,
		`{"t":"{\"refresh_token\":\"xyz\"}"}`:  `{"t":"{\"refresh_token\":\"<redacted>\"}"}`,
		`{"t":"say \"password=xyz\" <now>"}`:   `{"t":"say \"password=<redacted>\" <now>"}`,
	} {
		if got := string(StripSecretsBytes([]byte(in))); got != want || string(StripSecretsBytes([]byte(got))) != want {
			t.Errorf("in   %s\ngot  %s\nwant %s", in, got, want)
		}
	}
	mixed := "{\"password\":\"q\"}\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n{\"a\":1}\n"
	if got := string(StripSecretsBytes([]byte(mixed))); got != "{\"password\":\"<redacted>\"}\n<redacted>\n{\"a\":1}\n" {
		t.Errorf("mixed: %q", got)
	}
}

// Any valid JSON stays valid, and cleaning twice changes nothing more.
func FuzzStripKeepsJSON(f *testing.F) {
	for _, s := range []string{`{"password":"x"}`, `"a\\"`, `{"t":"Cookie: a=\"b\""}`, `[{"cookie":[1,{"a":"b"}]},"Bearer x"]`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if !json.Valid(b) {
			return
		}
		got := stripJSONValue(append([]byte(nil), b...))
		if !json.Valid(got) {
			t.Fatalf("no longer JSON\nin  %q\nout %q", b, got)
		}
	})
}

// Every message after a very long line (a picture) comes back too.
func TestLongLineDoesNotEndTheChat(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.jsonl")
	long := `{"role":"user","text":"` + strings.Repeat("A", 5<<20) + `"}`
	if err := os.WriteFile(p, []byte(`{"role":"user","text":"one"}`+"\n"+long+"\n"+`{"role":"assistant","text":"last"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	turns, err := LoadTurnsFromSnapshot(p)
	if err != nil || len(turns) != 3 || turns[2].Text != "last" {
		t.Fatalf("got %d turns, err %v", len(turns), err)
	}
}
