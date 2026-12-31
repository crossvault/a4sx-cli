package logincmd

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestScrubPollTokenVariantsAndNestedShapes(t *testing.T) {
	in := cli.Obj{
		{K: "poll_token", V: "PT-exact"},
		{K: "Poll_Token", V: "PT-mixed"},
		{K: "POLL_TOKEN", V: "PT-upper"},
		{K: "poll-token", V: "PT-hyphen"},
		{K: "pollToken", V: "PT-camel"},
		{K: "replaces_poll_token", V: "PT-replace"},
		{K: "replacesPollToken", V: "PT-replace-camel"},
		{K: "keep", V: "ok"},
		{K: "objs", V: []cli.Obj{
			{{K: "poll-token", V: "PT-slice-obj"}, {K: "id", V: "1"}},
		}},
		{K: "any", V: []any{
			cli.Obj{{K: "replaces-poll-token", V: "PT-any-obj"}, {K: "n", V: 2}},
			map[string]any{"Poll_Token": "PT-any-map", "flag": true},
		}},
	}
	got := cli.DumpsPy(scrubPollToken(in), -1)
	if strings.Contains(got, "PT-") {
		t.Fatalf("scrubPollToken leaked token value: %s", got)
	}
	for _, want := range []string{`"keep": "ok"`, `"id": "1"`, `"n": 2`, `"flag": true`} {
		if !strings.Contains(got, want) {
			t.Fatalf("scrubPollToken dropped unrelated field %s in %s", want, got)
		}
	}

	// Verify []map[string]any directly (cli.DumpsPy intentionally does not accept []map[string]any).
	mapsIn := []map[string]any{{"Poll_Token": "PT-slice-map", "ok": true}}
	mapsOut := scrubPollToken(mapsIn).([]map[string]any)
	if len(mapsOut) != 1 || mapsOut[0]["ok"] != true || len(mapsOut[0]) != 1 {
		t.Fatalf("scrubPollToken did not strip Poll_Token from []map[string]any: %#v", mapsOut)
	}
}

func TestDieScrubsPollTokenVariantsAndPreservesValidUTF8(t *testing.T) {
	// Non-standard server body echoing a pollToken variant and a long multi-byte string.
	body := cli.Obj{
		{K: "pollToken", V: "PT-die-secret"},
		{K: "replaces_poll_token", V: "PT-die-replace"},
		{K: "detail", V: strings.Repeat("é", 400)},
	}
	err := die(500, body, "login start")
	if err == nil {
		t.Fatal("expected error from die(500, ...)")
	}
	msg := err.Error()
	if strings.Contains(msg, "PT-die-") {
		t.Fatalf("die leaked poll token variant: %q", msg)
	}
	if !utf8.ValidString(msg) {
		t.Fatalf("die produced invalid UTF-8 after truncation: %q", msg)
	}
	if !strings.Contains(msg, "Could not complete login start because the server returned an unexpected error (500).") {
		t.Fatalf("expected plain-English unexpected error (500) in die message, got %q", msg)
	}

	// Structured server error should report code/message in plain words without raw HTTP status prefix.
	structured := cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "bad_request"}, {K: "message", V: "invalid filter"}}}}
	err2 := die(400, structured, "search")
	if err2 == nil {
		t.Fatal("expected error from die(400, ...)")
	}
	want2 := "Could not complete search: bad_request: invalid filter. Try again in a moment"
	if err2.Error() != want2 {
		t.Fatalf("die structured mismatch:\ngot:  %q\nwant: %q", err2.Error(), want2)
	}
}
