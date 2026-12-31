package mesh

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// jsonObj is as strict as Python's json.loads (+ isinstance dict): JSON whitespace ( \t\n\r) may follow the
// object, anything else ("Extra data": a second value, junk, \f, NBSP) is refused.
func TestJSONObjRejectsTrailingData(t *testing.T) {
	for _, s := range []string{`{}`, `{"a":1}`, " {\"a\":1} \t\r\n", "{}\n"} {
		if _, err := jsonObj([]byte(s)); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	// F4: Python's json.loads(bytes) refuses bytes that aren't UTF-8; both parsers do.
	for _, s := range []string{"{\"a\":\"\xff\"}", "{\"a\":\"\xc0\xaf\"}", "{\"a\":\"\xed\xa0\x80\"}", "{\"\xff\":1}"} {
		if _, err := jsonObj([]byte(s)); err == nil {
			t.Errorf("%q accepted", s)
		}
		if _, err := jsonObjStrict([]byte(s)); err == nil {
			t.Errorf("strict: %q accepted", s)
		}
	}
	// A lone surrogate: json.loads keeps it ('\ud800'), so jsonObj takes it (registry answers parse as Python's);
	// Go can only read it as U+FFFD, so jsonObjStrict (tokens, JWS, revocation lists) refuses it.
	for _, s := range []string{`{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":"\ud800x"}`, `{"a":"\ud800\u0041"}`,
		`{"\uDBFF":1}`, `{"a":["\udfff"]}`, `{"a":"\udc00\ud800"}`} {
		if _, err := jsonObj([]byte(s)); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
		if _, err := jsonObjStrict([]byte(s)); err == nil {
			t.Errorf("strict: %q accepted", s)
		}
	}
	for _, s := range []string{`{"a":"\ud800\udc00"}`, `{"a":"\uDBFF\uDFFF"}`, `{"a":"\\ud800"}`, `{"a":"\u00e9"}`,
		"{\"a\":\"\u00e9\"}", `{"a":"x\"\ud83d\ude00"}`} {
		if _, err := jsonObj([]byte(s)); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
		if _, err := jsonObjStrict([]byte(s)); err != nil {
			t.Errorf("strict: %q refused: %v", s, err)
		}
	}
	for _, s := range []string{`{} {}`, `{"a":1}x`, `{}]`, `{} 1`, "{}\f", "{} ", `{}""`, `{}{"a":1}`, `[]`, `1`, ``} {
		if _, err := jsonObj([]byte(s)); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// End to end: a JWS whose claims carry data after the object is token_malformed (Python's json.loads raises), while
// the same token without it gets past parsing to the key lookup.
func TestVerifyJWSRejectsTrailingClaimsData(t *testing.T) {
	tok := func(claims string) string {
		return B64U([]byte(`{"alg":"RS256","typ":"x","kid":"k"}`)) + "." + B64U([]byte(claims)) + "." + B64U([]byte("sig"))
	}
	code := func(err error) string {
		if ve, ok := err.(*VerifyError); ok {
			return ve.Code
		}
		return "<" + fmt.Sprint(err) + ">"
	}
	_, clean := VerifyJWS(tok(`{"iss":"a"} `), "x", map[string]any{}, "a", 0, 0, nil, 0)
	_, trailing := VerifyJWS(tok(`{"iss":"a"} {}`), "x", map[string]any{}, "a", 0, 0, nil, 0)
	if code(clean) == "token_malformed" || code(trailing) != "token_malformed" {
		t.Fatalf("clean: %s, trailing: %s", code(clean), code(trailing))
	}
}

// Scope of F4 (#3027 review): a token whose claims hold a lone surrogate is token_malformed, and a
// revocation list whose header holds one is revocation_stale ...
func TestLoneSurrogateRefusedInTokensOnly(t *testing.T) {
	tok := func(hdr, claims string) string {
		return B64U([]byte(hdr)) + "." + B64U([]byte(claims)) + "." + B64U([]byte("sig"))
	}
	for _, tk := range []string{tok(`{"alg":"RS256","typ":"x","kid":"k"}`, `{"iss":"a","name":"\ud800"}`),
		tok(`{"alg":"RS256","typ":"x","kid":"\udc00"}`, `{"iss":"a"}`)} {
		_, err := VerifyJWS(tk, "x", map[string]any{}, "a", 0, 0, nil, 0)
		if ve, ok := err.(*VerifyError); !ok || ve.Code != "token_malformed" {
			t.Fatalf("a token with a lone surrogate: %v", err)
		}
	}
	_, err := VerifyRevocationList(tok(`{"alg":"RS256","typ":"\ud800","kid":"k"}`, `{}`), map[string]any{}, "a", "msh_1", nil, 0, nil)
	if ve, ok := err.(*VerifyError); !ok || ve.Code != "revocation_stale" {
		t.Fatalf("a revocation list with a lone surrogate: %v", err)
	}
}

type bodyRT struct{ body string }

func (r bodyRT) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

// ... while a registry answer with one in a free-text field (a member's display name) is used, as Python uses it.
func TestRegistryAnswerTakesLoneSurrogate(t *testing.T) {
	rc, err := NewRegistryClient("https://registry.example", "")
	if err != nil {
		t.Fatal(err)
	}
	rc.Client.Transport = bodyRT{`{"members":[{"instance_id":"ins_a","display_name":"Bob \ud83d"}]}`}
	res := rc.Do(context.Background(), RequestOpts{Method: "GET", Path: "/meshes/msh_1/members"})
	if res.Status != 200 || res.JSON == nil {
		t.Fatalf("the answer was dropped: %+v", res)
	}
	ms, _ := res.JSON["members"].([]any)
	if len(ms) != 1 || ms[0].(map[string]any)["instance_id"] != "ins_a" {
		t.Fatalf("members: %+v", res.JSON)
	}
}
