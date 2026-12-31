package logincmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// #3353 fix 2, as cli/amdx.py #3383: the start asks for a poll token; a server that issues one is polled with POST
// and X-CLI-Poll-Token, an older one with GET ?code=; a restart names the old token; the token is never printed.

type seenReq struct {
	method, path, query, token string
	body                       map[string]any
}

type pollServer struct {
	mu   sync.Mutex
	reqs []seenReq
	h    func(n int, r seenReq) (int, string) // n: this path's call count
	n    map[string]int
}

func (p *pollServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	sr := seenReq{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, token: r.Header.Get(pollTokenHeader), body: body}
	p.mu.Lock()
	p.reqs = append(p.reqs, sr)
	if p.n == nil {
		p.n = map[string]int{}
	}
	p.n[sr.path]++
	n := p.n[sr.path]
	p.mu.Unlock()
	st, out := p.h(n, sr)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	_, _ = io.WriteString(w, out)
}

func runLogin(t *testing.T, h func(n int, r seenReq) (int, string)) (*pollServer, string, error) {
	t.Helper()
	isolate(t)
	oldLP := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound } // no qrencode, no browser
	t.Cleanup(func() { lookPath = oldLP })
	oldEvery := pollEvery
	pollEvery = 5 * time.Millisecond
	t.Cleanup(func() { pollEvery = oldEvery })
	ps := &pollServer{h: h}
	srv := httptest.NewServer(ps)
	defer srv.Close()
	var out, errb strings.Builder
	_, err := Login(cli.Streams{Out: &out, Err: &errb},
		[]string{"--base", strings.TrimPrefix(srv.URL, "http://"), "--yes", "--no-browser"})
	all := out.String() + errb.String()
	if err != nil {
		all += err.Error()
	}
	return ps, all, err
}

func session() string { return `{"session":"ge_sess_` + strings.Repeat("s", 40) + `"}` }

func common(n int, r seenReq) (int, string, bool) {
	switch r.path {
	case "/accounts/me", "/library/ensure":
		return 200, `{}`, true
	}
	return 0, "", false
}

func TestPollWithTheTokenOnANewServer(t *testing.T) {
	const tok = "PT-secret-new-1"
	ps, all, err := runLogin(t, func(n int, r seenReq) (int, string) {
		if st, b, ok := common(n, r); ok {
			return st, b
		}
		switch r.path {
		case "/auth/cli/start":
			return 200, `{"code":"c1","user_code":"AB-CD","expires_in":600,"login_url":"https://x.test/l?code=c1","poll_token":"` + tok + `"}`
		case "/auth/cli/poll":
			return 200, session()
		}
		return 404, `{}`
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var start, poll *seenReq
	for i := range ps.reqs {
		switch ps.reqs[i].path {
		case "/auth/cli/start":
			start = &ps.reqs[i]
		case "/auth/cli/poll":
			poll = &ps.reqs[i]
		}
	}
	if start == nil || start.body["poll_token"] != true {
		t.Fatalf("the start didn't ask for a poll token: %+v", start)
	}
	if poll == nil || poll.method != "POST" || poll.token != tok || poll.body["code"] != "c1" || poll.query != "" {
		t.Fatalf("poll %+v", poll)
	}
	if strings.Contains(all, tok) {
		t.Fatal("the poll token was printed")
	}
}

func TestPollTheLegacyWayOnAnOldServer(t *testing.T) {
	ps, _, err := runLogin(t, func(n int, r seenReq) (int, string) {
		if st, b, ok := common(n, r); ok {
			return st, b
		}
		switch r.path {
		case "/auth/cli/start":
			return 200, `{"code":"c1","user_code":"AB-CD","expires_in":600,"login_url":"https://x.test/l?code=c1"}`
		case "/auth/cli/poll":
			return 200, session()
		}
		return 404, `{}`
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	for _, r := range ps.reqs {
		if r.path == "/auth/cli/poll" && (r.method != "GET" || r.query != "code=c1" || r.token != "") {
			t.Fatalf("poll %+v", r)
		}
	}
}

// A restart names the old pairing's token (replaces_poll_token) and polls with the new reply's.
func TestARestartNamesTheOldTokenAndUsesTheNew(t *testing.T) {
	ps, all, err := runLogin(t, func(n int, r seenReq) (int, string) {
		if st, b, ok := common(n, r); ok {
			return st, b
		}
		switch r.path {
		case "/auth/cli/start":
			if n == 1 {
				return 200, `{"code":"c1","user_code":"AB-CD","expires_in":600,"login_url":"https://x.test/l","poll_token":"PT-one"}`
			}
			return 200, `{"code":"c2","user_code":"EF-GH","expires_in":600,"login_url":"https://x.test/l","poll_token":"PT-two"}`
		case "/auth/cli/poll":
			if r.token == "PT-one" {
				return 404, `{}` // the first pairing expired
			}
			return 200, session()
		}
		return 404, `{}`
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var restart *seenReq
	for i := range ps.reqs {
		if ps.reqs[i].path == "/auth/cli/start" && ps.reqs[i].body["replaces"] == "c1" {
			restart = &ps.reqs[i]
		}
	}
	if restart == nil || restart.body["replaces_poll_token"] != "PT-one" || restart.body["poll_token"] != true {
		t.Fatalf("restart %+v", restart)
	}
	last := ps.reqs[len(ps.reqs)-3] // the poll before /accounts/me and /library/ensure
	if last.path != "/auth/cli/poll" || last.token != "PT-two" || last.body["code"] != "c2" {
		t.Fatalf("after the restart: %+v", last)
	}
	if strings.Contains(all, "PT-one") || strings.Contains(all, "PT-two") {
		t.Fatal("a poll token was printed")
	}
}

// An error that echoes the server's reply never carries the token (_die's scrub, at any depth).
func TestAFailedStartNeverPrintsAToken(t *testing.T) {
	_, all, err := runLogin(t, func(n int, r seenReq) (int, string) {
		return 500, `{"poll_token":"PT-leak-top","nested":{"poll_token":"PT-leak-deep","x":[{"poll_token":"PT-leak-list"}]}}`
	})
	if err == nil {
		t.Fatal("a 500 start signed in")
	}
	if strings.Contains(all, "PT-leak") {
		t.Fatalf("the token was printed: %q", all)
	}
	if !strings.Contains(all, "500") {
		t.Fatalf("no error said: %q", all)
	}
}

// The scrub drops poll_token at any depth in every shape a reply can take (ordered objects, plain
// maps, lists), and leaves everything else as it was.
func TestScrubPollTokenEveryShape(t *testing.T) {
	in := cli.Obj{
		{K: "poll_token", V: "PT-a"},
		{K: "keep", V: "x"},
		{K: "m", V: map[string]any{"poll_token": "PT-b", "n": map[string]any{"poll_token": "PT-c", "v": 1.0}}},
		{K: "l", V: []any{map[string]any{"poll_token": "PT-d"}, cli.Obj{{K: "poll_token", V: "PT-e"}, {K: "k", V: true}}}},
	}
	got := cli.DumpsPy(scrubPollToken(in), -1)
	if strings.Contains(got, "PT-") || strings.Contains(got, "poll_token") {
		t.Fatalf("a token is left: %s", got)
	}
	for _, want := range []string{`"keep": "x"`, `"v": 1.0`, `"k": true`} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s lost %s", got, want)
		}
	}
}

// Once a poll_token was issued in this login, a restart reply
// missing poll_token must stop with the stamped text and NEVER downgrade to GET ?code=.
func TestRestartWithoutPollTokenStopsWithTexts3383(t *testing.T) {
	ps, all, err := runLogin(t, func(n int, r seenReq) (int, string) {
		if st, b, ok := common(n, r); ok {
			return st, b
		}
		switch r.path {
		case "/auth/cli/start":
			if n == 1 {
				return 200, `{"code":"c1","user_code":"AB-CD","expires_in":600,"login_url":"https://x.test/l","poll_token":"PT-one"}`
			}
			// Restart reply omits poll_token.
			return 200, `{"code":"c2","user_code":"EF-GH","expires_in":600,"login_url":"https://x.test/l"}`
		case "/auth/cli/poll":
			if r.method == "POST" {
				return 404, `{}`
			}
			t.Errorf("must NEVER fall back to GET after poll_token was issued: %+v", r)
			return 200, session()
		}
		return 404, `{}`
	})
	if err == nil {
		t.Fatal("expected login to stop when restart reply omitted poll_token")
	}
	const want = "a4sx: the sign-in server's reply was missing its security token, so sign-in stopped. Run `a4sx login` again."
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
	var polls []seenReq
	for _, req := range ps.reqs {
		if req.path == "/auth/cli/poll" {
			polls = append(polls, req)
		}
	}
	if len(polls) != 1 || polls[0].method != "POST" || polls[0].token != "PT-one" || polls[0].body["code"] != "c1" {
		t.Fatalf("expected only the initial POST poll, got %+v", polls)
	}
	if strings.Contains(all, "PT-one") {
		t.Fatal("the old poll token was printed")
	}
}

// A legacy server that never issued a poll_token silently uses GET across restarts as well.
func TestLegacyServerRestartWithoutPollTokenUsesGet(t *testing.T) {
	ps, _, err := runLogin(t, func(n int, r seenReq) (int, string) {
		if st, b, ok := common(n, r); ok {
			return st, b
		}
		switch r.path {
		case "/auth/cli/start":
			if n == 1 {
				return 200, `{"code":"legacy1","user_code":"AB-CD","expires_in":600,"login_url":"https://x.test/l"}`
			}
			return 200, `{"code":"legacy2","user_code":"EF-GH","expires_in":600,"login_url":"https://x.test/l"}`
		case "/auth/cli/poll":
			if r.query == "code=legacy1" {
				return 404, `{}`
			}
			return 200, session()
		}
		return 404, `{}`
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var polls []seenReq
	for _, req := range ps.reqs {
		if req.path == "/auth/cli/poll" {
			polls = append(polls, req)
		}
	}
	if len(polls) != 2 || polls[0].method != "GET" || polls[0].query != "code=legacy1" ||
		polls[1].method != "GET" || polls[1].query != "code=legacy2" || polls[0].token != "" || polls[1].token != "" {
		t.Fatalf("expected two legacy GET polls, got %+v", polls)
	}
}

// Once a poll_token was issued in this login, a 405 Method Not
// Allowed on POST poll must stop with the stamped text and NEVER downgrade to GET ?code=.
func TestPostPoll405StopsWithTexts3383AndNeverFallsBackToGet(t *testing.T) {
	const tok = "PT-rollback-405"
	ps, all, err := runLogin(t, func(n int, r seenReq) (int, string) {
		if st, b, ok := common(n, r); ok {
			return st, b
		}
		switch r.path {
		case "/auth/cli/start":
			return 200, `{"code":"c405","user_code":"AB-CD","expires_in":600,"login_url":"https://x.test/l","poll_token":"` + tok + `"}`
		case "/auth/cli/poll":
			if r.method == "POST" {
				return 405, `{"error":{"code":"method_not_allowed"}}`
			}
			t.Errorf("must NEVER fall back to GET on 405 after poll_token was issued: %+v", r)
			return 200, session()
		}
		return 404, `{}`
	})
	if err == nil {
		t.Fatal("expected login to stop on 405 when poll_token was issued")
	}
	const want = "a4sx: the sign-in server's reply was missing its security token, so sign-in stopped. Run `a4sx login` again."
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
	var polls []seenReq
	for _, req := range ps.reqs {
		if req.path == "/auth/cli/poll" {
			polls = append(polls, req)
		}
	}
	if len(polls) != 1 || polls[0].method != "POST" || polls[0].token != tok || polls[0].body["code"] != "c405" {
		t.Fatalf("expected only the single POST poll, got %+v", polls)
	}
	if strings.Contains(all, tok) {
		t.Fatal("the poll token was printed")
	}
}

// Security: 401 and 403 on POST /auth/cli/poll must never downgrade to GET.
func TestPostPoll401And403DoNotFallBackToGet(t *testing.T) {
	for _, status := range []int{401, 403} {
		ps := &pollServer{h: func(n int, r seenReq) (int, string) {
			if r.method == "GET" {
				t.Errorf("unexpected GET fallback on %d: %+v", status, r)
			}
			return status, `{"error":{"code":"invalid_poll_token"}}`
		}}
		srv := httptest.NewServer(ps)
		resp := loginPoll(strings.TrimPrefix(srv.URL, "http://"), "c_denied", "PT-denied")
		srv.Close()
		if resp.Status != status {
			t.Fatalf("expected %d, got %d", status, resp.Status)
		}
		if len(ps.reqs) != 1 || ps.reqs[0].method != "POST" {
			t.Fatalf("status %d: expected only 1 POST request, got %+v", status, ps.reqs)
		}
	}
}
