package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// #3041 (client resilience) in Go: the clock-skew correction of the PoP, the cell's own sign-in failure, and the
// peer view that shows both. The cross-language vectors are in TestAuthVectorsFromPython (a comparison
// outside this repository makes them with cli/ipc_proxy.py's own MeshMode._call and _relay_ws).

// noticeHost is a stubHost that keeps the local notices (key, text) a Mode gives its harness.
type noticeHost struct {
	stubHost
	nmu     sync.Mutex
	notices [][2]string
}

func (h *noticeHost) OnMeshLocalNotice(key, text string, _ bool) {
	h.nmu.Lock()
	h.notices = append(h.notices, [2]string{key, text})
	h.nmu.Unlock()
}

func (h *noticeHost) said() [][2]string {
	h.nmu.Lock()
	defer h.nmu.Unlock()
	return append([][2]string(nil), h.notices...)
}

// authMode is a Mode with no registry behind it: answers come from testRegDo, the clock from testNow, MeshMode.say
// goes to a buffer, and the key dir is a temp dir (peers.json is written there).
func authMode(t *testing.T, now time.Time) (*Mode, *noticeHost, *bytes.Buffer) {
	t.Helper()
	m, _ := stubMode(t, Config{})
	h := &noticeHost{stubHost: stubHost{wants: true}}
	m.Host = h
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m.Ident = id
	m.Reg = &RegistryClient{Origin: "http://127.0.0.1:1"}
	m.ctx = context.Background()
	m.token = "tok_1"
	m.testNow = func() time.Time { return now }
	buf := &bytes.Buffer{}
	m.sayTo = &lockedWriter{w: buf}
	return m, h, buf
}

// lockedWriter is the test's stderr: MeshMode.say may run on several goroutines (os.Stderr takes that, a Buffer not).
type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func ans(status int, code string, date time.Time) RequestResult {
	r := RequestResult{Status: status, ServerDate: date}
	if code != "" {
		r.JSON = map[string]any{"error": map[string]any{"code": code}}
	}
	return r
}

func peersDoc(t *testing.T, m *Mode) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(m.Ident.Dir, "peers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// The registry is 420 s ahead: the 401 pop_invalid's Date gives the offset, the one retry signs with it and passes,
// the notice says the generated text once, and the next call signs with the offset at once (over real HTTP: the
// Date header parsed by RegistryClient.Do, the PoP timestamp built from ClockOffset).
func TestClockSkewOffsetRetriesOnceOverHTTP(t *testing.T) {
	serverNow := time.Now().UTC().Add(420 * time.Second).Truncate(time.Second)
	var mu sync.Mutex
	var seen []int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.Header.Get("A4sx-Mesh-PoP"), ".")
		ts, _ := strconv.ParseInt(parts[2], 10, 64)
		mu.Lock()
		seen = append(seen, ts)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Date", serverNow.Format(http.TimeFormat))
		if absInt64(ts-serverNow.Unix()) > 120 {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"code":"pop_invalid","message":"x"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	m, h, buf := authMode(t, time.Time{})
	m.testNow = nil
	reg, err := NewRegistryClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	m.Reg = reg
	opts := RequestOpts{Method: "GET", Path: "/meshes/" + m.MeshID + "/peers", Bearer: "tok_1", PoPIdent: m.Ident,
		PoPInstID: m.IID}
	if res := m.regCall(authMT, opts); res.Status != 200 {
		t.Fatalf("status %d after the clock-skew retry", res.Status)
	}
	if len(seen) != 2 || absInt64(seen[1]-serverNow.Unix()) > 5 {
		t.Fatalf("PoP timestamps %v, registry at %d", seen, serverNow.Unix())
	}
	if res := m.regCall(authMT, opts); res.Status != 200 || len(seen) != 3 {
		t.Fatalf("the offset must hold for the next call: %d %v", res.Status, seen)
	}
	ae, skew, has, off := m.AuthState()
	if ae != "" || !has || skew < 415 || skew > 425 || off != skew || m.Reg.ClockOffset() != off || m.LocalFault() != "" {
		t.Fatalf("state %q %d %v %d", ae, skew, has, off)
	}
	want := pyFields(ClockSkewTmpl, "{skew_s}", strconv.FormatInt(skew, 10), "{dir}", "behind")
	if n := h.said(); len(n) != 1 || n[0] != [2]string{"mesh-clock-skew", want} {
		t.Fatalf("notices %q", n)
	}
	if buf.String() != "ipc-proxy: mesh: "+want+"\n" {
		t.Fatalf("stderr %q", buf.String())
	}
}

// B3: the automatic offset is capped at one hour, both ways: 3600 s is corrected, 3601 s is not (the cell's own
// sign-in fails as clock_skew, the offset stays 0, the unbounded text is said).
func TestClockSkewCapIsOneHourBothWays(t *testing.T) {
	now := time.Unix(1797265400, 0)
	for _, c := range []struct {
		skew    int64
		bounded bool
	}{{3600, true}, {-3600, true}, {3601, false}, {-3601, false}, {61, true}, {-61, true}} {
		m, h, _ := authMode(t, now)
		retry := m.handlePopClockSkew(now.Add(time.Duration(c.skew) * time.Second))
		ae, skew, has, off := m.AuthState()
		dir := "behind"
		if c.skew < 0 {
			dir = "ahead of"
		}
		if c.bounded {
			want := pyFields(ClockSkewTmpl, "{skew_s}", strconv.FormatInt(absInt64(c.skew), 10), "{dir}", dir)
			if !retry || off != c.skew || m.Reg.ClockOffset() != c.skew || ae != "" || !has || skew != c.skew ||
				len(h.said()) != 1 || h.said()[0][1] != want {
				t.Fatalf("%d: retry=%v off=%d ae=%q skew=%d %v", c.skew, retry, off, ae, skew, h.said())
			}
			continue
		}
		want := pyFields(ClockSkewUnboundedTmpl, "{skew_s}", strconv.FormatInt(absInt64(c.skew), 10), "{dir}", dir)
		if retry || off != 0 || m.Reg.ClockOffset() != 0 || ae != "clock_skew" || m.LocalFault() != "clock_skew" ||
			!has || skew != c.skew || len(h.said()) != 1 || h.said()[0][1] != want {
			t.Fatalf("%d: retry=%v off=%d ae=%q skew=%d %v", c.skew, retry, off, ae, skew, h.said())
		}
	}
}

// B2: a skew past the cap leaves clock_skew_s set with no offset; once the clock is set right, the next 2xx clears
// it (and the auth error), and the peer view says so. A bounded offset still in use keeps clock_skew_s.
func TestStaleClockSkewClearedByTheNextAnswer(t *testing.T) {
	now := time.Unix(1797265400, 0)
	m, _, _ := authMode(t, now)
	m.testRegDo = func(RequestOpts) RequestResult { return ans(401, "pop_invalid", now.Add(4000*time.Second)) }
	m.regCall(authMT, RequestOpts{PoPIdent: m.Ident, Bearer: "tok_1"})
	if ae, skew, has, _ := m.AuthState(); ae != "clock_skew" || !has || skew != 4000 {
		t.Fatalf("unbounded: %q %d %v", ae, skew, has)
	}
	pub := peersDoc(t, m)["publish"].(map[string]any)
	if pub["auth_error"] != "clock_skew" || pub["clock_skew_s"] != float64(4000) {
		t.Fatalf("peers.json publish %v", pub)
	}
	m.testRegDo = func(RequestOpts) RequestResult { return ans(200, "", now) }
	m.regCall(authMT, RequestOpts{PoPIdent: m.Ident, Bearer: "tok_1"})
	if ae, _, has, _ := m.AuthState(); ae != "" || has || m.LocalFault() != "" {
		t.Fatalf("not cleared: %q %v", ae, has)
	}
	pub = peersDoc(t, m)["publish"].(map[string]any)
	if _, ok := pub["auth_error"]; ok {
		t.Fatalf("peers.json still has auth_error: %v", pub)
	}
	if _, ok := pub["clock_skew_s"]; ok {
		t.Fatalf("peers.json still has clock_skew_s: %v", pub)
	}
	m.handlePopClockSkew(now.Add(300 * time.Second)) // bounded: the offset is in use, so the skew stays
	m.regCall(authMT, RequestOpts{PoPIdent: m.Ident, Bearer: "tok_1"})
	if _, skew, has, off := m.AuthState(); !has || skew != 300 || off != 300 {
		t.Fatalf("a bounded skew in use was cleared: %d %v %d", skew, has, off)
	}
}

// N1/N2: the clock notice is said again only for another kind or an offset more than 30 s from the one said.
func TestClockNoticeWindowIs30Seconds(t *testing.T) {
	now := time.Unix(1797265400, 0)
	m, h, _ := authMode(t, now)
	for _, s := range []int64{300, 301, 299, 330, 331, 331, 4000, 4010, 4041, 120} {
		m.handlePopClockSkew(now.Add(time.Duration(s) * time.Second))
	}
	var offs []string
	for _, n := range h.said() {
		offs = append(offs, strings.Fields(n[1])[4])
	}
	// 300 said; 301, 299, 330 within 30 s of it; 331 is 31 s away; 4000 another kind; 4010 within; 4041 away;
	// 120 bounded again (another kind than the last said)
	if got := strings.Join(offs, ","); got != "300,331,4000,4041,120" {
		t.Fatalf("notices said for %s", got)
	}
	m.handlePopClockSkew(now.Add(10 * time.Second)) // back within the notice threshold: cleared, said again later
	m.handlePopClockSkew(now.Add(121 * time.Second))
	if n := h.said(); len(n) != 6 {
		t.Fatalf("after a clear the next skew is said: %d", len(n))
	}
}

// S2: the local refusal set and its thresholds (_call): a key or key+pop 401 or revocation code at once; a member
// token's 401 from the second; instance_revoked at once; a replaced token never; another code never.
func TestLocalRefusalSet(t *testing.T) {
	now := time.Unix(1797265400, 0)
	for _, c := range []struct {
		auth, code string
		status     int
		calls      int
		want       string
	}{
		{authKey, "unauthorized", 401, 1, "unauthorized"},
		{authKeyPoP, "join_key_revoked", 403, 1, "join_key_revoked"},
		{authKey, "instance_not_found", 404, 1, "instance_not_found"},
		{authKeyPoP, "mesh_member_revoked", 403, 1, "mesh_member_revoked"},
		{authKey, "key_revoked", 403, 1, "key_revoked"},
		{authKey, "member_revoked", 403, 1, "member_revoked"},
		{authKey, "instance_revoked", 403, 1, "instance_revoked"},
		{authKey, "forbidden", 403, 2, ""},
		{authMT, "instance_revoked", 403, 1, "instance_revoked"},
		{authMT, "member_token_invalid", 401, 1, ""},
		{authMT, "member_token_invalid", 401, 2, "member_token_invalid"},
		{authMT, "member_revoked", 403, 2, "member_revoked"},
		{authMT, "auth_missing", 401, 1, ""},
		{authMT, "auth_missing", 401, 2, "auth_missing"},
		{authMT, "join_key_revoked", 403, 2, ""},
		{authMT, "", 500, 2, ""},
		{authKey, "", 401, 1, "http_401"},
		{authMT, "", 0, 2, ""},
	} {
		m, h, _ := authMode(t, now)
		m.testRegDo = func(RequestOpts) RequestResult { return ans(c.status, c.code, time.Time{}) }
		for i := 0; i < c.calls; i++ {
			m.regCall(c.auth, RequestOpts{Bearer: "tok_1", PoPIdent: m.Ident})
		}
		ae, _, _, _ := m.AuthState()
		if ae != c.want {
			t.Fatalf("%s %s %d x%d: auth_error %q, want %q", c.auth, c.code, c.status, c.calls, ae, c.want)
		}
		if c.want != "" && (m.LocalFault() != "mesh_auth_failed" || len(h.said()) != 1 ||
			h.said()[0] != [2]string{"mesh-auth-failed", pyFields(AuthFailedTmpl, "{code}", c.want)}) {
			t.Fatalf("%s %s: fault %q notices %v", c.auth, c.code, m.LocalFault(), h.said())
		}
	}
	// a member token replaced while its call was on the way is never this cell's fault
	m, _, _ := authMode(t, now)
	m.testRegDo = func(RequestOpts) RequestResult {
		m.mu.Lock()
		m.token = "tok_" + strconv.Itoa(len(m.token))
		m.mu.Unlock()
		return ans(401, "member_token_invalid", time.Time{})
	}
	m.regCall(authMT, RequestOpts{Bearer: "tok_1"})
	m.regCall(authMT, RequestOpts{Bearer: m.token})
	if ae, _, _, _ := m.AuthState(); ae != "" {
		t.Fatalf("a replaced token counted: %q", ae)
	}
}

// The relay dial (_relay_ws): a 401 pop_invalid with a Date that moves the offset is dialled once more with it; one
// that doesn't is this cell's pop_invalid (clock_skew while a skew past the notice threshold is known); a dial that
// works clears the sign-in failure.
func TestRelayDialRetriesOnceOnSkew(t *testing.T) {
	now := time.Unix(1797265400, 0)
	m, _, _ := authMode(t, now)
	m.lists[m.MeshID] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active",
		Claims: map[string]any{"relay": map[string]any{"v": json.Number("1")}}}
	var pops []string
	fail := 1
	m.testDialWS = func(_, _ string, hdrs map[string]string, _ time.Duration) (*WSConn, error) {
		pops = append(pops, hdrs["A4sx-Mesh-PoP"])
		if len(pops) <= fail {
			return nil, &RelayError{Code: "pop_invalid", Status: 401, ServerDate: now.Add(300 * time.Second)}
		}
		return &WSConn{}, nil
	}
	if _, err := m.dialRelayWS("op=listen"); err != nil || len(pops) != 2 {
		t.Fatalf("%v after %d dials", err, len(pops))
	}
	if ts := strings.Split(pops[1], ".")[2]; ts != strconv.FormatInt(now.Unix()+300, 10) {
		t.Fatalf("retry PoP at %s", ts)
	}
	pops, fail = nil, 5
	if _, err := m.dialRelayWS("op=listen"); err == nil || len(pops) != 1 {
		t.Fatalf("an unmoved offset must not retry: %v %d", err, len(pops))
	}
	if ae, _, _, _ := m.AuthState(); ae != "pop_invalid" {
		t.Fatalf("auth_error %q (300 s skew is already corrected by clockOffsetS)", ae)
	}
	pops, fail = nil, 0
	if _, err := m.dialRelayWS("op=listen"); err != nil {
		t.Fatal(err)
	}
	if ae, _, _, _ := m.AuthState(); ae != "" {
		t.Fatalf("a working dial must clear it: %q", ae)
	}
}

// HTTPDate is mesh_http_date: the RFC 7231 forms and RFC 5322 numeric zones, zero for anything else.
func TestHTTPDate(t *testing.T) {
	want := time.Unix(1797265400, 0).UTC()
	for _, s := range []string{want.Format(http.TimeFormat), " " + want.Format(time.RFC850) + " ",
		want.Format(time.ANSIC), want.In(time.FixedZone("", 3600)).Format(time.RFC1123Z)} {
		if got := HTTPDate(s); !got.Equal(want) {
			t.Errorf("%q -> %v", s, got)
		}
	}
	for _, s := range []string{"", "  ", "not-a-date", "1797265400"} {
		if !HTTPDate(s).IsZero() {
			t.Errorf("%q parsed", s)
		}
	}
}

// N3: concurrent peer-view writers never share a temp file, and the view ends whole; a Mode built without NewMode
// (the zero Mutex: Python's nullcontext fallback) still writes it.
func TestWritePeerViewConcurrentAndWithoutConstructor(t *testing.T) {
	m, _, _ := authMode(t, time.Unix(1797265400, 0))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				m.noteAuthError(fmt.Sprintf("code_%d", i), true)
			} else {
				m.clearAuthError(true)
			}
			m.writePeerView()
		}(i)
	}
	wg.Wait()
	if d := peersDoc(t, m); d["mesh_id"] != m.MeshID {
		t.Fatalf("peers.json %v", d)
	}
	left, _ := filepath.Glob(filepath.Join(m.Ident.Dir, "peers.json.*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	bare := &Mode{Host: &stubHost{}, MeshID: testMesh, Ident: m.Ident, lists: map[string]*RevocationList{}}
	bare.authError = "pop_invalid"
	_ = os.Remove(filepath.Join(m.Ident.Dir, "peers.json"))
	bare.writePeerView()
	if pub := peersDoc(t, bare)["publish"].(map[string]any); pub["auth_error"] != "pop_invalid" {
		t.Fatalf("bare Mode wrote %v", pub)
	}
}

// TestAuthVectorsFromPython is for a comparison with Python that is not in this repository, with A4SX_MESH_AUTH_VECTORS naming vectors that
// cli/ipc_proxy.py's own MeshMode._call / _relay_ws answered: each case a start state, then calls, each call the
// registry's answers in order. Go runs the same calls (regCall, dialRelayWS) and writes what it saw next to them.
func TestAuthVectorsFromPython(t *testing.T) {
	path := os.Getenv("A4SX_MESH_AUTH_VECTORS")
	if path == "" {
		t.Skip("A4SX_MESH_AUTH_VECTORS not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Now   float64 `json:"now"`
		Cases []struct {
			Auth  string `json:"auth"`
			State struct {
				Offset    int64   `json:"offset"`
				Skew      *int64  `json:"skew"`
				Notice    []any   `json:"notice"`
				AuthError *string `json:"auth_error"`
				Count     int     `json:"count"`
				Stopped   bool    `json:"stopped"`
			} `json:"state"`
			Calls [][]struct {
				Status   int      `json:"status"`
				Code     *string  `json:"code"`
				DateSkew *float64 `json:"date_skew"`
				Replace  bool     `json:"replace_token"`
			} `json:"calls"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	sec, frac := math.Modf(in.Now)
	now := time.Unix(int64(sec), int64(math.Round(frac*1e9)))
	var out []any
	for _, c := range in.Cases {
		m, h, buf := authMode(t, now)
		m.lists[m.MeshID] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active",
			Claims: map[string]any{"relay": map[string]any{"v": json.Number("1")}}}
		m.clockOffsetS, m.authErrorCount, m.stopped = c.State.Offset, c.State.Count, c.State.Stopped
		m.Reg.SetClockOffset(c.State.Offset)
		if c.State.Skew != nil {
			v := *c.State.Skew
			m.clockSkewS = &v
		}
		if c.State.AuthError != nil {
			m.authError = *c.State.AuthError
		}
		if len(c.State.Notice) == 2 {
			m.lastClockNotice = &clockNotice{kind: c.State.Notice[0].(string), offset: int64(c.State.Notice[1].(float64))}
		}
		var steps []any
		for _, call := range c.Calls {
			n := 0
			next := func() (int, string, time.Time) {
				a := call[min(n, len(call)-1)]
				n++
				if a.Replace {
					m.mu.Lock()
					m.token += "x"
					m.mu.Unlock()
				}
				var d time.Time
				if a.DateSkew != nil {
					d = now.Add(time.Duration(*a.DateSkew * float64(time.Second))).Truncate(0)
				}
				code := ""
				if a.Code != nil {
					code = *a.Code
				}
				return a.Status, code, d
			}
			ok := false
			if c.Auth == "relay" {
				m.testDialWS = func(_, _ string, _ map[string]string, _ time.Duration) (*WSConn, error) {
					st, code, d := next()
					if st == 101 {
						return &WSConn{}, nil
					}
					if code == "" {
						code = fmt.Sprintf("http_%d", st)
					}
					return nil, &RelayError{Code: code, Status: st, ServerDate: d}
				}
				_, err := m.dialRelayWS("op=listen")
				ok = err == nil
			} else {
				m.testRegDo = func(RequestOpts) RequestResult {
					st, code, d := next()
					return ans(st, code, d)
				}
				m.mu.Lock()
				tok := m.token
				m.mu.Unlock()
				opts := RequestOpts{Bearer: tok}
				if c.Auth != authKey {
					opts.PoPIdent = m.Ident
				}
				res := m.regCall(c.Auth, opts)
				ok = res.Status >= 200 && res.Status < 300
			}
			steps = append(steps, authSnapshot(m, h, buf, n, ok))
		}
		out = append(out, steps)
	}
	b, err := json.Marshal(map[string]any{"cases": out})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".go.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// authSnapshot is the state a vector compares after each call (the Python side builds the same object).
func authSnapshot(m *Mode, h *noticeHost, buf *bytes.Buffer, requests int, ok bool) map[string]any {
	m.mu.Lock()
	snap := map[string]any{"requests": requests, "ok": ok, "offset": m.clockOffsetS, "auth_error": nil,
		"count": m.authErrorCount, "skew": nil, "notice": nil, "reg_offset": m.Reg.ClockOffset()}
	if m.authError != "" {
		snap["auth_error"] = m.authError
	}
	if m.clockSkewS != nil {
		snap["skew"] = *m.clockSkewS
	}
	if n := m.lastClockNotice; n != nil {
		snap["notice"] = []any{n.kind, n.offset}
	}
	m.mu.Unlock()
	snap["local_fault"] = nil
	if f := m.LocalFault(); f != "" {
		snap["local_fault"] = f
	}
	notices := [][2]string{}
	notices = append(notices, h.said()...)
	snap["notices"] = notices
	said := []string{}
	for _, ln := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if ln != "" {
			said = append(said, strings.TrimPrefix(ln, "ipc-proxy: mesh: "))
		}
	}
	snap["said"] = said
	evs := [][]any{}
	for _, e := range h.evs("mesh_clock_skew") {
		evs = append(evs, []any{e["code"], e["offset_s"]})
	}
	snap["events"] = evs
	return snap
}

// #3042 N1: two 401 pop_invalid answers at once whose Dates fall on opposite sides of the notice threshold. The
// second (Date ≈ now) lands right after the first (+300) released m.mu; the recorded offset and the signing offset
// must still agree, and the next answer from the correct registry is taken (no mesh_auth_failed until restart).
func TestClockOffsetCopiesAgreeUnderConcurrentAnswers(t *testing.T) {
	now := time.Unix(1797265400, 0)
	m, _, _ := authMode(t, now)
	fired := false
	m.testAfterSkewUnlock = func() {
		if fired {
			return
		}
		fired = true
		m.handlePopClockSkew(now) // the other loop's answer, from the registry whose clock is right
	}
	m.handlePopClockSkew(now.Add(300 * time.Second))
	if !fired {
		t.Fatal("the hook never ran")
	}
	if _, _, _, off := m.AuthState(); off != m.Reg.ClockOffset() {
		t.Fatalf("recorded offset %d, PoPs signed at %+d", off, m.Reg.ClockOffset())
	}
	// the correct registry refuses a PoP signed with any offset and takes one signed at its own (≈ local) time
	m.testRegDo = func(RequestOpts) RequestResult {
		if m.Reg.ClockOffset() != 0 {
			return ans(401, "pop_invalid", now)
		}
		return ans(200, "", now)
	}
	for i := 0; i < 2; i++ {
		if res := m.regCall(authKeyPoP, RequestOpts{Bearer: "k", PoPIdent: m.Ident}); res.Status != 200 {
			t.Fatalf("call %d: status %d, fault %q (signing offset %+d)", i, res.Status, m.LocalFault(),
				m.Reg.ClockOffset())
		}
	}
	if ae, _, _, off := m.AuthState(); ae != "" || off != 0 || m.Reg.ClockOffset() != 0 || m.LocalFault() != "" {
		t.Fatalf("not recovered: %q off=%d reg=%d fault=%q", ae, off, m.Reg.ClockOffset(), m.LocalFault())
	}
}

// #3042 N2: at most one retry on a 401 pop_invalid, in regCall and in dialRelayWS: a second pop_invalid whose Date
// moves the offset again (+300, then +700) is not dialled a third time and is not taken as the offset.
func TestPopInvalidRetriedAtMostOnce(t *testing.T) {
	now := time.Unix(1797265400, 0)
	dateFor := func(n int) time.Time { return now.Add(time.Duration(300+400*(n-1)) * time.Second) }
	check := func(path string, m *Mode, n int) {
		t.Helper()
		if n != 2 {
			t.Fatalf("%s: %d requests, want exactly 2", path, n)
		}
		ae, skew, has, off := m.AuthState()
		if off != 300 || m.Reg.ClockOffset() != 300 || !has || skew != 300 || ae != "clock_skew" {
			t.Fatalf("%s: ae=%q skew=%d/%v off=%d reg=%d", path, ae, skew, has, off, m.Reg.ClockOffset())
		}
	}

	m, _, _ := authMode(t, now)
	n := 0
	m.testRegDo = func(RequestOpts) RequestResult {
		n++
		return ans(401, "pop_invalid", dateFor(n))
	}
	if res := m.regCall(authKeyPoP, RequestOpts{Bearer: "k", PoPIdent: m.Ident}); res.Status != 401 {
		t.Fatalf("regCall status %d", res.Status)
	}
	check("regCall", m, n)

	m, _, _ = authMode(t, now)
	m.lists[m.MeshID] = &RevocationList{Exp: time.Now().Unix() + 600, MeshStatus: "active",
		Claims: map[string]any{"relay": map[string]any{"v": json.Number("1")}}}
	n = 0
	m.testDialWS = func(_, _ string, _ map[string]string, _ time.Duration) (*WSConn, error) {
		n++
		if n > 20 {
			t.Fatalf("dialRelayWS: %d dials", n)
		}
		return nil, &RelayError{Code: "pop_invalid", Status: 401, ServerDate: dateFor(n)}
	}
	if _, err := m.dialRelayWS("op=listen"); err == nil {
		t.Fatal("dialRelayWS: no error")
	}
	check("dialRelayWS", m, n)
}
