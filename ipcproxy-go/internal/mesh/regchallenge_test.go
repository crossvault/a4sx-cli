package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// a4sx-protocol mesh registry v0.12.15 §4.3a in Go: the registration challenge, mirroring cli/ipc_proxy.py's side
// (#3164, tests/test_ipc_proxy_reg_challenge.py) test by test where the behaviour is the client's. The registry here is
// regFake (testRegDo): it issues challenges, checks a c1 proof's signature over the spec's bytes, spends each challenge
// once and answers what a test asks for; tests/conformance C15 runs the real binary against the fake registry.

const regKey = "a4sx_lib_tttttttttttttttttttttttttttttttt"

type regFake struct {
	mu            sync.Mutex
	t             *testing.T
	ident         *Identity
	issued        int
	challenges    []string         // every challenge issued, in order
	used          map[string]bool  // the challenges a registration spent
	calls         []string         // "POST <path>" of every request
	regs          []map[string]any // every registration body that reached the proof check
	forms         []string         // "c1" / "v1" of every registration accepted
	invalidNext   []string         // the next registrations answer 401 challenge_invalid with these reasons
	routeAnswer   *RequestResult   // the challenge route's answer instead of a challenge
	challengeBody func(ch string) map[string]any
	noClientInfo  bool      // an older console: os and client_version are unknown fields (400 bad_field)
	date          time.Time // the answers' Date (zero: none)
	tsWindow      bool      // a timestamp-form proof is checked against date (±120 s)
	certAheadMax  int64     // > 0: a certificate starting more than this ahead of date answers 400 bad_pop_key
}

func newRegFake(t *testing.T, m *Mode) *regFake {
	f := &regFake{t: t, ident: m.Ident, used: map[string]bool{}}
	m.Cfg.Key = regKey
	m.testRegDo = f.do
	return f
}

func regAns(status int, code string, details map[string]any) RequestResult {
	r := RequestResult{Status: status}
	if code != "" {
		em := map[string]any{"code": code, "message": code + " (registry)"}
		if details != nil {
			em["details"] = details
		}
		r.JSON = map[string]any{"error": em}
	}
	return r
}

func (f *regFake) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == "POST "+path {
			n++
		}
	}
	return n
}

func (f *regFake) do(o RequestOpts) RequestResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, o.Method+" "+o.Path)
	res := f.answer(o)
	res.ServerDate = f.date
	return res
}

func (f *regFake) answer(o RequestOpts) RequestResult {
	route := "/meshes/" + testMesh + "/registration-challenge"
	inst := "/meshes/" + testMesh + "/instances"
	switch o.Path {
	case route:
		// the registration's credential and nothing else: the key, an empty object, no PoP
		if b, _ := json.Marshal(o.Body); string(b) != "{}" || o.Bearer != regKey || o.PoPIdent != nil {
			f.t.Errorf("challenge request body %s bearer %q pop %v", b, o.Bearer, o.PoPIdent != nil)
		}
		if f.routeAnswer != nil {
			return *f.routeAnswer
		}
		f.issued++
		ch := B64U([]byte(strings.Repeat(string(rune('a'+f.issued)), 57))) // 76 characters, like the registry's
		f.challenges = append(f.challenges, ch)
		body := map[string]any{"challenge": ch, "expires_in": json.Number("120")}
		if f.challengeBody != nil {
			body = f.challengeBody(ch)
		}
		return RequestResult{Status: 200, JSON: body}
	case inst:
	default:
		return regAns(404, "", nil)
	}
	body, _ := o.Body.(map[string]any)
	if o.Bearer != regKey || o.PoPIdent != nil || body == nil {
		f.t.Errorf("registration bearer %q pop %v body %v", o.Bearer, o.PoPIdent != nil, o.Body)
		return regAns(400, "bad_request", nil)
	}
	rest := map[string]any{}
	for k, v := range body {
		if k != "proof" {
			rest[k] = v
		}
	}
	raw, _ := json.Marshal(rest)
	// the fields first, as the real registry does: a bad_field spends no challenge
	if _, ok := body["os"]; ok && f.noClientInfo {
		return regAns(400, "bad_field", map[string]any{"field": "os"})
	}
	if f.certAheadMax > 0 && !f.date.IsZero() {
		nb, _ := CertNotBefore(f.ident.CertBytes)
		allow := float64(CertAheadTSS)
		if strings.HasPrefix(body["proof"].(string), "c1.") {
			allow = CertAheadC1S
		}
		if nb.Sub(f.date).Seconds() > allow {
			return regAns(400, "bad_pop_key", nil)
		}
	}
	proof, _ := body["proof"].(string)
	f.regs = append(f.regs, body)
	pub := ed25519.PublicKey(f.ident.SPKI[12:])
	switch {
	case strings.HasPrefix(proof, "c1.new."):
		p := strings.Split(proof, ".")
		sig, err := B64UDecode(p[3])
		if len(p) != 4 || err != nil || !ed25519.Verify(pub, RegChallengeInput("POST", o.Path, p[2], raw), sig) {
			return regAns(401, "pop_invalid", nil)
		}
		if len(f.invalidNext) > 0 {
			reason := f.invalidNext[0]
			f.invalidNext = f.invalidNext[1:]
			return regAns(401, "challenge_invalid", map[string]any{"reason": reason})
		}
		known := false
		for _, c := range f.challenges {
			known = known || c == p[2]
		}
		if !known || f.used[p[2]] {
			return regAns(401, "challenge_invalid", map[string]any{"reason": "used"})
		}
		f.used[p[2]] = true
		f.forms = append(f.forms, "c1")
	case strings.HasPrefix(proof, "v1.new."):
		p := strings.Split(proof, ".")
		ts, _ := strconv.ParseInt(p[2], 10, 64)
		sig, err := B64UDecode(p[4])
		if len(p) != 5 || err != nil || !ed25519.Verify(pub, PopInput("POST", o.Path, ts, p[3], raw), sig) {
			return regAns(401, "pop_invalid", nil)
		}
		if f.tsWindow && absInt64(ts-f.date.Unix()) > 120 {
			return regAns(401, "pop_invalid", nil)
		}
		f.forms = append(f.forms, "v1")
	default:
		return regAns(401, "pop_invalid", nil)
	}
	return RequestResult{Status: 201, JSON: map[string]any{"instance": map[string]any{
		"instance_id": "ins_" + strings.Repeat("2", 32), "aid": f.ident.Aid}}}
}

func regMode(t *testing.T) (*Mode, *noticeHost, *regFake) {
	t.Helper()
	m, h, _ := authMode(t, time.Now())
	m.testNow = nil
	return m, h, newRegFake(t, m)
}

func regEvents(h *noticeHost, name string) []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]any
	for _, e := range h.events {
		if e["ev"] == name {
			out = append(out, e)
		}
	}
	return out
}

func noFalseSigninFailure(t *testing.T, m *Mode, h *noticeHost) {
	t.Helper()
	if a := m.authErr(); a != "" && a != "clock_skew" {
		t.Fatalf("auth_error %q", a)
	}
	for _, n := range h.said() {
		if n[0] == "mesh-auth-failed" {
			t.Fatalf("a sign-in failure was said: %v", n)
		}
	}
}

// authErr is auth_error now (tests).
func (m *Mode) authErr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.authError
}

const (
	regRoute = "/meshes/" + testMesh + "/registration-challenge"
	regPath  = "/meshes/" + testMesh + "/instances"
)

// ---- the wire: what the proxy signs ----

func TestRegChallengeProofSignsTheSpecBytesUnderItsOwnLabel(t *testing.T) {
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	challenge := B64U([]byte(strings.Repeat("\x01", 57)))
	body := []byte(`{"aid":"x"}`)
	proof, err := id.RegChallengeProof(regPath, challenge, body)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.LastIndex(proof, ".")
	head, sig := proof[:i], proof[i+1:]
	if head != "c1.new."+challenge || len(sig) != 86 {
		t.Fatalf("proof %q", proof)
	}
	sum := sha256.Sum256(body)
	msg := "a4sx-mesh-reg/1\nPOST\n" + regPath + "\n" + challenge + "\n" + hex.EncodeToString(sum[:])
	if got := string(RegChallengeInput("POST", regPath, challenge, body)); got != msg {
		t.Fatalf("signed bytes %q, want %q", got, msg)
	}
	raw, _ := B64UDecode(sig)
	if !ed25519.Verify(ed25519.PublicKey(id.SPKI[12:]), []byte(msg), raw) {
		t.Fatal("the c1 signature doesn't verify over the spec's bytes")
	}
	if strings.HasPrefix(msg, "a4sx-mesh-pop/1") || RegLabel != "a4sx-mesh-reg/1" {
		t.Fatal("the §4.3 label")
	}
}

func TestRegChallengeOutsideTheGrammarIsNeverSigned(t *testing.T) {
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Repeat("A", 42), strings.Repeat("A", 129), strings.Repeat("A", 42) + "=",
		strings.Repeat("A", 42) + "+", "", strings.Repeat("A", 42) + "\n", "A" + strings.Repeat("é", 43)} {
		p, err := id.RegChallengeProof("/p", bad, nil)
		var re *RegError
		if p != "" || !errors.As(err, &re) || re.Code != "bad_answer" || re.Msg != RegChallengeBadText {
			t.Fatalf("%q: %q %v", bad, p, err)
		}
	}
	for _, good := range []string{strings.Repeat("A", 43), strings.Repeat("_-", 64)} {
		if _, err := id.RegChallengeProof("/p", good, nil); err != nil {
			t.Fatalf("%q: %v", good, err)
		}
	}
}

func TestCertNotBeforeIsThisHostsTimeWhenItWasMade(t *testing.T) {
	t0 := time.Now()
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// the Go identity starts its certificate 5 minutes before this host's time (LoadOrCreateIdentity; Python's openssl
	// starts it at this host's time): still this host's clock, which is what §4.3a's notBefore allowance is about
	nb, ok := CertNotBefore(id.CertBytes)
	nb = nb.Add(5 * time.Minute)
	if !ok || nb.Before(t0.Add(-2*time.Second)) || nb.After(time.Now().Add(time.Second)) {
		t.Fatalf("notBefore %v (made at %v)", nb, t0)
	}
	if _, ok := CertNotBefore([]byte{0x30, 0x00}); ok {
		t.Fatal("junk has a notBefore")
	}
	if _, ok := CertNotBefore(nil); ok {
		t.Fatal("nothing has a notBefore")
	}
	if CertAheadC1S != 3600 || CertAheadTSS != 120 || RegChallengesPerCall != 2 {
		t.Fatal("the §4.3a constants")
	}
}

// ---- registration with a challenge ----

func TestRegisterFetchesAChallengeAndSignsIt(t *testing.T) {
	m, h, f := regMode(t)
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if f.count(regRoute) != 1 || len(f.forms) != 1 || f.forms[0] != "c1" {
		t.Fatalf("calls %v forms %v", f.calls, f.forms)
	}
	if p := f.regs[0]["proof"].(string); !strings.HasPrefix(p, "c1.new."+f.challenges[0]+".") {
		t.Fatalf("proof %q, challenge %q", p, f.challenges[0])
	}
	if m.IID != "ins_"+strings.Repeat("2", 32) || len(regEvents(h, "mesh_registered")) != 1 {
		t.Fatalf("iid %q", m.IID)
	}
	noFalseSigninFailure(t, m, h)
}

func TestTheProxyHearsANewIdOnceAndUnderNoLock(t *testing.T) {
	m, _, _ := regMode(t)
	var got []string
	m.OnInstance = func(iid string) {
		if !m.mu.TryLock() {
			t.Fatal("m.mu is held")
		}
		m.mu.Unlock()
		got = append(got, iid)
	}
	for i := 0; i < 2; i++ {
		if err := m.register(); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 1 || got[0] != m.IID {
		t.Fatalf("heard %v, is %q", got, m.IID)
	}
}

func TestChallengeInvalidFetchesANewChallengeAndRegistersOnceMore(t *testing.T) {
	for _, reason := range []string{"malformed", "scope", "expired", "used", "something_new", "Not-A-Reason"} {
		m, h, f := regMode(t)
		f.invalidNext = []string{reason}
		if err := m.register(); err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if f.count(regRoute) != 2 || len(f.forms) != 1 || f.forms[0] != "c1" {
			t.Fatalf("%s: calls %v forms %v", reason, f.calls, f.forms)
		}
		ev := regEvents(h, "mesh_reg_challenge_invalid")
		var want any = reason
		if reason == "Not-A-Reason" {
			want = nil // only [a-z_]{1,32} goes into the event
		}
		if len(ev) != 1 || ev[0]["reason"] != want || ev[0]["again"] != false {
			t.Fatalf("%s: events %v", reason, ev)
		}
		if m.authErr() != "" || m.authErrorCount != 0 {
			t.Fatalf("%s: auth_error %q count %d", reason, m.authErr(), m.authErrorCount)
		}
		noFalseSigninFailure(t, m, h)
	}
}

func TestASecondChallengeInvalidInARowIsReportedNotRetriedAgain(t *testing.T) {
	m, h, f := regMode(t)
	f.invalidNext = []string{"used", "expired"}
	err := m.register()
	var re *RegError
	if !errors.As(err, &re) || re.Code != "challenge_invalid" || re.Status != 401 || re.Msg != MeshChallengeInvalidText {
		t.Fatalf("err %#v", err)
	}
	if f.count(regRoute) != 2 || f.count(regPath) != 2 || len(f.forms) != 0 || len(f.invalidNext) != 0 {
		t.Fatalf("calls %v", f.calls)
	}
	var again []any
	for _, e := range regEvents(h, "mesh_reg_challenge_invalid") {
		again = append(again, e["again"])
	}
	if len(again) != 2 || again[0] != false || again[1] != true {
		t.Fatalf("again %v", again)
	}
	if m.authErr() != "" || m.authErrorCount != 0 { // the challenge, not the sign-in
		t.Fatalf("auth_error %q count %d", m.authErr(), m.authErrorCount)
	}
	noFalseSigninFailure(t, m, h)
}

func TestEachRegisterCallFetchesAtMostTwoChallengesAndTheNextCallStartsAgain(t *testing.T) {
	m, h, f := regMode(t)
	f.invalidNext = []string{"used", "used", "used"}
	var re *RegError
	if err := m.register(); !errors.As(err, &re) || re.Code != "challenge_invalid" || f.count(regRoute) != 2 {
		t.Fatalf("err %v calls %v", err, f.calls)
	}
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if f.count(regRoute) != 4 || len(f.forms) != 1 {
		t.Fatalf("calls %v forms %v", f.calls, f.forms)
	}
	var again []any
	for _, e := range regEvents(h, "mesh_reg_challenge_invalid") {
		again = append(again, e["again"])
	}
	if len(again) != 3 || again[0] != false || again[1] != true || again[2] != false {
		t.Fatalf("again %v", again)
	}
}

func TestABadFieldBetweenTwoChallengeInvalidStartsTheCountAgainWithinTwoChallenges(t *testing.T) {
	m, h, f := regMode(t)
	f.noClientInfo = true               // an older console: os and client_version are unknown fields
	f.invalidNext = []string{"expired"} // the registry checks the fields first: bad_field spends nothing
	err := m.register()                 // bad_field, then challenge_invalid: the call's two challenges spent
	var re *RegError
	if !errors.As(err, &re) || re.Code != "challenge_invalid" || re.Msg != MeshChallengeInvalidText {
		t.Fatalf("err %v", err)
	}
	if f.count(regRoute) != 2 || !m.clientInfoRefused {
		t.Fatalf("calls %v refused %v", f.calls, m.clientInfoRefused)
	}
	// the bad_field retry reset "in a row": this challenge_invalid is the first of its row, said so
	ev := regEvents(h, "mesh_reg_challenge_invalid")
	if len(ev) != 1 || ev[0]["again"] != false {
		t.Fatalf("events %v", ev)
	}
	if err := m.register(); err != nil { // the next call registers, without the fields
		t.Fatal(err)
	}
	if f.count(regRoute) != 3 {
		t.Fatalf("calls %v", f.calls)
	}
	if _, ok := f.regs[len(f.regs)-1]["os"]; ok {
		t.Fatal("os went along after it was refused")
	}
}

func TestABadFieldAloneRegistersOnceMoreWithoutTheFields(t *testing.T) {
	m, h, f := regMode(t)
	f.noClientInfo = true
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if f.count(regRoute) != 2 || len(f.forms) != 1 || len(regEvents(h, "client_info_refused")) != 1 {
		t.Fatalf("calls %v forms %v", f.calls, f.forms)
	}
}

// ---- an older registry: the timestamp form ----

func TestARegistryWithoutChallengesGetsTheTimestampFormAndIsRemembered(t *testing.T) {
	for _, a := range []RequestResult{regAns(404, "", nil), regAns(404, "not_found", nil),
		regAns(405, "method_not_allowed", nil), regAns(403, "scope_denied", nil)} {
		m, h, f := regMode(t)
		f.routeAnswer = &a
		if err := m.register(); err != nil {
			t.Fatalf("%d: %v", a.Status, err)
		}
		if len(f.forms) != 1 || f.forms[0] != "v1" || !strings.HasPrefix(f.regs[0]["proof"].(string), "v1.new.") ||
			f.count(regRoute) != 1 {
			t.Fatalf("%d: calls %v forms %v", a.Status, f.calls, f.forms)
		}
		ev := regEvents(h, "mesh_reg_challenge_absent")
		if len(ev) != 1 || ev[0]["status"] != a.Status {
			t.Fatalf("%d: events %v", a.Status, ev)
		}
		if err := m.register(); err != nil { // for the rest of this process
			t.Fatal(err)
		}
		if f.count(regRoute) != 1 || len(f.forms) != 2 || f.forms[1] != "v1" {
			t.Fatalf("%d: calls %v forms %v", a.Status, f.calls, f.forms)
		}
		noFalseSigninFailure(t, m, h)
	}
}

func TestEveryOtherRefusalOfTheChallengeIsTheRegistrationsOwn(t *testing.T) {
	for _, a := range []RequestResult{regAns(404, "mesh_not_found", nil), regAns(403, "key_not_instance_capable", nil),
		regAns(403, "member_inactive", nil), regAns(401, "auth_invalid", nil), regAns(500, "", nil)} {
		m, _, f := regMode(t)
		f.routeAnswer = &a
		err := m.register()
		var re *RegError
		code, _ := errCodeFrom(a)
		if code == "" {
			code = "http_" + strconv.Itoa(a.Status)
		}
		if !errors.As(err, &re) || re.Status != a.Status || re.Code != code {
			t.Fatalf("%v: %v", a, err)
		}
		if m.regChallengeAbsent || len(f.regs) != 0 || f.count(regPath) != 0 { // no timestamp-form fallback
			t.Fatalf("%v: fell back (calls %v)", a, f.calls)
		}
	}
}

func TestAChallengeAnswerWithoutAUsableChallengeRegistersNothing(t *testing.T) {
	for _, body := range []map[string]any{{"challenge": "short", "expires_in": json.Number("120")}, {},
		{"challenge": json.Number("7")}, {"challenge": strings.Repeat("A", 42) + "="}} {
		m, _, f := regMode(t)
		f.challengeBody = func(string) map[string]any { return body }
		err := m.register()
		var re *RegError
		if !errors.As(err, &re) || re.Code != "bad_answer" || f.count(regPath) != 0 {
			t.Fatalf("%v: %v (calls %v)", body, err, f.calls)
		}
	}
}

// expires_in is not a clock and the challenge is opaque: an answer whose expires_in is 0, or absent, still registers
// with that very challenge, byte for byte.
func TestNoTimeIsReadFromTheChallengeAnswer(t *testing.T) {
	m, _, f := regMode(t)
	n := 0
	f.challengeBody = func(ch string) map[string]any {
		n++
		if n == 1 {
			return map[string]any{"challenge": ch}
		}
		return map[string]any{"challenge": ch, "expires_in": json.Number("0")}
	}
	for i := 0; i < 2; i++ {
		if err := m.register(); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.forms) != 2 || f.forms[0] != "c1" || f.forms[1] != "c1" {
		t.Fatalf("forms %v", f.forms)
	}
	for i, b := range f.regs {
		if strings.Split(b["proof"].(string), ".")[2] != f.challenges[i] {
			t.Fatalf("registration %d didn't send its challenge byte for byte", i)
		}
	}
}

// ---- the clock: the timestamp form's Date offset, a challenge-form success and clock_skew ----

func TestAnOlderRegistryFiveMinutesAheadTakesTheDateOffsetForTheTimestampForm(t *testing.T) {
	m, h, f := regMode(t)
	a := regAns(404, "", nil)
	f.routeAnswer = &a
	f.date = time.Now().Add(300 * time.Second).Truncate(time.Second)
	f.tsWindow = true
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if f.count(regPath) != 2 || len(f.forms) != 1 || f.forms[0] != "v1" {
		t.Fatalf("calls %v forms %v", f.calls, f.forms)
	}
	if off := m.Reg.ClockOffset(); absInt64(off-300) > 3 {
		t.Fatalf("offset %d", off)
	}
	if m.authErr() != "" {
		t.Fatalf("auth_error %q", m.authErr())
	}
	noFalseSigninFailure(t, m, h)
}

func TestAChallengeFormSuccessLeavesAClockSkewFailureAsItIs(t *testing.T) {
	m, h, _ := regMode(t)
	sk := int64(4000)
	m.mu.Lock()
	m.authError, m.clockSkewS = "clock_skew", &sk
	m.mu.Unlock()
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if a, s, has, _ := m.AuthState(); a != "clock_skew" || !has || s != 4000 {
		t.Fatalf("after a c1 registration: %q %d %v", a, s, has)
	}
	// any other sign-in failure is cleared by it (a key's answer that worked)
	m.mu.Lock()
	m.authError = "http_401"
	m.mu.Unlock()
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if a, s, has, _ := m.AuthState(); a != "" || !has || s != 4000 {
		t.Fatalf("after a second c1 registration: %q %d %v", a, s, has)
	}
	// a timestamp-form registration carried this host's time: it clears both
	m.mu.Lock()
	m.authError = "clock_skew"
	m.mu.Unlock()
	m.regChallengeAbsent = true
	if err := m.register(); err != nil {
		t.Fatal(err)
	}
	if a, _, has, _ := m.AuthState(); a != "" || has {
		t.Fatalf("after a ts registration: %q %v", a, has)
	}
	noFalseSigninFailure(t, m, h)
}

// ---- the certificate's notBefore ----

func TestACertificateTenMinutesAheadFailsOnlyTheTimestampForm(t *testing.T) {
	m, h, f := regMode(t)
	a := regAns(404, "", nil)
	f.routeAnswer = &a
	f.date = time.Now().Add(-900 * time.Second) // the certificate (5 minutes back, LoadOrCreateIdentity) ~600 s ahead
	f.certAheadMax = 1
	err := m.register()
	var re *RegError
	if !errors.As(err, &re) || re.Code != "bad_pop_key" {
		t.Fatalf("err %v", err)
	}
	ev := regEvents(h, "mesh_reg_cert_ahead")
	if len(ev) != 1 || ev[0]["allowed_s"] != int64(120) || ev[0]["form"] != "ts" {
		t.Fatalf("events %v", ev)
	}
	if ah := ev[0]["ahead_s"].(int64); ah < 580 || ah > 620 {
		t.Fatalf("ahead_s %d", ah)
	}
	f.routeAnswer = nil
	m.regChallengeAbsent = false
	if err := m.register(); err != nil { // the same certificate, the c1 allowance
		t.Fatal(err)
	}
	if len(f.forms) != 1 || f.forms[0] != "c1" {
		t.Fatalf("forms %v", f.forms)
	}
}

func TestACertificateMoreThanAnHourAheadFailsTheChallengeFormToo(t *testing.T) {
	m, h, f := regMode(t)
	f.date = time.Now().Add(-4300 * time.Second) // the certificate ~4000 s ahead
	f.certAheadMax = 1
	err := m.register()
	var re *RegError
	if !errors.As(err, &re) || re.Code != "bad_pop_key" {
		t.Fatalf("err %v", err)
	}
	ev := regEvents(h, "mesh_reg_cert_ahead")
	if len(ev) != 1 || ev[0]["allowed_s"] != int64(3600) || ev[0]["form"] != "c1" || len(f.forms) != 0 {
		t.Fatalf("events %v forms %v", ev, f.forms)
	}
}

// ---- the bootstrap: registers once, then retries the mint ----

func TestTheBootstrapRegistersOnceAndThenRetriesOnlyTheMint(t *testing.T) {
	m, h, f := regMode(t)
	mint := "/meshes/" + testMesh + "/credential"
	regDo := m.testRegDo
	registryAhead := time.Now().Add(3 * time.Hour) // more than an hour: the mint's PoP can't be corrected
	m.testRegDo = func(o RequestOpts) RequestResult {
		if o.Path == mint {
			f.mu.Lock()
			f.calls = append(f.calls, "POST "+mint)
			f.mu.Unlock()
			return ans(401, "pop_invalid", registryAhead)
		}
		return regDo(o)
	}
	registered := false
	for i := 0; i < 4; i++ {
		err := m.bootstrapOnce(&registered)
		code, _ := errCodeMsg(err)
		if code != "pop_invalid" || !registered {
			t.Fatalf("try %d: %v registered %v", i, err, registered)
		}
		if m.reregisterAfter(code) { // the clock: the registration took, doing it again changes nothing
			t.Fatalf("try %d: registers again after a clock_skew mint (auth_error %q)", i, m.authErr())
		}
	}
	if f.count(mint) != 4 || f.count(regPath) != 1 || f.count(regRoute) != 1 {
		t.Fatalf("calls %v", f.calls)
	}
	if m.authErr() != "clock_skew" || m.LocalFault() != "clock_skew" {
		t.Fatalf("auth_error %q", m.authErr())
	}
	noFalseSigninFailure(t, m, h)
	// the registry not knowing the instance, or a pop_invalid that isn't the clock's: register again
	if !m.reregisterAfter("instance_not_found") {
		t.Fatal("instance_not_found")
	}
	m.mu.Lock()
	m.authError = "pop_invalid"
	m.mu.Unlock()
	if !m.reregisterAfter("pop_invalid") {
		t.Fatal("a pop_invalid that isn't the clock's")
	}
	for _, c := range []string{"member_revoked", "unreachable", "jwks_unavailable", "http_503", "challenge_invalid"} {
		if m.reregisterAfter(c) {
			t.Fatalf("%s registers again", c)
		}
	}
}

// ---- the stderr line: the review's sentence rule ----

func TestTheBootstrapRetryLineTakesTheSentenceFormAfterAFullStop(t *testing.T) {
	got := "ipc-proxy: mesh: " + bootstrapRetryLine("challenge_invalid", MeshChallengeInvalidText)
	want := "ipc-proxy: mesh: challenge_invalid: The session's registration challenge wasn't valid (malformed, " +
		"expired, already used, or not for this mesh and key). The proxy will fetch a new one. Mesh mode is off " +
		"until it registers (still trying; local peers keep working)."
	if got != want {
		t.Fatalf("%q", got)
	}
	if got := bootstrapRetryLine("bad_pop_key", "The session's key wasn't accepted.  "); got !=
		"bad_pop_key: The session's key wasn't accepted. "+MeshRetryingSentenceText {
		t.Fatalf("%q", got)
	}
	if got := bootstrapRetryLine("unreachable", "unreachable"); got !=
		"unreachable: unreachable; mesh mode is off until it registers (still trying; local peers keep working)" {
		t.Fatalf("%q", got)
	}
	if strings.Contains(want, ".;") {
		t.Fatal("a .; join")
	}
}

// ---- #3166 review, nit 2: the bytes `proof` signs are Python's mesh_registration_body_bytes ----

// pyRegBytes is cli/ipc_proxy.py's mesh_registration_body_bytes of regBytesBody (json.dumps sort_keys, no spaces,
// ensure_ascii), made with Python itself: non-ASCII as \u escapes (a surrogate pair past U+FFFF), <>& as they are.
const pyRegBytes = `{"aid":"aid_x","client_version":"1.0.0","isolation":"reduced","key_alg":"ed25519",` +
	`"name":"z\u00fc<r>&\u00e9\ud83d\ude00","os":"linux"}`

var regBytesBody = map[string]any{"aid": "aid_x", "name": "z\u00fc<r>&\u00e9\U0001F600", "os": "linux", "key_alg": "ed25519",
	"isolation": "reduced", "client_version": "1.0.0"}

func TestRegistrationBodyBytesArePythonsCanonicalJSON(t *testing.T) {
	if got := pyjson.Canonical(regBytesBody); got != pyRegBytes {
		t.Fatalf("canonical %s\n    python %s", got, pyRegBytes)
	}
	if b, _ := json.Marshal(regBytesBody); string(b) == pyRegBytes {
		t.Fatal("encoding/json happens to agree: the test shows nothing")
	}
	// both forms sign exactly those bytes (the body without `proof`), never encoding/json's
	m, _, _ := regMode(t)
	m.Cfg.Agent, m.Cfg.ClientVersion = "z\u00fc<r>&\u00e9\U0001F600", "1.0.0"
	pub := ed25519.PublicKey(m.Ident.SPKI[12:])
	ch := strings.Repeat("A", 43)
	for _, c := range []string{ch, ""} {
		body, err := m.regBody(regPath, c, 0)
		if err != nil {
			t.Fatal(err)
		}
		rest := map[string]any{}
		for k, v := range body {
			if k != "proof" {
				rest[k] = v
			}
		}
		raw := []byte(pyjson.Canonical(rest))
		if !strings.Contains(string(raw), `"name":"z\u00fc<r>&\u00e9\ud83d\ude00"`) {
			t.Fatalf("bytes %s", raw)
		}
		p := strings.Split(body["proof"].(string), ".")
		var ok bool
		if c != "" {
			sig, _ := B64UDecode(p[3])
			ok = ed25519.Verify(pub, RegChallengeInput("POST", regPath, ch, raw), sig)
		} else {
			ts, _ := strconv.ParseInt(p[2], 10, 64)
			sig, _ := B64UDecode(p[4])
			ok = ed25519.Verify(pub, PopInput("POST", regPath, ts, p[3], raw), sig)
		}
		if !ok {
			t.Fatalf("form %q: the proof doesn't sign Python's bytes", c)
		}
	}
}

// ---- #3166 review, finding 1: the bootstrap's stop codes end mesh mode for this session ----

// stopRun runs the bootstrap against regFake with the registration (or, mint true, the mint) answered with code and
// msg; it must return on its own (no retry loop) within a few seconds.
func stopRun(t *testing.T, code, msg string, status int, details map[string]any, mint bool) (*Mode, *noticeHost,
	*regFake, *bytes.Buffer) {
	t.Helper()
	m, h, buf := authMode(t, time.Now())
	m.testNow = nil
	m.Cfg.Agent = "worker-1"
	m.Cfg.Timing["backoff_start_s"], m.Cfg.Timing["backoff_max_s"] = 0.01, 0.02
	f := newRegFake(t, m)
	regDo := m.testRegDo
	ref := RequestResult{Status: status, JSON: map[string]any{"error": map[string]any{"code": code, "message": msg,
		"details": details}}}
	m.testRegDo = func(o RequestOpts) RequestResult {
		if (!mint && o.Path == regPath) || (mint && o.Path == "/meshes/"+testMesh+"/credential") {
			f.mu.Lock()
			f.calls = append(f.calls, "POST "+o.Path)
			f.mu.Unlock()
			return ref
		}
		return regDo(o)
	}
	done := make(chan struct{})
	go func() { m.bootstrap(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: the bootstrap kept retrying (calls %v)", code, f.calls)
	}
	return m, h, f, buf
}

func TestEveryBootstrapStopCodeEndsMeshModeForThisSessionWithOneChallenge(t *testing.T) {
	want := []string{"auth_invalid", "auth_missing", "key_not_instance_capable", "member_inactive", "instance_revoked",
		"cell_in_use", "cell_moved", "reduced_needs_pinned_key", "mesh_not_found", "mesh_inactive", "key_in_use",
		"bad_pop_key", "bad_aid", "scope_denied", "credential_store", "issuer_mismatch", "client_update_required", "launch_profile_changed"}
	if strings.Join(BootstrapStopCodes, ",") != strings.Join(want, ",") {
		t.Fatalf("stop codes %v", BootstrapStopCodes)
	}
	for _, c := range []string{"pop_invalid", "challenge_invalid", "instance_not_found", "unreachable", "http_503",
		"rate_limited", "jwks_unavailable", "bad_answer"} {
		if bootstrapStopCodes[c] {
			t.Fatalf("%s stops", c)
		}
	}
	for _, code := range want {
		for _, mint := range []bool{false, true} {
			m, h, f, buf := stopRun(t, code, "refused by the registry", 403, nil, mint)
			if !m.stopped || m.LocalFault() != "mesh_stopped" {
				t.Fatalf("%s (mint %v): not stopped", code, mint)
			}
			if f.count(regRoute) != 1 || f.count(regPath) != 1 { // one challenge, never one per retry
				t.Fatalf("%s (mint %v): calls %v", code, mint, f.calls)
			}
			line := "ipc-proxy: mesh: " + code + ": refused by the registry; mesh mode is off for this session " +
				"(local peers keep working)\n"
			if !strings.Contains(buf.String(), line) { // (a revocation code says the sign-in text first, as in Python)
				t.Fatalf("%s (mint %v): said %q", code, mint, buf.String())
			}
			ev := regEvents(h, "mesh_stopped")
			if len(ev) != 1 || ev[0]["code"] != code || ev[0]["source"] != "registry" || ev[0]["reason"] != nil {
				t.Fatalf("%s (mint %v): events %v", code, mint, ev)
			}
			if len(regEvents(h, "mesh_bootstrap_retry")) != 0 {
				t.Fatalf("%s (mint %v): retried", code, mint)
			}
			pub, _ := peersDoc(t, m)["publish"].(map[string]any)
			if pub["error"] != code || pub["http"] != float64(403) {
				t.Fatalf("%s (mint %v): peers.json publish %v", code, mint, pub)
			}
		}
	}
}

func TestABootstrapStopAfterAFullStopIsASentenceOfItsOwn(t *testing.T) {
	_, _, _, buf := stopRun(t, "bad_pop_key", "The session's key wasn't accepted. ", 400, nil, false)
	want := "ipc-proxy: mesh: bad_pop_key: The session's key wasn't accepted. Mesh mode is off for this session " +
		"(local peers keep working).\n"
	if buf.String() != want {
		t.Fatalf("%q", buf.String())
	}
}

func TestABootstrapStopSaysWhatGoesWithItsCode(t *testing.T) {
	m, h, _, buf := stopRun(t, "key_not_instance_capable", "x", 403, map[string]any{"reason": "cell_first"}, false)
	if !strings.Contains(buf.String(), "\nipc-proxy: mesh: "+MeshCellFirstText+"\n") {
		t.Fatalf("%q", buf.String())
	}
	if ev := regEvents(h, "mesh_stopped"); len(ev) != 1 || ev[0]["reason"] != "cell_first" {
		t.Fatalf("events %v", ev)
	}
	if pub, _ := peersDoc(t, m)["publish"].(map[string]any); pub["reason"] != "cell_first" {
		t.Fatalf("publish %v", pub)
	}
	if n := h.said(); len(n) != 1 || n[0][0] != "mesh-cell-first" {
		t.Fatalf("notices %v", n)
	}
	// another reason (or another code with one) goes nowhere
	_, h, _, _ = stopRun(t, "key_not_instance_capable", "x", 403, map[string]any{"reason": "something"}, false)
	if ev := regEvents(h, "mesh_stopped"); ev[0]["reason"] != nil {
		t.Fatalf("events %v", ev)
	}
	_, h, _, buf = stopRun(t, "client_update_required", "x", 403, nil, true)
	if !strings.Contains(buf.String(), MeshClientUpdateText) || h.said()[0][0] != "mesh-client-update" {
		t.Fatalf("%q %v", buf.String(), h.said())
	}
	_, h, _, buf = stopRun(t, "cell_moved", "x", 409, nil, true)
	moved := "Mesh mode stopped: \u00abworker-1\u00bb was started on another computer, so this session left the mesh."
	if !strings.Contains(buf.String(), moved) || h.said()[0] != [2]string{"mesh-cell-moved", moved} {
		t.Fatalf("%q %v", buf.String(), h.said())
	}
}

// bad_aid concluded by the proxy itself (the registry's answer names another aid): source "proxy".
func TestABootstrapStopTheProxyConcludedIsItsOwn(t *testing.T) {
	m, h, buf := authMode(t, time.Now())
	m.testNow = nil
	f := newRegFake(t, m)
	regDo := m.testRegDo
	m.testRegDo = func(o RequestOpts) RequestResult {
		r := regDo(o)
		if o.Path == regPath && r.Status == 201 {
			r.JSON["instance"].(map[string]any)["aid"] = "aid_someone_else"
		}
		return r
	}
	done := make(chan struct{})
	go func() { m.bootstrap(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("kept retrying (calls %v)", f.calls)
	}
	if ev := regEvents(h, "mesh_stopped"); len(ev) != 1 || ev[0]["code"] != "bad_aid" || ev[0]["source"] != "proxy" {
		t.Fatalf("events %v", ev)
	}
	// Python's text (MeshError("bad_aid", ...)), not the code twice
	if buf.String() != "ipc-proxy: mesh: bad_aid: the registry registered another aid for this key; mesh mode is "+
		"off for this session (local peers keep working)\n" {
		t.Fatalf("%q", buf.String())
	}
}

// ---- #3166 review (round 3): the mint's stop codes (MESH_MINT_STOP_CODES) end mesh mode, never retried ----

const mintPath = "/meshes/" + testMesh + "/credential"

// mintStopMode is an authMode whose mint is answered with code/msg/status; other calls get a 401 (so a poll's
// 401 path asks for the mint).
func mintStopMode(t *testing.T, code, msg string, status int) (*Mode, *noticeHost, *bytes.Buffer, *int) {
	t.Helper()
	m, h, buf := authMode(t, time.Now())
	m.testNow = nil
	m.Cfg.Agent = "worker-1"
	mints := 0
	var mu sync.Mutex
	m.testRegDo = func(o RequestOpts) RequestResult {
		if o.Path == mintPath {
			mu.Lock()
			mints++
			mu.Unlock()
			return RequestResult{Status: status, JSON: map[string]any{"error": map[string]any{"code": code,
				"message": msg}}}
		}
		return ans(401, "member_token_invalid", time.Time{})
	}
	return m, h, buf, &mints
}

func TestEveryMintStopCodeEndsMeshModeAndIsNeverTriedAgain(t *testing.T) {
	if strings.Join(MintStopCodes, ",") != "member_inactive,instance_revoked,auth_invalid,auth_missing,mesh_inactive,"+
		"client_update_required" {
		t.Fatalf("mint stop codes %v", MintStopCodes)
	}
	for _, code := range MintStopCodes {
		m, h, buf, mints := mintStopMode(t, code, "refused by the registry", 403)
		if m.mintOrStop() {
			t.Fatalf("%s: the mint went on", code)
		}
		if !strings.Contains(buf.String(), "ipc-proxy: mesh: "+code+": refused by the registry; mesh mode is off for "+
			"this session\n") {
			t.Fatalf("%s: said %q", code, buf.String())
		}
		if m.LocalFault() != "mesh_stopped" || m.stoppedCode != code {
			t.Fatalf("%s: stopped %v %q", code, m.stopped, m.stoppedCode)
		}
		if ev := regEvents(h, "mint_failed"); len(ev) != 1 || ev[0]["code"] != code {
			t.Fatalf("%s: mint_failed %v", code, ev)
		}
		if ev := regEvents(h, "mesh_stopped"); len(ev) != 1 || ev[0]["code"] != code || ev[0]["source"] != "registry" {
			t.Fatalf("%s: mesh_stopped %v", code, ev)
		}
		if pub, _ := peersDoc(t, m)["publish"].(map[string]any); pub["mesh_stopped"] != code {
			t.Fatalf("%s: peers.json publish %v", code, pub)
		}
		// never again: the next tick's mint and every poll's 401 find mesh mode off
		if m.mintOrStop() || *mints != 1 {
			t.Fatalf("%s: tried again (%d mints)", code, *mints)
		}
		_ = m.pollRevocations(0)
		if *mints != 1 || len(regEvents(h, "mesh_stopped")) != 1 {
			t.Fatalf("%s: a poll's 401 minted again (%d)", code, *mints)
		}
	}
}

func TestAMintStopAfterAFullStopIsTheShortSentence(t *testing.T) {
	m, _, buf, _ := mintStopMode(t, "member_inactive", "This cell's membership ended. ", 403)
	if m.mintOrStop() {
		t.Fatal("went on")
	}
	if buf.String() != "ipc-proxy: mesh: member_inactive: This cell's membership ended. Mesh mode is off for this "+
		"session.\n" {
		t.Fatalf("%q", buf.String())
	}
}

func TestAMintStopSaysWhatGoesWithItsCode(t *testing.T) {
	m, h, buf, _ := mintStopMode(t, "client_update_required", "x", 403)
	if m.mintOrStop() || !strings.Contains(buf.String(), "\nipc-proxy: mesh: "+MeshClientUpdateText+"\n") ||
		h.said()[0][0] != "mesh-client-update" {
		t.Fatalf("%q %v", buf.String(), h.said())
	}
	// cell_moved: the moved text and its notice, no stop line, then off
	m, h, buf, _ = mintStopMode(t, "cell_moved", "x", 409)
	moved := "Mesh mode stopped: \u00abworker-1\u00bb was started on another computer, so this session left the mesh."
	if m.mintOrStop() || buf.String() != "ipc-proxy: mesh: "+moved+"\n" ||
		h.said()[0] != [2]string{"mesh-cell-moved", moved} || m.stoppedCode != "cell_moved" {
		t.Fatalf("%q %v %q", buf.String(), h.said(), m.stoppedCode)
	}
	// a failure that isn't a stop: tried again on the next tick
	for _, c := range []string{"pop_invalid", "unreachable", "member_token_invalid", "instance_not_found"} {
		m, _, _, _ = mintStopMode(t, c, "x", 401)
		if !m.mintOrStop() || m.LocalFault() == "mesh_stopped" {
			t.Fatalf("%s stopped", c)
		}
	}
}

// the polls' 401 paths ask for the mint through mintOrStop too (they used to call m.mint() and drop the answer)
func TestAPollsUnauthorizedMintStopsMeshModeOnAStopCode(t *testing.T) {
	for name, poll := range map[string]func(m *Mode) error{
		"revocations": func(m *Mode) error { return m.pollRevocations(0) },
		"peers":       func(m *Mode) error { return m.pollPeers(0) },
		"publish":     func(m *Mode) error { return m.publish() },
	} {
		m, h, _, mints := mintStopMode(t, "instance_revoked", "x", 403)
		_ = poll(m)
		if *mints != 1 || m.stoppedCode != "instance_revoked" || len(regEvents(h, "mesh_stopped")) != 1 {
			t.Fatalf("%s: mints %d stopped %q", name, *mints, m.stoppedCode)
		}
	}
}
