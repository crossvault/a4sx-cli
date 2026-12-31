package attachcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func isolateFuzzEnv(tb testing.TB) string {
	tb.Helper()
	d, err := os.MkdirTemp("", "attachcmd-fuzz-*")
	if err != nil {
		tb.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		tb.Fatal(err)
	}
	keys := []string{
		"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE",
		"XDG_CONFIG_HOME", "APPDATA", "XDG_RUNTIME_DIR",
		"A4SX_STATE_HOME", "CLAUDE_CONFIG_DIR", "A4SX_CELL",
	}
	prev := make(map[string]struct {
		val string
		set bool
	}, len(keys))
	for _, k := range keys {
		v, ok := os.LookupEnv(k)
		prev[k] = struct {
			val string
			set bool
		}{val: v, set: ok}
		if k == "A4SX_CELL" {
			_ = os.Setenv(k, "")
		} else {
			_ = os.Setenv(k, d)
		}
	}
	tb.Cleanup(func() {
		for k, p := range prev {
			if p.set {
				_ = os.Setenv(k, p.val)
			} else {
				_ = os.Unsetenv(k)
			}
		}
		_ = os.RemoveAll(d)
	})
	return d
}

// FuzzBindingsJSONAndLookup fuzzes bindings.json parsing, lookup, cross-mesh/cross-cell
// checks, and writeTargetPendingCtx path-traversal rejection in an isolated temp state dir.
func FuzzBindingsJSONAndLookup(f *testing.F) {
	validBindings := `{"v":1,"sessions":{"sid-1":{"cell":"alice","instance_id":"ins_1","mesh_id":"msh_1","mesh_name":"ring","harness":"agy-attach","bound_at":"2026-12-25T00:00:00Z"}}}`
	f.Add([]byte(validBindings), "sid-1", "ins_1", "alice", "msh_2")
	f.Add([]byte(validBindings), "sid-2", "ins_1", "alice", "msh_1")
	f.Add([]byte(`{"v":1,"sessions":{"../escape":{"cell":"x","instance_id":"ins_1","mesh_id":"msh_1"}}}`), "../escape", "ins_1", "x", "msh_2")
	f.Add([]byte(`{"v":1,"sessions":null}`), "sid-1", "ins_1", "alice", "msh_1")
	f.Add([]byte(`{"v":1,"sessions":"not-an-obj"}`), "sid-1", "ins_1", "alice", "msh_1")
	f.Add([]byte(`[]`), "..", "ins_1", "a/b", "msh_1")
	f.Add([]byte(`{corrupt`), "a/b", "ins_1", "alice", "msh_1")
	f.Add([]byte(``), ".", "", "", "")

	isolateFuzzEnv(f)
	dir, err := ccattach.Dir()
	if err != nil {
		f.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.Fatal(err)
	}
	bindPath := filepath.Join(dir, "bindings.json")
	modesDir := filepath.Join(dir, "modes")

	f.Fuzz(func(t *testing.T, raw []byte, sid, iid, cellName, wantMesh string) {
		if len(raw) > 64*1024 {
			raw = raw[:64*1024]
		}
		if err := os.WriteFile(bindPath, raw, 0o600); err != nil {
			t.Fatalf("write bindings.json: %v", err)
		}

		// Lookup helpers must never panic on arbitrary/corrupted bindings.json.
		b := agyBindingBySID(sid)
		_ = boundElsewhere(iid, sid)
		_, gotH := latestBound(iid)
		if gotH != "" && gotH != cli.AgyAttachHarness && gotH != cli.CellAttachHarness && !isPullMCPHarness(gotH) {
			t.Fatalf("latestBound returned unrecognized harness %q", gotH)
		}

		// Cross-mesh binding confusion invariant: when b is bound to mesh M and wantMesh != M,
		// boundOtherMesh(b, nil, &wantMesh) must refuse (non-empty).
		if b != nil {
			wm := wantMesh
			msg := boundOtherMesh(b, nil, &wm)
			bMesh := cli.GetStr(b, "mesh_id")
			if bMesh != "" && wm != bMesh && msg == "" {
				t.Fatalf("boundOtherMesh allowed cross-mesh bind: bound=%q want=%q", bMesh, wm)
			}
			if bMesh != "" && wm == bMesh && msg != "" {
				t.Fatalf("boundOtherMesh rejected same-mesh bind: mesh=%q msg=%q", bMesh, msg)
			}
			if cellName != "" {
				cn := cellName
				_ = boundOtherMesh(b, &cn, &wm)
			}
		}

		// Path traversal invariant on writeTargetPendingCtx: never writes outside modesDir.
		entry := &cli.Cell{StoredCell: cli.StoredCell{Name: cellName, MeshID: wantMesh, InstanceID: iid}}
		writeTargetPendingCtx(sid, entry)
		if !ccattach.IDRE.MatchString(sid) || sid == "." || sid == ".." {
			// Verify no stray file was created at parent or dir level.
			if strings.ContainsAny(sid, `/\`) || sid == "." || sid == ".." {
				candidate := filepath.Join(modesDir, sid+".pending_ctx")
				if !strings.HasPrefix(filepath.Clean(candidate), filepath.Clean(modesDir)+string(os.PathSeparator)) {
					if _, serr := os.Lstat(candidate); serr == nil {
						t.Fatalf("writeTargetPendingCtx wrote outside modesDir for sid=%q", sid)
					}
				}
			}
		}
	})
}

// FuzzValidationAndNoSecretLeak fuzzes harness normalization, cell-code and invite-secret
// validation, codeLabel, deployHost, sanitizeTargetCwd, and normalizeNFC.
// Asserts: never panics, never leaks secrets in errors/labels/hosts, and NFC is idempotent.
func FuzzValidationAndNoSecretLeak(f *testing.F) {
	f.Add("agy-attach", "a4sx_mcc_1234567890123456789012", "https://reg.example/meshes/invite#a4sx_minv_AAAAAAAAAAAAAAAAAAAAAA", "reg.example", "my-host", "/home/user/proj", "cafe\u0301")
	f.Add("claude-code", "a4sx_mcc_bad", "https://other.example/meshes/invite#a4sx_minv_BBBBBBBBBBBBBBBBBBBBBB", "reg.example", "token=secret_val", "/tmp/\x00evil\npath", "\u1100\u1161\u11a8")
	f.Add("mcp-attach", "a4sx_minv_CCCCCCCCCCCCCCCCCCCCCC", "https://user:pass@reg.example/x#a4sx_minv_DDDDDDDDDDDDDDDDDDDDDD", "https://u:p@reg.example/path", "a4sx_mcc_1234567890123456789012", "relative/dir", "e\u0301\u0327")
	f.Add("agy\x00", "\x1b[200~a4sx_mcc_1234567890123456789012\x1b[201~", "-", "reg.example:8443", strings.Repeat("h", 80), "", "\xff\xfe")

	f.Fuzz(func(t *testing.T, harness, rawCode, rawInvite, base, host, cwd, nfcIn string) {
		// 1. Harness normalization must reject any non-ASCII or C0/DEL control byte.
		hasBadByte := false
		for i := 0; i < len(harness); i++ {
			b := harness[i]
			if b >= 0x80 || (b < 0x20 && b != '\t') || b == 0x7f {
				hasBadByte = true
				break
			}
		}
		if h, ok := normalizeAttachHarness(harness); ok {
			if hasBadByte {
				t.Fatalf("normalizeAttachHarness accepted control/non-ASCII byte in %q -> %q", harness, h)
			}
			if h != cli.CellAttachHarness && h != cli.AgyAttachHarness {
				t.Fatalf("normalizeAttachHarness returned unexpected canonical harness %q", h)
			}
		}
		if mh, ok := normalizeMCPAttachHarness(harness); ok {
			if hasBadByte {
				t.Fatalf("normalizeMCPAttachHarness accepted control/non-ASCII byte in %q -> %q", harness, mh)
			}
			if mh == cli.MCPAttachHarness || mh == "mcp_attach" {
				t.Fatalf("normalizeMCPAttachHarness accepted internal proxy kind %q", mh)
			}
		}

		// 2. checkCellCode: valid output matches cellCodeRE; errors never repeat secret input.
		_ = cleanCellCode(rawCode)
		const sentinelCode = "a4sx_mcc_SECRET12345678901234"
		if code, err := checkCellCode(rawCode); err == nil {
			if !cellCodeRE.MatchString(code) {
				t.Fatalf("checkCellCode accepted non-matching code %q", code)
			}
		}
		if _, err := checkCellCode(rawCode + sentinelCode + "extra"); err != nil {
			if strings.Contains(err.Error(), sentinelCode) {
				t.Fatalf("checkCellCode error leaked secret: %q", err.Error())
			}
		}

		// 3. joinSecretOf: valid output matches inviteSecretRE; errors never leak the invite secret.
		if sec, err := joinSecretOf(rawInvite, base); err == nil {
			if !inviteSecretRE.MatchString(sec) {
				t.Fatalf("joinSecretOf accepted non-matching invite secret %q", sec)
			}
		}
		const sentinelInvite = "a4sx_minv_SECRETINVITE1234567890"
		if _, err := joinSecretOf("https://wrong.invalid/meshes/invite#"+sentinelInvite, "right.example"); err != nil {
			if strings.Contains(err.Error(), sentinelInvite) {
				t.Fatalf("joinSecretOf error leaked invite secret: %q", err.Error())
			}
		}

		// 4. codeLabel: bounded length and never secretish.
		lbl := codeLabel(host)
		if len(lbl) > labelMax {
			t.Fatalf("codeLabel(%q) len=%d > labelMax (%d)", host, len(lbl), labelMax)
		}
		if secretish(lbl) {
			t.Fatalf("codeLabel(%q) returned secretish label %q", host, lbl)
		}

		// 5. deployHost: never leaks scheme, userinfo, or path.
		dh := deployHost(base)
		if utf8.RuneCountInString(dh) > 120 {
			t.Fatalf("deployHost(%q) rune count > 120: %q", base, dh)
		}
		if strings.Contains(dh, "://") || strings.Contains(dh, "/") || strings.Contains(dh, "@") {
			t.Fatalf("deployHost(%q) leaked scheme/userinfo/path: %q", base, dh)
		}

		// 6. sanitizeTargetCwd: never contains NUL or C0 control chars.
		sc := sanitizeTargetCwd(cwd)
		for _, r := range sc {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("sanitizeTargetCwd(%q) retained control char %U in %q", cwd, r, sc)
			}
		}

		// 7. normalizeNFC: idempotent.
		n1 := normalizeNFC(nfcIn)
		n2 := normalizeNFC(n1)
		if n1 != n2 {
			t.Fatalf("normalizeNFC not idempotent: input=%q n1=%q n2=%q", nfcIn, n1, n2)
		}
	})
}

// FuzzParseJobJSON fuzzes the claim poller's strict stdin JSON parser (parseJob).
func FuzzParseJobJSON(f *testing.F) {
	validJob := `{"session_id":"sid-1","claim_id":"` + strings.Repeat("a", 22) + `","poll_secret":"a4sx_mcl_` + strings.Repeat("B", 22) + `","base":"reg.example","ttl":300,"harness":"agy-attach","want_mesh":"msh_123","conversation_id":"conv_1"}`
	f.Add([]byte(validJob))
	f.Add([]byte(validJob + " trailing"))
	f.Add([]byte(strings.Replace(validJob, `"ttl":300`, `"ttl":300.5`, 1)))
	f.Add([]byte(strings.Replace(validJob, `"conversation_id":"conv_1"`, `"conversation_id":"-flag"`, 1)))
	f.Add([]byte(strings.Replace(validJob, `"want_mesh":"msh_123"`, `"want_mesh":"../evil"`, 1)))
	f.Add([]byte(strings.Replace(validJob, `"harness":"agy-attach"`, `"harness":"evil-harness"`, 1)))
	f.Add([]byte(`{}`))
	f.Add([]byte("\xff\xfe"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		j, ok := parseJob(raw)
		if len(raw) > jobMax && ok {
			t.Fatalf("parseJob accepted oversized payload len=%d > jobMax=%d", len(raw), jobMax)
		}
		if !utf8.Valid(raw) && ok {
			t.Fatalf("parseJob accepted invalid UTF-8")
		}
		if !ok {
			return
		}
		if j.sessionID == "" {
			t.Fatalf("parseJob accepted empty session_id")
		}
		if !claimIDRE.MatchString(j.claimID) {
			t.Fatalf("parseJob accepted invalid claim_id %q", j.claimID)
		}
		if !claimSecretRE.Match(j.secret) {
			t.Fatalf("parseJob accepted invalid poll_secret")
		}
		if j.wantMesh != "" && !cli.MeshIDRE.MatchString(j.wantMesh) {
			t.Fatalf("parseJob accepted invalid want_mesh %q", j.wantMesh)
		}
		if j.convID != "" {
			if !agyattach.ConvIDRe.MatchString(j.convID) || strings.HasPrefix(j.convID, "-") {
				t.Fatalf("parseJob accepted unsafe conversation_id %q", j.convID)
			}
		}
	})
}

// FuzzClaimReplyAndStoredKeyCheck fuzzes claimReply, storedKeyGoneCheck, and badField
// against arbitrary JSON payloads and HTTP status codes.
func FuzzClaimReplyAndStoredKeyCheck(f *testing.F) {
	f.Add([]byte(okReply), 200)
	f.Add([]byte(`{"token":"k","token_type":"library","scopes":["mesh:join"],"mesh_id":null,"instance_id":"ins_7","cell_name":"x","cells":["ins_7"],"meshes":[],"landing":{"standalone":true,"mesh_id":null}}`), 401)
	f.Add([]byte(`{"error":{"code":"mesh_not_found"}}`), 404)
	f.Add([]byte(`{"error":{"code":"cell_moved"}}`), 403)
	f.Add([]byte(`{"error":{"code":"bad_field","details":{"field":"target"}}}`), 400)
	f.Add([]byte(`{"token":"k","token_type":"library","scopes":["mesh:join"],"binding":{},"mesh_id":"msh_1","instance_id":"ins_7","cell_name":"x","cells":["ins_7"],"meshes":["msh_1"],"landing":{"standalone":false,"mesh_id":"msh_1"}}`), 500)
	f.Add([]byte(`[]`), 429)
	f.Add([]byte(`null`), 0)

	f.Fuzz(func(t *testing.T, raw []byte, status int) {
		if len(raw) > 64*1024 {
			raw = raw[:64*1024]
		}
		v, err := cli.LoadsOrdered(raw)
		if err != nil {
			v = nil
		}

		// 1. claimReply strict single-cell invariants
		if a := claimReply(v); a != nil {
			if !cli.MeshInsIDRE.MatchString(a.InstanceID) {
				t.Fatalf("claimReply accepted invalid instance_id %q", a.InstanceID)
			}
			if !cli.MeshRegNameRE.MatchString(a.Name) {
				t.Fatalf("claimReply accepted invalid cell_name %q", a.Name)
			}
			if a.MeshID != "" && !cli.MeshIDRE.MatchString(a.MeshID) {
				t.Fatalf("claimReply accepted invalid mesh_id %q", a.MeshID)
			}
			o, ok := v.(cli.Obj)
			if !ok {
				t.Fatalf("claimReply succeeded on non-object")
			}
			if _, hasBinding := o.Get("binding"); hasBinding {
				t.Fatalf("claimReply accepted reply with binding key")
			}
			if utf8.RuneCountInString(a.TokenID) > 80 {
				t.Fatalf("claimReply TokenID rune count > 80: %q", a.TokenID)
			}
		}

		// 2. storedKeyGoneCheck safety invariants (never falsely declares key gone on 200/0/409/429/5xx)
		st := storedKeyGoneCheck(status, v)
		switch {
		case status == 200 && st != storedKeyLive:
			t.Fatalf("storedKeyGoneCheck(200) = %v, want storedKeyLive", st)
		case status == 401 && st != storedKeyGone:
			t.Fatalf("storedKeyGoneCheck(401) = %v, want storedKeyGone", st)
		case (status == 0 || status == 409 || status == 429 || (status >= 500 && status <= 599)) && st != storedKeyUnknown:
			t.Fatalf("storedKeyGoneCheck(%d) = %v, want storedKeyUnknown", status, st)
		}

		// 3. badField must never panic and returns "" when status != 400
		bf := badField(status, v)
		if status != 400 && bf != "" {
			t.Fatalf("badField(%d) = %q, want empty", status, bf)
		}
	})
}

// FuzzTargetParsers fuzzes parseX500RDNs, winSubjectIsAnthropic, parseMacProcArgsEnv,
// and parseSemver/semverAtLeast.
func FuzzTargetParsers(f *testing.F) {
	goodSubj := `CN=Anthropic, O="Anthropic, PBC", L=San Francisco, S=California, C=US, SERIALNUMBER=4860621, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US`
	macBuf := []byte{1, 0, 0, 0, '/', 'b', 'i', 'n', '/', 'x', 0, 0, 'a', 'r', 'g', '0', 0, 'H', 'O', 'M', 'E', '=', '/', 'u', 0, 'K', '=', 'V', 0, 0}

	f.Add(goodSubj, macBuf, "0.12.28", "0.12.28-rc1")
	f.Add(`O="unclosed`, []byte{0xff, 0xff, 0xff, 0xff, 'a', 0}, "1.2.3", "2.0.0")
	f.Add(`O="Anthropic, PBC", O="Anthropic, PBC"`, []byte{0, 0, 0, 0}, "", "0.0.0")
	f.Add("", []byte{}, "9999999999999999999999999.1", "0.1")

	f.Fuzz(func(t *testing.T, subject string, procArgs []byte, verA, verB string) {
		// 1. X.500 RDN & Anthropic Authenticode subject matcher
		rdns, ok := parseX500RDNs(subject)
		if winSubjectIsAnthropic(subject) {
			if !ok {
				t.Fatalf("winSubjectIsAnthropic(%q) true but parseX500RDNs failed", subject)
			}
			counts := map[string]int{}
			for _, rdn := range rdns {
				if want, req := winAnthropicRequiredRDNs[rdn[0]]; req {
					if rdn[1] != want {
						t.Fatalf("winSubjectIsAnthropic(%q) accepted mismatched RDN %q=%q", subject, rdn[0], rdn[1])
					}
					counts[rdn[0]]++
				}
			}
			for k := range winAnthropicRequiredRDNs {
				if counts[k] != 1 {
					t.Fatalf("winSubjectIsAnthropic(%q) accepted count=%d for %q", subject, counts[k], k)
				}
			}
		}

		// 2. macOS KERN_PROCARGS2 env parser
		if env := parseMacProcArgsEnv(procArgs); env != nil {
			if env["HOME"] == "" {
				t.Fatalf("parseMacProcArgsEnv returned non-nil env without HOME")
			}
			if _, hasEmpty := env[""]; hasEmpty {
				t.Fatalf("parseMacProcArgsEnv inserted empty key")
			}
		}

		// 3. Semver parsing & total preorder properties
		a, okA := parseSemver(verA)
		b, okB := parseSemver(verB)
		if okA && !semverAtLeast(a, a) {
			t.Fatalf("semverAtLeast not reflexive for %v", a)
		}
		if okA && okB && !semverAtLeast(a, b) && !semverAtLeast(b, a) {
			t.Fatalf("semverAtLeast not total for %v and %v", a, b)
		}
	})
}

// TestBindingsCrossCellIsolationProperty verifies that bindings.json persistence and lookup
// keep cells in distinct meshes isolated and pendingAgy never emits secrets.
func TestBindingsCrossCellIsolationProperty(t *testing.T) {
	isolateFuzzEnv(t)

	if _, err := ccattach.Bind("sid-a", ccattach.Entry{
		Name: "cell-a", InstanceID: "ins_a", MeshID: "msh_aaa", MeshName: "alpha", Harness: cli.AgyAttachHarness,
	}, "/work/a", nil, nil); err != nil {
		t.Fatalf("bind sid-a: %v", err)
	}
	if _, err := ccattach.Bind("sid-b", ccattach.Entry{
		Name: "cell-b", InstanceID: "ins_b", MeshID: "msh_bbb", MeshName: "beta", Harness: cli.AgyAttachHarness,
	}, "/work/b", nil, nil); err != nil {
		t.Fatalf("bind sid-b: %v", err)
	}

	ba := agyBindingBySID("sid-a")
	bb := agyBindingBySID("sid-b")
	if ba == nil || bb == nil {
		t.Fatalf("missing bindings: ba=%v bb=%v", ba, bb)
	}
	if cli.GetStr(ba, "instance_id") != "ins_a" || cli.GetStr(bb, "instance_id") != "ins_b" {
		t.Fatalf("cross-cell binding confusion: ba=%v bb=%v", ba, bb)
	}
	if boundElsewhere("ins_a", "sid-a") {
		t.Fatal("boundElsewhere falsely flagged sid-a as elsewhere for ins_a")
	}
	if !boundElsewhere("ins_a", "sid-b") {
		t.Fatal("boundElsewhere failed to detect ins_a bound to sid-a when queried from sid-b")
	}
	wantB := "msh_bbb"
	if msg := boundOtherMesh(ba, nil, &wantB); msg == "" {
		t.Fatal("boundOtherMesh failed to reject cross-mesh rebinding of sid-a to msh_bbb")
	}
	wantA := "msh_aaa"
	if msg := boundOtherMesh(ba, nil, &wantA); msg != "" {
		t.Fatalf("boundOtherMesh rejected same-mesh binding: %q", msg)
	}

	// pendingAgy must never leak poll_secret even if present in status doc.
	var out, errBuf bytes.Buffer
	c := &ctx{s: cli.Streams{Out: &out, Err: &errBuf}, json: true}
	cs := cli.Obj{
		{K: "state", V: "approve_in_browser"},
		{K: "verification_url", V: "https://reg.example/meshes/claim#cid123"},
		{K: "user_code", V: "ABCD-1234"},
		{K: "expires_at", V: "2026-12-26T00:00:00Z"},
		{K: "mesh_id", V: "msh_aaa"},
		{K: "poll_secret", V: "a4sx_mcl_SUPERSECRETPOLLTOKEN12"},
	}
	if rc := c.pendingAgy("sid-a", cs); rc != 0 {
		t.Fatalf("pendingAgy rc=%d", rc)
	}
	if strings.Contains(out.String(), "SUPERSECRETPOLLTOKEN12") {
		t.Fatalf("pendingAgy leaked poll_secret in output: %s", out.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("pendingAgy output not valid JSON: %v", err)
	}
}
