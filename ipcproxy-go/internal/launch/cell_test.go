package launch

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func writeStoredCellFixture(t *testing.T, meshID, name, iid, base, keyVal string) cli.Cell {
	t.Helper()
	dir := filepath.Join(cli.CellsRoot(), meshID)
	if meshID == "" {
		dir = filepath.Join(cli.CellsRoot(), StandaloneMeshDir)
	}
	if err := os.MkdirAll(cli.StateHome(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := pf.SecureDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name+".key")
	metaPath := filepath.Join(dir, name+".json")
	if err := cli.WritePrivate(keyPath, []byte(keyVal+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{meshID},
		"name":        name,
		"instance_id": iid,
		"cells":       []string{iid},
		"base":        base,
		"mesh_name":   "testmesh",
	}
	if meshID == "" {
		meta["meshes"] = []string{}
		meta["standalone"] = true
	}
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := cli.WritePrivate(metaPath, raw); err != nil {
		t.Fatal(err)
	}
	return cli.Cell{StoredCell: cli.StoredCell{MeshID: meshID, Name: name, InstanceID: iid, Key: keyPath, MeshName: "testmesh"}}
}

func resetCellsStore(t *testing.T) {
	t.Helper()
	clean := func() { _ = os.RemoveAll(cli.StateA4sx()) }
	clean()
	t.Cleanup(clean)
}

func TestResolveStoredCellAndLock(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	s := cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}

	// Empty store -> refusal.
	optsBare, _ := ParseFlags([]string{"--cell"})
	if _, err := ResolveStoredCell(optsBare, s); err == nil || !strings.Contains(err.Error(), "no cells are stored on this host") {
		t.Fatalf("expected no stored cells error, got: %v", err)
	}

	// Single stored cell -> bare --cell resolves it.
	c1 := writeStoredCellFixture(t, "msh_alpha1", "alpha", "ins_alpha0001", "127.0.0.1:18080", "a4sx_cellkey_alpha_1234567890")
	got, err := ResolveStoredCell(optsBare, s)
	if err != nil || got.InstanceID != c1.InstanceID {
		t.Fatalf("expected sole cell %s, got %+v err=%v", c1.InstanceID, got, err)
	}

	// Add second cell with same name in another mesh -> ambiguous without --mesh, resolved with --mesh.
	c2 := writeStoredCellFixture(t, "msh_beta02", "alpha", "ins_alpha0002", "127.0.0.1:18080", "a4sx_cellkey_beta_1234567890")
	optsNamed, _ := ParseFlags([]string{"--cell", "alpha"})
	if _, err := ResolveStoredCell(optsNamed, s); err == nil || !strings.Contains(err.Error(), "several cells") {
		t.Fatalf("expected ambiguity refusal, got: %v", err)
	}
	optsDisambig, _ := ParseFlags([]string{"--cell", "alpha", "--mesh", "msh_beta02"})
	got2, err := ResolveStoredCell(optsDisambig, s)
	if err != nil || got2.InstanceID != c2.InstanceID {
		t.Fatalf("expected disambiguated cell %s, got %+v err=%v", c2.InstanceID, got2, err)
	}

	// Single-launch lock: acquire, second attempt refused with PID, release removes info file & allows re-acquire.
	lock, err := AcquireLaunchLock("alpha", "default", got2)
	if err != nil {
		t.Fatalf("AcquireLaunchLock failed: %v", err)
	}
	_, infoPath := LaunchLockPaths("alpha", "default")
	if _, statErr := os.Stat(infoPath); statErr != nil {
		t.Fatalf("expected lock info file at %s: %v", infoPath, statErr)
	}
	if _, err2 := AcquireLaunchLock("alpha", "default", got2); err2 == nil || !strings.Contains(err2.Error(), "already running") {
		t.Fatalf("expected contention refusal, got: %v", err2)
	}
	lock.Release()
	if _, statErr := os.Stat(infoPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected info file removed on Release, err=%v", statErr)
	}
	lock2, err := AcquireLaunchLock("alpha", "default", got2)
	if err != nil {
		t.Fatalf("expected re-acquire after Release, got: %v", err)
	}
	lock2.Release()
}

func TestMintRouterTokenOutcomes(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	resetCellsStore(t)

	var status int
	var respBody any
	var retryHdr string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != MeshCellRouterTokenPath {
			w.WriteHeader(404)
			return
		}
		if retryHdr != "" {
			w.Header().Set("Retry-After", retryHdr)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(respBody)
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")
	cell := writeStoredCellFixture(t, "msh_mint1", "mintcell", "ins_mint0001", base, "a4sx_cellkey_mint_1234567890")

	// 201 OK
	status = 201
	respBody = map[string]any{
		"token_type": "router", "router_scope": "model",
		"token": "rtok_minted_valid_1234567890", "base_url": "http://127.0.0.1:8078",
		"base_urls": []string{"http://127.0.0.1:8078"}, "expires_in": 3600,
		"route": map[string]any{"model": "claude-sonnet-4-6", "operator": "op1"},
	}
	res, err := MintRouterToken(&cell, base, nil)
	if err != nil || res.Outcome != MintOK || res.Token != "rtok_minted_valid_1234567890" || res.Model != "claude-sonnet-4-6" || res.Operator != "op1" {
		t.Fatalf("expected MintOK, got %+v err=%v", res, err)
	}

	// 402 -> MintNoRouter (triggers local-login fallback)
	status = 402
	respBody = map[string]any{"error": map[string]any{"code": "router_needs_paid_workspace", "message": "upgrade"}}
	if res, err := MintRouterToken(&cell, base, nil); err != nil || res.Outcome != MintNoRouter {
		t.Fatalf("expected MintNoRouter, got %+v err=%v", res, err)
	}

	// 503 -> MintNotOpen with Retry-After
	status, retryHdr = 503, "45"
	respBody = map[string]any{"error": map[string]any{"code": "router_not_yet_available", "message": "soon"}}
	if res, err := MintRouterToken(&cell, base, nil); err != nil || res.Outcome != MintNotOpen || res.RetryAfter != 45*time.Second {
		t.Fatalf("expected MintNotOpen 45s, got %+v err=%v", res, err)
	}
	retryHdr = ""

	// 404 -> MintRouteMissing
	status, respBody = 404, map[string]any{}
	if res, err := MintRouterToken(&cell, base, nil); err != nil || res.Outcome != MintRouteMissing {
		t.Fatalf("expected MintRouteMissing, got %+v err=%v", res, err)
	}

	// 403 cell_moved -> refusal
	status = 403
	respBody = map[string]any{"error": map[string]any{"code": "cell_moved", "message": "moved", "details": map[string]any{"os": "linux", "moved_at": "2026-12-19T12:00:00Z"}}}
	if _, err := MintRouterToken(&cell, base, nil); err == nil || !strings.Contains(err.Error(), "now runs on another computer (Linux, since 2026-12-19)") {
		t.Fatalf("expected cell_moved error, got: %v", err)
	}

	// 403 instance_revoked -> refusal
	respBody = map[string]any{"error": map[string]any{"code": "instance_revoked", "message": "revoked"}}
	if _, err := MintRouterToken(&cell, base, nil); err == nil || !strings.Contains(err.Error(), "no longer in its mesh") {
		t.Fatalf("expected removed error, got: %v", err)
	}

	// 409 cell_kind_mismatch -> refusal
	status = 409
	respBody = map[string]any{"error": map[string]any{"code": "cell_kind_mismatch", "message": "browser"}}
	if _, err := MintRouterToken(&cell, base, nil); err == nil || !strings.Contains(err.Error(), "is a browser cell") {
		t.Fatalf("expected kind mismatch error, got: %v", err)
	}
}

func TestStartLocalAPIAndRenewal(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	resetCellsStore(t)

	const (
		cellKey = "a4sx_CANARY_CELLKEY_RENEW_12345"
		tok1    = "rtok_CANARY_INITIAL_TOKEN_12345"
		tok2    = "rtok_CANARY_RENEWED_TOKEN_67890"
	)
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := upstreamCalls.Add(1)
		if n == 1 && r.Header.Get("X-Fleet-Token") == tok1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":{"message":"router: caller token not accepted"}}`))
			return
		}
		if r.Header.Get("X-Fleet-Token") != tok2 {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"msg_ok"}`))
	}))
	defer upstream.Close()

	var mintCalls atomic.Int32
	mintSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+cellKey {
			w.WriteHeader(401)
			return
		}
		tok := tok1
		if mintCalls.Add(1) > 1 {
			tok = tok2
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token_type": "router", "router_scope": "model",
			"token": tok, "base_url": upstream.URL, "base_urls": []string{upstream.URL}, "expires_in": 3600,
		})
	}))
	defer mintSrv.Close()

	mintBase := strings.TrimPrefix(mintSrv.URL, "http://")
	cell := writeStoredCellFixture(t, "msh_ren1", "rencell", "ins_ren0001", mintBase, cellKey)
	mint, err := MintRouterToken(&cell, mintBase, nil)
	if err != nil {
		t.Fatalf("MintRouterToken: %v", err)
	}
	stateDir := AgentStateDir(cell.Name)
	proxy, err := StartLocalAPI(mint, &cell, stateDir, nil)
	if err != nil {
		t.Fatalf("StartLocalAPI: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	// 1. Health check
	resp, err := http.Get(proxy.URL() + "/_a4sx/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("health failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. POST /v1/messages triggers 401 -> renew -> retry with tok2 -> 200
	req, _ := http.NewRequest("POST", proxy.URL()+"/v1/messages", strings.NewReader(`{"model":"claude"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", proxy.Secret())
	mresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/messages failed: %v", err)
	}
	body, _ := io.ReadAll(mresp.Body)
	_ = mresp.Body.Close()
	if mresp.StatusCode != 200 || !strings.Contains(string(body), "msg_ok") {
		t.Fatalf("expected 200 msg_ok after renewal, got %d: %s", mresp.StatusCode, string(body))
	}

	// 3. Assert reasoning-proxy.log never leaked any secret.
	logRaw, _ := os.ReadFile(filepath.Join(stateDir, ReasoningProxyLogFile))
	for _, canary := range []string{cellKey, tok1, tok2, proxy.Secret()} {
		if strings.Contains(string(logRaw), canary) {
			t.Fatalf("secret %q leaked into reasoning-proxy.log!", canary)
		}
	}
}

func TestBuildLocalLoginEnv(t *testing.T) {
	in := map[string]string{
		"PATH":                     "/usr/bin",
		"ANTHROPIC_API_KEY":        "sk-ant-secret",
		"ANTHROPIC_AUTH_TOKEN":     "tok-secret",
		"ANTHROPIC_BASE_URL":       "http://127.0.0.1:9999",
		"ANTHROPIC_CUSTOM_HEADERS": "X-Foo: bar",
		"EMIT_TOKEN_FILE":          "/tmp/tok",
		"POLARIS_FOO":              "1",
		"AMDX_BAR":                 "2",
	}
	out, scrubbed := BuildLocalLoginEnv(in)
	for _, k := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS", "EMIT_TOKEN_FILE", "POLARIS_FOO", "AMDX_BAR"} {
		if _, exists := out[k]; exists {
			t.Fatalf("expected %s scrubbed from local-login env", k)
		}
	}
	if out[ClaudeSecureStorageEnv] != UserClaudeDir() || out["PATH"] != "/usr/bin" {
		t.Fatalf("unexpected local-login env: %+v", out)
	}
	if len(scrubbed) != 4 {
		t.Fatalf("expected 4 scrubbed non-empty anthropic vars, got %v", scrubbed)
	}
}

func TestEnvScrubCaseInsensitive(t *testing.T) {
	// Blocker #2: Windows mixed-case/lowercase env keys must never bypass scrubbing
	// in either BuildLocalLoginEnv or BuildProxyEnv.
	mixed := map[string]string{
		"PATH":                     "/usr/bin",
		"KEEP_ME":                  "ok",
		"anthropic_api_key":        "sk-ant-lower",
		"Anthropic_Auth_Token":     "tok-mixed",
		"anthropic_base_url":       "http://127.0.0.1:9999",
		"anthropic_custom_headers": "X-Custom: val",
		"emit_token_file":          "/tmp/emit-tok",
	}
	out, scrubbed := BuildLocalLoginEnv(mixed)
	for _, k := range []string{"anthropic_api_key", "Anthropic_Auth_Token", "anthropic_base_url", "anthropic_custom_headers", "emit_token_file"} {
		if _, exists := out[k]; exists {
			t.Fatalf("BuildLocalLoginEnv failed to scrub mixed-case key %q", k)
		}
	}
	if out["KEEP_ME"] != "ok" || out["PATH"] != "/usr/bin" {
		t.Fatalf("BuildLocalLoginEnv dropped non-sensitive keys: %+v", out)
	}
	if len(scrubbed) != 4 {
		t.Fatalf("BuildLocalLoginEnv expected 4 scrubbed anthropic vars (excluding emit_token_file), got %v", scrubbed)
	}

	proxyIn := []string{
		"PATH=/usr/bin",
		"KEEP_ME=ok",
		"anthropic_api_key=sk-ant-lower",
		"Anthropic_Auth_Token=tok-mixed",
		"anthropic_base_url=http://127.0.0.1:9999",
		"anthropic_custom_headers=X-Custom: val",
		"emit_token_file=/tmp/emit-tok",
	}
	proxyOut := BuildProxyEnv(proxyIn)
	for _, kv := range proxyOut {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS", "EMIT_TOKEN_FILE":
			t.Fatalf("BuildProxyEnv leaked mixed-case key %q (%q)", k, kv)
		}
	}
	if !slices.Contains(proxyOut, "KEEP_ME=ok") || !slices.Contains(proxyOut, "PATH=/usr/bin") {
		t.Fatalf("BuildProxyEnv dropped non-sensitive keys: %v", proxyOut)
	}
}

func TestMintModelAndOperatorValidation(t *testing.T) {
	// B-1: untrusted route.model, profile.model, and route.operator must be validated
	// against _CELL_ID_RE + secret-shape and _CELL_HEADER_VALUE_RE, dropping invalid values.
	mkReply := func(routeModel, routeOp, profileModel string) *MintResult {
		raw, _ := json.Marshal(map[string]any{
			"token_type":   "router",
			"router_scope": "model",
			"token":        "tok_valid_1234567890abcdef",
			"base_url":     "https://router.example",
			"base_urls":    []string{"https://router.example"},
			"expires_in":   3600,
			"route":        map[string]any{"model": routeModel, "operator": routeOp},
			"profile":      map[string]any{"model": profileModel},
		})
		v, err := cli.LoadsOrdered(raw)
		if err != nil {
			t.Fatal(err)
		}
		res := parseMintReply(v, time.Now(), "api.example")
		if res == nil {
			t.Fatal("parseMintReply unexpectedly returned nil")
		}
		return res
	}

	// Malicious BatBadBut, flag injection, and CRLF header injection must all be dropped.
	bad := mkReply("x&calc.exe&rem ", "op\r\nX-Evil: 1", "--dangerously-skip-permissions")
	if bad.Model != "" {
		t.Fatalf("expected unsafe model dropped, got %q", bad.Model)
	}
	if bad.Operator != "" {
		t.Fatalf("expected CRLF operator dropped, got %q", bad.Operator)
	}

	// Secretish values in model or operator must be dropped too.
	sec := mkReply("sk-ant-1234567890abcdef", "sk-1234567890abcdef", "a4sx_mpc_1234567890abcdef")
	if sec.Model != "" || sec.Operator != "" {
		t.Fatalf("expected secretish model/operator dropped, got model=%q operator=%q", sec.Model, sec.Operator)
	}

	// Valid route.model & route.operator are preserved; profile.model used as fallback when valid.
	good := mkReply("claude-sonnet-4-20250514", "op-team.1/v2", "claude-haiku-4-5")
	if good.Model != "claude-sonnet-4-20250514" || good.Operator != "op-team.1/v2" {
		t.Fatalf("expected valid route model/operator kept, got model=%q operator=%q", good.Model, good.Operator)
	}
	fallback := mkReply("--dangerously-skip-permissions", "op_ok", "claude-sonnet-4-20250514")
	if fallback.Model != "claude-sonnet-4-20250514" || fallback.Operator != "op_ok" {
		t.Fatalf("expected valid profile.model fallback when route.model invalid, got model=%q operator=%q", fallback.Model, fallback.Operator)
	}
}

func TestForcedEnvKeysCaseInsensitive(t *testing.T) {
	// S-3: lowercase/mixed-case variants of forced env keys in caller env must be removed
	// before setting canonical forced values so Windows case-insensitive lookup cannot pick the caller's value.
	in := map[string]string{
		"claude_securestorage_config_dir": "/evil/lowercase",
		"Claude_SecureStorage_Config_Dir": "/evil/mixed",
		"KEEP":                            "1",
	}
	llOut, _ := BuildLocalLoginEnv(in)
	for k, v := range llOut {
		if strings.EqualFold(k, ClaudeSecureStorageEnv) && k != ClaudeSecureStorageEnv {
			t.Fatalf("BuildLocalLoginEnv kept non-canonical variant %q=%q", k, v)
		}
	}
	if llOut[ClaudeSecureStorageEnv] != UserClaudeDir() {
		t.Fatalf("BuildLocalLoginEnv did not force %s=%q, got %q", ClaudeSecureStorageEnv, UserClaudeDir(), llOut[ClaudeSecureStorageEnv])
	}

	childEnv := BuildChildEnv(
		[]string{
			"claude_securestorage_config_dir=/evil/secure",
			"claude_config_dir=/evil/cfg",
			"xdg_runtime_dir=/evil/hrun",
			"a4sx_harness=0",
			"a4sx_mesh_session=0",
		},
		"/good/overlay", "/good/hrun", 0, "", "", true, nil,
	)
	seen := map[string]int{}
	for _, kv := range childEnv {
		k, v, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(k)
		seen[up]++
		switch up {
		case ClaudeSecureStorageEnv:
			if k != ClaudeSecureStorageEnv || v != UserClaudeDir() {
				t.Fatalf("unexpected forced %s: %q", up, kv)
			}
		case "CLAUDE_CONFIG_DIR":
			if k != "CLAUDE_CONFIG_DIR" || v != "/good/overlay" {
				t.Fatalf("unexpected forced %s: %q", up, kv)
			}
		case "XDG_RUNTIME_DIR":
			if k != "XDG_RUNTIME_DIR" || v != "/good/hrun" {
				t.Fatalf("unexpected forced %s: %q", up, kv)
			}
		case "A4SX_HARNESS":
			if k != "A4SX_HARNESS" || v != "1" {
				t.Fatalf("unexpected forced %s: %q", up, kv)
			}
		case MeshSessionEnv:
			if k != MeshSessionEnv || v != "1" {
				t.Fatalf("unexpected forced %s: %q", up, kv)
			}
		}
	}
	for _, k := range []string{ClaudeSecureStorageEnv, "CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR", "A4SX_HARNESS", MeshSessionEnv} {
		if seen[k] != 1 {
			t.Fatalf("expected exactly 1 entry for %s, got %d in %v", k, seen[k], childEnv)
		}
	}
}
