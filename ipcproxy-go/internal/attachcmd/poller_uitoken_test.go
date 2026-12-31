package attachcmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// TestPollMainConsumesUITokenPipeImmediatelyAndForwardsFreshPipe verifies SHOULD 2:
// pollMain reads and closes the inherited UI token pipe immediately at startup (before
// waiting on the claim server), clears all A4SX_UI_TOKEN* env vars, keeps the token only
// in memory, and forwards it over a fresh pipe when spawning the MCP proxy.
func TestPollMainConsumesUITokenPipeImmediatelyAndForwardsFreshPipe(t *testing.T) {
	f := newStartFix(t, `{"base":"127.0.0.1:1"}`)
	// Remove newStartFix's unused bob.key so storedCredentials() does not see a second cell key.
	_ = os.Remove(f.key)
	uiTok := cli.NewUIToken()
	const (
		claimID = "clm_abcdef0123456789abcdef0123456789"
		secret  = "a4sx_mcl_0123456789abcdefghijkl"
		sid     = "mcp-claim-opencode-test-poller-uitok"
		meshID  = "msh_PollerUITok01"
	)

	// Keep the write end open so the claim-poll handler can probe whether
	// pollMain closed the read end (writing to a readerless pipe fails at once
	// with EPIPE / broken pipe) without touching the closed read-end fd, which
	// the OS can reuse for the httptest TCP socket. Pad uiTok with trailing
	// spaces to 256 bytes so io.LimitReader(f, 256) in ReadUITokenFromPipeEnv
	// hits EOF immediately without waiting for pw.Close(), and TrimSpace
	// recovers the exact uiTok.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	padded := uiTok + strings.Repeat(" ", 256-len(uiTok))
	if _, err := pw.Write([]byte(padded)); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		t.Fatal(err)
	}
	rawReadFD, err := detachPipeReadFD(pr)
	if err != nil {
		_ = pw.Close()
		t.Fatal(err)
	}
	t.Setenv(cli.UITokenEnvName(), strconv.FormatUint(uint64(rawReadFD), 10))

	var envClearedDuringWait atomic.Bool
	var oldPipeClosedDuringWait atomic.Bool
	var polls atomic.Int32
	t.Cleanup(func() {
		if !oldPipeClosedDuringWait.Load() {
			if _, werr := pw.Write([]byte("x")); werr == nil {
				closeRawFD(rawReadFD)
			}
		}
		_ = pw.Close()
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/meshes/cells/claim/") {
			if polls.Add(1) == 1 {
				envClearedDuringWait.Store(
					os.Getenv(cli.UITokenEnvName()) == "" &&
						os.Getenv(cli.EnvUITokenHandle) == "" &&
						os.Getenv(cli.EnvUITokenFD) == "" &&
						os.Getenv(cli.EnvUITokenLegacy) == "",
				)
				_, werr := pw.Write([]byte("x"))
				oldPipeClosedDuringWait.Store(werr != nil)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "approved",
				"token":          "ge_read_" + strings.Repeat("a", 40),
				"token_type":     "library",
				"scopes":         []string{"mesh:join"},
				"mesh_id":        meshID,
				"instance_id":    testIID,
				"cell_name":      "oc-poller-cell",
				"cells":          []string{testIID},
				"meshes":         []string{meshID},
				"landing":        map[string]any{"standalone": false, "mesh_id": meshID, "mesh_name": "test-mesh"},
				"token_id":       "tid_poller_uitok_1",
				"needs_approval": false,
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	base := strings.TrimPrefix(srv.URL, "http://")
	t.Setenv("A4SX_BASE", base)
	t.Setenv("A4SX_INSECURE_HTTP", "1")
	cfgPath := filepath.Join(f.base, "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"base":"`+base+`"}`), 0o600)
	t.Setenv("A4SX_CONFIG", cfgPath)

	// Record current claim so claimReplaced returns false.
	if _, werr := ccattach.WriteClaimStatus(sid, cli.Obj{
		{K: "state", V: "approve_in_browser"},
		{K: "claim_id", V: claimID},
	}, ""); werr != nil {
		t.Fatal(werr)
	}

	jobBytes, err := json.Marshal(map[string]any{
		"session_id":  sid,
		"claim_id":    claimID,
		"poll_secret": secret,
		"base":        base,
		"ttl":         60,
		"harness":     cli.OpenCodeHarness,
		"proxy_kind":  cli.MCPAttachHarness,
	})
	if err != nil {
		t.Fatal(err)
	}

	var outBuf, errBuf bytes.Buffer
	rc := pollMainFrom(cli.Streams{Out: &outBuf, Err: &errBuf}, bytes.NewReader(jobBytes))
	if rc != 0 {
		t.Fatalf("pollMainFrom rc=%d out=%s err=%s", rc, outBuf.String(), errBuf.String())
	}
	if !envClearedDuringWait.Load() {
		t.Fatal("A4SX_UI_TOKEN* env vars must be cleared immediately at pollMain start before claim wait")
	}
	if !oldPipeClosedDuringWait.Load() {
		t.Fatal("inherited UI token pipe must be read and closed immediately at pollMain start before claim wait")
	}
	if uiSHA, uerr := os.ReadFile(filepath.Join(f.out, "ui_tok_sha256.txt")); uerr != nil || string(uiSHA) != testSHA256(uiTok) {
		ents, _ := os.ReadDir(f.out)
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		envRaw, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
		t.Fatalf("spawned proxy did not receive exact in-memory UI token via fresh pipe: last=%+v f.out=%v env=%q err=%v match=%v cs=%v",
			last, names, string(envRaw), uerr, string(uiSHA) == testSHA256(uiTok), pyjson.Dumps(ccattach.ReadClaimStatus(sid)))
	}
	cs := ccattach.ReadClaimStatus(sid)
	if cs == nil {
		t.Fatal("missing claim status after pollMainFrom")
	}
	if ready, _ := cs.Get("ui_approval_ready"); ready != true {
		t.Fatalf("expected ui_approval_ready=true in claim status, got %v", pyjson.Dumps(cs))
	}
	if strings.Contains(outBuf.String()+errBuf.String()+pyjson.Dumps(cs), uiTok) {
		t.Fatal("SECURITY VIOLATION: UI token leaked into output or claim status JSON")
	}
	m, merr := orchestrator.LoadHostManifest("")
	if merr != nil {
		t.Fatalf("LoadHostManifest: %v", merr)
	}
	var gotHarness string
	for _, tgt := range m.Targets {
		if tgt.InstanceID == testIID {
			gotHarness = tgt.Harness
			break
		}
	}
	if gotHarness != cli.OpenCodeHarness {
		t.Fatalf("manifest harness for opencode claim = %q, want %q (targets=%+v)", gotHarness, cli.OpenCodeHarness, m.Targets)
	}
}
