package attachcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMakeUITokenPipeErrorLoggedInProxyAndCDAttach(t *testing.T) {
	t.Run("proxy", func(t *testing.T) {
		f := newStartFix(t, "{}")
		spawnUITok := cli.NewUIToken()
		tf, tfErr := cli.MakeUITokenPipe(spawnUITok)
		if tfErr != nil {
			t.Fatal(tfErr)
		}
		defer tf.Close()
		t.Setenv(cli.UITokenEnvName(), itoa(int(tf.Fd())))

		orig := makeUITokenPipeFn
		t.Cleanup(func() { makeUITokenPipeFn = orig })
		makeUITokenPipeFn = func(tok string) (*os.File, error) {
			return nil, errors.New("pipe failed test")
		}

		var outBuf, errBuf bytes.Buffer
		pid, ok, busy := startProxyHarnessInDirWithOpts(cli.Streams{Out: &outBuf, Err: &errBuf}, f.cell, cli.MCPAttachHarness, cli.GrokHarness, "", nil)
		if !ok || busy || pid == 0 {
			t.Fatalf("startProxyHarnessInDirWithOpts failed: pid=%d ok=%v busy=%v why=%q err=%s", pid, ok, busy, last.Why, errBuf.String())
		}
		if last.UITokenApplied {
			t.Fatal("expected last.UITokenApplied=false when MakeUITokenPipe fails")
		}
		logBytes, err := os.ReadFile(last.Log)
		if err != nil {
			t.Fatalf("read proxy log %s: %v", last.Log, err)
		}
		logText := string(logBytes)
		if !strings.Contains(logText, "ui token pipe failed: pipe failed test") {
			t.Fatalf("expected logged pipe error in proxy log, got: %s", logText)
		}
		if strings.Contains(logText, spawnUITok) {
			t.Fatal("UI token leaked into proxy log")
		}
	})

	t.Run("cd_attach", func(t *testing.T) {
		tmp := t.TempDir()
		for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
			t.Setenv(k, tmp)
		}
		clearProxyEnvVariants(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost && r.URL.Path == "/meshes/cells/claim" {
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"claim_id":    "clm_0123456789abcdef0123456789abcdef",
					"user_code":   "ABCD-EFGH",
					"poll_secret": "a4sx_mcl_0123456789abcdefghijkl",
					"expires_in":  600,
				})
				return
			}
			if r.Method == http.MethodGet && r.URL.Path == "/.well-known/a4sx.json" {
				_ = json.NewEncoder(w).Encode(map[string]any{"protocol": map[string]any{"version": "0.12.28"}})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()
		base := strings.TrimPrefix(srv.URL, "http://")
		t.Setenv("A4SX_BASE", base)
		t.Setenv("A4SX_INSECURE_HTTP", "1")
		cfgPath := filepath.Join(tmp, "config.json")
		_ = os.WriteFile(cfgPath, []byte(`{"base":"`+base+`"}`), 0o600)
		t.Setenv("A4SX_CONFIG", cfgPath)

		uiTok := cli.NewUIToken()
		tf, tfErr := cli.MakeUITokenPipe(uiTok)
		if tfErr != nil {
			t.Fatal(tfErr)
		}
		defer tf.Close()
		t.Setenv(cli.UITokenEnvName(), itoa(int(tf.Fd())))

		origPipe := makeUITokenPipeFn
		t.Cleanup(func() { makeUITokenPipeFn = origPipe })
		makeUITokenPipeFn = func(tok string) (*os.File, error) {
			return nil, errors.New("poller pipe failed test")
		}

		var gotLogPath string
		oldSpawn := targetSpawnPoller
		targetSpawnPoller = func(argv []string, stdin []byte, logPath string, env []string) (int, error) {
			gotLogPath = logPath
			return os.Getpid(), nil
		}
		t.Cleanup(func() { targetSpawnPoller = oldSpawn })

		var outBuf, errBuf bytes.Buffer
		c := &ctx{s: cli.Streams{Out: &outBuf, Err: &errBuf}, json: true}
		mesh := "msh_TestPipeErr01"
		sid := mcpClaimSessionID(cli.GrokHarness, &mesh, nil, nil)
		rc, err := c.claimMCP(cli.GrokHarness, sid, tmp, nil, &mesh, nil, nil)
		if err != nil || rc != 0 {
			t.Fatalf("claimMCP rc=%d err=%v out=%s err=%s", rc, err, outBuf.String(), errBuf.String())
		}
		if strings.Contains(outBuf.String(), `"ui_approval_pending":true`) || strings.Contains(outBuf.String(), `"ui_approval_pending": true`) {
			t.Fatalf("expected ui_approval_pending not set when pipe fails, got: %s", outBuf.String())
		}
		logBytes, err := os.ReadFile(gotLogPath)
		if err != nil {
			t.Fatalf("read poller log %s: %v", gotLogPath, err)
		}
		logText := string(logBytes)
		if !strings.Contains(logText, "ui token pipe failed: poller pipe failed test") {
			t.Fatalf("expected logged pipe error in poller log, got: %s", logText)
		}
		if strings.Contains(logText, uiTok) {
			t.Fatal("UI token leaked into poller log")
		}
	})
}
