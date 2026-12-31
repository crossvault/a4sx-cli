package proxy

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

func TestOpenCodeServerPasswordZeroLeakAcrossHarnessesStatusLogsAndSupportBundle(t *testing.T) {
	const canaryPass = "oc-canary-zeroleak-7e6d5c4b3a291827"

	// 1. Non-opencode harnesses must ignore and scrub OPENCODE_SERVER_PASSWORD immediately.
	for _, disp := range []string{"grok", "codex", "claude-desktop"} {
		t.Run("scrub_non_opencode_"+disp, func(t *testing.T) {
			t.Setenv(OpenCodeServerPassEnv, canaryPass)
			t.Setenv(OpenCodeServerURLEnv, "http://127.0.0.1:4096")
			t.Setenv(OpenCodeSessionIDEnv, "ses_zeroleak_1")

			dir := t.TempDir()
			attachDir := filepath.Join(dir, "attach")
			stateDir := filepath.Join(dir, "state")
			if err := os.MkdirAll(attachDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			p := &Proxy{
				Agent: disp + "-cell",
				State: stateDir,
				conf: map[string]any{
					"harness":         MCPAttachHarness,
					"attach_dir":      attachDir,
					"attach_cell":     mcpTestIID,
					"harness_display": disp,
					"state_dir":       stateDir,
				},
			}
			p.StartMCPAttach()
			t.Cleanup(func() {
				if ep := p.mcpAttachEndpoint(); ep != nil {
					ep.stop()
				}
			})
			if got := os.Getenv(OpenCodeServerPassEnv); got != "" {
				t.Fatalf("%s StartMCPAttach did not scrub OPENCODE_SERVER_PASSWORD", disp)
			}
			ep := p.mcpAttachEndpoint()
			if ep != nil && ep.openCodeWaker != nil {
				t.Fatalf("%s must not construct an OpenCode waker", disp)
			}
		})
	}

	// 2. OpenCode snapshots canary, scrubs process env, and leaks ZERO bytes to /v1/status, logs, state, or support bundle.
	t.Run("opencode_zero_leak_status_logs_supportbundle", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok || user != DefaultOpenCodeUsername || pass != canaryPass {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/api/info" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"version": "2.6.7", "pid": 1234})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		t.Setenv(OpenCodeServerURLEnv, srv.URL)
		t.Setenv(OpenCodeSessionIDEnv, "ses_zeroleak_oc")
		t.Setenv(OpenCodeServerPassEnv, canaryPass)

		dir := t.TempDir()
		attachDir := filepath.Join(dir, "attach")
		stateDir := filepath.Join(dir, "state")
		if err := os.MkdirAll(attachDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(dir, "proxy.log")
		lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		p := &Proxy{
			Agent: "oc-zeroleak",
			State: stateDir,
			logFh: lf,
			conf: map[string]any{
				"harness":         MCPAttachHarness,
				"attach_dir":      attachDir,
				"attach_cell":     mcpTestIID,
				"harness_display": "opencode",
				"state_dir":       stateDir,
			},
		}
		p.StartMCPAttach()
		t.Cleanup(func() {
			if ep := p.mcpAttachEndpoint(); ep != nil {
				ep.stop()
			}
			_ = lf.Close()
		})

		// Must be scrubbed immediately from os.Environ() so no child program can ever inherit it.
		if got := os.Getenv(OpenCodeServerPassEnv); got != "" {
			t.Fatalf("OPENCODE_SERVER_PASSWORD was not scrubbed from process env")
		}

		ep := p.mcpAttachEndpoint()
		if ep == nil || ep.openCodeWaker == nil {
			t.Fatalf("expected active OpenCode waker")
		}
		// Trigger a wake error path (auth ok on /api/info, 401 on /openapi.json).
		wakeErr := ep.openCodeWaker.Wake(context.Background(), "0123456789ab")
		if wakeErr != nil && strings.Contains(wakeErr.Error(), canaryPass) {
			t.Fatalf("SECURITY VIOLATION: canary leaked into wake error")
		}
		p.Event("opencode_wake_failed", "reason", OpenCodeWakeErrCode(wakeErr))
		_ = lf.Sync()

		// Check GET /v1/status.
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(ep.port)+"/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+ep.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /v1/status: %v", err)
		}
		statusRaw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(statusRaw), canaryPass) {
			t.Fatalf("SECURITY VIOLATION: canary leaked into /v1/status")
		}

		// Check proxy.log and attach state file.
		for _, path := range []string{logPath, ep.statePath} {
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Fatalf("read %s: %v", path, rerr)
			}
			if strings.Contains(string(raw), canaryPass) {
				t.Fatalf("SECURITY VIOLATION: canary leaked into %s", path)
			}
		}

		// Check real supportbundle.Build over proxy.log (with canary on dynamic blocklist).
		bl := &supportbundle.Blocklist{}
		bl.AddAll(canaryPass)
		bundle, berr := supportbundle.Build(supportbundle.Options{
			Now:       time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
			LogPaths:  []string{logPath},
			Blocklist: bl,
		})
		if berr != nil {
			t.Fatalf("supportbundle.Build failed: %v", berr)
		}
		if bytes.Contains(bundle.ZIP, []byte(canaryPass)) {
			t.Fatalf("SECURITY VIOLATION: canary leaked into support bundle ZIP bytes")
		}
		zr, zerr := zip.NewReader(bytes.NewReader(bundle.ZIP), int64(len(bundle.ZIP)))
		if zerr != nil {
			t.Fatalf("open support bundle zip: %v", zerr)
		}
		for _, zf := range zr.File {
			rc, oerr := zf.Open()
			if oerr != nil {
				t.Fatal(oerr)
			}
			data, _ := io.ReadAll(rc)
			_ = rc.Close()
			if bytes.Contains(data, []byte(canaryPass)) {
				t.Fatalf("SECURITY VIOLATION: canary leaked into support bundle entry %s", zf.Name)
			}
		}
	})
}
