package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelperMainRunFlagProbe(t *testing.T) {
	raw := os.Getenv("A4SX_TEST_MAINRUN_ARGV")
	if raw == "" {
		return
	}
	var argv []string
	if err := json.Unmarshal([]byte(raw), &argv); err != nil {
		t.Fatalf("decode argv: %v", err)
	}
	MainRun(argv)
}

// TestProxyCLIParsesAttachCmdPullHarnessFlagsAndServesStatus proves that the exact
// `run` argv flags produced by `attachcmd` for all 5 pull-only harnesses (plus variants)
// are accepted by `MainRun`'s real `parseArgs` (no unrecognized/ambiguous flag exits),
// pass `ValidMCPHarnessDisplay`, write `mcp_attach: true` + `harness: <display>` to
// `<iid>.json`, and serve `mcp_attach: true`, `delivery_mode: "pull"`, and
// `harness: <display>` from `GET /v1/status`.
func TestProxyCLIParsesAttachCmdPullHarnessFlagsAndServesStatus(t *testing.T) {
	harnesses := []string{
		"cursor",
		"codex",
		"codex-cli",
		"codex-desktop",
		"opencode",
		"chatgpt",
		"grok",
		"grok-build",
	}
	for _, h := range harnesses {
		t.Run(h, func(t *testing.T) {
			root := t.TempDir()
			attachDir := filepath.Join(root, "attach")
			cfgDir := filepath.Join(root, "claude")
			runDir := filepath.Join(root, "run")
			stateDir := filepath.Join(root, "state")
			keyRoot := filepath.Join(root, "keys")
			for _, d := range []string{attachDir, cfgDir, runDir, stateDir, keyRoot} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			const iid = "ins_0123456789abcdef0123456789abcdef"
			argv := []string{
				"--agent", "pull-cell",
				"--island", "isl-test01",
				"--config-dir", cfgDir,
				"--runtime-dir", runDir,
				"--state", stateDir,
				"--harness-kind", MCPAttachHarness,
				"--attach-dir", attachDir,
				"--harness", h,
				"--mesh", "msh_0123456789abcdef0123456789abcdef",
				"--mesh-tier", "reduced",
				"--mesh-registry", "https://reg.example",
				"--mesh-key-root", keyRoot,
				"--mesh-key-fd", "99",
				"--mesh-client-version", "0.12.37",
				"--mesh-launch-mode", "permission_bypass=0,auto_allow_ipc=1",
				"--mesh-cell", iid,
				"--mesh-keep-signins",
			}

			// Exercise real MainRun flag parser in a subprocess: parseArgs runs first
			// (before meshConfFromArgs reads --mesh-key-fd 99), so any unknown or
			// ambiguous flag fails immediately with "unrecognized arguments" / "ambiguous".
			rawArgv, err := json.Marshal(argv)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperMainRunFlagProbe$")
			cmd.Env = append(os.Environ(), "A4SX_TEST_MAINRUN_ARGV="+string(rawArgv))
			out, _ := cmd.CombinedOutput()
			outStr := string(out)
			if strings.Contains(outStr, "unrecognized") || strings.Contains(outStr, "ambiguous") || strings.Contains(outStr, "expected one argument") {
				t.Fatalf("MainRun rejected attachcmd flags for %s: %s", h, outStr)
			}

			if NormalizeMCPHarnessKind(MCPAttachHarness) != MCPAttachHarness || !ValidMCPHarnessDisplay(h) {
				t.Fatalf("ValidMCPHarnessDisplay(%q) returned false", h)
			}

			// Exercise real mcpAttachEndpoint state file + GET /v1/status payload.
			p := &Proxy{
				Agent:   "pull-cell",
				State:   stateDir,
				conf:    map[string]any{"harness": MCPAttachHarness, "attach_dir": attachDir, "attach_cell": iid, "harness_display": h, "state_dir": stateDir},
				links:   map[string]*Link{},
				routes:  map[string]*Route{},
				byName:  map[string]string{},
				outbox:  NewOMap[string, outboxEnt](),
				mirrors: map[string]*Mirror{},
				windows: map[winKey]*window{},
			}
			ep, err := newMCPAttachEndpoint(p, attachDir, MCPInboxDirFromAttachDir(attachDir), iid, h)
			if err != nil {
				t.Fatalf("newMCPAttachEndpoint(%s): %v", h, err)
			}
			ep.port = 12345
			if err := ep.writeState(); err != nil {
				t.Fatalf("writeState(%s): %v", h, err)
			}
			rawState, err := os.ReadFile(filepath.Join(attachDir, "cells", iid+".json"))
			if err != nil {
				t.Fatalf("read state file: %v", err)
			}
			var stateDoc map[string]any
			if err := json.Unmarshal(rawState, &stateDoc); err != nil {
				t.Fatalf("unmarshal state file: %v", err)
			}
			if stateDoc["mcp_attach"] != true || stateDoc["harness"] != h {
				t.Fatalf("state file mismatch for %s: %v", h, stateDoc)
			}

			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/v1/status?detail=links", nil)
			req.Header.Set("Authorization", "Bearer "+ep.token)
			rec := httptest.NewRecorder()
			ep.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /v1/status code = %d body=%s", rec.Code, rec.Body.String())
			}
			var statusDoc map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &statusDoc); err != nil {
				t.Fatalf("unmarshal /v1/status: %v", err)
			}
			if statusDoc["mcp_attach"] != true || statusDoc["delivery_mode"] != "pull" || statusDoc["harness"] != h {
				t.Fatalf("/v1/status mismatch for %s: %v", h, statusDoc)
			}
		})
	}
}
