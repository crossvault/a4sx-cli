package status

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestPullAttachBoundaryProxyStatusAndSnapshotAllFiveHarnesses proves Boundary C end to end
// for all 5 pull-only harnesses (cursor, codex, opencode, chatgpt, grok — plus codex-cli,
// codex-desktop, grok-build, and generic mcp-attach), using the exact binding record, proxy
// state file, /v1/status payload, and proxy command line emitted by `attachcmd` + `a4sx-ipc-proxy`.
func TestPullAttachBoundaryProxyStatusAndSnapshotAllFiveHarnesses(t *testing.T) {
	cases := []struct {
		attachHarness string
		wantHarness   string
	}{
		{"cursor", "cursor"},
		{"codex", "codex"},
		{"codex-cli", "codex"},
		{"codex-desktop", "codex"},
		{"opencode", "opencode"},
		{"chatgpt", "chatgpt"},
		{"grok", "grok"},
		{"grok-build", "grok"},
	}

	origJSON := snapshotJSONFn
	origHarnesses := snapshotHarnessesFn
	origWatchdog := snapshotWatchdogFn
	origCmdline := procCmdlineFn
	origAlive := procAliveFn
	t.Cleanup(func() {
		snapshotJSONFn = origJSON
		snapshotHarnessesFn = origHarnesses
		snapshotWatchdogFn = origWatchdog
		procCmdlineFn = origCmdline
		procAliveFn = origAlive
	})

	snapshotHarnessesFn = func(context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(context.Context) WatchdogStatus {
		// Host watchdog ON — pull-only cells must STILL report RebootRecoveryManual, never "yes".
		return WatchdogStatus{Supported: true, Enabled: true}
	}
	procAliveFn = func(pid int, wantStart string) bool { return pid > 0 }

	for _, tc := range cases {
		t.Run("live_"+tc.attachHarness, func(t *testing.T) {
			const (
				tok      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
				iid      = "ins_pullc000000000001"
				cellName = "agy-work" // Deliberately misleading name to prove explicit binding/state wins over cell-name heuristic.
				meshID   = "msh_0123456789abcdef"
			)

			// Real /v1/status payload shape emitted by internal/proxy/mcp_attach.go:mcpStatus().
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+tok {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"cell":          cellName,
					"instance_id":   iid,
					"mesh_id":       meshID,
					"mesh_name":     "TeamMesh",
					"impl":          "go",
					"version":       "0.12.37",
					"inbox":         true,
					"mcp_attach":    true,
					"delivery_mode": "pull",
					"harness":       tc.attachHarness,
					"mesh":          "up",
					"links":         1,
				})
			}))
			defer srv.Close()

			dir := t.TempDir()
			claudeDir := filepath.Join(dir, "claude-sessions")
			_ = os.MkdirAll(claudeDir, 0o700)

			// Real <attach>/cells/<iid>.json shape emitted by internal/proxy/mcp_attach.go:writeState().
			writeJSONFile(t, filepath.Join(dir, "attach", "cells", iid+".json"), map[string]any{
				"v": 1, "pid": os.Getpid(), "port": serverPort(t, srv), "token": tok,
				"cell": cellName, "mesh_id": meshID, "instance_id": iid,
				"day0_ws": false, "mcp_attach": true, "harness": tc.attachHarness,
			})
			// Real <attach>/bindings.json shape emitted by internal/attachcmd/cd_attach.go.
			writeJSONFile(t, filepath.Join(dir, "attach", "bindings.json"), map[string]any{
				"v":   1,
				"seq": 1,
				"sessions": map[string]any{
					tc.attachHarness + "-" + iid: map[string]any{
						"cell":        cellName,
						"instance_id": iid,
						"mesh_id":     meshID,
						"mesh_name":   "TeamMesh",
						"harness":     tc.attachHarness,
						"proxy_kind":  "mcp-attach",
						"seq":         1,
					},
				},
			})

			// Exact attachcmd cmdline INCLUDING "antigravity" in a directory path to ensure
			// --harness flag takes precedence over path substrings.
			procCmdlineFn = func(pid int) string {
				return `"C:\Users\jane\.gemini\antigravity\bin\a4sx-ipc-proxy.exe" run --agent ` + cellName +
					` --config-dir "C:\Users\jane\.gemini\antigravity\state\claude" --harness-kind mcp-attach --attach-dir "C:\Users\jane\.gemini\antigravity\attach" --harness ` +
					tc.attachHarness + ` --mesh-cell ` + iid
			}
			snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
				if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
					return map[string]any{
						"v": 1,
						"cells": []any{
							map[string]any{
								"name":        cellName,
								"instance_id": iid,
								"mesh_id":     meshID,
								"mesh_name":   "TeamMesh",
								"local":       map[string]any{"state": "running", "attached": true},
							},
						},
					}, nil
				}
				return nil, nil
			}

			snap := TakeInDir(Amdx{}, dir, claudeDir, srv.Client())
			ps := snap.Proxies[cellName]
			if ps.Harness != tc.wantHarness || !ps.MCPAttach || ps.AgyAttach || ps.WakeMode != WakeModePullOnly {
				t.Fatalf("live %s ProxyStatus mismatch: %+v (want harness=%q wake=%q)", tc.attachHarness, ps, tc.wantHarness, WakeModePullOnly)
			}
			fl := snap.Flows[cellName]
			if fl.Harness != tc.wantHarness || !fl.MCPAttach || fl.AgyAttach || fl.WakeMode != WakeModePullOnly {
				t.Fatalf("live %s Flow mismatch: %+v (want harness=%q wake=%q)", tc.attachHarness, fl, tc.wantHarness, WakeModePullOnly)
			}
			if got := snap.RebootRecovery[cellName]; got != RebootRecoveryManual {
				t.Fatalf("live %s RebootRecovery = %q, want %q", tc.attachHarness, got, RebootRecoveryManual)
			}
		})

		t.Run("stopped_binding_only_"+tc.attachHarness, func(t *testing.T) {
			const (
				iid      = "ins_pullc000000000002"
				cellName = "agy-stopped" // Misleading cell name: bindings.json harness must win!
				meshID   = "msh_0123456789abcdef"
			)
			dir := t.TempDir()
			claudeDir := filepath.Join(dir, "claude-sessions")
			_ = os.MkdirAll(claudeDir, 0o700)

			writeJSONFile(t, filepath.Join(dir, "attach", "bindings.json"), map[string]any{
				"v":   1,
				"seq": 1,
				"sessions": map[string]any{
					tc.attachHarness + "-" + iid: map[string]any{
						"cell":        cellName,
						"instance_id": iid,
						"mesh_id":     meshID,
						"mesh_name":   "TeamMesh",
						"harness":     tc.attachHarness,
						"proxy_kind":  "mcp-attach",
						"seq":         1,
					},
				},
			})

			procCmdlineFn = func(int) string { return "" }
			snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
				if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
					return map[string]any{
						"v": 1,
						"cells": []any{
							map[string]any{
								"name":        cellName,
								"instance_id": iid,
								"mesh_id":     meshID,
								"mesh_name":   "TeamMesh",
								"local":       map[string]any{"state": "stored"},
							},
						},
					}, nil
				}
				return nil, nil
			}

			snap := TakeInDir(Amdx{}, dir, claudeDir, defaultLoopbackClient)
			fl := snap.Flows[cellName]
			if fl.Harness != tc.wantHarness || fl.AgyAttach || fl.WakeMode != WakeModePullOnly {
				t.Fatalf("stopped %s Flow mismatch: %+v (want harness=%q wake=%q)", tc.attachHarness, fl, tc.wantHarness, WakeModePullOnly)
			}
			if got := snap.RebootRecovery[cellName]; got != RebootRecoveryManual {
				t.Fatalf("stopped %s RebootRecovery = %q, want %q", tc.attachHarness, got, RebootRecoveryManual)
			}
		})
	}

	t.Run("generic_mcp_attach_falls_back_to_binding_and_pull_only", func(t *testing.T) {
		const (
			tok      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			iid      = "ins_pullc000000000003"
			cellName = "worker-cell"
			meshID   = "msh_0123456789abcdef"
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cell":          cellName,
				"instance_id":   iid,
				"mesh_id":       meshID,
				"mcp_attach":    true,
				"delivery_mode": "pull",
				"harness":       "mcp-attach",
				"mesh":          "up",
			})
		}))
		defer srv.Close()

		dir := t.TempDir()
		claudeDir := filepath.Join(dir, "claude-sessions")
		_ = os.MkdirAll(claudeDir, 0o700)

		writeJSONFile(t, filepath.Join(dir, "attach", "cells", iid+".json"), map[string]any{
			"v": 1, "pid": os.Getpid(), "port": serverPort(t, srv), "token": tok,
			"cell": cellName, "mesh_id": meshID, "instance_id": iid,
			"mcp_attach": true, "harness": "mcp-attach",
		})
		writeJSONFile(t, filepath.Join(dir, "attach", "bindings.json"), map[string]any{
			"v": 1, "seq": 1,
			"sessions": map[string]any{
				"cursor-" + iid: map[string]any{
					"cell": cellName, "instance_id": iid, "harness": "cursor", "proxy_kind": "mcp-attach", "seq": 1,
				},
			},
		})
		procCmdlineFn = func(int) string {
			return `C:\Users\jane\.gemini\antigravity\a4sx-ipc-proxy.exe run --harness-kind mcp-attach --mesh-cell ` + iid
		}
		snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
			if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
				return map[string]any{
					"v": 1,
					"cells": []any{
						map[string]any{"name": cellName, "instance_id": iid, "mesh_id": meshID, "local": map[string]any{"state": "running"}},
					},
				}, nil
			}
			return nil, nil
		}

		snap := TakeInDir(Amdx{}, dir, claudeDir, srv.Client())
		fl := snap.Flows[cellName]
		if fl.Harness != "cursor" || fl.WakeMode != WakeModePullOnly || fl.AgyAttach {
			t.Fatalf("generic mcp-attach Flow mismatch: %+v", fl)
		}
		if got := snap.RebootRecovery[cellName]; got != RebootRecoveryManual {
			t.Fatalf("generic mcp-attach RebootRecovery = %q, want %q", got, RebootRecoveryManual)
		}
	})

	t.Run("unidentified_mcp_attach_never_defaults_to_claude_code", func(t *testing.T) {
		const (
			tok      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			iid      = "ins_pullc000000000004"
			cellName = "plain-cell"
			meshID   = "msh_0123456789abcdef"
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cell":          cellName,
				"instance_id":   iid,
				"mesh_id":       meshID,
				"mcp_attach":    true,
				"delivery_mode": "pull",
				"mesh":          "up",
			})
		}))
		defer srv.Close()

		dir := t.TempDir()
		claudeDir := filepath.Join(dir, "claude-sessions")
		_ = os.MkdirAll(claudeDir, 0o700)
		writeJSONFile(t, filepath.Join(dir, "attach", "cells", iid+".json"), map[string]any{
			"v": 1, "pid": os.Getpid(), "port": serverPort(t, srv), "token": tok,
			"cell": cellName, "mesh_id": meshID, "instance_id": iid, "mcp_attach": true,
		})
		procCmdlineFn = func(int) string { return "" }
		snapshotJSONFn = func(_ Amdx, _ time.Duration, args ...string) (any, error) {
			if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
				return map[string]any{
					"v": 1,
					"cells": []any{
						map[string]any{"name": cellName, "instance_id": iid, "mesh_id": meshID, "local": map[string]any{"state": "running"}},
					},
				}, nil
			}
			return nil, nil
		}

		snap := TakeInDir(Amdx{}, dir, claudeDir, srv.Client())
		fl := snap.Flows[cellName]
		if fl.Harness == "claude-code" || fl.WakeMode != WakeModePullOnly {
			t.Fatalf("unidentified mcp-attach misclassified: %+v", fl)
		}
		if got := snap.RebootRecovery[cellName]; got != RebootRecoveryManual {
			t.Fatalf("unidentified mcp-attach RebootRecovery = %q, want %q", got, RebootRecoveryManual)
		}
	})

	t.Run("cmdline_flag_beats_antigravity_in_path", func(t *testing.T) {
		for _, tc := range cases {
			cmd := `"C:\Users\jane\.gemini\antigravity\bin\a4sx-ipc-proxy.exe" run --config-dir "C:\Users\jane\.gemini\antigravity\state\claude" --harness-kind mcp-attach --harness ` + tc.attachHarness + ` --mesh-cell ins_1`
			if got := DetectHarnessFromCmdline(cmd); got != tc.wantHarness {
				t.Errorf("DetectHarnessFromCmdline(%s) = %q, want %q", tc.attachHarness, got, tc.wantHarness)
			}
		}
		// Ensure claude-code, antigravity, and claude-desktop remain untouched.
		if got := DetectHarnessFromCmdline(`a4sx-ipc-proxy run --harness-kind agy-attach --mesh-cell ins_1`); got != "agy-attach" {
			t.Errorf("agy-attach cmdline = %q, want agy-attach", got)
		}
		if got := DetectHarnessFromCmdline(`a4sx-ipc-proxy run --harness-kind claude-attach --mesh-cell ins_1`); got != "claude-code" {
			t.Errorf("claude-attach cmdline = %q, want claude-code", got)
		}
		if got := DetectHarnessFromCmdline(`a4sx-ipc-proxy run --harness-kind mcp-attach --harness claude-desktop --mesh-cell ins_1`); got != "claude-desktop" {
			t.Errorf("claude-desktop cmdline = %q, want claude-desktop", got)
		}
	})
}
