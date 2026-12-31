package status

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestProbeChatGPTWindowsMatchesProbeCodex(t *testing.T) {
	t.Run("windows_reads_codex_config_toml_and_ignores_legacy_mcp_json", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		roaming := filepath.Join(tmp, "roaming")
		codexCfg := filepath.Join(home, ".codex", "config.toml")
		legacyCfg := filepath.Join(roaming, "ChatGPT", "mcp.json")

		if err := os.MkdirAll(filepath.Dir(legacyCfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyCfg, []byte(`{"mcpServers":{"a4sx_mesh":{"command":"C:\\a4sx\\a4sx.exe"}}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: home,
			Getenv: func(k string) string {
				if k == "APPDATA" {
					return roaming
				}
				return ""
			},
			LookPath:      func(string) (string, error) { return "", os.ErrNotExist },
			StorePackages: func() ([]string, error) { return nil, nil },
		}

		// Before config.toml exists, legacy mcp.json alone must NOT mark ChatGPT plugin installed on Windows.
		cgBefore := det.probeChatGPT(context.Background())
		cxBefore := det.probeCodex(context.Background())
		if cgBefore.PluginInstalled || cxBefore.PluginInstalled {
			t.Fatalf("expected both PluginInstalled=false without config.toml, got chatgpt=%+v codex=%+v", cgBefore, cxBefore)
		}

		// Writing [mcp_servers.a4sx-mesh] to ~/.codex/config.toml marks BOTH installed.
		if err := os.MkdirAll(filepath.Dir(codexCfg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(codexCfg, []byte("[mcp_servers.a4sx-mesh]\ncommand = 'C:\\a4sx\\a4sx.exe'\nargs = [\"mcp-plugin\", \"mcp\", \"--harness\", \"codex\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cgAfter := det.probeChatGPT(context.Background())
		cxAfter := det.probeCodex(context.Background())
		if !cgAfter.PluginInstalled || !cxAfter.PluginInstalled {
			t.Fatalf("expected both PluginInstalled=true with config.toml, got chatgpt=%+v codex=%+v", cgAfter, cxAfter)
		}
	})

	t.Run("windows_respects_CODEX_HOME", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		codexHome := filepath.Join(tmp, "custom-codex")
		codexCfg := filepath.Join(codexHome, "config.toml")
		if err := os.MkdirAll(codexHome, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(codexCfg, []byte("[mcp_servers.a4sx-mesh]\ncommand = 'C:\\a4sx\\a4sx.exe'\nargs = [\"mcp-plugin\", \"mcp\", \"--harness\", \"codex\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: home,
			Getenv: func(k string) string {
				if k == "CODEX_HOME" {
					return codexHome
				}
				return ""
			},
			LookPath:      func(string) (string, error) { return "", os.ErrNotExist },
			StorePackages: func() ([]string, error) { return nil, nil },
		}

		cg := det.probeChatGPT(context.Background())
		cx := det.probeCodex(context.Background())
		if !cg.PluginInstalled || !cx.PluginInstalled {
			t.Fatalf("expected both PluginInstalled=true via CODEX_HOME, got chatgpt=%+v codex=%+v", cg, cx)
		}
	})
}
