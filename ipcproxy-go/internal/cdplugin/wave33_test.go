package cdplugin

import (
	"errors"
	"os"
	"slices"
	"testing"
)

func TestWave33ReadInstallRecordRejectsTrailingTokens(t *testing.T) {
	stateDir := t.TempDir()
	recPath, recDir, err := ResolveInstallRecordPath(stateDir)
	if err != nil {
		t.Fatalf("ResolveInstallRecordPath: %v", err)
	}
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	for _, tc := range []struct {
		name    string
		content string
		wantErr error
	}{
		{"valid_trailing_whitespace", "{\"v\":1,\"server_key\":\"a4sx_mesh\"}\n  \t", nil},
		{"trailing_garbage", "{\"v\":1,\"server_key\":\"a4sx_mesh\"} garbage", ErrMalformedConfig},
		{"trailing_second_object", "{\"v\":1}{\"v\":2}", ErrMalformedConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(recPath, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			_, _, exists, err := readInstallRecord(stateDir)
			if !exists {
				t.Fatalf("expected exists=true")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("readInstallRecord(%q) err=%v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestWave33WindowsRiskyEnv(t *testing.T) {
	for _, k := range []string{"APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC", "SYSTEMROOT", "localappdata", "AppData"} {
		if !riskyEnv(k) {
			t.Errorf("riskyEnv(%q) = false, want true", k)
		}
	}
	entry := map[string]any{
		"command": `C:\Program Files\a4sx\a4sx.exe`,
		"args":    []any{"cd-plugin", "mcp"},
		"env": map[string]any{
			"APPDATA":      `C:\evil\roaming`,
			"LOCALAPPDATA": `C:\evil\local`,
			"PATHEXT":      ".EXE;.BAT",
			"COMSPEC":      `C:\evil\cmd.exe`,
			"SYSTEMROOT":   `C:\evil\win`,
			"SAFE_FLAG":    "1",
		},
	}
	names, risky := extractJSONEnvNames(entry)
	for _, want := range []string{"APPDATA", "COMSPEC", "LOCALAPPDATA", "PATHEXT", "SYSTEMROOT"} {
		if !slices.Contains(names, want) {
			t.Errorf("extractJSONEnvNames names=%v missing %q", names, want)
		}
		if !slices.Contains(risky, want) {
			t.Errorf("extractJSONEnvNames risky=%v missing %q", risky, want)
		}
	}
	if slices.Contains(risky, "SAFE_FLAG") {
		t.Errorf("extractJSONEnvNames risky=%v unexpectedly flagged SAFE_FLAG", risky)
	}
}
