package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestSetupOverlayFreshAndOnboardingMerge(t *testing.T) {
	tmp := t.TempDir()
	userClaude := filepath.Join(tmp, "user-claude")
	stateHome := filepath.Join(tmp, "state")
	cwd := filepath.Join(tmp, "proj")
	if err := pf.MkdirAllPrivate(userClaude); err != nil {
		t.Fatal(err)
	}
	if err := pf.MkdirAllPrivate(filepath.Join(userClaude, "projects")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(userClaude, "settings.json"), []byte(`{"theme":"dark"}`)); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(userClaude, "CLAUDE.md"), []byte("# user rules\n")); err != nil {
		t.Fatal(err)
	}
	// User .claude.json with onboarding + secrets that must NOT be copied.
	userJSON := map[string]any{
		"hasCompletedOnboarding": true,
		"lastOnboardingVersion":  "2.1.302",
		"theme":                  "dark",
		"oauthAccount":           map[string]any{"token": "SECRET_OAUTH_NEVER_COPY"},
		"primaryApiKey":          "SECRET_PRIMARY_KEY_NEVER_COPY",
		"projects": map[string]any{
			cwd:           map[string]any{"allowedTools": []string{"Read"}},
			"/other/proj": map[string]any{"allowedTools": []string{"Bash"}},
		},
	}
	raw, _ := json.Marshal(userJSON)
	if err := cli.WritePrivate(filepath.Join(userClaude, ".claude.json"), raw); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CLAUDE_CONFIG_DIR", userClaude)
	t.Setenv("XDG_STATE_HOME", stateHome)
	if !cli.Win() {
		rt, err := mkShortRuntimeDir()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(rt) })
		t.Setenv("XDG_RUNTIME_DIR", rt)
	} else {
		t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "local"))
	}

	res, err := SetupOverlay("alpha", "aid_test_1234", "abcd1234", cwd)
	if err != nil {
		t.Fatalf("SetupOverlay failed: %v", err)
	}
	wantOverlay := filepath.Join(stateHome, "a4sx", "harness", "alpha", "claude")
	if res.Overlay != wantOverlay {
		t.Fatalf("overlay=%q, want %q", res.Overlay, wantOverlay)
	}
	// Check markers.
	markBytes, err := os.ReadFile(filepath.Join(res.Overlay, OverlayMarker))
	if err != nil || string(markBytes) != "aid_test_1234\n" {
		t.Fatalf("overlay marker=%q err=%v", string(markBytes), err)
	}
	hmarkBytes, err := os.ReadFile(filepath.Join(res.Hrun, HrunMarker))
	if err != nil || string(hmarkBytes) != "aid_test_1234\n" {
		t.Fatalf("hrun marker=%q err=%v", string(hmarkBytes), err)
	}
	// Check private permissions on overlay.
	fi, err := os.Stat(res.Overlay)
	if err != nil {
		t.Fatal(err)
	}
	if !pf.IsPrivateOwnedAt(res.Overlay, fi) {
		t.Fatalf("overlay dir is not private: %s (mode=%v)", res.Overlay, fi.Mode().Perm())
	}
	// Check .claude.json merged ONLY onboarding keys + cwd project, never secrets.
	cjBytes, err := os.ReadFile(filepath.Join(res.Overlay, ".claude.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cjBytes), "SECRET_OAUTH") || strings.Contains(string(cjBytes), "SECRET_PRIMARY") || strings.Contains(string(cjBytes), "/other/proj") {
		t.Fatalf("secret or foreign project leaked into overlay .claude.json: %s", string(cjBytes))
	}
	var cj map[string]any
	if err := json.Unmarshal(cjBytes, &cj); err != nil {
		t.Fatal(err)
	}
	if cj["hasCompletedOnboarding"] != true || cj["theme"] != "dark" {
		t.Fatalf("onboarding keys missing: %v", cj)
	}
	projs, _ := cj["projects"].(map[string]any)
	if _, ok := projs[cwd]; !ok {
		t.Fatalf("cwd project not merged: %v", cj)
	}

	// Idempotent second call succeeds and preserves extra overlay keys.
	cj["customKey"] = "keep-me"
	raw2, _ := json.Marshal(cj)
	_ = cli.WritePrivate(filepath.Join(res.Overlay, ".claude.json"), raw2)
	if _, err := SetupOverlay("alpha", "aid_test_1234", "abcd1234", cwd); err != nil {
		t.Fatalf("second SetupOverlay failed: %v", err)
	}
	cjBytes2, _ := os.ReadFile(filepath.Join(res.Overlay, ".claude.json"))
	if !strings.Contains(string(cjBytes2), `"customKey": "keep-me"`) {
		t.Fatalf("existing overlay .claude.json key lost: %s", string(cjBytes2))
	}
}

func TestSetupOverlayRefusals(t *testing.T) {
	tmp := t.TempDir()
	userClaude := filepath.Join(tmp, "user-claude")
	stateHome := filepath.Join(tmp, "state")
	_ = os.MkdirAll(userClaude, 0o700)
	_ = os.MkdirAll(stateHome, 0o700)
	t.Setenv("CLAUDE_CONFIG_DIR", userClaude)
	t.Setenv("XDG_STATE_HOME", stateHome)
	if cli.Win() {
		t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "local"))
	} else {
		rt, err := mkShortRuntimeDir()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(rt) })
		t.Setenv("XDG_RUNTIME_DIR", rt)
	}

	// 1. Non-empty unmarked directory refused.
	ov1 := filepath.Join(stateHome, "a4sx", "harness", "unmarked", "claude")
	if err := pf.SecureDir(ov1, stateHome); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ov1, "planted.txt"), []byte("x"), 0o600)
	if _, err := SetupOverlay("unmarked", "aid_1", "11111111", tmp); err == nil || !strings.Contains(err.Error(), "without an a4sx marker") {
		t.Fatalf("expected unmarked refusal, got %v", err)
	}

	// 2. Foreign agent identity marker refused.
	ov2 := filepath.Join(stateHome, "a4sx", "harness", "foreign", "claude")
	if err := pf.SecureDir(ov2, stateHome); err != nil {
		t.Fatal(err)
	}
	_ = cli.WritePrivate(filepath.Join(ov2, OverlayMarker), []byte("aid_other\n"))
	if _, err := SetupOverlay("foreign", "aid_mine", "22222222", tmp); err == nil || !strings.Contains(err.Error(), "another agent identity") {
		t.Fatalf("expected foreign aid refusal, got %v", err)
	}

	// 3. Overlay == real Claude config dir refused.
	ov3 := filepath.Join(stateHome, "a4sx", "harness", "same", "claude")
	t.Setenv("CLAUDE_CONFIG_DIR", ov3)
	if _, err := SetupOverlay("same", "aid_same", "33333333", tmp); err == nil || !strings.Contains(err.Error(), "real Claude config dir") {
		t.Fatalf("expected real claude dir refusal, got %v", err)
	}
}

func TestCheckSunPath(t *testing.T) {
	if err := CheckSunPath("/tmp/a4sx-h-1000/abcd1234"); err != nil {
		t.Fatalf("short path failed: %v", err)
	}
	long := "/" + strings.Repeat("a", 100)
	err := CheckSunPath(long)
	if err == nil {
		t.Fatalf("expected sun_path error for %d-byte path on %s", len(long), runtime.GOOS)
	}
}
