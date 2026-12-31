//go:build windows

package proxy

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave45SecureDirsRejectsCaseVariantBase(t *testing.T) {
	if base := os.Getenv("WAVE45_SECUREDIRS_BASE"); base != "" {
		SecureDirs(os.Getenv("WAVE45_SECUREDIRS_VARIANT"), base)
		return
	}
	base := t.TempDir()
	// Flip case so path != base under ==, while referring to the same dir on Windows.
	variant := strings.ToLower(base)
	if variant == base {
		variant = strings.ToUpper(base)
	}
	if variant == base {
		t.Skip("temp dir path has no ASCII letters to flip")
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestWave45SecureDirsRejectsCaseVariantBase$")
	cmd.Env = append(os.Environ(),
		"WAVE45_SECUREDIRS_BASE="+base,
		"WAVE45_SECUREDIRS_VARIANT="+variant,
	)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != ExitConfig {
		t.Fatalf("expected exit %d for case-variant base, got err=%v out=%q", ExitConfig, err, string(out))
	}
	if !strings.Contains(string(out), "below") {
		t.Fatalf("expected RegistryBelowText in stderr, got %q", string(out))
	}
}

func TestWave45MeshSettingsProblemsWindowsPaths(t *testing.T) {
	tmp := t.TempDir()
	keyRoot := filepath.Join(tmp, "keys")
	keyFile := filepath.Join(keyRoot, "cell.key")
	xc := filepath.Join(tmp, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xc)

	// Flip casing and use forward slashes to exercise Windows normalization.
	norm := func(p string) string {
		return strings.ReplaceAll(strings.ToLower(p), `\`, `/`)
	}

	doc := map[string]any{
		"sandbox": map[string]any{
			"enabled":                  true,
			"failIfUnavailable":        true,
			"allowUnsandboxedCommands": false,
			"filesystem": map[string]any{
				"denyRead": []string{
					norm(keyRoot),
					norm(filepath.Join(xc, "a4sx")),
					norm(filepath.Join(xc, "agent-mdx")),
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(tmp, "settings.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if bad := meshSettingsProblems(cfgPath, keyRoot, keyFile); len(bad) != 0 {
		t.Fatalf("expected Windows denyRead paths (mixed case/slashes) to cover requirements, got %v", bad)
	}

	// Removing keyRoot should fail closed.
	doc["sandbox"].(map[string]any)["filesystem"].(map[string]any)["denyRead"] = []string{
		norm(filepath.Join(xc, "a4sx")),
		norm(filepath.Join(xc, "agent-mdx")),
	}
	raw2, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := meshSettingsProblems(cfgPath, keyRoot, keyFile)
	if len(bad) == 0 || !strings.HasPrefix(bad[0], "denyRead does not cover ") {
		t.Fatalf("expected uncovered keyRoot refusal, got %v", bad)
	}
}
