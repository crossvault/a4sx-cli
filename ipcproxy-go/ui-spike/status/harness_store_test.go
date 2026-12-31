package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	codexFull   = "OpenAI.Codex_26.1218.5643.0_x64__2p2nqsd0c76g0"
	claudeFull  = "Claude_19.56994.1.0_x64__pzs8sxrjxfjjc"
	runtimeFull = "OpenAI.CodexPrimaryRuntime.v26-1123-915-0_26.1123.915.0_x64__3k8sg7r9htsxt"
)

// storeDetector has no classic install and an injected Store package list.
func storeDetector(t *testing.T, goos string, names []string, err error) *HarnessDetector {
	t.Helper()
	tmp := t.TempDir()
	return &HarnessDetector{
		Timeout:    2 * time.Second,
		TTL:        60 * time.Second,
		GOOS:       goos,
		HomeDir:    filepath.Join(tmp, "home"),
		A4SXDir:    filepath.Join(tmp, "a4sx"),
		IsElevated: func() bool { return false },
		Getenv: func(k string) string {
			switch k {
			case "LOCALAPPDATA":
				return filepath.Join(tmp, "localapp")
			case "APPDATA":
				return filepath.Join(tmp, "roaming")
			}
			return ""
		},
		// Fixed Unix paths (/opt/homebrew/bin/codex, /Applications/Claude.app) must not decide a test.
		Stat:          func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		StorePackages: func() ([]string, error) { return names, err },
		RunVersionFn: func(_ context.Context, bin string, _ ...string) (string, error) {
			t.Errorf("no program may be started, got %q", bin)
			return "", errors.New("unexpected")
		},
	}
}

func TestStorePackagesDetected(t *testing.T) {
	cases := []struct {
		name       string
		goos       string
		packages   []string
		err        error
		wantCodex  string // "" = not installed
		wantClaude string
	}{
		{name: "found", packages: []string{"Microsoft.WindowsTerminal_1.21.0.0_x64__8wekyb3d8bbwe", claudeFull, runtimeFull, codexFull},
			wantCodex: "26.1218.5643.0", wantClaude: "19.56994.1.0"},
		{name: "none", packages: nil},
		{name: "wrong publisher", packages: []string{
			"OpenAI.Codex_26.1218.5643.0_x64__pzs8sxrjxfjjc", "Claude_19.56994.1.0_x64__2p2nqsd0c76g0"}},
		{name: "similar names", packages: []string{
			"OpenAI.CodexHelper_1.0.0.0_x64__2p2nqsd0c76g0", "My.Claude_1.0.0.0_x64__pzs8sxrjxfjjc"}},
		{name: "runtime package only", packages: []string{
			runtimeFull, "OpenAI.CodexPrimaryRuntime_26.1123.915.0_x64__2p2nqsd0c76g0"}},
		{name: "several versions, compared as numbers", packages: []string{
			"OpenAI.Codex_26.999.9.0_x64__2p2nqsd0c76g0", "OpenAI.Codex_26.1218.10.0_x64__2p2nqsd0c76g0",
			"OpenAI.Codex_26.1218.9.0_x64__2p2nqsd0c76g0", "OpenAI.Codex_9.9999.9.9_x64__2p2nqsd0c76g0"},
			wantCodex: "26.1218.10.0"},
		{name: "malformed names", packages: []string{"", "_", "____", "OpenAI.Codex", "OpenAI.Codex_2p2nqsd0c76g0",
			"OpenAI.Codex_26.1218.5643.0_x64_2p2nqsd0c76g0", "OpenAI.Codex_26.1218.5643.0_x64___2p2nqsd0c76g0",
			"OpenAI.Codex__x64__2p2nqsd0c76g0", "OpenAI.Codex_26.1218.5643_x64__2p2nqsd0c76g0",
			"OpenAI.Codex_26.1218.5643.0.1_x64__2p2nqsd0c76g0", "OpenAI.Codex_26.x.5643.0_x64__2p2nqsd0c76g0",
			"OpenAI.Codex_26.-1.5643.0_x64__2p2nqsd0c76g0", "OpenAI.Codex_26.65536.0.0_x64__2p2nqsd0c76g0"}},
		{name: "malformed next to a good one", packages: []string{"OpenAI.Codex_99.x.0.0_x64__2p2nqsd0c76g0", codexFull},
			wantCodex: "26.1218.5643.0"},
		{name: "registry error", packages: []string{codexFull, claudeFull}, err: errors.New("access denied")},
		{name: "macOS ignores it", goos: "darwin", packages: []string{codexFull, claudeFull}},
		{name: "Linux ignores it", goos: "linux", packages: []string{codexFull, claudeFull}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goos := tc.goos
			if goos == "" {
				goos = "windows"
			}
			got := map[string]HarnessInfo{}
			for _, h := range storeDetector(t, goos, tc.packages, tc.err).Get(context.Background(), true) {
				got[h.ID] = h
			}
			for id, want := range map[string]string{"codex": tc.wantCodex, "claude-desktop": tc.wantClaude} {
				if h := got[id]; h.Installed != (want != "") || h.Version != want {
					t.Errorf("%s: got installed=%v version=%q, want version %q", id, h.Installed, h.Version, want)
				}
			}
		})
	}
}

func TestClassicInstallWinsOverStorePackage(t *testing.T) {
	d := storeDetector(t, "windows", []string{codexFull, claudeFull}, nil)
	d.Stat = nil
	if err := os.MkdirAll(filepath.Join(d.localAppData(), "AnthropicClaude", "app-0.9.3"), 0o755); err != nil {
		t.Fatal(err)
	}
	d.LookPath = func(name string) (string, error) {
		if name == "codex" {
			return `C:\bin\codex.exe`, nil
		}
		return "", errors.New("not found")
	}
	d.RunVersionFn = func(context.Context, string, ...string) (string, error) { return "codex-cli 0.173.0", nil }

	if h := d.probeCodex(context.Background()); !h.Installed || h.Version != "0.173.0" {
		t.Errorf("codex: classic install must win, got %+v", h)
	}
	if h := d.probeClaudeDesktop(context.Background()); !h.Installed || h.Version != "0.9.3" {
		t.Errorf("claude-desktop: classic install must win, got %+v", h)
	}
}
