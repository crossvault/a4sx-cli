package cellcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func setupWinPathDiagCell(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	emptyInstall := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
	t.Setenv("A4SX_MESH_SESSION", "")

	origInstallDir := diagInstallDirFunc
	t.Cleanup(func() { diagInstallDirFunc = origInstallDir })
	diagInstallDirFunc = func() (string, error) { return emptyInstall, nil }

	const cellName = "diagpath"
	const iid = "ins_DiagWinPath001"
	const meshID = "msh_0123456789abcdef0123456789abcdef"

	keyDir := filepath.Join(cli.StateHome(), cli.BrandSlug, "keys", cellName, "mesh", meshID)
	if err := cli.EnsurePrivateDir(keyDir, cli.StateHome()); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "peers.json"), []byte(`{"v":1,"mesh_id":"`+meshID+`","instance_id":"`+iid+`","peers":[]}`), 0o600); err != nil {
		t.Fatalf("write peers.json: %v", err)
	}
	return cellName
}

func padProfileBytes(prefix string, size int) string {
	if len(prefix) > size {
		panic(fmt.Sprintf("prefix %q (%dB) exceeds target %dB", prefix, len(prefix), size))
	}
	return prefix + strings.Repeat("u", size-len(prefix))
}

func TestDiagnoseWinSockPath(t *testing.T) {
	if !cli.Win() {
		t.Skip("real cli.WinSockPathRefusal check runs on Windows; see TestDiagnoseWinSockPathInjected")
	}

	const wantProfile46 = "The path of your profile folder is too long for a4sx on Windows: it has 46 bytes, and at most 45 are possible."
	const jorgPrefix = "C:\\Users\\J\u00f6rg M\u00fcller"
	const tanakaPrefix = "C:\\Users\\\u7530\u4e2d\u592a\u90ce"

	if p := padProfileBytes(jorgPrefix, 46); len(p) != 46 || utf8.RuneCountInString(p) != 44 {
		t.Fatalf("unexpected jorg fixture: len=%d runes=%d", len(p), utf8.RuneCountInString(p))
	}
	if p := padProfileBytes(tanakaPrefix, 46); len(p) != 46 || utf8.RuneCountInString(p) != 38 {
		t.Fatalf("unexpected tanaka fixture: len=%d runes=%d", len(p), utf8.RuneCountInString(p))
	}

	cases := []struct {
		name         string
		profile      string
		localAppData string // "" means profile + `\AppData\Local`
		wantMsg      string
	}{
		{
			name:    "ascii_45B_passes",
			profile: padProfileBytes(`C:\Users\`, 45),
		},
		{
			name:    "ascii_46B_fails",
			profile: padProfileBytes(`C:\Users\`, 46),
			wantMsg: wantProfile46,
		},
		{
			name:    "utf8_jorg_muller_45B_passes",
			profile: padProfileBytes(jorgPrefix, 45),
		},
		{
			name:    "utf8_jorg_muller_46B_fails_by_bytes",
			profile: padProfileBytes(jorgPrefix, 46),
			wantMsg: wantProfile46,
		},
		{
			name:    "utf8_tanaka_45B_passes",
			profile: padProfileBytes(tanakaPrefix, 45),
		},
		{
			name:    "utf8_tanaka_46B_fails_by_bytes",
			profile: padProfileBytes(tanakaPrefix, 46),
			wantMsg: wantProfile46,
		},
		{
			name:         "external_short_localappdata_passes",
			profile:      padProfileBytes(`C:\Users\`, 60),
			localAppData: `D:\r`,
		},
		{
			name:         "external_long_localappdata_fails_with_run_dir",
			profile:      `C:\Users\me`,
			localAppData: padProfileBytes(`D:\`, 60),
			wantMsg:      "The path of the folder " + padProfileBytes(`D:\`, 60) + `\a4sx-run is too long for a4sx on Windows: it has 69 bytes, and at most 68 are possible.`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cellName := setupWinPathDiagCell(t)
			local := tc.localAppData
			if local == "" {
				local = tc.profile + `\AppData\Local`
			}
			t.Setenv("USERPROFILE", tc.profile)
			t.Setenv("LOCALAPPDATA", local)

			var jout, jerr bytes.Buffer
			if code, err := Diagnose(cli.Streams{Out: &jout, Err: &jerr}, []string{"--cell", cellName, "--json"}); err != nil || code != 0 {
				t.Fatalf("Diagnose --json failed: code=%d err=%v stderr=%s", code, err, jerr.String())
			}
			var parsed struct {
				Diagnosis struct {
					WinSockPath *struct {
						Message string `json:"message"`
					} `json:"win_sock_path"`
				} `json:"diagnosis"`
			}
			if err := json.Unmarshal(jout.Bytes(), &parsed); err != nil {
				t.Fatalf("unmarshal json: %v\nraw:\n%s", err, jout.String())
			}

			var tout, terr bytes.Buffer
			if code, err := Diagnose(cli.Streams{Out: &tout, Err: &terr}, []string{"--cell", cellName}); err != nil || code != 0 {
				t.Fatalf("Diagnose text failed: code=%d err=%v stderr=%s", code, err, terr.String())
			}

			if tc.wantMsg == "" {
				if parsed.Diagnosis.WinSockPath != nil {
					t.Fatalf("expected no win_sock_path, got %+v", parsed.Diagnosis.WinSockPath)
				}
				if strings.Contains(tout.String(), "too long for a4sx on Windows") {
					t.Fatalf("unexpected win_sock_path notice in text output:\n%s", tout.String())
				}
				return
			}

			if parsed.Diagnosis.WinSockPath == nil {
				t.Fatalf("expected diagnosis.win_sock_path in JSON, got:\n%s", jout.String())
			}
			if parsed.Diagnosis.WinSockPath.Message != tc.wantMsg {
				t.Fatalf("win_sock_path.message = %q, want %q", parsed.Diagnosis.WinSockPath.Message, tc.wantMsg)
			}
			if !strings.Contains(tout.String(), tc.wantMsg) {
				t.Fatalf("Diagnose text output missing %q:\n%s", tc.wantMsg, tout.String())
			}
			if strings.Contains(tout.String(), cli.DiagNothingFixText) {
				t.Fatalf("Diagnose text must not say %q when socket path is too long:\n%s", cli.DiagNothingFixText, tout.String())
			}
		})
	}
}

func TestDiagnoseWinSockPathInjected(t *testing.T) {
	const wantMsg = "The path of your profile folder is too long for a4sx on Windows: it has 46 bytes, and at most 45 are possible."

	cases := []struct {
		name       string
		goos       string
		island     string
		refusalErr error
		wantCalled bool
		wantMsg    string
	}{
		{
			name:       "non_windows_skipped_cleanly",
			goos:       "linux",
			island:     "isl-abc123",
			refusalErr: errors.New(wantMsg),
			wantCalled: false,
		},
		{
			name:       "windows_within_limit_silent",
			goos:       "windows",
			island:     "isl-abc123",
			refusalErr: nil,
			wantCalled: true,
		},
		{
			name:       "windows_refusal_reported_verbatim",
			goos:       "windows",
			island:     "isl-abc123",
			refusalErr: errors.New(wantMsg),
			wantCalled: true,
			wantMsg:    wantMsg,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cellName := setupWinPathDiagCell(t)

			origGOOS := diagGOOSFunc
			origIsland := diagIslandFunc
			origRefusal := diagWinSockPathRefusalFunc
			t.Cleanup(func() {
				diagGOOSFunc = origGOOS
				diagIslandFunc = origIsland
				diagWinSockPathRefusalFunc = origRefusal
			})

			called := false
			gotIsland := ""
			gotMost := 0
			diagGOOSFunc = func() string { return tc.goos }
			diagIslandFunc = func() (string, error) { return tc.island, nil }
			diagWinSockPathRefusalFunc = func(island string, most int) error {
				called = true
				gotIsland = island
				gotMost = most
				return tc.refusalErr
			}

			var jout, jerr bytes.Buffer
			if code, err := Diagnose(cli.Streams{Out: &jout, Err: &jerr}, []string{"--cell", cellName, "--json"}); err != nil || code != 0 {
				t.Fatalf("Diagnose --json failed: code=%d err=%v stderr=%s", code, err, jerr.String())
			}
			if called != tc.wantCalled {
				t.Fatalf("refusal func called=%v, want %v", called, tc.wantCalled)
			}
			if tc.wantCalled && (gotIsland != tc.island || gotMost != pf.SockPathMax) {
				t.Fatalf("refusal func args = (%q, %d), want (%q, %d)", gotIsland, gotMost, tc.island, pf.SockPathMax)
			}

			var parsed struct {
				Diagnosis struct {
					WinSockPath *struct {
						Message string `json:"message"`
					} `json:"win_sock_path"`
				} `json:"diagnosis"`
			}
			if err := json.Unmarshal(jout.Bytes(), &parsed); err != nil {
				t.Fatalf("unmarshal json: %v\nraw:\n%s", err, jout.String())
			}

			var tout, terr bytes.Buffer
			if code, err := Diagnose(cli.Streams{Out: &tout, Err: &terr}, []string{"--cell", cellName}); err != nil || code != 0 {
				t.Fatalf("Diagnose text failed: code=%d err=%v stderr=%s", code, err, terr.String())
			}

			if tc.wantMsg == "" {
				if parsed.Diagnosis.WinSockPath != nil {
					t.Fatalf("expected no win_sock_path, got %+v", parsed.Diagnosis.WinSockPath)
				}
				if strings.Contains(tout.String(), "too long for a4sx on Windows") {
					t.Fatalf("unexpected win_sock_path notice in text output:\n%s", tout.String())
				}
				return
			}

			if parsed.Diagnosis.WinSockPath == nil || parsed.Diagnosis.WinSockPath.Message != tc.wantMsg {
				t.Fatalf("win_sock_path = %+v, want message %q\nraw:\n%s", parsed.Diagnosis.WinSockPath, tc.wantMsg, jout.String())
			}
			if !strings.Contains(tout.String(), tc.wantMsg) {
				t.Fatalf("Diagnose text missing %q:\n%s", tc.wantMsg, tout.String())
			}
			if strings.Contains(tout.String(), cli.DiagNothingFixText) {
				t.Fatalf("Diagnose text must not say %q:\n%s", cli.DiagNothingFixText, tout.String())
			}
		})
	}
}
