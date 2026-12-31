package main

import (
	"bytes"
	"image/png"
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestTrayIconPlatformSizesAndPNGDecode(t *testing.T) {
	if got := trayIconSize("darwin"); got != 44 {
		t.Fatalf("trayIconSize(darwin) = %d, want 44 (@2x Retina)", got)
	}
	if got := trayIconSize("windows"); got != 32 {
		t.Fatalf("trayIconSize(windows) = %d, want 32", got)
	}
	if got := trayIconSize("linux"); got != 32 {
		t.Fatalf("trayIconSize(linux) = %d, want 32", got)
	}

	for _, tc := range []struct {
		goos string
		dot  string
		want int
	}{
		{"darwin", "ok", 44},
		{"darwin", "off", 44},
		{"windows", "ok", 32},
	} {
		raw := trayIconForPlatform(tc.goos, tc.dot)
		if len(raw) == 0 {
			t.Fatalf("trayIconForPlatform(%q, %q) returned empty PNG", tc.goos, tc.dot)
		}
		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("png.Decode(%q, %q): %v", tc.goos, tc.dot, err)
		}
		b := img.Bounds()
		if b.Dx() != tc.want || b.Dy() != tc.want {
			t.Fatalf("trayIconForPlatform(%q, %q) dimensions = %dx%d, want %dx%d", tc.goos, tc.dot, b.Dx(), b.Dy(), tc.want, tc.want)
		}
	}
}

func TestUIPrefsPersistenceAndStartHiddenPrecedence(t *testing.T) {
	dir := t.TempDir()

	// Missing file defaults to StartHidden=false.
	if p := loadUIPrefs(dir); p.StartHidden {
		t.Fatalf("expected default StartHidden=false for missing prefs, got %+v", p)
	}

	// Save and reload true.
	if err := saveUIPrefs(dir, uiPrefs{StartHidden: true}); err != nil {
		t.Fatalf("saveUIPrefs(true): %v", err)
	}
	if p := loadUIPrefs(dir); !p.StartHidden {
		t.Fatalf("expected StartHidden=true after save, got %+v", p)
	}

	// Save and reload false.
	if err := saveUIPrefs(dir, uiPrefs{StartHidden: false}); err != nil {
		t.Fatalf("saveUIPrefs(false): %v", err)
	}
	if p := loadUIPrefs(dir); p.StartHidden {
		t.Fatalf("expected StartHidden=false after save, got %+v", p)
	}

	// Corrupt JSON falls back cleanly to default.
	if err := os.WriteFile(uiPrefsPath(dir), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt prefs: %v", err)
	}
	if p := loadUIPrefs(dir); p.StartHidden {
		t.Fatalf("corrupt prefs must fall back to StartHidden=false, got %+v", p)
	}

	// Oversized file (> uiPrefsMaxBytes) falls back cleanly to default.
	oversized := append([]byte(`{"start_hidden":true,"pad":"`), bytes.Repeat([]byte("a"), uiPrefsMaxBytes+32)...)
	oversized = append(oversized, []byte(`"}`)...)
	if err := os.WriteFile(uiPrefsPath(dir), oversized, 0o600); err != nil {
		t.Fatalf("write oversized prefs: %v", err)
	}
	if p := loadUIPrefs(dir); p.StartHidden {
		t.Fatalf("oversized prefs must fall back to StartHidden=false, got %+v", p)
	}

	// Precedence: --show > --hidden > prefs.StartHidden.
	cases := []struct {
		name  string
		args  []string
		prefs uiPrefs
		want  bool
	}{
		{"default_no_flags", nil, uiPrefs{StartHidden: false}, false},
		{"persisted_start_hidden_no_flags", nil, uiPrefs{StartHidden: true}, true},
		{"explicit_show_overrides_pref", []string{"--show"}, uiPrefs{StartHidden: true}, false},
		{"explicit_hidden_overrides_false_pref", []string{"--hidden"}, uiPrefs{StartHidden: false}, true},
		{"sign_in_entry", []string{"--hidden", install.SignInFlag}, uiPrefs{StartHidden: false}, true},
		{"signin_alone_hides_nothing", []string{install.SignInFlag}, uiPrefs{StartHidden: false}, false},
		{"explicit_show_overrides_hidden", []string{"--hidden", "--show"}, uiPrefs{StartHidden: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, goos := range []string{"windows", "linux", "darwin"} {
				want := tc.want
				if goos == "darwin" && tc.args == nil { // an old start_hidden doesn't count on a Mac
					want = false
				}
				if got := shouldStartHidden(tc.args, tc.prefs, goos); got != want {
					t.Errorf("%s: shouldStartHidden(%v, %+v) = %v, want %v", goos, tc.args, tc.prefs, got, want)
				}
			}
		})
	}
}

func TestUIStartHiddenBindings(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = t.TempDir()

	if ui.StartHidden() {
		t.Fatalf("expected initial StartHidden() == false")
	}
	if info := ui.Info(); info["start_hidden"] != false {
		t.Fatalf("expected Info().start_hidden == false, got %+v", info)
	}

	res := ui.SetStartHidden(true)
	if res["start_hidden"] != true || res["error"] != nil {
		t.Fatalf("SetStartHidden(true) failed: %+v", res)
	}
	if !ui.StartHidden() {
		t.Fatalf("expected StartHidden() == true after SetStartHidden(true)")
	}
	if info := ui.Info(); info["start_hidden"] != true {
		t.Fatalf("expected Info().start_hidden == true, got %+v", info)
	}

	res = ui.SetStartHidden(false)
	if res["start_hidden"] != false || res["error"] != nil {
		t.Fatalf("SetStartHidden(false) failed: %+v", res)
	}
	if ui.StartHidden() {
		t.Fatalf("expected StartHidden() == false after SetStartHidden(false)")
	}
}
