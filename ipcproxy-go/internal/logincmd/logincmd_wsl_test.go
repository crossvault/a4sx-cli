package logincmd

import (
	"os/exec"
	"testing"
)

func TestIsWSLVariants(t *testing.T) {
	oldRel := osRelease
	t.Cleanup(func() { osRelease = oldRel })

	for _, tc := range []struct {
		name string
		os   string
		rel  string
		want bool
	}{
		{"wsl1_mixed_case", "linux", "4.4.0-19041-Microsoft", true},
		{"wsl1_uppercase", "linux", "4.4.0-19041-MICROSOFT", true},
		{"wsl2_standard", "linux", "5.15.153.1-microsoft-standard-wsl2", true},
		{"wsl_token_only", "linux", "6.6.0-custom-WSL", true},
		{"wsl_token_mixed_case", "linux", "6.6.0-custom-Wsl2", true},
		{"linux_plain", "linux", "6.8.0-45-generic", false},
		{"linux_empty", "linux", "", false},
		{"linux_whitespace", "linux", "  \n\t ", false},
		{"linux_non_wsl_version", "linux", "Linux version 6.8.0-45-generic (gcc 13.2.0)", false},
		{"windows_ignores_rel", "windows", "5.15.153.1-microsoft-standard-wsl2", false},
		{"darwin_ignores_rel", "darwin", "5.15.153.1-microsoft-standard-wsl2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withGOOS(t, tc.os)
			osRelease = func() string { return tc.rel }
			if got := isWSL(); got != tc.want {
				t.Fatalf("isWSL() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNoBrowserReasonWSLRequiresWSLPathWithExplorer(t *testing.T) {
	oldLP, oldRel := lookPath, osRelease
	t.Cleanup(func() { lookPath, osRelease = oldLP, oldRel })
	withGOOS(t, "linux")
	osRelease = func() string { return "4.4.0-19041-Microsoft" }
	t.Setenv("A4SX_NO_BROWSER", "")
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("SSH_CLIENT", "")

	for _, tc := range []struct {
		name string
		have map[string]bool
		want string
	}{
		{"none", map[string]bool{}, "WSL without wslview"},
		{"explorer_without_wslpath", map[string]bool{"explorer.exe": true}, "WSL without wslview"},
		{"wslpath_without_explorer", map[string]bool{"wslpath": true}, "WSL without wslview"},
		{"explorer_and_wslpath", map[string]bool{"explorer.exe": true, "wslpath": true}, ""},
		{"wslview_alone", map[string]bool{"wslview": true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookPath = func(n string) (string, error) {
				if tc.have[n] {
					return "/usr/bin/" + n, nil
				}
				return "", exec.ErrNotFound
			}
			if got := noBrowserReason(false); got != tc.want {
				t.Fatalf("noBrowserReason(false) = %q, want %q", got, tc.want)
			}
		})
	}
}
