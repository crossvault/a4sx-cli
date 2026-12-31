//go:build windows

package proxy

import "testing"

func TestExpandUserOSTrailingSeparator(t *testing.T) {
	cases := []struct {
		name        string
		userProfile string
		homeDrive   string
		homePath    string
		in          string
		want        string
	}{
		{"trailing_backslash_slash", `C:\Users\Alice\`, "", "", "~/foo", `C:\Users\Alice/foo`},
		{"trailing_backslash_backslash", `C:\Users\Alice\`, "", "", `~\foo`, `C:\Users\Alice\foo`},
		{"trailing_backslash_tilde", `C:\Users\Alice\`, "", "", "~", `C:\Users\Alice\`},
		{"drive_root_tilde", `C:\`, "", "", "~", `C:\`},
		{"drive_root_subpath", `C:\`, "", "", `~\foo`, `C:\foo`},
		{"drive_root_fwd_subpath", `C:\`, "", "", "~/foo", "C:/foo"},
		{"homedrive_homepath_trailing", "", "C:", `\Users\Bob\`, "~/x", `C:\Users\Bob/x`},
		{"unicode_and_spaces", `C:\Users\Jöhn Doe\`, "", "", `~\cfg`, `C:\Users\Jöhn Doe\cfg`},
		{"no_tilde_unchanged", `C:\Users\Alice\`, "", "", `D:\data`, `D:\data`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("USERPROFILE", tc.userProfile)
			t.Setenv("HOMEDRIVE", tc.homeDrive)
			t.Setenv("HOMEPATH", tc.homePath)
			got, ok := expandUserOS(tc.in)
			if !ok || got != tc.want {
				t.Fatalf("expandUserOS(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
			}
		})
	}
}
