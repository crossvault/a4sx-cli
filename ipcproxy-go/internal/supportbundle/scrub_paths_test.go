package supportbundle

import (
	"strings"
	"testing"
)

func TestScrubStringRedactsFullPaths(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		leaked []string
	}{
		{
			name:   "posix_home_path",
			in:     "open /home/alice/secret-project/config.yaml: permission denied",
			leaked: []string{"/home/", "alice", "secret-project", "config.yaml"},
		},
		{
			name:   "macos_users_path",
			in:     "failed reading /Users/bob/Documents/private.key",
			leaked: []string{"/Users/", "bob", "Documents", "private.key"},
		},
		{
			name:   "windows_backslash_path",
			in:     `error at C:\Users\carol\AppData\Local\secret.txt while reading`,
			leaked: []string{`C:\`, "Users", "carol", "AppData", "secret.txt"},
		},
		{
			name:   "windows_forward_slash_path",
			in:     `path="D:/Users/dave/work/repo.git"`,
			leaked: []string{"D:/", "Users", "dave", "repo.git"},
		},
		{
			name:   "unc_path",
			in:     `mounted \\corpserver\finance\payroll.xlsx failed`,
			leaked: []string{`\\corpserver`, "finance", "payroll.xlsx"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ScrubString(tc.in, 0)
			for _, tok := range tc.leaked {
				if strings.Contains(got, tok) {
					t.Errorf("ScrubString(%q) = %q: leaked %q", tc.in, got, tok)
				}
			}
		})
	}
}
