package attachcmd

import (
	"errors"
	"testing"
)

func TestClaimOSFrom(t *testing.T) {
	tests := []struct {
		name  string
		isWin bool
		isLin bool
		rel   string
		err   error
		want  string
	}{
		{name: "windows", isWin: true, want: "windows"},
		{name: "darwin", want: ""},
		{name: "linux_plain", isLin: true, rel: "6.8.0-45-generic\n", want: "linux"},
		{name: "linux_empty_osrelease", isLin: true, rel: "", want: "linux"},
		{name: "linux_whitespace_osrelease", isLin: true, rel: "  \n\t ", want: "linux"},
		{name: "linux_non_wsl_proc_version", isLin: true, rel: "Linux version 6.8.0-45-generic (gcc 13.2.0)\n", want: "linux"},
		{name: "wsl1_microsoft_mixed_case", isLin: true, rel: "4.4.0-19041-Microsoft\n", want: "wsl"},
		{name: "wsl1_microsoft_uppercase", isLin: true, rel: "4.4.0-19041-MICROSOFT\n", want: "wsl"},
		{name: "wsl2_microsoft_standard", isLin: true, rel: "5.15.153.1-microsoft-standard-WSL2\n", want: "wsl"},
		{name: "wsl_token_only", isLin: true, rel: "6.6.0-custom-wsl\n", want: "wsl"},
		{name: "wsl_token_uppercase", isLin: true, rel: "6.6.0-CUSTOM-WSL\n", want: "wsl"},
		{name: "wsl_token_mixed_case", isLin: true, rel: "6.6.0-custom-Wsl2\n", want: "wsl"},
		{name: "linux_unreadable_osrelease", isLin: true, err: errors.New("enoent"), want: "linux"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			read := func(p string) ([]byte, error) {
				if p != "/proc/sys/kernel/osrelease" {
					t.Fatalf("unexpected path %q", p)
				}
				if tc.err != nil {
					return nil, tc.err
				}
				return []byte(tc.rel), nil
			}
			if got := claimOSFrom(tc.isWin, tc.isLin, read); got != tc.want {
				t.Fatalf("claimOSFrom() = %q, want %q", got, tc.want)
			}
		})
	}
}
