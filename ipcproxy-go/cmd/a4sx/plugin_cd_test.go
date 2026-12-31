package main

import "testing"

func TestIsClaudeDesktopPluginTarget(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"claude-desktop"}, true},
		{[]string{"claude-desktop", "--yes"}, true},
		{[]string{"--yes", "claude-desktop"}, true},
		{[]string{"claude-desktop", "--yes", "--restore"}, true},
		{[]string{"antigravity"}, false},
		{[]string{"claude-code"}, false},
		{[]string{"--source", "claude-desktop"}, false},
	}
	for _, tc := range cases {
		if got := isClaudeDesktopPluginTarget(tc.args); got != tc.want {
			t.Errorf("isClaudeDesktopPluginTarget(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}
