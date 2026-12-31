package main

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	if a := os.Getenv("A4SX_TEST_MAIN_ARGS"); a != "" { // the program itself, for the test below
		os.Args = append(os.Args[:1], strings.Fields(a)...)
		main()
		os.Exit(0)
	}
	os.Exit(testiso.Main(m))
}

// Every command with --help behind any argument: exit 0, a help, and nothing runs.
func TestEveryCommandShowsItsHelp(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{"--help", "-h"}
	for _, c := range regexp.MustCompile(`case cmd == "([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		for _, form := range []string{"--help", "-h", "x --help", "--agent --help", "--agent x --help", "install --help",
			"install no-such-harness --help", "uninstall --help", "uninstall claude-code --help"} {
			lines = append(lines, c[1]+" "+form)
		}
	}
	if len(lines) < 60 {
		t.Fatalf("too few commands found in main.go: %q", lines)
	}
	home := t.TempDir()
	for _, args := range lines {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "A4SX_TEST_MAIN_ARGS="+args, "HOME="+home, "XDG_STATE_HOME="+home, "XDG_CONFIG_HOME="+home)
		var out, errb strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil || errb.Len() != 0 || out.String() != proxy.UsageText && !strings.HasPrefix(out.String(), "usage: ") {
			t.Errorf("%s: %v, out %.80q, err %q", args, err, out.String(), errb.String())
		}
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("a help wrote %v, %v", left, err)
	}
}

func TestHasStdioFlagRespectsTerminator(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{name: "leading stdio", args: []string{"--stdio", "--link-peer", "p1"}, want: true},
		{name: "trailing stdio before terminator", args: []string{"--link-peer", "p1", "--stdio", "--", "x"}, want: true},
		{name: "stdio after terminator ignored", args: []string{"run", "--", "--stdio"}, want: false},
		{name: "no stdio", args: []string{"run", "--config", "c.json"}, want: false},
		{name: "empty args", args: nil, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasStdioFlag(tc.args); got != tc.want {
				t.Errorf("hasStdioFlag(%q) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestArgAfterRespectsTerminator(t *testing.T) {
	if v, ok := argAfter([]string{"--stdio", "--link-peer", "peerA"}, "--link-peer"); !ok || v != "peerA" {
		t.Errorf("got (%q, %v), want (\"peerA\", true)", v, ok)
	}
	if v, ok := argAfter([]string{"--stdio", "--", "--link-peer", "peerA"}, "--link-peer"); ok || v != "" {
		t.Errorf("expected terminator to stop lookup, got (%q, %v)", v, ok)
	}
	if v, ok := argAfter([]string{"--stdio", "--link-peer"}, "--link-peer"); ok || v != "" {
		t.Errorf("expected missing value to return false, got (%q, %v)", v, ok)
	}
}
