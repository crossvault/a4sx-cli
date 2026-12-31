//go:build windows

package launch

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestLaunchUnicodeJunctionAndLongPath(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "O'Connor", "Jörg Müller", "田中太郎")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "hello.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link O'Connor Jörg 田中太郎")
	if err := createJunctionWin(link, target); err != nil {
		t.Fatalf("createJunctionWin(Unicode): %v", err)
	}
	if !isWinLink(link) {
		t.Fatalf("expected junction reparse point at %s", link)
	}
	got, err := os.ReadFile(filepath.Join(link, "hello.txt"))
	if err != nil || string(got) != "ok" {
		t.Fatalf("read via Unicode junction: %q, %v", got, err)
	}
	if gotReal, ok := realPathChecked(link); !ok || !strings.EqualFold(filepath.Clean(gotReal), filepath.Clean(winLongPath(target))) {
		t.Errorf("realPathChecked(%s) = (%q, %v), want %q", link, gotReal, ok, winLongPath(target))
	}

	// Embedded NUL in junction target must fail cleanly with no leftover directory.
	badDst := filepath.Join(root, "bad-nul-junction")
	if err := createJunctionWin(badDst, target+"\x00evil"); err == nil {
		t.Fatalf("createJunctionWin(NUL target) succeeded")
	}
	if _, err := os.Lstat(badDst); !os.IsNotExist(err) {
		t.Fatalf("leftover dir after NUL target failure: %v", err)
	}

	// isWinLink / winLongPath edge cases.
	if isWinLink("") || isWinLink("bad\x00path") {
		t.Errorf("isWinLink returned true for invalid path")
	}
	if got := winLongPath(""); got != "" {
		t.Errorf("winLongPath(\"\") = %q, want \"\"", got)
	}
	if got := winLongPath("bad\x00path"); got != "bad\x00path" {
		t.Errorf("winLongPath(NUL) = %q", got)
	}
	if got := winLongPath(target); got == "" || !strings.Contains(got, "田中太郎") {
		t.Errorf("winLongPath(Unicode) = %q", got)
	}
}

func TestFolderIDEdgeCases(t *testing.T) {
	if got := FolderID(""); got != "" {
		t.Errorf("FolderID(\"\") = %q, want \"\"", got)
	}
	if got := FolderID("bad\x00path"); got != "" {
		t.Errorf("FolderID(NUL) = %q, want \"\"", got)
	}
	dir := filepath.Join(t.TempDir(), "O'Connor Jörg Müller 田中太郎")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if id := FolderID(dir); id == "" {
		t.Errorf("FolderID(Unicode dir) = empty")
	}
	if id := FolderID(filepath.Join(dir, "missing")); id != "" {
		t.Errorf("FolderID(missing) = %q, want \"\"", id)
	}
}

func TestLaunchQuotingAndCmdShimValidation(t *testing.T) {
	if got := psQuote(""); got != "" {
		t.Errorf("psQuote(\"\") = %q", got)
	}
	if got := psQuote(`C:\O'Connor\Jörg Müller\田中太郎`); got != `C:\O''Connor\Jörg Müller\田中太郎` {
		t.Errorf("psQuote(Unicode+apostrophe) = %q", got)
	}
	// validateCmdShimArgv accepts Unicode, apostrophes, and spaces.
	if err := validateCmdShimArgv([]string{`C:\Users\O'Connor\claude.cmd`, "Jörg Müller", "田中太郎", "with spaces"}); err != nil {
		t.Errorf("validateCmdShimArgv rejected safe Unicode args: %v", err)
	}
	for _, bad := range []string{"a&b", "a|b", "a<b", "a>b", "a^b", "%PATH%", "!BANG!", `a"b`, "a\rb", "a\nb"} {
		if err := validateCmdShimArgv([]string{"claude.cmd", bad}); err == nil {
			t.Errorf("validateCmdShimArgv accepted unsafe arg %q", bad)
		}
	}
}

func TestLaunchBuildEnvWindowsEdgeCases(t *testing.T) {
	baseEnv := []string{
		`=C:=C:\Users\O'Connor`,
		`claude_config_dir=C:\wrong`,
		`USER_UNICODE=Jörg Müller 田中太郎`,
		`MY_SECRET_TOKEN=supersecretvalue123`,
		`PATH=C:\Windows\System32`,
	}
	child := BuildChildEnv(baseEnv, `C:\O'Connor\Jörg Müller\田中太郎`, `C:\run`, 0, "", "", false, []string{
		`CLAUDE_CONFIG_DIR=C:\attacker`,
		`EXTRA_NAME=O'Connor Jörg 田中`,
	})
	has := func(env []string, kv string) bool { return slices.Contains(env, kv) }
	if !has(child, `CLAUDE_CONFIG_DIR=C:\O'Connor\Jörg Müller\田中太郎`) {
		t.Errorf("CLAUDE_CONFIG_DIR override missing: %v", child)
	}
	if has(child, `claude_config_dir=C:\wrong`) || has(child, `CLAUDE_CONFIG_DIR=C:\attacker`) {
		t.Errorf("stale/attacker CLAUDE_CONFIG_DIR leaked: %v", child)
	}
	if !has(child, `EXTRA_NAME=O'Connor Jörg 田中`) {
		t.Errorf("Unicode extraEnv missing: %v", child)
	}
	if !has(child, `USER_UNICODE=Jörg Müller 田中太郎`) {
		t.Errorf("Unicode baseEnv missing: %v", child)
	}

	proxyEnv := BuildProxyEnv(baseEnv, "supersecretvalue123")
	if !has(proxyEnv, `USER_UNICODE=Jörg Müller 田中太郎`) {
		t.Errorf("BuildProxyEnv dropped Unicode var: %v", proxyEnv)
	}
	if has(proxyEnv, `MY_SECRET_TOKEN=supersecretvalue123`) {
		t.Errorf("BuildProxyEnv leaked secret: %v", proxyEnv)
	}
}

func TestSuperviseUnicodeArgsAndEnvHelper(t *testing.T) {
	out := os.Getenv("A4SX_TEST_LAUNCH_UNICODE_OUT")
	if out == "" {
		t.Skip("only as a child of TestSuperviseUnicodeArgsAndEnv")
	}
	payload := struct {
		Args []string `json:"args"`
		Val  string   `json:"val"`
	}{Args: os.Args, Val: os.Getenv("A4SX_UNICODE_VAL")}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSuperviseUnicodeArgsAndEnv(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "O'Connor Jörg Müller 田中太郎")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(dir, "result.json")
	wantArgs := []string{"O'Connor", "Jörg Müller", "田中太郎", "path with spaces"}
	wantVal := "O'Connor Jörg Müller 田中太郎"
	rc, err := Supervise(SuperviseConfig{
		HarnessArgv: append([]string{os.Args[0], "-test.run=^TestSuperviseUnicodeArgsAndEnvHelper$"}, wantArgs...),
		HarnessEnv: append(os.Environ(),
			"A4SX_TEST_LAUNCH_UNICODE_OUT="+outFile,
			"A4SX_UNICODE_VAL="+wantVal,
		),
		Streams: cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
	})
	if err != nil || rc != 0 {
		t.Fatalf("Supervise: rc=%d err=%v", rc, err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Args []string `json:"args"`
		Val  string   `json:"val"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Val != wantVal {
		t.Errorf("env val = %q, want %q", got.Val, wantVal)
	}
	if len(got.Args) < len(wantArgs) || !slices.Equal(got.Args[len(got.Args)-len(wantArgs):], wantArgs) {
		t.Errorf("args tail mismatch:\ngot:  %q\nwant: %q", got.Args, wantArgs)
	}
}
