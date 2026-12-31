package status

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestApp018CommandsParsedBySigned107CLI verifies that every CLI command line
// from the app-018 command list is accepted by the signed 1.0.7 Go a4sx parser
// (never reporting "unrecognized", "unknown flag", "unknown command",
// "flag provided but not defined", or "not in this build").
func TestApp018CommandsParsedBySigned107CLI(t *testing.T) {
	cli := findSigned107CLI()
	if cli == "" {
		t.Skip("signed 1.0.7 a4sx.exe not found (set A4SX_SIGNED_107_CLI)")
	}

	cmds := []string{
		"launch --cell alpha",
		"launch --cell alpha -- --resume 11111111-2222-3333-4444-555555555555",
		"agy-plugin attach --cell alpha --conversation 11111111-2222-3333-4444-555555555555 --json",
		"mesh usage --json",
		"mesh cell stop alpha",
		"cell attach --as alpha --mesh msh_abc123 --json",
		"cell diagnose --cell alpha",
		"cell diagnose beta --cell alpha --json",
		"host-status --json",
		"update",
		"login",
		"logout",
		"logout --all",
		"__version-plain",
		"mesh create Team --description D --policy open --json",
		"mesh create Team --description D --policy open --visibility private --join-policy invite --protocol p --protocol-version 1 --json",
		"mesh cell create msh_abc123 alpha --ttl 60",
		"mesh cell rename alpha beta --mesh msh_abc123 --wait",
		"mesh cell forget alpha --mesh msh_abc123",
		"mesh cell stop alpha --mesh msh_abc123",
		"cell detach --as alpha --mesh msh_abc123 --json",
		"mesh peers msh_abc123 --cell alpha --json",
		"mesh policy msh_abc123 --json",
		"mesh policy msh_abc123 --show-matrix --json",
		"mesh policy msh_abc123 open --wait",
		"mesh permit msh_abc123 alpha beta --both --wait --json",
		"mesh policy msh_abc123 --explain alpha beta --cap message --json",
		"mesh invite msh_abc123 --list --json",
		"mesh invite msh_abc123 --role member --email a@example.com --max-uses 1 --expires 1d --note N --wait",
		"mesh invite msh_abc123 --public --wait",
		"mesh invite msh_abc123 --revoke inv_1",
		"mesh settings msh_abc123 --json",
		"mesh settings msh_abc123 --delivery-ttl 1h --offline queue --wait",
		"mesh settings msh_abc123 --queue-max 10 --overflow drop_oldest --cell alpha --wait",
		"mesh requests msh_abc123 --status pending --json",
		"mesh requests msh_abc123 --withdraw req_1",
		"mesh show msh_abc123 --json",
		"mesh members msh_abc123 --status active --json",
		"mesh join - --preview --json",
		"mesh join - --yes --json --wait",
		"mesh join msh_abc123 --request --message hi --yes --json --wait",
		"mesh join msh_abc123 --workspace ws --yes --json --wait",
		"mesh approve msh_abc123 req_1 --wait",
		"mesh approve msh_abc123 req_1 --deny --reason r --wait",
		"mesh cell approve msh_abc123 ins_1 --wait",
		"mesh cell deny msh_abc123 ins_1 --yes",
		"mesh cell deny msh_abc123 ins_1 --yes --wait",
		"mesh cell revoke msh_abc123 ins_1 --yes",
		"mesh cell revoke msh_abc123 ins_1 --yes --wait",
		"cell attach --harness agy-attach --conversation c1 --mesh msh_abc123 --as alpha --json",
		"cell attach --harness cursor --conversation c1 --mesh msh_abc123 --as alpha --json",
		"cell attach --harness claude-code --mesh msh_abc123 --as alpha --json",
		"cell attach --mesh msh_abc123 --as alpha --target-pid 123 --target-session s1 --json",
		"mesh policy msh_abc123 --versions --json",
		"mesh policy msh_abc123 --rollback 2 --wait",
		"mesh policy msh_abc123 --loosen-by owner --wait",
		"cell autostart --as alpha --mesh msh_abc123 on --json",
		"plugin status --all --json",
		"plugin status --harness codex --json",
		"plugin install claude-code",
		"mesh list --mine --json",
		"mesh list --joinable --json q",
		"mesh policy msh_abc123 --effective --json",
		"mesh policy msh_abc123 --show-matrix --cell alpha --json",
		"mesh policy msh_abc123 --export",
		"mesh policy msh_abc123 --test --file f.json --json",
	}

	tmp := t.TempDir()
	env := []string{
		"USERPROFILE=" + tmp,
		"HOME=" + tmp,
		"LOCALAPPDATA=" + filepath.Join(tmp, "Local"),
		"APPDATA=" + filepath.Join(tmp, "Roaming"),
		"XDG_CONFIG_HOME=" + filepath.Join(tmp, "config"),
		"XDG_STATE_HOME=" + filepath.Join(tmp, "state"),
		"A4SX_STATE_DIR=" + filepath.Join(tmp, "state"),
		"A4SX_BASE=http://127.0.0.1:1",
		"A4SX_NO_BROWSER=1",
		"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"),
		"TEMP=" + tmp,
		"TMP=" + tmp,
		"PATH=" + os.Getenv("PATH"),
	}

	badMarkers := []string{
		"unrecognized",
		"unknown flag",
		"unknown command",
		"flag provided but not defined",
		"not in this build",
	}

	for _, line := range cmds {
		args := strings.Fields(line)
		// Guard commands that could launch external apps, open a browser, or modify local/remote state.
		if needsHelpOnly(args) {
			args = append(args, "--help")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, cli, args...)
		cmd.Dir = tmp
		cmd.Env = env
		cmd.Stdin = strings.NewReader("")
		out, err := cmd.CombinedOutput()
		timedOut := ctx.Err() == context.DeadlineExceeded
		cancel()

		if timedOut {
			t.Errorf("command %q timed out after 3s: out=%s", line, strings.TrimSpace(string(out)))
			continue
		}
		lower := strings.ToLower(string(out))
		for _, marker := range badMarkers {
			if strings.Contains(lower, marker) {
				t.Errorf("command %q failed parse check (%q matched): err=%v out=%s", line, marker, err, strings.TrimSpace(string(out)))
			}
		}
	}
	t.Logf("verified %d command lines against %s", len(cmds), cli)
}

func needsHelpOnly(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "launch", "login", "logout", "update":
		return true
	case "plugin":
		return len(args) > 1 && args[1] == "install"
	case "cell":
		return len(args) > 1 && args[1] == "autostart"
	case "mesh":
		return len(args) > 2 && args[1] == "cell" && (args[2] == "stop" || args[2] == "forget")
	}
	return false
}

func findSigned107CLI() string {
	candidates := []string{
		os.Getenv("A4SX_SIGNED_107_CLI"),
		os.Getenv("SIGNED_107_CLI"),
		`D:\work\winpc-agy\app018-cand5-build\a4sx.exe`,
		`D:\work\winpc-agy\app018-cand6-build\a4sx.exe`,
		`D:\work\winpc-claude\scratch\h107\win\a4sx.exe`,
	}
	for _, p := range candidates {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}
