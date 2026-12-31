package launch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR2Extra(t *testing.T) {
	py := findPython(t)
	pyScript := extractPyHookScript(t, py, repoAmdxPath(t), "_IPC_WRITE_HOOK_PY")
	root := realPath(t.TempDir())
	proj, home, out := filepath.Join(root, "proj"), filepath.Join(root, "home"), filepath.Join(root, "outside")
	for _, d := range []string{proj, home, out} {
		_ = os.MkdirAll(d, 0o700)
	}
	_ = os.Symlink(filepath.Join(proj, "cyc2"), filepath.Join(proj, "cyc1"))
	_ = os.Symlink(filepath.Join(proj, "cyc1"), filepath.Join(proj, "cyc2"))
	_ = os.Symlink("self", filepath.Join(proj, "self"))
	_ = os.Symlink(filepath.Join(out, "cycB"), filepath.Join(proj, "cycOut"))
	_ = os.Symlink(filepath.Join(proj, "cycOut"), filepath.Join(out, "cycB"))
	_ = os.Symlink(`\\server\share\x`, filepath.Join(proj, "uncsym"))
	_ = os.Symlink("//server/share/x", filepath.Join(proj, "uncsym2"))
	fp := func(p string) string { return `{"tool_input":{"file_path":` + mustJSON(p) + `}}` }
	big := strings.Repeat("x", 65<<20)

	// Cases where Go must fail closed (ASK), including link cycles (Nit N1), >64 MiB cap (N2),
	// and ~other paths (S1).
	mustAsk := [][2]string{
		{"oversize_65MiB_inside", `{"tool_input":{"file_path":` + mustJSON(filepath.Join(proj, "big.txt")) + `,"content":"` + big + `"}}`},
		{"tilde_other_slash", `{"tool_input":{"file_path":"~other/x"}}`},
		{"tilde_other_bs", `{"tool_input":{"file_path":"~other\\x"}}`},
	}
	if _, err := os.Readlink(filepath.Join(proj, "cyc1")); err == nil {
		mustAsk = append(mustAsk,
			[2]string{"symlink_cycle_file", fp(filepath.Join(proj, "cyc1"))},
			[2]string{"symlink_cycle_under", fp(filepath.Join(proj, "cyc1", "f"))},
			[2]string{"self_link", fp(filepath.Join(proj, "self", "f"))},
			[2]string{"cycle_through_outside", fp(filepath.Join(proj, "cycOut", "f"))},
		)
	}
	for _, c := range mustAsk {
		t.Run(c[0], func(t *testing.T) {
			goOut, goRC := LaunchHook(HookWriteAsk, []string{proj, "R", home}, strings.NewReader(c[1]), nil)
			if goRC != 0 || !strings.Contains(goOut, `"permissionDecision": "ask"`) {
				t.Fatalf("%s: expected fail-closed ASK, got rc=%d out=%q", c[0], goRC, goOut)
			}
		})
	}

	// Parity cases against Python.
	parity := [][2]string{
		{"link_to_unc_backslash", fp(filepath.Join(proj, "uncsym", "f"))},
		{"link_to_unc_slash", fp(filepath.Join(proj, "uncsym2", "f"))},
	}
	for _, c := range parity {
		t.Run(c[0], func(t *testing.T) {
			pyOut, pyRC := runPythonExpr(t, py, pyScript, c[1], proj, "R", home)
			goOut, goRC := LaunchHook(HookWriteAsk, []string{proj, "R", home}, strings.NewReader(c[1]), nil)
			if goRC != pyRC || goOut != pyOut {
				t.Fatalf("MISMATCH %s: go=%q py=%q", c[0], goOut, pyOut)
			}
		})
	}
}
