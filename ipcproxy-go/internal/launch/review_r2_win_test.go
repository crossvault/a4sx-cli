//go:build windows

package launch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestR2FsctlFailLeftover(t *testing.T) {
	// S2 + S3: invalid/UNC/\\?\/too-long junction targets MUST return an error and MUST NOT
	// leave an empty directory behind.
	root := t.TempDir()
	badTargets := []string{
		`\\localhost\c$\Windows`,
		`\\?\` + root,
		`C:\` + strings.Repeat("x", 9000),
	}
	for i, tgt := range badTargets {
		dst := filepath.Join(root, "j"+string(rune('0'+i)))
		err := createJunctionWin(dst, tgt)
		if err == nil {
			t.Fatalf("case %d (%q): expected error, got nil", i, tgt)
		}
		if _, statErr := os.Lstat(dst); !os.IsNotExist(statErr) {
			t.Fatalf("case %d: leftover dir %s exists after createJunctionWin failure (statErr=%v)", i, dst, statErr)
		}
	}
}

func TestR2Win(t *testing.T) {
	py := findPython(t)
	pyScript := extractPyHookScript(t, py, repoAmdxPath(t), "_IPC_WRITE_HOOK_PY")
	root := realPath(t.TempDir())
	proj, home, out := filepath.Join(root, "proj"), filepath.Join(root, "home"), filepath.Join(root, "outside")
	for _, d := range []string{proj, home, out} {
		_ = os.MkdirAll(d, 0o700)
	}
	mk := func(l, tgt string) {
		_ = exec.Command("cmd", "/c", "mklink", "/J", l, tgt).Run()
	}
	mk(filepath.Join(proj, "jA"), filepath.Join(proj, "jB"))
	mk(filepath.Join(proj, "jB"), filepath.Join(proj, "jA"))
	mk(filepath.Join(proj, "jOut"), filepath.Join(out, "jBack"))
	mk(filepath.Join(out, "jBack"), filepath.Join(proj, "jOut"))
	fp := func(p string) string { return `{"tool_input":{"file_path":` + mustJSON(p) + `}}` }

	// Fail-closed cases (S1 ~other on Windows, Nit N1 junction cycles, device_ns).
	mustAsk := [][3]string{
		{"junction_loop", proj, fp(filepath.Join(proj, "jA", "f.txt"))},
		{"junction_loop_via_outside", proj, fp(filepath.Join(proj, "jOut", "f.txt"))},
		{"tilde_other_bs", proj, `{"tool_input":{"file_path":"~other\\x.txt"}}`},
		{"tilde_other_slash", proj, `{"tool_input":{"file_path":"~other/x.txt"}}`},
		{"volume_guid_ext", proj, fp(`\\?\Volume{00000000-0000-0000-0000-000000000000}\x`)},
		{"device_ns", proj, fp(`\\.\` + proj + `\a.txt`)},
	}
	for _, c := range mustAsk {
		t.Run(c[0], func(t *testing.T) {
			goOut, goRC := LaunchHook(HookWriteAsk, []string{c[1], "R", home}, strings.NewReader(c[2]), nil)
			if goRC != 0 || !strings.Contains(goOut, `"permissionDecision": "ask"`) {
				t.Fatalf("%s: expected fail-closed ASK, got rc=%d out=%q", c[0], goRC, goOut)
			}
		})
	}

	// Parity cases on D: drive against Python.
	parity := [][3]string{
		{"posix_c_cwd_on_D", `D:\proj`, fp("/c/Users/x/.bashrc")},
		{"posix_d_cwd_on_D_inside", `D:\proj`, fp("/d/proj/a.txt")},
		{"rooted_cwd_on_D", `D:\proj`, fp(`\proj\a.txt`)},
		{"c_drive_rel_cwd_on_D", `D:\proj`, fp(`C:a.txt`)},
	}
	for _, c := range parity {
		t.Run(c[0], func(t *testing.T) {
			pyOut, pyRC := runPythonExpr(t, py, pyScript, c[2], c[1], "R", home)
			goOut, goRC := LaunchHook(HookWriteAsk, []string{c[1], "R", home}, strings.NewReader(c[2]), nil)
			if goRC != pyRC || goOut != pyOut {
				t.Fatalf("MISMATCH %s: go=%q py=%q", c[0], goOut, pyOut)
			}
		})
	}
}
