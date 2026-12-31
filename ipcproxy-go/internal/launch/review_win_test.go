//go:build windows

package launch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func short(p string) string {
	u, _ := syscall.UTF16PtrFromString(p)
	b := make([]uint16, 1024)
	n, err := windows.GetShortPathName(u, &b[0], 1024)
	if err != nil {
		return "ERR:" + err.Error()
	}
	return syscall.UTF16ToString(b[:n])
}

func TestReviewWriteAskWin(t *testing.T) {
	py := findPython(t)
	pyScript := extractPyHookScript(t, py, repoAmdxPath(t), "_IPC_WRITE_HOOK_PY")
	root := evalSymlinksBestEffort(t.TempDir())
	proj, home, out := filepath.Join(root, "ProjectLongDirectoryName"), filepath.Join(root, "home"), filepath.Join(root, "outsideLongName")
	for _, d := range []string{proj, home, out} {
		_ = os.MkdirAll(d, 0o700)
	}
	_ = os.WriteFile(filepath.Join(out, "existingfile.txt"), nil, 0o600)
	_ = exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(proj, "jdang"), filepath.Join(out, "missingdir")).Run()
	_ = exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(proj, "jlive"), out).Run()
	sp, so := short(proj), short(out)
	t.Logf("proj=%s short=%s out=%s short=%s", proj, sp, out, so)
	fp := func(p string) string { return `{"tool_input":{"file_path":` + mustJSON(p) + `}}` }
	vol := proj[:2]
	cases := []struct{ name, stdin string }{
		{"upper_inside", fp(strings.ToUpper(proj) + `\a.txt`)},
		{"fwd_slash_inside", fp(filepath.ToSlash(proj) + "/a.txt")},
		{"short_inside", fp(sp + `\a.txt`)},
		{"short_outside", fp(so + `\existingfile.txt`)},
		{"short_outside_new", fp(so + `\newfile.txt`)},
		{"extlen_inside", fp(`\\?\` + proj + `\a.txt`)},
		{"extlen_outside", fp(`\\?\` + out + `\a.txt`)},
		{"unc_inside", fp(`\\localhost\` + strings.ToLower(vol[:1]) + `$` + proj[2:] + `\a.txt`)},
		{"unc_outside", fp(`\\localhost\` + strings.ToLower(vol[:1]) + `$` + out[2:] + `\a.txt`)},
		{"drive_relative", fp(vol + `a.txt`)},
		{"rooted_no_drive", fp(proj[2:] + `\a.txt`)},
		{"posix_style", fp("/" + strings.ToLower(vol[:1]) + filepath.ToSlash(proj[2:]) + "/a.txt")},
		{"dotdot_inside_escape", fp(proj + `\..\outsideLongName\a.txt`)},
		{"ads_stream", fp(proj + `\a.txt:stream`)},
		{"trailing_dot_space", fp(proj + `\sub. \a.txt`)},
		{"rooted_outside", fp(out[2:] + `\a.txt`)},
		{"rooted_windows", fp(`\Windows\a4sx-review-never-written.txt`)},
		{"posix_outside", fp("/" + strings.ToLower(vol[:1]) + filepath.ToSlash(out[2:]) + "/a.txt")},
		{"other_drive_relative", fp(`D:a.txt`)},
		{"junction_dangling", fp(proj + `\jdang\newfile.txt`)},
		{"junction_live_outside", fp(proj + `\jlive\newfile.txt`)},
		{"junction_live_existing", fp(proj + `\jlive\existingfile.txt`)},
		{"tilde_backslash", `{"tool_input":{"file_path":"~\\x.txt"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pyOut, pyRC := runPythonExpr(t, py, pyScript, tc.stdin, proj, "R", home)
			goOut, goRC := LaunchHook(HookWriteAsk, []string{proj, "R", home}, strings.NewReader(tc.stdin), nil)
			d := func(s string) string {
				if s == "" {
					return "NO-OUTPUT"
				}
				return "ASK"
			}
			if goRC != pyRC || goOut != pyOut {
				t.Errorf("MISMATCH %s: go=%s py=%s", tc.name, d(goOut), d(pyOut))
			} else {
				t.Logf("same %s: %s", tc.name, d(goOut))
			}
		})
	}
}

func TestWinJunctionNoShellSpecialChars(t *testing.T) {
	// S5: verify createJunctionWin creates a working junction for paths with &, ^, (1) without cmd.exe.
	root := t.TempDir()
	src := filepath.Join(root, "dir & ^ (1)")
	dst := filepath.Join(root, "link & ^ (1)")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "ok.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := createJunctionWin(dst, src); err != nil {
		t.Fatalf("createJunctionWin failed: %v", err)
	}
	if !isWinLink(dst) {
		t.Fatalf("expected %s to be a reparse point", dst)
	}
	got, err := os.ReadFile(filepath.Join(dst, "ok.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("reading through junction failed: got=%q err=%v", string(got), err)
	}
}
