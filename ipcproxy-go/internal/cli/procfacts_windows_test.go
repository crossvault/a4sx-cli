//go:build windows

package cli

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProcInvalidAndTruncatedPIDs(t *testing.T) {
	self := os.Getpid()
	badPIDs := []int{
		0,
		-1,
		-self,
		0x7fffffff,
		math.MaxInt,
		(1 << 32) + self, // must NOT truncate via uint32(pid) to self
	}
	for _, pid := range badPIDs {
		if got := Proc(pid); got != nil {
			t.Errorf("Proc(%d) = %+v, want nil", pid, got)
		}
		if argv, ok := winCmdline(pid); ok || argv != nil {
			t.Errorf("winCmdline(%d) = (%v, %v), want (nil, false)", pid, argv, ok)
		}
	}
}

func TestProcSystemPIDNonAdmin(t *testing.T) {
	// PID 4 (System) either denies access to non-admin or has no readable command line;
	// either way Proc(4) must return nil cleanly without panicking.
	if got := Proc(4); got != nil {
		t.Logf("Proc(4) unexpectedly readable (elevated?): %+v", got)
	}
}

func TestProcSelfAndUnicodeChild(t *testing.T) {
	self := os.Getpid()
	f := Proc(self)
	if f == nil {
		t.Fatalf("Proc(self=%d) = nil", self)
	}
	if len(f.Argv) == 0 {
		t.Errorf("Proc(self).Argv is empty")
	}
	if f.PPid <= 0 {
		t.Errorf("Proc(self).PPid = %d, want > 0", f.PPid)
	}
	if f.Start == "" {
		t.Errorf("Proc(self).Start is empty")
	}
	if !f.Mine {
		t.Errorf("Proc(self).Mine = false, want true")
	}

	// Verify live child process with Unicode, apostrophe, and spaces in path & argv.
	// Use a dedicated child that sleeps briefly until parent signals via stdin EOF.
	dir := filepath.Join(t.TempDir(), "O'Connor Jörg Müller 田中太郎")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{
		"arg with spaces",
		"O'Connor",
		"Jörg Müller",
		"田中太郎",
		filepath.Join(dir, "file's name.txt"),
	}
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestWinProcfactsWaitHelper$"}, wantArgs...)...)
	cmd.Env = append(os.Environ(), "A4SX_TEST_PROCFACTS_WAIT=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	cf := Proc(cmd.Process.Pid)
	if cf == nil {
		t.Fatalf("Proc(child=%d) = nil", cmd.Process.Pid)
	}
	if !cf.Mine || cf.PPid != self || cf.Start == "" {
		t.Errorf("Proc(child) unexpected metadata: ppid=%d (want %d) start=%q mine=%v", cf.PPid, self, cf.Start, cf.Mine)
	}
	if len(cf.Argv) < len(wantArgs) || !slices.Equal(cf.Argv[len(cf.Argv)-len(wantArgs):], wantArgs) {
		t.Errorf("Proc(child).Argv tail mismatch:\ngot:  %q\nwant: %q", cf.Argv, wantArgs)
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child wait: %v", err)
	}
	// Dead PID must return nil.
	if got := Proc(cmd.Process.Pid); got != nil {
		t.Errorf("Proc(exited child %d) = %+v, want nil", cmd.Process.Pid, got)
	}
}

func TestWinProcfactsWaitHelper(t *testing.T) {
	if os.Getenv("A4SX_TEST_PROCFACTS_WAIT") != "1" {
		t.Skip("only as a child of TestProcSelfAndUnicodeChild")
	}
	buf := make([]byte, 1)
	_, _ = os.Stdin.Read(buf)
}

func TestSplitWinCmdlineEdgeCases(t *testing.T) {
	if argv, ok := splitWinCmdline(""); !ok || len(argv) != 0 {
		t.Errorf("splitWinCmdline(\"\") = (%v, %v), want ([], true)", argv, ok)
	}
	if argv, ok := splitWinCmdline("bad\x00nul"); ok || argv != nil {
		t.Errorf("splitWinCmdline with NUL = (%v, %v), want (nil, false)", argv, ok)
	}
	line := `"C:\Users\O'Connor\Jörg Müller\田中太郎\app.exe" --flag="a b" 'c'`
	argv, ok := splitWinCmdline(line)
	if !ok {
		t.Fatalf("splitWinCmdline(unicode) failed")
	}
	want := []string{
		`C:\Users\O'Connor\Jörg Müller\田中太郎\app.exe`,
		"--flag=a b",
		"'c'",
	}
	if !slices.Equal(argv, want) {
		t.Errorf("splitWinCmdline(unicode):\ngot:  %q\nwant: %q", argv, want)
	}

	// Over 8192 arguments (under 32767 chars): must clamp cleanly to 8192 without panicking.
	many := strings.Repeat("a ", 8200)
	argvMany, ok := splitWinCmdline(many)
	if !ok {
		t.Fatalf("splitWinCmdline(8200 args) failed")
	}
	if len(argvMany) != 8192 {
		t.Errorf("len(splitWinCmdline(8200 args)) = %d, want 8192", len(argvMany))
	}

	// copyWinArgv guards on nil pointer and negative argc.
	if got := copyWinArgv(nil, 5); len(got) != 0 {
		t.Errorf("copyWinArgv(nil, 5) = %v, want empty", got)
	}
	if got := copyWinArgv(nil, -1); len(got) != 0 {
		t.Errorf("copyWinArgv(nil, -1) = %v, want empty", got)
	}
}
