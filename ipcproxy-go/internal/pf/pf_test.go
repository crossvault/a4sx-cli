package pf

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func buildKernProcArgs2(argc uint32, exe string, padNuls int, args []string, env []string) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, argc)
	buf.WriteString(exe)
	for i := 0; i < padNuls; i++ {
		buf.WriteByte(0)
	}
	for _, a := range args {
		buf.WriteString(a)
		buf.WriteByte(0)
	}
	for _, e := range env {
		buf.WriteString(e)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func TestParseMacProcArgs2(t *testing.T) {
	raw := buildKernProcArgs2(
		3,
		"/usr/local/bin/a4sx-ipc-proxy",
		4,
		[]string{"a4sx-ipc-proxy", "run", "--agent", "ignored-4th"},
		[]string{"SECRET_TOKEN=must-not-be-read"},
	)
	exe, argv, err := ParseMacProcArgs2(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if exe != "/usr/local/bin/a4sx-ipc-proxy" {
		t.Fatalf("exe = %q", exe)
	}
	if len(argv) != 3 || argv[0] != "a4sx-ipc-proxy" || argv[1] != "run" || argv[2] != "--agent" {
		t.Fatalf("argv = %#v", argv)
	}
	if _, _, err := ParseMacProcArgs2([]byte{1, 2}); err == nil {
		t.Fatal("expected error for short buffer")
	}
	if _, _, err := ParseMacProcArgs2([]byte{1, 0, 0, 0, 'a', 'b'}); err == nil {
		t.Fatal("expected error when exec path has no NUL terminator")
	}
}

func TestFormatMacLstartMatchesPsLstart(t *testing.T) {
	ts1 := time.Date(2026, time.November, 12, 16, 21, 47, 0, time.UTC).Unix()
	if got, want := FormatMacLstart(ts1), "Thu Nov 12 16:21:47 2026"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	ts2 := time.Date(2026, time.January, 5, 9, 4, 3, 0, time.UTC).Unix()
	if got, want := FormatMacLstart(ts2), "Mon Jan  5 09:04:03 2026"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestOpenNoFollowRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require privileges on Windows")
	}
	d := t.TempDir()
	real := filepath.Join(d, "real.txt")
	if err := os.WriteFile(real, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link.txt")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenNoFollow(link, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err == nil {
		f.Close()
		t.Fatal("OpenNoFollow opened a symlink")
	}
}

func TestLockNBAndRotateFile(t *testing.T) {
	d := t.TempDir()
	lp := filepath.Join(d, "a.lock")
	f1, err := OpenNoFollow(lp, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f1.Close()
	if err := LockNB(f1.Fd()); err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	src := filepath.Join(d, "proxy.log")
	dst := filepath.Join(d, "proxy.log.1")
	if err := os.WriteFile(src, []byte("line1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RotateFile(src, dst); err != nil {
		t.Fatalf("RotateFile failed: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "line1\n" {
		t.Fatalf("rotated content = %q, err=%v", string(b), err)
	}
}

func TestIsSelfOrDescendantSelf(t *testing.T) {
	pid := os.Getpid()
	if !IsSelfOrDescendant(pid, pid) {
		t.Fatal("self must be descendant of self")
	}
}

// An empty argument still uses one of the argc slots (pf_mac_parse_procargs: args[:argc]), so the parser never
// reads on into the environment; fewer entries than argc is an error.
func TestParseMacProcArgs2KeepsEmptyArgsAndStopsAtArgc(t *testing.T) {
	raw := buildKernProcArgs2(3, "/bin/x", 2, []string{"x", "", "--flag"}, []string{"SECRET=1"})
	_, argv, err := ParseMacProcArgs2(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) != 3 || argv[0] != "x" || argv[1] != "" || argv[2] != "--flag" {
		t.Fatalf("argv = %#v", argv)
	}
	for _, a := range argv {
		if a == "SECRET=1" {
			t.Fatal("read into the environment")
		}
	}
	if _, _, err := ParseMacProcArgs2(buildKernProcArgs2(5, "/bin/x", 1, []string{"x", "y"}, nil)); err == nil {
		t.Fatal("expected an error for truncated arguments")
	}
}
