package testiso

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// WaitCmdline waits until the command line of a process the test just started can be read, and names the program
// argv0 when that isn't empty: on Linux /proc/<pid>/cmdline is still empty for a moment after exec, so a test that
// looks its own child up by its arguments at once may not find it. Before that, the child can still show the test's own
// command line for a moment: that isn't taken either. Without /proc there is nothing to wait for.
func WaitCmdline(t testing.TB, pid int, argv0 string) {
	t.Helper()
	own, err := os.ReadFile("/proc/self/cmdline")
	if err != nil {
		return
	}
	waitCmdline(t, "/proc/"+strconv.Itoa(pid)+"/cmdline", argv0, string(own), 10*time.Second)
}

func waitCmdline(t testing.TB, file, argv0, own string, limit time.Duration) {
	t.Helper()
	for end := time.Now().Add(limit); ; time.Sleep(2 * time.Millisecond) {
		b, err := os.ReadFile(file)
		if first, _, _ := strings.Cut(string(b), "\x00"); first != "" && string(b) != own && (argv0 == "" || first == argv0) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: no command line %q within %s: %q, %v", file, argv0, limit, b, err)
		}
	}
}
