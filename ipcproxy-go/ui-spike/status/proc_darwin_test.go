//go:build darwin

package status

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestDarwinProcStartAndCmdlineSelf(t *testing.T) {
	self := os.Getpid()
	gotStart := procStart(self)
	if gotStart == "" {
		t.Fatalf("procStart(%d) returned empty string", self)
	}

	// Verify exact parity with `/bin/ps -p <pid> -o lstart=` under LC_ALL=C TZ=UTC.
	cmd := exec.Command("/bin/ps", "-p", strconv.Itoa(self), "-o", "lstart=")
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC", "PATH=/bin:/usr/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("/bin/ps lstart failed: %v", err)
	}
	wantStart := strings.TrimSpace(string(out))
	if gotStart != wantStart {
		t.Fatalf("procStart(%d) = %q, want %q (ps -o lstart=)", self, gotStart, wantStart)
	}

	if !procAliveFn(self, gotStart) {
		t.Fatalf("procAliveFn(%d, %q) returned false for live self", self, gotStart)
	}
	if procAliveFn(self, "Thu Jan  1 00:00:00 1970") {
		t.Fatalf("procAliveFn(%d, wrongStart) must return false on start-time mismatch", self)
	}

	cmdline := procCmdline(self)
	if cmdline == "" {
		t.Fatalf("procCmdline(%d) returned empty string", self)
	}
	exePath := macProcPidPath(self)
	if exePath == "" {
		t.Fatalf("macProcPidPath(%d) returned empty string", self)
	}
	if ppid := macProcPPid(self); ppid <= 0 {
		t.Fatalf("macProcPPid(%d) = %d, want > 0", self, ppid)
	}

	// Invalid / non-existent PIDs must fail closed.
	if procStart(0) != "" || procStart(-1) != "" || procStart(99999999) != "" {
		t.Fatalf("expected empty procStart for invalid/dead PIDs")
	}
	if procCmdline(0) != "" || procCmdline(-1) != "" || procCmdline(99999999) != "" {
		t.Fatalf("expected empty procCmdline for invalid/dead PIDs")
	}
}
