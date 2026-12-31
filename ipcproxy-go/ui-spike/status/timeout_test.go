package status

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// standIn builds a small program in place of a4sx and allows it to run.
func standIn(t *testing.T, code string) string {
	t.Helper()
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goExe += ".exe"
	}
	if _, err := os.Stat(goExe); err != nil {
		t.Skipf("no Go toolchain to build the stand-in: %v", err)
	}
	dir := t.TempDir()
	src, exe := filepath.Join(dir, "main.go"), filepath.Join(dir, install.ExeName())
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goExe, "build", "-o", exe, src)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GO111MODULE=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	t.Cleanup(install.AllowProgramInTests(exe))
	return exe
}

// A program that is stopped at the time limit must read as a timeout, not as a failure.
func TestStoppedProgramReadsAsTimeout(t *testing.T) {
	exe := standIn(t, "package main\nimport \"time\"\nfunc main() { time.Sleep(time.Minute) }\n")
	r := &ActionRunner{CLI: Amdx{Bin: exe}, HostStatusTimeout: 300 * time.Millisecond, LoginTimeout: 300 * time.Millisecond}
	if res := r.HostStatus(context.Background()); res.Status != ActionStatusTimeout || res.Error != TextTookTooLong {
		t.Errorf("status of this computer: %+v", res)
	}
	if res := r.StartLogin(context.Background(), nil); res.Status != ActionStatusTimeout || res.Summary != "Sign-in timed out" || res.Error != TextTookTooLong {
		t.Errorf("sign-in: %+v", res)
	}
}

// The table of pairs may be far longer than other answers; past 8 MB there is no table, never a part of one.
func TestLongTrafficTable(t *testing.T) {
	exe := standIn(t, `package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	pad := 1
	if os.Args[3] == "msh_big9" {
		pad = 9
	}
	if os.Args[4] == "--show-matrix" {
		fmt.Printf("{\"v\":1,\"cells\":[],\"rows\":[],\"local\":%q}", strings.Repeat("x", pad<<20))
		return
	}
	fmt.Print("{\"v\":1,\"preset\":\"open\"}")
}
`)
	r := &ActionRunner{CLI: Amdx{Bin: exe}}
	if d := r.GetMeshPolicy(context.Background(), "msh_big1").Data; d["matrix"] == nil {
		t.Errorf("1 MB: %v", d)
	}
	if d := r.GetMeshPolicy(context.Background(), "msh_big9").Data; d["matrix"] != nil || d["matrix_fault"] != TextCouldntLoadTrafficTable {
		t.Errorf("9 MB: %v", d["matrix_fault"])
	}
}
