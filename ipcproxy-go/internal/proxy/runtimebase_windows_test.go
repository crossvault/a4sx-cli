//go:build windows

package proxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const runtimeBaseEnv = "A4SX_GO_TEST_RUNTIME_BASE"

func TestRuntimeBaseHelper(t *testing.T) {
	base := os.Getenv(runtimeBaseEnv)
	if base == "" {
		t.Skip("child process only")
	}
	winRuntimeBase(base)
	os.Exit(0)
}

// M1a review L1: win_runtime_base makes %LOCALAPPDATA%\a4sx-run private when missing and refuses a wide one.
func TestWinRuntimeBaseMadePrivateAndAWideOneRefused(t *testing.T) {
	run := func(base string) (int, string) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRuntimeBaseHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), runtimeBaseEnv+"="+base)
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	base := filepath.Join(t.TempDir(), "a4sx-run")
	if code, out := run(base); code != 0 || !pf.OwnedPrivatePath(base, 0o077) {
		t.Fatalf("missing base: exit %d, private %v: %s", code, pf.OwnedPrivatePath(base, 0o077), out)
	}
	wide := filepath.Join(t.TempDir(), "wide")
	if err := os.Mkdir(wide, 0o700); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)") // Everyone: full control
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(wide, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if code, out := run(wide); code != ExitConfig || !strings.Contains(out, "not a private directory of ours") {
		t.Fatalf("wide base: exit %d: %s", code, out)
	}
	// review 2 N1: Everyone may only read it: still not private (pf_owned_private's default mask 0o077)
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	readable := filepath.Join(t.TempDir(), "readable")
	if err := os.Mkdir(readable, 0o700); err != nil {
		t.Fatal(err)
	}
	sd, err = windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + me + ")(A;OICI;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ = sd.DACL()
	if err := windows.SetNamedSecurityInfo(readable, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if code, out := run(readable); code != ExitConfig || !strings.Contains(out, "not a private directory of ours") {
		t.Fatalf("an Everyone-readable base: exit %d: %s", code, out)
	}
}
