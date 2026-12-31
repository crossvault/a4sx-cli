package hostpath

import (
	"fmt"
	"os"
	"os/user"
	"testing"
)

// asProgram makes this process look like the released program.
func asProgram(t *testing.T) {
	t.Helper()
	oldTest, oldIso := inTest, isolated
	inTest, isolated = func() bool { return false }, nil
	t.Cleanup(func() { inTest, isolated = oldTest, oldIso })
}

func panics(f func()) (got bool) {
	defer func() { got = recover() != nil }()
	f()
	return
}

// The program always has the real places, whatever the environment says, and nothing can replace them there.
func TestProgramHasTheRealPlaces(t *testing.T) {
	asProgram(t)
	for _, k := range []string{"HOME", "XDG_RUNTIME_DIR", "TMPDIR", "A4SX_TEST_ISO_ROOT"} {
		t.Setenv(k, t.TempDir())
	}
	if got, want := RunUser(), fmt.Sprintf("/run/user/%d", os.Getuid()); got != want {
		t.Errorf("RunUser %q, want %q", got, want)
	}
	if Tmp() != "/tmp" {
		t.Errorf("Tmp %q", Tmp())
	}
	u, uerr := user.Current()
	if uerr != nil {
		t.Fatal(uerr)
	}
	if h, err := UserHome(); err != nil || h != u.HomeDir {
		t.Errorf("UserHome %q %v, want %q", h, err, u.HomeDir)
	}
	Service() // does nothing in the program
	if !panics(func() { Isolate(Places{Tmp: "/x", Home: "/y"}) }) || isolated != nil {
		t.Error("the program could be isolated")
	}
}

// A test binary without isolation stops at the first real place.
func TestATestWithoutIsolationStops(t *testing.T) {
	old := isolated
	isolated = nil
	t.Cleanup(func() { isolated = old })
	for name, f := range map[string]func(){"RunUser": func() { RunUser() }, "Tmp": func() { Tmp() },
		"UserHome": func() { _, _ = UserHome() }, "Isolate without folders": func() { Isolate(Places{}) }} {
		if !panics(f) {
			t.Errorf("%s went on", name)
		}
	}
	isolated = &Places{Tmp: "/x", Home: "/y"}
	if !panics(Service) {
		t.Error("an isolated test could run the real autostart service")
	}
}
