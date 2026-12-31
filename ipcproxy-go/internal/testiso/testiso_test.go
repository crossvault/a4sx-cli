package testiso_test

import (
	"fmt"
	"go/build"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

const bareEnv = "A4SX_TESTISO_BARE" // a helper process that doesn't isolate, as a package without testiso.Main

func TestMain(m *testing.M) {
	if what := os.Getenv(bareEnv); what != "" {
		reach(what)
		fmt.Println("WENT ON")
		os.Exit(0)
	}
	os.Exit(testiso.Main(m))
}

// reach asks for a real folder the way the program's code does.
func reach(what string) {
	switch what {
	case "registry":
		pf.DefaultRegistry("x")
	case "home":
		_, _ = install.DefaultMacCLISymlinkPath()
	case "agents":
		_, _ = install.DefaultLaunchAgentsDir()
	}
}

// A test binary that isn't isolated stops with an error before it gets a real folder, so before it does anything.
func TestANonIsolatedTestIsStopped(t *testing.T) {
	kinds := []string{"registry", "home", "agents"}
	if runtime.GOOS == "windows" { // its registry folder comes from LOCALAPPDATA, which testiso.Main sets
		kinds = kinds[1:]
	}
	for _, what := range kinds {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		for _, e := range os.Environ() {
			if !strings.HasPrefix(e, "A4SX_TEST_ISO_ROOT=") {
				cmd.Env = append(cmd.Env, e)
			}
		}
		cmd.Env = append(cmd.Env, bareEnv+"="+what)
		out, err := cmd.CombinedOutput()
		if err == nil || strings.Contains(string(out), "WENT ON") || !strings.Contains(string(out), "this test would reach the real") {
			t.Errorf("%s: not stopped: %v\n%s", what, err, out)
		}
	}
}

func TestIsolated(t *testing.T) {
	apps, err := install.DefaultMacAppsDir()
	if err != nil {
		t.Fatal(err)
	}
	agents, err := install.DefaultLaunchAgentsDir()
	if err != nil {
		t.Fatal(err)
	}
	reg, base := pf.DefaultRegistry("x")
	testiso.Check(t, apps, agents, reg, base)
	t.Setenv("XDG_RUNTIME_DIR", "") // the last resort, /tmp, too
	if runtime.GOOS != "windows" {
		reg, base = pf.DefaultRegistry("x")
		if !testiso.Under(reg) || !testiso.Under(base) {
			t.Errorf("without XDG_RUNTIME_DIR: %q %q", reg, base)
		}
	}
}

// A helper process of the test binary has its parent's folders.
func TestAHelperProcessIsIsolatedToo(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), bareEnv+"=home")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "WENT ON") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Packages with tests that don't isolate, each with the reason. hostpath stops a test only at the places it names; most
// of the home folder is found through HOME, so a package that forgets testiso must be found here.
var notIsolated = map[string]string{
	"internal/ccproto":  "reads and writes no file outside its folder, starts nothing",
	"internal/hostpath": "tests the stop itself; testiso imports it",
	"internal/pyjson":   "reads and writes no file outside its folder, starts nothing",
	"internal/release":  "checks signatures in memory and in t.TempDir, asks for no user folder",
	"tools/genwinres":   "a build tool, writes to t.TempDir",

	"ui-spike/cmd/genwinres": "a build tool, its tests work in memory",
}

// isolates says for each package below root with tests on goos whether one of the files built there has the TestMain.
func isolates(root, goos string) (map[string]bool, error) {
	on := build.Default
	on.GOOS, on.GOARCH, on.CgoEnabled = goos, "amd64", false
	found := map[string]bool{}
	return found, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == "third_party" {
			return filepath.SkipDir // other people's source kept in the tree (Wails): a module of its own, its tests don't run here
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return err
		}
		if ok, err := on.MatchFile(filepath.Dir(p), d.Name()); err != nil || !ok {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		rel = filepath.ToSlash(rel)
		found[rel] = found[rel] || strings.Contains(string(b), "func TestMain(") &&
			(strings.Contains(string(b), "testiso.Main(m)") || strings.Contains(string(b), "testiso.Setup()"))
		return nil
	})
}

func TestEveryPackageIsolates(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		found, err := isolates(root, goos)
		if err != nil || len(found) < 20 {
			t.Fatalf("%s: looked at %d packages: %v", goos, len(found), err)
		}
		for pkg, ok := range found {
			if why := notIsolated[pkg]; !ok && why == "" {
				t.Errorf("%s: on %s its tests can reach the real home folder; add func TestMain(m *testing.M) { os.Exit(testiso.Main(m)) }", pkg, goos)
			} else if ok && why != "" {
				t.Errorf("%s isolates on %s; take it off notIsolated", pkg, goos)
			}
		}
		for pkg := range notIsolated {
			if _, there := found[pkg]; !there {
				t.Errorf("%s has no tests on %s; take it off notIsolated", pkg, goos)
			}
		}
	}
}

// A TestMain counts only where it is built: by its build line or by its file name.
func TestATestMainOfAnotherOSDoesNotCount(t *testing.T) {
	const testMain = "package x\n\nfunc TestMain(m *testing.M) { os.Exit(testiso.Main(m)) }\n"
	root := t.TempDir()
	for name, text := range map[string]string{
		"line/main_test.go": "//go:build windows\n\n" + testMain, "line/a_test.go": "package x\n",
		"name/main_windows_test.go": testMain, "name/a_test.go": "package x\n",
		"all/main_test.go": testMain,
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		got, err := isolates(root, goos)
		want := map[string]bool{"line": goos == "windows", "name": goos == "windows", "all": true}
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("%s: %v (%v), want %v", goos, got, err, want)
		}
	}
}

// A root left over in the shell doesn't switch the isolation off: neither any folder, nor a real root with the person's HOME.
func TestALeftOverRootIsNotTaken(t *testing.T) {
	for name, env := range map[string][]string{
		"a folder without the marker": {"A4SX_TEST_ISO_ROOT=" + t.TempDir()},
		"the person's own HOME":       {"HOME=" + hostpathHome(t), "USERPROFILE=" + hostpathHome(t)},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(append(os.Environ(), bareEnv+"=home"), env...)
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "this test would reach the real") {
			t.Errorf("%s: taken as a root: %v\n%s", name, err, out)
		}
	}
}

func hostpathHome(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.HomeDir
}

// Only testiso may replace the places or ask for the real ones, and no program code imports testiso.
func TestNoProgramCodeUsesTheTestSide(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if strings.HasPrefix(rel, filepath.Join("internal", "testiso")+string(filepath.Separator)) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		if strings.Contains(string(b), `/cmd/a4sx-ipc-proxy"`) {
			t.Errorf("%s builds the real proxy as it is, so it would reach the real /run/user; use testiso.BuildProxy", rel)
		}
		for _, bad := range []string{"hostpath.Isolate", "hostpath.Real", "hostpath.Places"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", rel, bad)
			}
		}
		if !strings.HasSuffix(p, "_test.go") && strings.Contains(string(b), `ipcproxy-go/internal/testiso"`) {
			t.Errorf("%s, a program file, imports testiso", rel)
		}
		return nil
	})
	if err != nil || n < 100 {
		t.Fatalf("looked at %d files: %v", n, err)
	}
}

// No program contains the test side, by whatever way it would come in: neither testiso nor package testing.
func TestNoProgramContainsTheTestSide(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	const mod = "github.com/crossvault/a4sx-cli/ipcproxy-go/"
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd := exec.Command(goBin, "list", "-deps", "./cmd/...")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: go list: %v", goos, err)
		}
		deps := map[string]bool{}
		for _, d := range strings.Fields(string(out)) {
			deps[d] = true
		}
		for _, want := range []string{"cmd/a4sx", "cmd/a4sx-ipc-proxy", "cmd/a4sx-watchdog", "internal/hostpath"} {
			if !deps[mod+want] {
				t.Errorf("%s: %s isn't in the list, so the list proves nothing", goos, want)
			}
		}
		for _, bad := range []string{"testing", mod + "internal/testiso"} {
			if deps[bad] {
				t.Errorf("%s: a program contains %s", goos, bad)
			}
		}
	}
}
