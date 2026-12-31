// Package testiso keeps a test binary away from the person's real setup, as ccplugin's TestMain does (#3342
// round 3): every user folder (Dirs) points into a fresh temp root, no `claude` is found through an ancestor Claude Code
// (A4SX_TEST_NO_ANCESTOR_CLAUDE=1, A4SX_CLAUDE empty, no variable of a running session), and no
// sign-in, key or server of the shell reaches the tests (dropPrefixes). Tests that need other values still set them with t.Setenv.
//
// What no variable moves is replaced through internal/hostpath: /run/user/<uid> (which a4sx takes before
// XDG_RUNTIME_DIR), /tmp and the home folder of the user database. Test binaries never run the real launchctl. Helper
// processes a test starts from its own binary take the parent's root over (rootEnv).
//
// A test that starts the real a4sx-ipc-proxy builds it with BuildProxy: launch's TestRealIPCProxyEndToEndLaunch and
// TestProxyIdentityCreationAndValidation, ccplugin's TestS1BuildVersionLdflagsAndRegisterWithClaude and
// TestHookModeAllowlistResetAndRealBinaryLatency. NOT covered: the real a4sx that update's
// TestDefaultSelfCheckAgainstRealCmdA4sx builds. It has the variables only, and takes the real /run/user/<uid> first,
// whatever XDG_RUNTIME_DIR says.
//
// It is for tests only; of a4sx it imports only hostpath, so every package's tests can use it.
package testiso

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
)

// Dirs are the user-folder variables pointed into the root.
var Dirs = []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME",
	"XDG_STATE_HOME", "XDG_DATA_HOME"}

// dropPrefixes: no variable of the shell with one of these reaches a test (sign-ins, keys, servers, and what a cell's
// own shell carries: A4SX_HARNESS, A4SX_CELL, CLAUDE_CODE_MESSAGING_SOCKET …).
var dropPrefixes = []string{"A4SX_", "AGENT_MDX_", "AMDX_", "CLAUDE", "ANTHROPIC_"}

// inputs are the variables somebody sets for a test run on purpose: vectors and live configs of the interop tests, and the
// server that tests/test_cli_bridge_first.py starts for TestBridgeRound.
var inputs = regexp.MustCompile(`^A4SX_(\w+_VECTORS|MESH_INTEROP_DIR|MESH_LIVE_CONFIG|TEST_BRIDGE)$`)

// dropped reports whether the shell's variable k must not reach the tests.
func dropped(k string) bool {
	if inputs.MatchString(k) {
		return false
	}
	for _, p := range dropPrefixes {
		if strings.HasPrefix(strings.ToUpper(k), p) {
			return true
		}
	}
	return false
}

var (
	root     string
	realDirs []string
)

// rootEnv hands the root to helper processes of the same test binary. Only this test package reads it.
const rootEnv = "A4SX_TEST_ISO_ROOT"

// marker is the file that makes a folder a root: rootEnv alone, left over in a shell, must not switch the isolation
// off. It also says what a folder is that a killed run left behind.
const marker = "a4sx-go-test"

func init() {
	if r := os.Getenv(rootEnv); isHelper(r) {
		root = r
		testing.Init() // hostpath knows a test binary by package testing's flags, which come after the inits
		hostpath.Isolate(places(r))
	}
}

// realHomeFn returns the real home directory from the OS user database (overridable in unit tests).
var realHomeFn = func() string { return hostpath.Real().Home }

// isHelper reports whether a test started this process below its root r: Setup made r, and HOME (which a test may have
// set to a folder of its own, or removed) isn't the person's.
func isHelper(r string) bool {
	if r == "" {
		return false
	}
	if fi, err := os.Lstat(filepath.Join(r, marker)); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || underDir(r, home) {
		return true
	}
	realHome := realHomeFn()
	return realHome == "" || !sameDir(home, realHome)
}

func sameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// goCaches are Go's own folders, asked for before HOME moves: tests that run `go build` would otherwise download and
// compile everything again, below the root.
func goCaches() map[string]string {
	keys := []string{"GOMODCACHE", "GOPATH", "GOCACHE"}
	got := map[string]string{}
	for _, k := range keys {
		if os.Getenv(k) == "" {
			out, err := exec.Command("go", append([]string{"env"}, keys...)...).Output()
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if err != nil || len(lines) != len(keys) {
				return nil // no go here: no test can build either
			}
			for i, k := range keys {
				got[k] = strings.TrimSpace(lines[i])
			}
			return got
		}
	}
	return got
}

// places are the stand-ins below root r. There is no /run/user stand-in: the tests' base is XDG_RUNTIME_DIR.
func places(r string) hostpath.Places {
	return hostpath.Places{Tmp: filepath.Join(r, "tmp"), Home: filepath.Join(r, "home")}
}

// shortMax is the longest temp folder that leaves room for the tests' socket paths (macOS: 103 bytes).
const shortMax = 24

// mkRoot makes the root: a short private folder in $TMPDIR when that is short, else in /tmp. macOS's own $TMPDIR
// (/var/folders/…/T) is too long for unix sockets.
func mkRoot() (string, error) {
	if runtime.GOOS == "windows" {
		return os.MkdirTemp("", "a4sx-test-*")
	}
	parent := filepath.Clean(os.TempDir())
	if len(parent) > shortMax {
		parent = "/tmp"
	}
	parent, err := filepath.EvalSymlinks(parent) // macOS: /tmp is /private/tmp
	if err != nil {
		return "", err
	}
	for range 100 {
		r := filepath.Join(parent, "a4"+strconv.FormatInt(36*36*36+rand.Int64N(35*36*36*36), 36))
		if err = os.Mkdir(r, 0o700); !errors.Is(err, fs.ErrExist) {
			return r, err
		}
	}
	return "", err
}

// Root is the temp root (empty before Setup).
func Root() string { return root }

// RealDirs returns the deduplicated absolute user-folder paths captured from the
// environment before Setup redirected Dirs into Root.
func RealDirs() []string { return append([]string(nil), realDirs...) }

// RealHome returns the home folder of the user database, which HOME doesn't change: the macOS defaults of the program
// come from there. "" when there is none or it lies in the tests' own root.
func RealHome() string {
	if home := hostpath.Real().Home; home != "" && !Under(home) {
		return home
	}
	return ""
}

// Setup isolates this process (and the children it starts) and returns the cleanup.
func Setup() (func(), error) {
	if root != "" { // a helper process: it has its parent's folders, and the variables the parent chose for it
		return func() {}, nil
	}
	seen := map[string]bool{}
	for _, k := range Dirs {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			continue
		}
		abs, err := filepath.Abs(v)
		if err != nil {
			continue
		}
		abs = filepath.Clean(abs)
		if !seen[abs] {
			seen[abs] = true
			realDirs = append(realDirs, abs)
		}
	}
	r, err := mkRoot()
	if err != nil {
		return nil, err
	}
	r, _ = filepath.EvalSymlinks(r)
	root = r
	home := filepath.Join(r, "home")
	run, tmp := filepath.Join(r, "r"), filepath.Join(r, "tmp")
	for _, d := range []string{home, run, tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(filepath.Join(r, marker), []byte("A temp folder of a4sx's Go tests. No test running: delete it.\n"), 0o600); err != nil {
		return nil, err
	}
	caches := goCaches()
	hostpath.Isolate(places(r))
	set := map[string]string{"HOME": home, "USERPROFILE": home, "APPDATA": filepath.Join(r, "appdata"),
		"LOCALAPPDATA": filepath.Join(r, "localappdata"), "CLAUDE_CONFIG_DIR": filepath.Join(r, "claude-config"),
		"XDG_CONFIG_HOME": filepath.Join(r, "xdg-config"), "XDG_STATE_HOME": filepath.Join(r, "xdg-state"),
		"XDG_DATA_HOME": filepath.Join(r, "xdg-data"), "XDG_RUNTIME_DIR": run, rootEnv: r,
		"A4SX_CLAUDE": "", "A4SX_TEST_NO_ANCESTOR_CLAUDE": "1"}
	if runtime.GOOS != "windows" {
		set["TMPDIR"] = r // t.TempDir too: short enough for sockets
	}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); dropped(k) {
			_ = os.Unsetenv(k)
		}
	}
	for k, v := range caches {
		set[k] = v
	}
	for k, v := range set {
		if err := os.Setenv(k, v); err != nil {
			return nil, err
		}
	}
	return func() { _ = os.RemoveAll(r) }, nil
}

// KeepGoDirs, called before Setup, lets tests that build a Go program go on using the person's Go build cache and
// modules: their default places are user folders, which Setup changes, and everything would be downloaded again.
func KeepGoDirs() {
	for _, v := range []struct {
		name string
		base func() (string, error)
		sub  string
	}{{"GOCACHE", os.UserCacheDir, "go-build"}, {"GOPATH", os.UserHomeDir, "go"}, {"GOENV", os.UserConfigDir, "go/env"}} {
		if os.Getenv(v.name) != "" {
			continue
		}
		if dir, err := v.base(); err == nil {
			_ = os.Setenv(v.name, filepath.Join(dir, filepath.FromSlash(v.sub)))
		}
	}
}

// Main is a TestMain body: Setup, the tests, the cleanup.
func Main(m *testing.M) int {
	watch := Watch()
	done, err := Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		return 1
	}
	defer done()
	return watch.Verify(m.Run())
}

// underDir reports whether path is inside base.
func underDir(base, path string) bool {
	if base == "" || path == "" {
		return false
	}
	b, err1 := filepath.Abs(base)
	p, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		b = strings.ToLower(b)
		p = strings.ToLower(p)
	}
	rel, err := filepath.Rel(b, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Under reports whether path is inside the root.
func Under(path string) bool {
	return underDir(root, path)
}

// Check fails t unless this process is isolated: the guard each package's tests run (with its own resolved
// paths, which must be Under the root).
func Check(t *testing.T, paths ...string) {
	t.Helper()
	if root == "" {
		t.Fatal("testiso: the package's TestMain doesn't isolate (no testiso.Main or Setup)")
	}
	for _, k := range Dirs {
		if !Under(os.Getenv(k)) {
			t.Errorf("testiso: %s=%q is outside the test root", k, os.Getenv(k))
		}
	}
	if os.Getenv("A4SX_TEST_NO_ANCESTOR_CLAUDE") != "1" || os.Getenv("A4SX_CLAUDE") != "" {
		t.Error("testiso: a claude could be found (A4SX_TEST_NO_ANCESTOR_CLAUDE / A4SX_CLAUDE)")
	}
	if runtime.GOOS != "windows" {
		if home, err := hostpath.UserHome(); err != nil || !Under(home) || !Under(hostpath.Tmp()) || hostpath.RunUser() != "" {
			t.Errorf("testiso: a real folder is in reach: home %q (%v), tmp %q, run %q", home, err, hostpath.Tmp(), hostpath.RunUser())
		}
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if dropped(k) && k != rootEnv && k != "CLAUDE_CONFIG_DIR" && k != "A4SX_CLAUDE" && k != "A4SX_TEST_NO_ANCESTOR_CLAUDE" {
			t.Errorf("testiso: %s reached the tests", k)
		}
	}
	for _, p := range paths {
		if !Under(p) {
			t.Errorf("testiso: %q is outside the test root", p)
		}
	}
}

// BuildProxy builds the real a4sx-ipc-proxy to out, except that it finds no /run/user/<uid>: it takes that before
// XDG_RUNTIME_DIR, so it would register among this account's running cells, and the test would look for it elsewhere.
// For packages directly below internal.
func BuildProxy(t *testing.T, out string, flags ...string) {
	t.Helper()
	const runUser = `return fmt.Sprintf("/run/user/%d", os.Getuid())`
	src, err := filepath.Abs("../hostpath/hostpath.go")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(src)
	if err != nil || strings.Count(string(b), runUser) != 1 {
		t.Fatalf("%s: RunUser's path isn't there once: %v", src, err)
	}
	dir := t.TempDir()
	changed, overlay := filepath.Join(dir, "hostpath.go"), filepath.Join(dir, "overlay.json")
	list, err := json.Marshal(map[string]any{"Replace": map[string]string{src: changed}})
	if err != nil {
		t.Fatal(err)
	}
	for p, text := range map[string]string{changed: strings.Replace(string(b), runUser, `return ""`, 1), overlay: string(list)} {
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := append(append([]string{"build", "-overlay", overlay}, flags...), "-o", out, "../../cmd/a4sx-ipc-proxy")
	if msg, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, msg)
	}
}
