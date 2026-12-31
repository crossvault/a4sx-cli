package install

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	testGuardActive bool
	testGuardAllow  []string
	testGuardDenied []string
	testGuardExes   sync.Map // programs a test built itself (AllowProgramInTests)
)

// GuardSideEffectsForTest enables fail-loudly test-isolation guards for package install:
// any use of real host defaults (Task Scheduler / schtasks, Windows Registry Run key,
// Start Menu shortcuts, macOS launchctl, or paths inside realDeniedRoots outside
// allowedRoot / os.TempDir()) panics immediately unless the test supplies a fake/stub.
// realDeniedRoots must hold the home folder of the user database too (testiso.RealHome): the
// macOS defaults take it from there, not from HOME.
//
// Production binaries never call this function.
func GuardSideEffectsForTest(allowedRoot string, realDeniedRoots ...string) {
	testGuardActive = true
	testGuardAllow = nil
	testGuardDenied = nil

	for _, d := range realDeniedRoots {
		if c := cleanAbsForGuard(d); c != "" {
			testGuardDenied = append(testGuardDenied, c)
		}
	}
	allowed := cleanAbsForGuard(allowedRoot)
	if allowed != "" {
		testGuardAllow = append(testGuardAllow, allowed)
	}
	// Allow os.TempDir() (used by t.TempDir()) as long as it is strictly a subdirectory
	// rather than equal to or an ancestor of any real denied root (on Windows,
	// %LOCALAPPDATA%\Temp lives inside %LOCALAPPDATA% and %USERPROFILE%).
	if tmp := cleanAbsForGuard(os.TempDir()); tmp != "" {
		safe := true
		for _, denied := range testGuardDenied {
			if isSameOrUnderGuard(denied, tmp) {
				safe = false
				break
			}
		}
		if safe {
			testGuardAllow = append(testGuardAllow, tmp)
		}
	}
}

// BlockRealInTests is the guard for other packages with real side effects of their own (the desktop app): it panics in
// tests and does nothing in the real program.
func BlockRealInTests(what string) { mustNotUseRealSideEffect(what) }

// BlockProgramInTests is BlockRealInTests for starting the program exe: in tests only one that AllowProgramInTests named runs.
func BlockProgramInTests(what, exe string) {
	if _, ok := testGuardExes.Load(cleanAbsForGuard(exe)); !ok {
		mustNotUseRealSideEffect(what)
	}
}

// AllowProgramInTests lets a test start one stand-in program that it built itself, until undo. It must lie in the tests' own
// folders. Never name a real a4sx here, wherever it lies: it would find the real tasks, registry entries and sign-ins.
func AllowProgramInTests(exe string) (undo func()) {
	p := cleanAbsForGuard(exe)
	for _, allow := range testGuardAllow {
		if isSameOrUnderGuard(p, allow) {
			testGuardExes.Store(p, true)
			return func() { testGuardExes.Delete(p) }
		}
	}
	panic(fmt.Sprintf("install test guard: program %q isn't in a folder of the tests", exe))
}

// CheckPathInTests is the path guard for other packages: it panics in tests when p is in a real user folder.
func CheckPathInTests(kind, p string) { checkPathNotRealForTest(kind, p) }

func mustNotUseRealSideEffect(what string) {
	if testGuardActive {
		panic(fmt.Sprintf("install test guard: real %s blocked; pass a fake/stub instead (nil never means the real one in tests)", what))
	}
}

func checkPathNotRealForTest(kind, p string) {
	if !testGuardActive || strings.TrimSpace(p) == "" {
		return
	}
	target := cleanAbsForGuard(p)
	if target == "" {
		return
	}
	for _, allow := range testGuardAllow {
		if isSameOrUnderGuard(target, allow) {
			return
		}
	}
	for _, denied := range testGuardDenied {
		if isSameOrUnderGuard(target, denied) {
			panic(fmt.Sprintf("install test guard: real %s path %q blocked (inside real user dir %q)", kind, p, denied))
		}
	}
}

func cleanAbsForGuard(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	// A file that doesn't exist yet: the nearest folder that does decides, so that a linked home folder is seen too.
	for dir, rest := abs, ""; ; {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(resolved, rest)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return filepath.Clean(abs)
		}
		dir, rest = parent, filepath.Join(filepath.Base(dir), rest)
	}
}

func isSameOrUnderGuard(target, root string) bool {
	if target == "" || root == "" {
		return false
	}
	t := target
	r := root
	if runtime.GOOS == "windows" {
		t = strings.ToLower(t)
		r = strings.ToLower(r)
	}
	if t == r {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(r, sep) {
		r += sep
	}
	return strings.HasPrefix(t, r)
}
