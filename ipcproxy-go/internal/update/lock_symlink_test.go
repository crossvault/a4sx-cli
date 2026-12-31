package update

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// requireSymlink creates a symlink or skips cleanly on Windows hosts lacking symlink privilege.
func requireSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("os.Symlink unavailable on Windows without symlink privilege: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
}

type symlinkLayoutFixture struct {
	realRoot       string
	linkRoot       string
	canonicalApp   string
	linkApp        string
	buildName      string
	canonicalBuild string
	linkBuild      string
	canonicalCur   string
	linkCur        string
	canonicalExe   string
	linkCurExe     string
	linkBuildExe   string
	canonicalCurEx string
}

func newSymlinkAncestorFixture(t *testing.T) *symlinkLayoutFixture {
	t.Helper()
	base := t.TempDir()
	realRoot := filepath.Join(base, "real-root")
	if err := os.MkdirAll(realRoot, 0o700); err != nil {
		t.Fatalf("mkdir realRoot: %v", err)
	}
	linkRoot := filepath.Join(base, "link-root")
	requireSymlink(t, realRoot, linkRoot)

	appUnderReal := filepath.Join(realRoot, "app")
	if err := pf.SecureDir(appUnderReal, realRoot); err != nil {
		t.Fatalf("SecureDir(app): %v", err)
	}
	canonicalApp, err := filepath.EvalSymlinks(appUnderReal)
	if err != nil {
		t.Fatalf("EvalSymlinks(app): %v", err)
	}

	buildName := "0.59.160-11112222"
	canonicalBuild := filepath.Join(canonicalApp, buildName)
	if err := os.MkdirAll(canonicalBuild, 0o755); err != nil {
		t.Fatalf("mkdir build: %v", err)
	}
	exeName := "a4sx"
	canonicalExe := filepath.Join(canonicalBuild, exeName)
	if err := os.WriteFile(canonicalExe, []byte("#!/bin/sh\necho '0.59.160 impl:go'\n"), 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	canonicalCur := filepath.Join(canonicalApp, "current")
	requireSymlink(t, buildName, canonicalCur)

	linkApp := filepath.Join(linkRoot, "app")
	linkBuild := filepath.Join(linkApp, buildName)
	linkCur := filepath.Join(linkApp, "current")

	return &symlinkLayoutFixture{
		realRoot:       realRoot,
		linkRoot:       linkRoot,
		canonicalApp:   canonicalApp,
		linkApp:        linkApp,
		buildName:      buildName,
		canonicalBuild: canonicalBuild,
		linkBuild:      linkBuild,
		canonicalCur:   canonicalCur,
		linkCur:        linkCur,
		canonicalExe:   canonicalExe,
		linkCurExe:     filepath.Join(linkCur, exeName),
		linkBuildExe:   filepath.Join(linkBuild, exeName),
		canonicalCurEx: filepath.Join(canonicalCur, exeName),
	}
}

func TestResolveInstallLayoutSymlinkAncestorCase1AndCase2(t *testing.T) {
	fx := newSymlinkAncestorFixture(t)

	// Case 1 via symlinked ancestor: <link-root>/app/current/a4sx
	lockDir1Link, cur1Link, exe1Link, err := resolveInstallLayout(fx.linkCurExe)
	if err != nil {
		t.Fatalf("Case 1 symlink-ancestor failed: %v", err)
	}
	// Case 1 via canonical path: <canonical>/app/current/a4sx
	lockDir1Canon, cur1Canon, exe1Canon, err := resolveInstallLayout(fx.canonicalCurEx)
	if err != nil {
		t.Fatalf("Case 1 canonical failed: %v", err)
	}
	if lockDir1Link != fx.canonicalApp || lockDir1Link != lockDir1Canon {
		t.Fatalf("Case 1 lockDir mismatch: link=%q canon=%q want=%q", lockDir1Link, lockDir1Canon, fx.canonicalApp)
	}
	if cur1Link != fx.canonicalCur || cur1Link != cur1Canon {
		t.Fatalf("Case 1 currentLink mismatch: link=%q canon=%q want=%q", cur1Link, cur1Canon, fx.canonicalCur)
	}
	if exe1Link != fx.canonicalExe || exe1Link != exe1Canon {
		t.Fatalf("Case 1 realExe mismatch: link=%q canon=%q want=%q", exe1Link, exe1Canon, fx.canonicalExe)
	}

	// Case 2 via symlinked ancestor: <link-root>/app/<build>/a4sx
	// Must NOT fall through to direct layout (currentLink must be non-empty and lockDir must be canonicalApp).
	lockDir2Link, cur2Link, exe2Link, err := resolveInstallLayout(fx.linkBuildExe)
	if err != nil {
		t.Fatalf("Case 2 symlink-ancestor failed: %v", err)
	}
	// Case 2 via canonical path: <canonical>/app/<build>/a4sx
	lockDir2Canon, cur2Canon, exe2Canon, err := resolveInstallLayout(fx.canonicalExe)
	if err != nil {
		t.Fatalf("Case 2 canonical failed: %v", err)
	}
	if cur2Link == "" {
		t.Fatalf("Case 2 symlink-ancestor fell through to direct layout (currentLink is empty, lockDir=%q)", lockDir2Link)
	}
	if lockDir2Link != fx.canonicalApp || lockDir2Link != lockDir2Canon || lockDir2Link != lockDir1Link {
		t.Fatalf("Case 2 lockDir mismatch: link=%q canon=%q case1=%q want=%q", lockDir2Link, lockDir2Canon, lockDir1Link, fx.canonicalApp)
	}
	if cur2Link != fx.canonicalCur || cur2Link != cur2Canon || cur2Link != cur1Link {
		t.Fatalf("Case 2 currentLink mismatch: link=%q canon=%q case1=%q want=%q", cur2Link, cur2Canon, cur1Link, fx.canonicalCur)
	}
	if exe2Link != fx.canonicalExe || exe2Link != exe2Canon || exe2Link != exe1Link {
		t.Fatalf("Case 2 realExe mismatch: link=%q canon=%q case1=%q want=%q", exe2Link, exe2Canon, exe1Link, fx.canonicalExe)
	}
}

func TestResolveInstallLayoutDefaultTempDirAndSymlinkedAppRoot(t *testing.T) {
	// Exercises default t.TempDir() (which on macOS lives under /var/folders -> /private/var/folders)
	// AND an explicitly symlinked custom install root (<base>/app-link -> <base>/app).
	base := t.TempDir()
	appDir := filepath.Join(base, "app")
	if err := pf.SecureDir(appDir, base); err != nil {
		t.Fatalf("SecureDir: %v", err)
	}
	canonApp, err := filepath.EvalSymlinks(appDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(appDir): %v", err)
	}
	buildName := "0.59.160-abcdef01"
	buildDir := filepath.Join(appDir, buildName)
	if err := os.MkdirAll(buildDir, 0o755); err != nil {
		t.Fatalf("mkdir buildDir: %v", err)
	}
	exePath := filepath.Join(buildDir, "a4sx")
	if err := os.WriteFile(exePath, []byte("bin"), 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	curLink := filepath.Join(appDir, "current")
	requireSymlink(t, buildName, curLink)

	appLink := filepath.Join(base, "app-link")
	requireSymlink(t, appDir, appLink)

	wantCur := filepath.Join(canonApp, "current")
	wantExe := filepath.Join(canonApp, buildName, "a4sx")

	for _, tc := range []struct {
		name string
		path string
	}{
		{"default_tmpdir_case1", filepath.Join(curLink, "a4sx")},
		{"default_tmpdir_case2", exePath},
		{"symlinked_app_root_case1", filepath.Join(appLink, "current", "a4sx")},
		{"symlinked_app_root_case2", filepath.Join(appLink, buildName, "a4sx")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotLock, gotCur, gotExe, err := resolveInstallLayout(tc.path)
			if err != nil {
				t.Fatalf("resolveInstallLayout(%q): %v", tc.path, err)
			}
			if gotLock != canonApp {
				t.Fatalf("lockDir = %q, want %q", gotLock, canonApp)
			}
			if gotCur != wantCur {
				t.Fatalf("currentLink = %q, want %q", gotCur, wantCur)
			}
			if gotExe != wantExe {
				t.Fatalf("realExe = %q, want %q", gotExe, wantExe)
			}
		})
	}
}

func TestResolveInstallLayoutConcurrentLockContentionCase1VsCase2(t *testing.T) {
	fx := newSymlinkAncestorFixture(t)

	// Holding AcquireLock from symlink-ancestor Case 1 blocks Case 2 canonical path (no split lock!).
	lockDir1, _, _, err := resolveInstallLayout(fx.linkCurExe)
	if err != nil {
		t.Fatalf("resolveInstallLayout(Case 1 symlink-ancestor): %v", err)
	}
	lockDir2, _, _, err := resolveInstallLayout(fx.canonicalExe)
	if err != nil {
		t.Fatalf("resolveInstallLayout(Case 2 canonical): %v", err)
	}

	lk, err := AcquireLock(lockDir1)
	if err != nil {
		t.Fatalf("AcquireLock(Case 1 symlink-ancestor): %v", err)
	}
	if _, err := AcquireLock(lockDir2); !errors.Is(err, ErrUpdateLocked) {
		_ = lk.Release()
		t.Fatalf("AcquireLock(Case 2 canonical) while Case 1 lock held: expected ErrUpdateLocked, got %v", err)
	}

	// Also verify Run() via Case 2 canonical path is blocked with ErrUpdateLocked and 0 HTTP calls.
	withAllowUnserved(t)
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	_, err = Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        fx.canonicalExe,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
	})
	if !errors.Is(err, ErrUpdateLocked) {
		_ = lk.Release()
		t.Fatalf("Run(Case 2 canonical) while Case 1 symlink-ancestor lock held: expected ErrUpdateLocked, got %v", err)
	}
	if hits.Load() != 0 {
		_ = lk.Release()
		t.Fatalf("expected 0 HTTP requests when locked, got %d", hits.Load())
	}

	if err := lk.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	// Reverse direction: hold lock via Case 2 symlink-ancestor, verify Case 1 canonical Run() is blocked.
	lockDir2Link, _, _, err := resolveInstallLayout(fx.linkBuildExe)
	if err != nil {
		t.Fatalf("resolveInstallLayout(Case 2 symlink-ancestor): %v", err)
	}
	lk2, err := AcquireLock(lockDir2Link)
	if err != nil {
		t.Fatalf("AcquireLock(Case 2 symlink-ancestor): %v", err)
	}
	defer func() { _ = lk2.Release() }()

	_, err = Run(context.Background(), Options{
		BaseURL:        srv.URL,
		ExePath:        fx.canonicalCurEx,
		CurrentVersion: "0.59.160",
		GOOS:           "linux",
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
	})
	if !errors.Is(err, ErrUpdateLocked) {
		t.Fatalf("Run(Case 1 canonical) while Case 2 symlink-ancestor lock held: expected ErrUpdateLocked, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests when locked in reverse direction, got %d", hits.Load())
	}
}

func TestUpdateRunSymlinkAncestorSwapsCurrentForCase1AndCase2(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX current symlink swap test runs on Unix")
	}

	for _, tc := range []struct {
		name     string
		pickPath func(*symlinkLayoutFixture) string
	}{
		{"case1_symlink_ancestor", func(fx *symlinkLayoutFixture) string { return fx.linkCurExe }},
		{"case2_symlink_ancestor", func(fx *symlinkLayoutFixture) string { return fx.linkBuildExe }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSymlinkAncestorFixture(t)
			f := newTestFixture(t)
			withEphemeralVerify(t, f.priv, f.trustKey)

			goodExe := []byte("#!/bin/sh\necho '0.59.161 impl:go'\n")
			archive := buildValidReleaseTarGz(t, "0.59.161", goodExe)
			srv, _ := f.makeReleaseServer(t, "0.59.161", archive, archive)

			res, err := Run(context.Background(), Options{
				BaseURL:        srv.URL,
				ExePath:        tc.pickPath(fx),
				CurrentVersion: "0.59.160",
				GOOS:           "linux",
				GOARCH:         "amd64",
				TrustKeys:      []release.TrustKey{f.trustKey},
				HTTPClient:     srv.Client(),
			})
			if err != nil {
				t.Fatalf("Run(%s) failed: %v", tc.name, err)
			}
			wantBuild := "0.59.161-a1b2c3d4"
			if tgt, err := os.Readlink(fx.canonicalCur); err != nil || tgt != wantBuild {
				t.Fatalf("current symlink after %s = %q (err=%v), want %q", tc.name, tgt, err, wantBuild)
			}
			if res.PrevPath != fx.canonicalBuild {
				t.Fatalf("PrevPath = %q, want %q", res.PrevPath, fx.canonicalBuild)
			}
			if res.ExePath != fx.canonicalCurEx {
				t.Fatalf("ExePath = %q, want %q", res.ExePath, fx.canonicalCurEx)
			}
		})
	}
}

func TestResolveInstallLayoutAdversarialSymlinks(t *testing.T) {
	t.Run("current_escape_to_sibling_outside_app", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		appDir := filepath.Join(realRoot, "app")
		outside := filepath.Join(realRoot, "outside-build")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "a4sx"), []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)
		requireSymlink(t, filepath.Join("..", "outside-build"), filepath.Join(appDir, "current"))

		for _, p := range []string{
			filepath.Join(linkRoot, "app", "current", "a4sx"),
			filepath.Join(appDir, "current", "a4sx"),
		} {
			_, _, _, err := resolveInstallLayout(p)
			if !errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "current_escape") {
				t.Fatalf("resolveInstallLayout(%q): expected ErrUnsafePath(current_escape), got %v", p, err)
			}
		}
	})

	t.Run("current_escape_to_parent_of_app", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		appDir := filepath.Join(realRoot, "app")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realRoot, "a4sx"), []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)
		requireSymlink(t, "..", filepath.Join(appDir, "current"))

		_, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx"))
		if !errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "current_escape") {
			t.Fatalf("expected ErrUnsafePath(current_escape) for current -> .., got %v", err)
		}
	})

	t.Run("current_pointing_to_app_itself_refused", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		appDir := filepath.Join(realRoot, "app")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(appDir, "a4sx"), []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)
		requireSymlink(t, ".", filepath.Join(appDir, "current"))

		_, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx"))
		if !errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "current_escape") {
			t.Fatalf("expected ErrUnsafePath(current_escape) for current -> ., got %v", err)
		}
	})

	t.Run("current_pointing_to_nested_grandchild_refused", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		nested := filepath.Join(realRoot, "app", "sub", "build")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nested, "a4sx"), []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)
		requireSymlink(t, filepath.Join("sub", "build"), filepath.Join(realRoot, "app", "current"))

		_, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx"))
		if !errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "current_escape") {
			t.Fatalf("expected ErrUnsafePath(current_escape) for nested grandchild, got %v", err)
		}
	})

	t.Run("current_chained_symlink_escape_refused_in_case1_and_case2", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		appDir := filepath.Join(realRoot, "app")
		outside := filepath.Join(realRoot, "outside")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "a4sx"), []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)
		// <app>/sneaky -> ../outside, <app>/current -> sneaky
		requireSymlink(t, filepath.Join("..", "outside"), filepath.Join(appDir, "sneaky"))
		requireSymlink(t, "sneaky", filepath.Join(appDir, "current"))

		// Case 1: <link>/app/current/a4sx
		if _, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx")); !errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "current_escape") {
			t.Fatalf("Case 1 chained escape: expected ErrUnsafePath(current_escape), got %v", err)
		}
		// Case 2: <link>/app/sneaky/a4sx (must refuse, NOT silently fall through to direct layout!)
		if _, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "sneaky", "a4sx")); !errors.Is(err, ErrUnsafePath) || !strings.Contains(err.Error(), "current_escape") {
			t.Fatalf("Case 2 chained escape: expected ErrUnsafePath(current_escape), got %v", err)
		}
	})

	t.Run("current_symlink_loop_refused", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		appDir := filepath.Join(realRoot, "app")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)

		// Self-loop: current -> current
		cur := filepath.Join(appDir, "current")
		requireSymlink(t, "current", cur)
		if _, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for current self-loop, got %v", err)
		}

		// Mutual loop: current -> loopA, loopA -> current
		_ = os.Remove(cur)
		requireSymlink(t, "loopA", cur)
		requireSymlink(t, "current", filepath.Join(appDir, "loopA"))
		if _, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for current mutual loop, got %v", err)
		}
	})

	t.Run("current_dangling_and_file_target_refused", func(t *testing.T) {
		base := t.TempDir()
		appDir := filepath.Join(base, "app")
		if err := os.MkdirAll(appDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cur := filepath.Join(appDir, "current")
		requireSymlink(t, "does-not-exist", cur)
		if _, _, _, err := resolveInstallLayout(filepath.Join(cur, "a4sx")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for dangling current, got %v", err)
		}

		_ = os.Remove(cur)
		plainFile := filepath.Join(appDir, "not-a-dir")
		if err := os.WriteFile(plainFile, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}
		requireSymlink(t, "not-a-dir", cur)
		if _, _, _, err := resolveInstallLayout(filepath.Join(cur, "a4sx")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("expected ErrUnsafePath for file-target current, got %v", err)
		}
	})

	t.Run("symlinked_exe_inside_build_refused_in_case1_and_case2", func(t *testing.T) {
		base := t.TempDir()
		realRoot := filepath.Join(base, "real")
		buildDir := filepath.Join(realRoot, "app", "0.59.160-deadbeef")
		if err := os.MkdirAll(buildDir, 0o755); err != nil {
			t.Fatal(err)
		}
		realBin := filepath.Join(buildDir, "a4sx.real")
		if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkRoot := filepath.Join(base, "link")
		requireSymlink(t, realRoot, linkRoot)
		requireSymlink(t, "a4sx.real", filepath.Join(buildDir, "a4sx"))
		requireSymlink(t, "0.59.160-deadbeef", filepath.Join(realRoot, "app", "current"))

		if _, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "current", "a4sx")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Case 1 symlinked a4sx: expected ErrUnsafePath, got %v", err)
		}
		if _, _, _, err := resolveInstallLayout(filepath.Join(linkRoot, "app", "0.59.160-deadbeef", "a4sx")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("Case 2 symlinked a4sx: expected ErrUnsafePath, got %v", err)
		}
	})

	t.Run("case2_non_current_sibling_build_uses_direct_layout", func(t *testing.T) {
		fx := newSymlinkAncestorFixture(t)
		otherBuild := filepath.Join(fx.canonicalApp, "0.59.159-99998888")
		if err := os.MkdirAll(otherBuild, 0o755); err != nil {
			t.Fatal(err)
		}
		otherExe := filepath.Join(otherBuild, "a4sx")
		if err := os.WriteFile(otherExe, []byte("old-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		linkOtherExe := filepath.Join(fx.linkApp, "0.59.159-99998888", "a4sx")
		lockDir, curLink, realExe, err := resolveInstallLayout(linkOtherExe)
		if err != nil {
			t.Fatalf("resolveInstallLayout(other build): %v", err)
		}
		if curLink != "" {
			t.Fatalf("expected empty currentLink for non-current sibling build, got %q", curLink)
		}
		if lockDir != filepath.Dir(linkOtherExe) || realExe != linkOtherExe {
			t.Fatalf("unexpected direct layout result: lockDir=%q realExe=%q", lockDir, realExe)
		}
	})
}
