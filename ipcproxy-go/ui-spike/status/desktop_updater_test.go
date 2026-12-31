package status

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func TestDesktopUpdaterSelfUpdateCapability(t *testing.T) {
	cases := []struct {
		name         string
		appVer       string
		goos         string
		goarch       string
		execPath     string
		execErr      error
		writable     bool
		wantSup      bool
		wantReasonIn string
	}{
		{
			name:         "dev_build_default",
			appVer:       "dev",
			goos:         "windows",
			goarch:       "amd64",
			execPath:     `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`,
			writable:     true,
			wantSup:      false,
			wantReasonIn: "This app can't update itself on this system.",
		},
		{
			name:         "dev_build_0_0_0_dev",
			appVer:       "0.0.0-dev",
			goos:         "darwin",
			goarch:       "arm64",
			execPath:     "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
			writable:     true,
			wantSup:      false,
			wantReasonIn: "This app can't update itself on this system.",
		},
		{
			name:         "empty_version",
			appVer:       "",
			goos:         "linux",
			goarch:       "amd64",
			execPath:     "/home/alice/.local/bin/a4sx-mesh",
			writable:     true,
			wantSup:      false,
			wantReasonIn: "This app can't update itself on this system.",
		},
		{
			name:         "unsupported_platform",
			appVer:       "0.1.3-beta",
			goos:         "windows",
			goarch:       "arm64",
			execPath:     `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`,
			writable:     true,
			wantSup:      false,
			wantReasonIn: "This app can't update itself on this system.",
		},
		{
			name:         "darwin_non_bundle_binary",
			appVer:       "0.1.3-beta",
			goos:         "darwin",
			goarch:       "arm64",
			execPath:     "/usr/local/bin/a4sx-mesh",
			writable:     true,
			wantSup:      false,
			wantReasonIn: "Move the app to Applications first.",
		},
		{
			name:         "darwin_mounted_dmg_volumes",
			appVer:       "0.1.3-beta",
			goos:         "darwin",
			goarch:       "arm64",
			execPath:     "/Volumes/a4sx Mesh/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
			writable:     false,
			wantSup:      false,
			wantReasonIn: "Move the app to Applications first.",
		},
		{
			name:         "darwin_apptranslocation",
			appVer:       "0.1.3-beta",
			goos:         "darwin",
			goarch:       "arm64",
			execPath:     "/private/var/folders/aa/bb/T/AppTranslocation/1234/d/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
			writable:     false,
			wantSup:      false,
			wantReasonIn: "Move the app to Applications first.",
		},
		{
			name:     "darwin_installed_bundle_writable",
			appVer:   "0.1.3-beta",
			goos:     "darwin",
			goarch:   "arm64",
			execPath: "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
			writable: true,
			wantSup:  true,
		},
		{
			name:         "darwin_installed_bundle_not_writable",
			appVer:       "0.1.3-beta",
			goos:         "darwin",
			goarch:       "amd64",
			execPath:     "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
			writable:     false,
			wantSup:      false,
			wantReasonIn: "The app can't write to its folder.",
		},
		{
			name:     "windows_x64_writable",
			appVer:   "0.1.3-beta",
			goos:     "windows",
			goarch:   "amd64",
			execPath: `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`,
			writable: true,
			wantSup:  true,
		},
		{
			name:         "windows_x64_not_writable",
			appVer:       "0.1.3-beta",
			goos:         "windows",
			goarch:       "amd64",
			execPath:     `C:\Program Files\a4sx\a4sx-mesh.exe`,
			writable:     false,
			wantSup:      false,
			wantReasonIn: "The app can't write to its folder.",
		},
		{
			name:     "linux_amd64_writable",
			appVer:   "0.1.3-beta",
			goos:     "linux",
			goarch:   "amd64",
			execPath: "/home/alice/.local/bin/a4sx-mesh",
			writable: true,
			wantSup:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &DesktopUpdater{
				AppVersionFn: func() string { return tc.appVer },
				GOOS:         tc.goos,
				GOARCH:       tc.goarch,
				ExecPathFn: func() (string, error) {
					return tc.execPath, tc.execErr
				},
				WritableCheckFn: func(string) bool { return tc.writable },
				TrustedDirFn:    func(string) bool { return true },
			}
			gotSup, gotReason := u.SelfUpdateCapability()
			if gotSup != tc.wantSup {
				t.Fatalf("SelfUpdateCapability() = (%v, %q), want supported=%v", gotSup, gotReason, tc.wantSup)
			}
			if tc.wantReasonIn != "" && !strings.Contains(gotReason, tc.wantReasonIn) {
				t.Fatalf("reason = %q, want substring %q", gotReason, tc.wantReasonIn)
			}
		})
	}
}

func TestDesktopUpdaterCheckAndUpdateCheckerCaching(t *testing.T) {
	var checkCalls atomic.Int32
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			if len(args) == 1 && args[0] == "--version" {
				return CommandOutput{Stdout: []byte("a4sx 1.0.1\n")}, nil
			}
			return CommandOutput{}, errors.New("unexpected CLI invocation")
		},
	}

	du := &DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.3-beta" },
		Runner:          runner,
		GOOS:            "windows",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`, nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		CheckFunc: func(ctx context.Context) (DesktopCheckResult, error) {
			checkCalls.Add(1)
			return DesktopCheckResult{
				Available:         true,
				LatestVersion:     "0.1.4-beta",
				HasPlatformBundle: true,
				SchemaVersion:     release.DesktopSchemaVersionV2,
			}, nil
		},
	}

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	checker := NewDesktopUpdateChecker(du)
	checker.Now = func() time.Time { return now }

	st1 := checker.Get(context.Background(), false)
	if !st1.Available || st1.AppVersion != "0.1.3-beta" || st1.CLIVersion != "1.0.1" || st1.LatestVersion != "0.1.4-beta" || !st1.SelfUpdateSupported || st1.Error != "" {
		t.Fatalf("unexpected UpdateState: %+v", st1)
	}
	if st1.DownloadURL != DefaultDownloadPageURL {
		t.Fatalf("DownloadURL = %q, want %q", st1.DownloadURL, DefaultDownloadPageURL)
	}

	// Second call within 15m TTL hits cache.
	_ = checker.Get(context.Background(), false)
	if checkCalls.Load() != 1 {
		t.Fatalf("expected cached check (1 call), got %d", checkCalls.Load())
	}

	// force=true bypasses cache.
	_ = checker.Get(context.Background(), true)
	if checkCalls.Load() != 2 {
		t.Fatalf("expected forced check (2 calls), got %d", checkCalls.Load())
	}

	// Invalidate clears cache.
	checker.Invalidate()
	_ = checker.Get(context.Background(), false)
	if checkCalls.Load() != 3 {
		t.Fatalf("expected post-invalidate check (3 calls), got %d", checkCalls.Load())
	}

	// A failed check never reports Available=true and sends nobody to a download by hand.
	du.CheckFunc = func(ctx context.Context) (DesktopCheckResult, error) {
		return DesktopCheckResult{}, fmt.Errorf("%w: token=a4sx_tok_secret12345", release.ErrBadSignature)
	}
	stErr := checker.Get(context.Background(), true)
	if stErr.Available {
		t.Fatalf("error state must never report Available=true")
	}
	if !strings.HasSuffix(stErr.Error, TextCurrentVersionKeepsRunning) || strings.Contains(stErr.Error, "http") || !stErr.FailedCheck {
		t.Fatalf("a failed check must say so and name no address, got %+v", stErr)
	}
	if strings.Contains(stErr.Error, "a4sx_tok_secret12345") {
		t.Fatalf("error leaked secret token: %q", stErr.Error)
	}
}

func TestDesktopUpdaterApplyClassifiesOutcomesAndCleansStageDir(t *testing.T) {
	stateDir := t.TempDir()
	var seenStageDirs []string

	makeUpdater := func(fn func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error)) *DesktopUpdater {
		return &DesktopUpdater{
			AppVersionFn:    func() string { return "0.1.3-beta" },
			GOOS:            "windows",
			GOARCH:          "amd64",
			ExecPathFn:      func() (string, error) { return filepath.Join(stateDir, "bin", "a4sx-mesh.exe"), nil },
			WritableCheckFn: func(string) bool { return true },
			TrustedDirFn:    func(string) bool { return true },
			StateDir:        stateDir,
			ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
				seenStageDirs = append(seenStageDirs, stageDir)
				if _, err := os.Stat(stageDir); err != nil {
					t.Errorf("stageDir %q does not exist during Apply: %v", stageDir, err)
				}
				return fn(ctx, stageDir)
			},
		}
	}

	// 1. Schema v1 -> ActionStatusUpToDate (OK=true, no error).
	rV1 := makeUpdater(func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return nil, fmt.Errorf("%w: schema_version=1", release.ErrInvalidManifest)
	}).Apply(context.Background())
	if !rV1.OK || rV1.Status != ActionStatusUpToDate || rV1.Error != "" {
		t.Fatalf("schema v1 apply = %+v, want OK up_to_date with empty error", rV1)
	}

	// 2. Already current -> ActionStatusUpToDate.
	rCur := makeUpdater(func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return nil, release.ErrAlreadyCurrent
	}).Apply(context.Background())
	if !rCur.OK || rCur.Status != ActionStatusUpToDate {
		t.Fatalf("already current apply = %+v, want OK up_to_date", rCur)
	}

	// 3. Downgrade -> refused, no download by hand.
	rDown := makeUpdater(func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return nil, release.ErrDowngrade
	}).Apply(context.Background())
	if rDown.OK || rDown.Status != ActionStatusError || rDown.Data["failed_check"] != true || !strings.HasSuffix(rDown.Error, TextCurrentVersionKeepsRunning) || strings.Contains(rDown.Error, "http") {
		t.Fatalf("downgrade apply = %+v, want refused error without an address", rDown)
	}

	// 4. Signature failure -> current version still running, no download by hand.
	rSig := makeUpdater(func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return nil, release.ErrBadSignature
	}).Apply(context.Background())
	if rSig.OK || rSig.Status != ActionStatusError || !strings.Contains(rSig.Summary, "still running") || rSig.Data["failed_check"] != true || !strings.HasSuffix(rSig.Error, TextCurrentVersionKeepsRunning) || strings.Contains(rSig.Error, "http") {
		t.Fatalf("bad sig apply = %+v, want an error without an address", rSig)
	}

	// 5. Success -> ActionStatusOK with app_version.
	rOK := makeUpdater(func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return &install.DesktopV2UpdateAndApplyResult{
			Download: &install.DesktopUpdateResult{
				Version:    "1.0.1",
				AppVersion: "0.1.4-beta",
				Applied:    true,
			},
			Applied: &install.DesktopApplyResult{
				TargetPath:   filepath.Join(stateDir, "bin"),
				RelaunchPath: filepath.Join(stateDir, "bin", "a4sx-mesh.exe"),
			},
		}, nil
	}).Apply(context.Background())
	if !rOK.OK || rOK.Status != ActionStatusOK || rOK.Data["app_version"] != "0.1.4-beta" {
		t.Fatalf("success apply = %+v, want OK with app_version=0.1.4-beta", rOK)
	}

	// Every run used a distinct user-private staging dir and cleaned it up afterwards.
	uniq := map[string]bool{}
	for _, d := range seenStageDirs {
		if uniq[d] {
			t.Fatalf("stageDir reused across runs: %q", d)
		}
		uniq[d] = true
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("stageDir %q was not cleaned up after Apply", d)
		}
	}
	if len(uniq) != 5 {
		t.Fatalf("expected 5 unique stage dirs, got %d", len(uniq))
	}
}

func TestCleanupStaleDesktopStageDir(t *testing.T) {
	stateDir := t.TempDir()
	staleDir, err := createPrivateUpdateStageDir(stateDir)
	if err != nil {
		t.Fatalf("createPrivateUpdateStageDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, ".desktop-update-1.part"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	stageRoot := filepath.Dir(staleDir)
	unrelated := filepath.Join(stageRoot, "keep-me.txt")
	if err := os.WriteFile(unrelated, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := CleanupStaleDesktopStageDir(stateDir); err != nil {
		t.Fatalf("CleanupStaleDesktopStageDir: %v", err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale run-* dir %q to be removed, stat err=%v", staleDir, err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("expected unrelated file %q to be preserved, stat err=%v", unrelated, err)
	}
}

func TestDesktopUpdaterLinuxSymlinkCLIDisablesSelfUpdate(t *testing.T) {
	dir := t.TempDir()
	extTarget := filepath.Join(t.TempDir(), "a4sx-real")
	if err := os.WriteFile(extTarget, []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extTarget, filepath.Join(dir, "a4sx")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows host: %v", err)
		}
		t.Fatalf("os.Symlink: %v", err)
	}

	u := &DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.3-beta" },
		GOOS:            "linux",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return filepath.Join(dir, "a4sx-mesh"), nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
	}
	sup, reason := u.SelfUpdateCapability()
	if sup || reason != selfUpdateReasonUnsupported {
		t.Fatalf("linux with symlinked sibling a4sx = (%v, %q), want (false, %q)", sup, reason, selfUpdateReasonUnsupported)
	}
}

func TestDesktopUpdaterLinuxAppImageDisablesSelfUpdate(t *testing.T) {
	u := &DesktopUpdater{
		AppVersionFn:   func() string { return "0.1.6-beta" },
		GOOS:           "linux",
		GOARCH:         "amd64",
		ExecPathFn:     func() (string, error) { return "/tmp/.mount_a4sx-abc/usr/bin/a4sx-mesh", nil },
		AppImagePathFn: func() string { return "/home/alice/Applications/a4sx-mesh-0.1.6-x86_64.AppImage" },
		WritableCheckFn: func(string) bool {
			t.Fatal("WritableCheckFn must not be called when running inside an AppImage")
			return false
		},
		TrustedDirFn: func(string) bool {
			t.Fatal("TrustedDirFn must not be called when running inside an AppImage")
			return false
		},
	}

	sup, reason := u.SelfUpdateCapability()
	if sup || reason != selfUpdateReasonAppImage {
		t.Fatalf("linux AppImage SelfUpdateCapability = (%v, %q), want (false, %q)", sup, reason, selfUpdateReasonAppImage)
	}

	res := u.Apply(context.Background())
	if res.OK || res.Status != ActionStatusNotServed || !res.Unavailable {
		t.Fatalf("linux AppImage Apply = %+v, want not_served unavailable refusal", res)
	}
	if !strings.Contains(res.Error, selfUpdateReasonAppImage) || !strings.Contains(res.Error, DefaultDownloadPageURL) {
		t.Fatalf("linux AppImage Apply error %q missing reason or download URL", res.Error)
	}

	// Non-AppImage Linux still proceeds to normal trust/writability checks.
	dir := t.TempDir()
	uNon := &DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.6-beta" },
		GOOS:            "linux",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return filepath.Join(dir, "a4sx-mesh"), nil },
		AppImagePathFn:  func() string { return "" },
		WritableCheckFn: func(string) bool { return false },
		TrustedDirFn:    func(string) bool { return true },
	}
	supNon, reasonNon := uNon.SelfUpdateCapability()
	if supNon || reasonNon != selfUpdateReasonNotWritable {
		t.Fatalf("non-AppImage linux SelfUpdateCapability = (%v, %q), want (false, %q)", supNon, reasonNon, selfUpdateReasonNotWritable)
	}
}

func TestFormatDesktopUpdateErrorDiskFullNetworkAndNeutral(t *testing.T) {
	// 1. Disk full (ENOSPC & disk-full text).
	for _, err := range []error{
		syscall.ENOSPC,
		fmt.Errorf("write failed: %w", syscall.ENOSPC),
		errors.New("write staging file: no space left on device"),
		errors.New("There is not enough space on the disk"),
		errors.New("Es ist nicht genügend Speicherplatz auf dem Datenträger vorhanden"),
		errors.New("Der Datenträger ist voll"),
	} {
		msg := faultOf(err).sentence()
		if !strings.Contains(msg, "There isn't enough free space for the update.") || !strings.Contains(msg, DefaultDownloadPageURL) {
			t.Errorf("disk-full format(%v) = %q", err, msg)
		}
	}

	// 2. Real network errors -> "Couldn't reach the update server."
	for _, err := range []error{
		&net.DNSError{Err: "no such host", Name: "session-exchange.com"},
		io.ErrUnexpectedEOF,
		io.EOF,
	} {
		msg := faultOf(err).sentence()
		if !strings.Contains(msg, "Couldn't reach the update server.") || !strings.Contains(msg, DefaultDownloadPageURL) {
			t.Errorf("network format(%v) = %q", err, msg)
		}
	}

	// 3. Unknown error -> "The update couldn't be finished." (never falsely says network unreachable),
	// and it counts as a failed check: no download by hand.
	msg := faultOf(errors.New("unexpected internal failure")).sentence()
	if msg != "The update couldn't be finished. "+TextCurrentVersionKeepsRunning {
		t.Errorf("neutral format = %q", msg)
	}
	if strings.Contains(msg, "Couldn't reach") {
		t.Errorf("neutral error must not falsely claim network failure: %q", msg)
	}
}

func TestRecoverAndCleanupDesktopOldFilesCrashRecoveryAndSafety(t *testing.T) {
	t.Run("windows_safety_recovery_and_cleanup", func(t *testing.T) {
		parent := t.TempDir()
		dir := filepath.Join(parent, "install")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		execPath := filepath.Join(dir, "a4sx-mesh.exe")

		// Foreign user files/dirs & 8-hex dates that MUST ALL SURVIVE UNTOUCHED.
		foreignDir := filepath.Join(dir, "my-project.old.20261222")
		if err := os.MkdirAll(foreignDir, 0o700); err != nil {
			t.Fatal(err)
		}
		foreignNested := filepath.Join(foreignDir, "notes.txt")
		if err := os.WriteFile(foreignNested, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		foreignFile := filepath.Join(dir, "taxes.xlsx.old.20251231")
		if err := os.WriteFile(foreignFile, []byte("2025 taxes"), 0o600); err != nil {
			t.Fatal(err)
		}
		eightHexMesh := filepath.Join(dir, "a4sx-mesh.exe.old.20261222")
		if err := os.WriteFile(eightHexMesh, []byte("keep-8-hex"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Present originals + 16-hex backups -> backups MUST be removed cleanly.
		if err := os.WriteFile(execPath, []byte("mesh-v2"), 0o700); err != nil {
			t.Fatal(err)
		}
		meshOld16 := filepath.Join(dir, "a4sx-mesh.exe.old.0123456789abcdef")
		if err := os.WriteFile(meshOld16, []byte("mesh-v1"), 0o700); err != nil {
			t.Fatal(err)
		}
		wdExe := filepath.Join(dir, "a4sx-watchdog.exe")
		if err := os.WriteFile(wdExe, []byte("wd-v2"), 0o700); err != nil {
			t.Fatal(err)
		}
		wdOld16 := filepath.Join(dir, "a4sx-watchdog.exe.old.fedcba9876543210")
		if err := os.WriteFile(wdOld16, []byte("wd-v1"), 0o700); err != nil {
			t.Fatal(err)
		}

		// Step A crash recovery: missing a4sx.exe + EXACTLY ONE 16-hex backup -> MUST rename back to a4sx.exe!
		cliExe := filepath.Join(dir, "a4sx.exe")
		cliOld16 := filepath.Join(dir, "a4sx.exe.old.abcdef0123456789")
		if err := os.WriteFile(cliOld16, []byte("cli-recovered"), 0o700); err != nil {
			t.Fatal(err)
		}

		// Ambiguous missing original: missing a4sx-ipc-proxy.exe + TWO 16-hex backups -> NEITHER deleted!
		proxyOld1 := filepath.Join(dir, "a4sx-ipc-proxy.exe.old.1111111111111111")
		proxyOld2 := filepath.Join(dir, "a4sx-ipc-proxy.exe.old.2222222222222222")
		if err := os.WriteFile(proxyOld1, []byte("proxy-1"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(proxyOld2, []byte("proxy-2"), 0o700); err != nil {
			t.Fatal(err)
		}

		// Stale stage dir in parent + stale write probe in install dir -> MUST be removed; 8-hex stage kept.
		staleStage := filepath.Join(parent, ".a4sx-desktop-stage-0123456789abcdef")
		if err := os.MkdirAll(staleStage, 0o700); err != nil {
			t.Fatal(err)
		}
		staleProbe := filepath.Join(dir, ".a4sx-write-probe-99999")
		if err := os.WriteFile(staleProbe, []byte(""), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := RecoverAndCleanupDesktopOldFiles(execPath, "windows"); err != nil {
			t.Fatalf("RecoverAndCleanupDesktopOldFiles: %v", err)
		}

		// Verify foreign & 8-hex entries survived untouched.
		for _, kept := range []string{foreignNested, foreignFile, eightHexMesh, execPath, wdExe, proxyOld1, proxyOld2} {
			if _, err := os.Stat(kept); err != nil {
				t.Errorf("expected %q to survive untouched, stat err=%v", kept, err)
			}
		}
		// Verify a4sx.exe recovered from single backup.
		gotCLI, err := os.ReadFile(cliExe)
		if err != nil || string(gotCLI) != "cli-recovered" {
			t.Errorf("expected a4sx.exe recovered from single 16-hex backup, got %q (err=%v)", string(gotCLI), err)
		}
		if _, err := os.Stat(cliOld16); !os.IsNotExist(err) {
			t.Errorf("expected recovered backup %q to have been renamed away", cliOld16)
		}
		// Verify stale backups & staging artifacts removed.
		for _, gone := range []string{meshOld16, wdOld16, staleStage, staleProbe} {
			if _, err := os.Stat(gone); !os.IsNotExist(err) {
				t.Errorf("expected %q to be removed, stat err=%v", gone, err)
			}
		}
	})

	t.Run("darwin_bundle_recovery_cleanup_and_decoy_safety", func(t *testing.T) {
		appsDir := t.TempDir()
		bundlePath := filepath.Join(appsDir, install.DefaultMacAppDirName)
		execPath := filepath.Join(bundlePath, "Contents", "MacOS", install.DefaultMacExecutable)

		// 1. Crash recovery: a4sx Mesh.app missing + 1 valid backup containing Contents/MacOS/a4sx-mesh -> recovered!
		oldBundle := bundlePath + ".old.0123456789abcdef"
		if err := os.MkdirAll(filepath.Join(oldBundle, "Contents", "MacOS"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(oldBundle, "Contents", "MacOS", install.DefaultMacExecutable), []byte("mac-recovered"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := RecoverAndCleanupDesktopOldFiles(execPath, "darwin"); err != nil {
			t.Fatalf("darwin recovery: %v", err)
		}
		got, err := os.ReadFile(execPath)
		if err != nil || string(got) != "mac-recovered" {
			t.Fatalf("expected macOS bundle recovered, got %q (err=%v)", string(got), err)
		}

		// 2. Present bundle + valid 16-hex backup -> removed; decoy dir without Contents/MacOS/a4sx-mesh -> kept!
		oldBundle2 := bundlePath + ".old.abcdef0123456789"
		if err := os.MkdirAll(filepath.Join(oldBundle2, "Contents", "MacOS"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(oldBundle2, "Contents", "MacOS", install.DefaultMacExecutable), []byte("mac-old"), 0o755); err != nil {
			t.Fatal(err)
		}
		decoyDir := bundlePath + ".old.1122334455667788"
		if err := os.MkdirAll(decoyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(decoyDir, "keep.txt"), []byte("user"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := RecoverAndCleanupDesktopOldFiles(execPath, "darwin"); err != nil {
			t.Fatalf("darwin cleanup: %v", err)
		}
		if _, err := os.Stat(oldBundle2); !os.IsNotExist(err) {
			t.Errorf("expected valid old macOS bundle %q removed", oldBundle2)
		}
		if _, err := os.Stat(filepath.Join(decoyDir, "keep.txt")); err != nil {
			t.Errorf("decoy dir without Contents/MacOS/a4sx-mesh MUST survive untouched, err=%v", err)
		}

		// 3. Stop directly after atomic RENAME_SWAP (before staging dir removal):
		// NEW bundle is live at a4sx Mesh.app, OLD bundle sits in .a4sx-desktop-stage-<16-hex>.
		// Startup recovery MUST delete .a4sx-desktop-stage-<16-hex> and leave a4sx Mesh.app intact.
		if err := os.WriteFile(execPath, []byte("mac-new-v2"), 0o755); err != nil {
			t.Fatal(err)
		}
		leftoverStage := filepath.Join(appsDir, ".a4sx-desktop-stage-0123456789abcdef")
		oldInStage := filepath.Join(leftoverStage, install.DefaultMacAppDirName, "Contents", "MacOS")
		if err := os.MkdirAll(oldInStage, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(oldInStage, install.DefaultMacExecutable), []byte("mac-old-v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := RecoverAndCleanupDesktopOldFiles(execPath, "darwin"); err != nil {
			t.Fatalf("darwin post-swap stage cleanup: %v", err)
		}
		if _, err := os.Lstat(leftoverStage); !os.IsNotExist(err) {
			t.Errorf("expected post-swap leftover stage dir %q removed, stat err=%v", leftoverStage, err)
		}
		gotLive, err := os.ReadFile(execPath)
		if err != nil || string(gotLive) != "mac-new-v2" {
			t.Errorf("expected live macOS bundle intact after stage cleanup, got %q (err=%v)", string(gotLive), err)
		}
	})

	t.Run("symlink_backup_is_skipped", func(t *testing.T) {
		dir := t.TempDir()
		execPath := filepath.Join(dir, "a4sx-mesh")
		if err := os.WriteFile(execPath, []byte("v2"), 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "victim.txt")
		if err := os.WriteFile(outside, []byte("do-not-delete"), 0o600); err != nil {
			t.Fatal(err)
		}
		symOld := filepath.Join(dir, "a4sx-mesh.old.0123456789abcdef")
		if err := os.Symlink(outside, symOld); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on Windows host: %v", err)
			}
			t.Fatalf("os.Symlink: %v", err)
		}
		if err := RecoverAndCleanupDesktopOldFiles(execPath, "linux"); err != nil {
			t.Fatalf("RecoverAndCleanupDesktopOldFiles: %v", err)
		}
		if _, err := os.Lstat(symOld); err != nil {
			t.Errorf("symlink backup must be skipped, not deleted: %v", err)
		}
		if _, err := os.Stat(outside); err != nil {
			t.Errorf("symlink target must survive: %v", err)
		}
	})
}

func TestValidateDesktopArchiveTopLevelAllowlist(t *testing.T) {
	writeZip := func(names ...string) string {
		p := filepath.Join(t.TempDir(), "test.zip")
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, n := range names {
			w, err := zw.Create(n)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte("x"))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeTarGz := func(names ...string) string {
		p := filepath.Join(t.TempDir(), "test.tar.gz")
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, n := range names {
			hdr := &tar.Header{Name: n, Mode: 0o755, Size: 1, Typeflag: tar.TypeReg}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			_, _ = tw.Write([]byte("x"))
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Windows: allowed set (including optional a4sx-recover.exe skipped by ApplyDesktopUpdate) passes; README.txt / LICENSE refused.
	if err := ValidateDesktopArchiveTopLevel(writeZip("a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-recover.exe"), "windows"); err != nil {
		t.Fatalf("valid windows zip rejected: %v", err)
	}
	for _, extra := range []string{"README.txt", "LICENSE", "sub/a4sx-mesh.exe"} {
		err := ValidateDesktopArchiveTopLevel(writeZip("a4sx-mesh.exe", extra), "windows")
		if !errors.Is(err, ErrDesktopArchiveDisallowedEntry) {
			t.Fatalf("windows zip with %q expected ErrDesktopArchiveDisallowedEntry, got %v", extra, err)
		}
	}

	// macOS: only a4sx Mesh.app passes; extra top-level README.txt refused.
	if err := ValidateDesktopArchiveTopLevel(writeTarGz("a4sx Mesh.app/Contents/Info.plist", "a4sx Mesh.app/Contents/MacOS/a4sx-mesh"), "darwin"); err != nil {
		t.Fatalf("valid darwin tar.gz rejected: %v", err)
	}
	if err := ValidateDesktopArchiveTopLevel(writeTarGz("a4sx Mesh.app/Contents/Info.plist", "README.txt"), "darwin"); !errors.Is(err, ErrDesktopArchiveDisallowedEntry) {
		t.Fatalf("darwin tar.gz with README.txt expected ErrDesktopArchiveDisallowedEntry, got %v", err)
	}

	// Linux: allowed set (including optional a4sx-recover skipped by ApplyDesktopUpdate) passes; LICENSE refused.
	if err := ValidateDesktopArchiveTopLevel(writeTarGz("a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog", "a4sx-recover"), "linux"); err != nil {
		t.Fatalf("valid linux tar.gz rejected: %v", err)
	}
	if err := ValidateDesktopArchiveTopLevel(writeTarGz("a4sx-mesh", "LICENSE"), "linux"); !errors.Is(err, ErrDesktopArchiveDisallowedEntry) {
		t.Fatalf("linux tar.gz with LICENSE expected ErrDesktopArchiveDisallowedEntry, got %v", err)
	}
}

func TestDesktopUpdaterSharedFolderDisablesSelfUpdate(t *testing.T) {
	const wantReason = "The app can't update itself here, because other users of this computer can change this folder."
	if MsgSelfUpdateSharedFolder != wantReason {
		t.Fatalf("MsgSelfUpdateSharedFolder = %q, want verbatim texts-desktop-updater-2 %q", MsgSelfUpdateSharedFolder, wantReason)
	}

	t.Run("mock_untrusted_folder_checks_feed_with_self_update_off_and_refuses_apply", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			goos     string
			goarch   string
			execPath string
		}{
			{"windows", "windows", "amd64", `C:\Users\Public\a4sx\a4sx-mesh.exe`},
			{"linux", "linux", "amd64", "/tmp/a4sx/a4sx-mesh"},
			{"darwin", "darwin", "arm64", "/Users/Shared/a4sx Mesh.app/Contents/MacOS/a4sx-mesh"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var checkHits, applyHits, writeProbes atomic.Int32
				stateDir := t.TempDir()
				u := &DesktopUpdater{
					AppVersionFn: func() string { return "0.1.3-beta" },
					GOOS:         tc.goos,
					GOARCH:       tc.goarch,
					ExecPathFn:   func() (string, error) { return tc.execPath, nil },
					TrustedDirFn: func(string) bool { return false },
					WritableCheckFn: func(string) bool {
						writeProbes.Add(1)
						return true
					},
					StateDir: stateDir,
					CheckFunc: func(ctx context.Context) (DesktopCheckResult, error) {
						checkHits.Add(1)
						return DesktopCheckResult{Available: true, LatestVersion: "0.1.4-beta", HasPlatformBundle: true}, nil
					},
					ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
						applyHits.Add(1)
						return nil, errors.New("apply must never run in shared folder")
					},
				}

				sup, reason := u.SelfUpdateCapability()
				if sup || reason != wantReason {
					t.Fatalf("SelfUpdateCapability() = (%v, %q), want (false, %q)", sup, reason, wantReason)
				}
				if writeProbes.Load() != 0 {
					t.Fatalf("must not create write-probe file in untrusted shared folder, got %d probes", writeProbes.Load())
				}

				st := u.Check(context.Background())
				if !st.Available || st.LatestVersion != "0.1.4-beta" || st.SelfUpdateSupported || st.SelfUpdateReason != wantReason || st.Error != "" {
					t.Fatalf("Check() = %+v, want Available=true LatestVersion=0.1.4-beta SelfUpdateSupported=false Reason=%q", st, wantReason)
				}
				if checkHits.Load() != 1 {
					t.Fatalf("Check() must still query feed in shared folder so users learn about new versions, got %d hits", checkHits.Load())
				}

				res := u.Apply(context.Background())
				if res.OK || res.Status != ActionStatusNotServed || !res.Unavailable || res.Summary != wantReason || res.Error != wantReason {
					t.Fatalf("Apply() = %+v, want hard refusal with verbatim texts-desktop-updater-2", res)
				}
				if applyHits.Load() != 0 {
					t.Fatalf("Apply() must NOT download/stage/swap in shared folder, got %d apply calls", applyHits.Load())
				}
				if _, err := os.Stat(filepath.Join(stateDir, "desktop-update-stage")); !os.IsNotExist(err) {
					t.Fatalf("Apply() must not create staging directory when refusing shared folder")
				}
			})
		}
	})

	t.Run("real_os_permissions_shared_refused_and_private_allowed", func(t *testing.T) {
		goos := runtime.GOOS
		goarch := runtime.GOARCH
		if _, err := install.DesktopArtifactKeysForPlatform(goos, goarch); err != nil {
			goarch = "amd64"
		}
		exeName := "a4sx-mesh"
		if goos == "windows" {
			exeName = "a4sx-mesh.exe"
		}

		// 1. Real world-writable folder (Windows Everyone FA DACL / Unix 0777) -> refused!
		sharedDir := filepath.Join(t.TempDir(), "shared-app")
		if goos == "darwin" {
			sharedDir = filepath.Join(sharedDir, "a4sx Mesh.app", "Contents", "MacOS")
		}
		if err := os.MkdirAll(sharedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sharedExe := filepath.Join(sharedDir, exeName)
		if err := os.WriteFile(sharedExe, []byte("old-app"), 0o700); err != nil {
			t.Fatal(err)
		}
		if goos == "darwin" {
			makeWorldWritableTestDir(t, filepath.Dir(filepath.Dir(filepath.Dir(sharedDir))))
		} else {
			makeWorldWritableTestDir(t, sharedDir)
		}

		var sharedFeedHits, sharedApplyHits atomic.Int32
		sharedUpdater := &DesktopUpdater{
			AppVersionFn: func() string { return "0.1.3-beta" },
			GOOS:         goos,
			GOARCH:       goarch,
			ExecPathFn:   func() (string, error) { return sharedExe, nil },
			StateDir:     t.TempDir(),
			CheckFunc: func(ctx context.Context) (DesktopCheckResult, error) {
				sharedFeedHits.Add(1)
				return DesktopCheckResult{Available: true, LatestVersion: "0.1.4-beta", HasPlatformBundle: true}, nil
			},
			ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
				sharedApplyHits.Add(1)
				return nil, nil
			},
		}
		stShared := sharedUpdater.Check(context.Background())
		if !stShared.Available || stShared.LatestVersion != "0.1.4-beta" || stShared.SelfUpdateSupported || stShared.SelfUpdateReason != wantReason || stShared.Error != "" {
			t.Fatalf("shared folder Check() = %+v, want Available=true SelfUpdateSupported=false with verbatim texts-desktop-updater-2", stShared)
		}
		if sharedFeedHits.Load() != 1 {
			t.Fatalf("shared folder Check() must still check feed, got %d hits", sharedFeedHits.Load())
		}
		resShared := sharedUpdater.Apply(context.Background())
		if resShared.OK || resShared.Error != wantReason || sharedApplyHits.Load() != 0 {
			t.Fatalf("shared folder Apply() = %+v (applyHits=%d), want hard refusal", resShared, sharedApplyHits.Load())
		}

		// 2. Real private user-owned folder -> normal check & apply work unchanged!
		privBase := t.TempDir()
		makePrivateTestDir(t, privBase)
		privDir := filepath.Join(privBase, "private-app")
		if goos == "darwin" {
			bundleRoot := filepath.Join(privBase, "a4sx Mesh.app")
			privDir = filepath.Join(bundleRoot, "Contents", "MacOS")
			if err := os.MkdirAll(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			makePrivateTestDir(t, bundleRoot)
		} else {
			if err := os.MkdirAll(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			makePrivateTestDir(t, privDir)
		}
		privExe := filepath.Join(privDir, exeName)
		if err := os.WriteFile(privExe, []byte("old-app"), 0o700); err != nil {
			t.Fatal(err)
		}

		var privFeedHits, privApplyHits atomic.Int32
		privUpdater := &DesktopUpdater{
			AppVersionFn: func() string { return "0.1.3-beta" },
			GOOS:         goos,
			GOARCH:       goarch,
			ExecPathFn:   func() (string, error) { return privExe, nil },
			StateDir:     t.TempDir(),
			CheckFunc: func(ctx context.Context) (DesktopCheckResult, error) {
				privFeedHits.Add(1)
				return DesktopCheckResult{Available: true, LatestVersion: "0.1.4-beta", HasPlatformBundle: true, SchemaVersion: release.DesktopSchemaVersionV2}, nil
			},
			ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
				privApplyHits.Add(1)
				return &install.DesktopV2UpdateAndApplyResult{
					Download: &install.DesktopUpdateResult{Version: "1.0.1", AppVersion: "0.1.4-beta", Applied: true},
					Applied:  &install.DesktopApplyResult{TargetPath: privDir, RelaunchPath: privExe},
				}, nil
			},
		}
		stPriv := privUpdater.Check(context.Background())
		if !stPriv.Available || !stPriv.SelfUpdateSupported || stPriv.SelfUpdateReason != "" || privFeedHits.Load() != 1 {
			t.Fatalf("private folder Check() = %+v (hits=%d), want normal available update", stPriv, privFeedHits.Load())
		}
		resPriv := privUpdater.Apply(context.Background())
		if !resPriv.OK || resPriv.Status != ActionStatusOK || privApplyHits.Load() != 1 {
			t.Fatalf("private folder Apply() = %+v (hits=%d), want OK", resPriv, privApplyHits.Load())
		}
	})
}

func TestRecoverAndCleanupDesktopOldFilesGatedOnCanCleanupPrev(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("LOCALAPPDATA", stateRoot)
	v1Path := install.ResolveDesktopJournalPath()

	dir := filepath.Join(t.TempDir(), "install")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	bins := []string{"a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"}
	entries := make([]updatejournal.FileEntry, 0, len(bins))
	prevPaths := make([]string, 0, len(bins))
	for _, b := range bins {
		live := filepath.Join(dir, b)
		prev := filepath.Join(dir, b+".prev.0123456789abcdef")
		if err := os.WriteFile(live, []byte("new-"+b), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prev, []byte("old-"+b), 0o755); err != nil {
			t.Fatal(err)
		}
		prevHash, err := updatejournal.HashFileNoFollow(prev)
		if err != nil {
			t.Fatal(err)
		}
		liveHash, err := updatejournal.HashFileNoFollow(live)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, updatejournal.FileEntry{
			RelPath:      b,
			PrevRelPath:  b + ".prev.0123456789abcdef",
			PrevSHA256:   prevHash,
			TargetSHA256: liveHash,
		})
		prevPaths = append(prevPaths, prev)
	}

	if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   v1Path,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    dir,
		TargetVersion: "0.1.6",
		PrevVersion:   "0.1.5",
		Files:         entries,
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}

	execPath := filepath.Join(dir, "a4sx-mesh")
	// While pending_verify, RecoverAndCleanupDesktopOldFiles MUST leave all 4 .prev.<16-hex> backups intact!
	if err := RecoverAndCleanupDesktopOldFiles(execPath, "linux"); err != nil {
		t.Fatalf("RecoverAndCleanupDesktopOldFiles(pending): %v", err)
	}
	for _, p := range prevPaths {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %s retained while pending_verify: %v", p, err)
		}
	}

	// Once ConfirmHealthy commits, RecoverAndCleanupDesktopOldFiles deletes all 4 stale .prev.<16-hex> backups.
	committed, _, err := updatejournal.ConfirmHealthy(v1Path, 15*time.Second, 10*time.Second)
	if err != nil || !committed {
		t.Fatalf("ConfirmHealthy = (%v, %v), want (true, nil)", committed, err)
	}
	if err := RecoverAndCleanupDesktopOldFiles(execPath, "linux"); err != nil {
		t.Fatalf("RecoverAndCleanupDesktopOldFiles(committed): %v", err)
	}
	for _, p := range prevPaths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s deleted after commit, stat err=%v", p, err)
		}
	}
}

func TestDesktopUpdaterBackgroundCheckSkipsBadVersionWhileManualAllowsRetry(t *testing.T) {
	stateDir := t.TempDir()
	installDir := t.TempDir()
	binPath := filepath.Join(installDir, "a4sx-mesh")
	prevPath := binPath + ".prev.0123456789abcdef"
	if err := os.WriteFile(binPath, []byte("broken-v0.1.6-beta"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevPath, []byte("good-v0.1.5-beta"), 0o700); err != nil {
		t.Fatal(err)
	}
	prevSHA, err := updatejournal.HashFileNoFollow(prevPath)
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := updatejournal.HashFileNoFollow(binPath)
	if err != nil {
		t.Fatal(err)
	}

	jPath := DesktopJournalPath(stateDir)
	if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   jPath,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.1.6-beta",
		PrevVersion:   "0.1.5-beta",
		Files: []updatejournal.FileEntry{{
			RelPath:      "a4sx-mesh",
			PrevRelPath:  "a4sx-mesh.prev.0123456789abcdef",
			PrevSHA256:   prevSHA,
			TargetSHA256: targetSHA,
		}},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	if _, err := updatejournal.ExecuteRollback(jPath, "crash_loop"); err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}

	servedVer := "0.1.6-beta"
	du := &DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.5-beta" },
		GOOS:            "linux",
		GOARCH:          "amd64",
		StateDir:        stateDir,
		ExecPathFn:      func() (string, error) { return binPath, nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		CheckFunc: func(context.Context) (DesktopCheckResult, error) {
			return DesktopCheckResult{
				Available:         true,
				LatestVersion:     servedVer,
				ArtifactSHA256:    strings.Repeat("b", 64),
				HasPlatformBundle: true,
				SchemaVersion:     release.DesktopSchemaVersionV2,
			}, nil
		},
	}

	// 1. Periodic background check (Check / UpdateChecker.Get(force=false)) MUST skip bad_versions target.
	checker := NewDesktopUpdateChecker(du)
	bgState := checker.Get(context.Background(), false)
	if bgState.Available {
		t.Fatalf("background check must skip bad_versions target 0.1.6-beta, got Available=true: %+v", bgState)
	}
	if bgState.Error != "" {
		t.Fatalf("background skip should not report error: %+v", bgState)
	}
	if exp := du.snapshotLastChecked(); exp.hasCheck {
		t.Fatalf("background skip must clear lastChecked, got %+v", exp)
	}

	// 2. Explicit manual check (CheckManual / UpdateChecker.Get(force=true)) MUST surface 0.1.6-beta for retry.
	manualState := checker.Get(context.Background(), true)
	if !manualState.Available || manualState.LatestVersion != "0.1.6-beta" {
		t.Fatalf("manual check should surface 0.1.6-beta for explicit retry, got %+v", manualState)
	}

	// 3. A newer release (0.1.7-beta, NOT in bad_versions) IS surfaced by background check immediately.
	servedVer = "0.1.7-beta"
	checker.Invalidate()
	newerState := checker.Get(context.Background(), false)
	if !newerState.Available || newerState.LatestVersion != "0.1.7-beta" {
		t.Fatalf("background check must surface non-bad 0.1.7-beta, got %+v", newerState)
	}
}

func TestDesktopUpdaterBuildApplyOptionsPlumbsVersionsJournalAndBadVersionPolicy(t *testing.T) {
	stateDir := t.TempDir()
	staged := &install.DesktopUpdateResult{
		Version:    "1.0.2",
		AppVersion: "0.1.6-beta",
		StagedPath: filepath.Join(t.TempDir(), "desktop-bundle.zip"),
		Artifact: release.DesktopArtifact{
			SHA256: strings.Repeat("c", 64),
			Size:   12345,
		},
	}

	// Manual DesktopUpdater (Automatic=false): passes explicit PrevVersion, TargetVersion, JournalPath, ReleaseFloor, AllowBadVersion=true.
	manual := &DesktopUpdater{
		StateDir:     stateDir,
		ReleaseFloor: "0.1.4-beta",
		Automatic:    false,
	}
	ao := manual.buildApplyOptions("/target", "/target/a4sx-mesh", "v0.1.5-beta", staged)
	if ao.PrevVersion != "0.1.5-beta" || ao.TargetVersion != "0.1.6-beta" {
		t.Fatalf("versions = %q -> %q, want 0.1.5-beta -> 0.1.6-beta", ao.PrevVersion, ao.TargetVersion)
	}
	if ao.JournalPath != DesktopJournalPath(stateDir) {
		t.Fatalf("JournalPath = %q, want %q", ao.JournalPath, DesktopJournalPath(stateDir))
	}
	if ao.TargetReleaseFloor != "0.1.4-beta" {
		t.Fatalf("TargetReleaseFloor = %q, want 0.1.4-beta", ao.TargetReleaseFloor)
	}
	if !ao.AllowBadVersion {
		t.Fatalf("manual Apply must set AllowBadVersion=true")
	}
	if ao.ArchivePath != staged.StagedPath || ao.ExpectedSHA256 != staged.Artifact.SHA256 || ao.ExpectedSize != staged.Artifact.Size {
		t.Fatalf("archive metadata not plumbed: %+v", ao)
	}

	// Automatic DesktopUpdater (Automatic=true): sets AllowBadVersion=false.
	auto := &DesktopUpdater{
		StateDir:  stateDir,
		Automatic: true,
	}
	aoAuto := auto.buildApplyOptions("/target", "/target/a4sx-mesh", "0.1.5-beta", staged)
	if aoAuto.AllowBadVersion {
		t.Fatalf("automatic Apply must set AllowBadVersion=false")
	}
}

func TestSanitizeWhatsNew(t *testing.T) {
	longClean := strings.Repeat("word ", 70) // 350 bytes, 350 runes (> 280, <= 512)
	gotLong := sanitizeWhatsNew([]byte(longClean))
	if gotLong == "" {
		t.Fatal("expected truncated summary for 350-rune input, got empty")
	}
	if len([]rune(gotLong)) > MaxDesktopNotesRunes {
		t.Fatalf("rune len = %d > %d: %q", len([]rune(gotLong)), MaxDesktopNotesRunes, gotLong)
	}
	if !strings.HasSuffix(gotLong, "…") {
		t.Fatalf("expected trailing ellipsis, got %q", gotLong)
	}

	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "empty", raw: nil, want: ""},
		{name: "whitespace_only", raw: []byte("  \r\n\t  "), want: ""},
		{name: "over_512_bytes", raw: bytes.Repeat([]byte("a"), MaxDesktopNotesBytes+1), want: ""},
		{name: "invalid_utf8", raw: []byte{0xff, 0xfe, 'h', 'i'}, want: ""},
		{name: "one_sentence", raw: []byte("Fixes slow startup."), want: "Fixes slow startup."},
		{name: "two_sentences", raw: []byte("Fixes slow startup. Keeps your cells running."), want: "Fixes slow startup. Keeps your cells running."},
		{name: "three_sentences_capped", raw: []byte("First sentence. Second sentence. Third sentence."), want: "First sentence. Second sentence."},
		{name: "semver_not_split", raw: []byte("Fixes bug in 0.1.7 startup. Adds better status in v1.2.3 today. Drop third."), want: "Fixes bug in 0.1.7 startup. Adds better status in v1.2.3 today."},
		{name: "bang_and_question", raw: []byte("Faster startup! Ready to try? Ignored third."), want: "Faster startup! Ready to try?"},
		{name: "no_terminator", raw: []byte("Improves stability across restarts"), want: "Improves stability across restarts"},
		{name: "control_and_bidi_stripped", raw: []byte("Fixes\x00\x1b\x7f\u202e\u2066\u200f\u061c startup.\r\n\t  Keeps   cells running."), want: "Fixes startup. Keeps cells running."},
		{name: "html_kept_inert", raw: []byte("<script>alert(1)</script> First. Second. Third."), want: "<script>alert(1)</script> First. Second."},
		{name: "exact_512_bytes_valid", raw: []byte(strings.Repeat("a", MaxDesktopNotesBytes)), want: func() string {
			return strings.Repeat("a", MaxDesktopNotesRunes-1) + "…"
		}()},
		{name: "only_controls", raw: []byte("\x00\x07\u202e\u2066"), want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeWhatsNew(tc.raw); got != tc.want {
				t.Fatalf("sanitizeWhatsNew(%q) = %q, want %q", string(tc.raw), got, tc.want)
			}
		})
	}
}
