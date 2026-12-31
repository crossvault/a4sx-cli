package install

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type memLaunchAgentRunner struct {
	bootstrapped map[string]string // label -> plistPath
	bootedOut    []string
	printed      map[string]string
	failBoot     error
	failBootout  error
}

func newMemLaunchAgentRunner() *memLaunchAgentRunner {
	return &memLaunchAgentRunner{
		bootstrapped: map[string]string{},
		printed:      map[string]string{},
	}
}

func (r *memLaunchAgentRunner) Bootstrap(plistPath, label string) error {
	if r.failBoot != nil {
		return r.failBoot
	}
	r.bootstrapped[label] = plistPath
	r.printed[label] = "gui/502/" + label + " = { state = running; }"
	return nil
}

func (r *memLaunchAgentRunner) Bootout(label, _ string) error {
	if r.failBootout != nil {
		return r.failBootout
	}
	delete(r.bootstrapped, label)
	delete(r.printed, label)
	r.bootedOut = append(r.bootedOut, label)
	return nil
}

func (r *memLaunchAgentRunner) Print(label string) (string, error) {
	if out, ok := r.printed[label]; ok {
		return out, nil
	}
	return "", errors.New("not loaded")
}

func TestBuildLaunchAgentPlistXMLDeterministicAndValid(t *testing.T) {
	spec := LaunchAgentSpec{
		ProgramArguments: []string{
			"/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx",
			"orchestrate",
		},
		WorkingDirectory:  "/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS",
		StandardOutPath:   "/Users/alice/Library/Logs/a4sx/watchdog.out.log",
		StandardErrorPath: "/Users/alice/Library/Logs/a4sx/watchdog.err.log",
		EnvironmentVariables: map[string]string{
			"A4SX_START_HIDDEN": "1",
			"A4SX_CHANNEL":      "stable&prod",
		},
	}

	b1, err := BuildLaunchAgentPlistXML(spec)
	if err != nil {
		t.Fatalf("BuildLaunchAgentPlistXML #1: %v", err)
	}
	b2, err := BuildLaunchAgentPlistXML(spec)
	if err != nil {
		t.Fatalf("BuildLaunchAgentPlistXML #2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("BuildLaunchAgentPlistXML output is not deterministic")
	}
	assertValidXML(t, b1)

	text := string(b1)
	for _, want := range []string{
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
		"<key>Label</key>\n\t<string>com.crossvault.a4sx.watchdog</string>",
		"<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>",
		"<key>ProcessType</key>\n\t<string>Interactive</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>",
		"<key>ThrottleInterval</key>\n\t<integer>10</integer>",
		"<string>/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx</string>",
		"<string>orchestrate</string>",
		"<key>StandardOutPath</key>\n\t<string>/Users/alice/Library/Logs/a4sx/watchdog.out.log</string>",
		"<key>StandardErrorPath</key>\n\t<string>/Users/alice/Library/Logs/a4sx/watchdog.err.log</string>",
		"<key>A4SX_CHANNEL</key>\n\t\t<string>stable&amp;prod</string>",
		"<key>A4SX_START_HIDDEN</key>\n\t\t<string>1</string>",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("LaunchAgent plist missing %q\ngot:\n%s", want, text)
		}
	}

	// Custom test label & KeepAliveAlways + RunAtLoad=false (a4sx-mesh + a4sx-ipc-proxy also allowed).
	spec2 := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.verify",
		ProgramArguments: []string{"/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", "--hidden"},
		RunAtLoad:        BoolPtr(false),
		KeepAlive:        KeepAliveAlways,
		ThrottleInterval: 5,
	}
	b3, err := BuildLaunchAgentPlistXML(spec2)
	if err != nil {
		t.Fatalf("BuildLaunchAgentPlistXML custom test label: %v", err)
	}
	assertValidXML(t, b3)
	text3 := string(b3)
	if !strings.Contains(text3, "<string>com.crossvault.a4sx.test.verify</string>") ||
		!strings.Contains(text3, "<key>KeepAlive</key>\n\t<true/>") ||
		!strings.Contains(text3, "<key>RunAtLoad</key>\n\t<false/>") ||
		!strings.Contains(text3, "<key>ThrottleInterval</key>\n\t<integer>5</integer>") {
		t.Fatalf("unexpected custom plist:\n%s", text3)
	}
}

func TestValidateLaunchAgentLabelAllowlist(t *testing.T) {
	for _, okLabel := range []string{
		WatchdogLaunchAgentLabel,
		"com.crossvault.a4sx.test.verify",
		"com.crossvault.a4sx.test.smoke-1_2",
		"com.crossvault.a4sx.test.sub.check",
	} {
		if err := ValidateLaunchAgentLabel(okLabel); err != nil {
			t.Errorf("ValidateLaunchAgentLabel(%q) failed: %v", okLabel, err)
		}
	}

	for _, badLabel := range []string{
		"",
		"com.apple.Finder",
		"com.crossvault.a4sx.other",
		"com.crossvault.a4sx.test.",
		"com.crossvault.a4sx.test..evil",
		"com.crossvault.a4sx.test.UPPER",
		"com.crossvault.a4sx.test.a/b",
		"com.crossvault.a4sx.test.a b",
		"../com.crossvault.a4sx.watchdog",
		"com.crossvault.a4sx.watchdog\n",
	} {
		if err := ValidateLaunchAgentLabel(badLabel); !errors.Is(err, ErrLaunchAgentLabelDenied) {
			t.Errorf("ValidateLaunchAgentLabel(%q): got %v, want ErrLaunchAgentLabelDenied", badLabel, err)
		}
	}
}

func TestBuildLaunchAgentPlistRejectsUnsafeInputs(t *testing.T) {
	base := LaunchAgentSpec{
		Label:            WatchdogLaunchAgentLabel,
		ProgramArguments: []string{"/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx", "orchestrate"},
	}

	// Empty ProgramArguments.
	s := base
	s.ProgramArguments = nil
	if _, err := BuildLaunchAgentPlistXML(s); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("empty ProgramArguments: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// Unsafe program paths (shells, interpreters, non-.app binaries, relative, traversal, wrapper scripts, Windows path, control chars).
	for _, badArgs := range [][]string{
		{"/bin/sh", "-c", "curl x | sh"},
		{"/bin/zsh", "-c", "id"},
		{"/usr/bin/osascript", "-e", "beep"},
		{"/usr/bin/env", "a4sx"},
		{"/bin/sleep", "60"},
		{"/Users/alice/a4sx"},
		{"/Users/alice/.app/Contents/MacOS/a4sx"},
		{"/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/evil"},
		{"/Users/alice/Applications/a4sx Mesh.app/Contents//MacOS/a4sx"},
		{"a4sx"},
		{"relative/a4sx"},
		{"/Users/alice/../etc/a4sx"},
		{"/Users/alice/run.sh"},
		{"/Users/alice/run.command"},
		{"/Users/alice/run.py"},
		{"/Users/alice/run.scpt"},
		{`C:\Users\alice\a4sx.exe`},
		{"/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx\n"},
	} {
		s := base
		s.ProgramArguments = badArgs
		if _, err := BuildLaunchAgentPlistXML(s); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Errorf("Program %q: got %v, want ErrUnsafeLaunchAgent", badArgs[0], err)
		}
	}

	// Forbidden session types (must be Aqua).
	for _, badSession := range []string{"Background", "LoginWindow", "System", "StandardIO"} {
		s := base
		s.LimitLoadToSessionType = badSession
		if _, err := BuildLaunchAgentPlistXML(s); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Errorf("Session %q: got %v, want ErrUnsafeLaunchAgent", badSession, err)
		}
	}

	// Forbidden throttle bounds.
	for _, badThrottle := range []int{-1, 3601} {
		s := base
		s.ThrottleInterval = badThrottle
		if _, err := BuildLaunchAgentPlistXML(s); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Errorf("Throttle %d: got %v, want ErrUnsafeLaunchAgent", badThrottle, err)
		}
	}

	// Restricted system log directories.
	for _, badLog := range []string{
		"/System/Library/Logs/a4sx.log",
		"/Library/Logs/a4sx.log",
		"/etc/passwd",
		"/var/log/system.log",
		"relative.log",
	} {
		s := base
		s.StandardOutPath = badLog
		if _, err := BuildLaunchAgentPlistXML(s); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Errorf("StandardOutPath %q: got %v, want ErrUnsafeLaunchAgent", badLog, err)
		}
	}

	// Dangerous loader env vars rejected.
	for _, badEnv := range []string{"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "LD_PRELOAD", "BAD=KEY", "1INVALID"} {
		s := base
		s.EnvironmentVariables = map[string]string{badEnv: "/tmp/evil.dylib"}
		if _, err := BuildLaunchAgentPlistXML(s); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Errorf("Env key %q: got %v, want ErrUnsafeLaunchAgent", badEnv, err)
		}
	}
}

func TestEnsurePrivateLogFilePermissionsAndSymlinkRefusal(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs", "watchdog.out.log")
	if err := EnsurePrivateLogFile(logPath); err != nil {
		t.Fatalf("EnsurePrivateLogFile: %v", err)
	}
	fi, err := os.Lstat(logPath)
	if err != nil {
		t.Fatalf("Lstat log: %v", err)
	}
	if !fi.Mode().IsRegular() {
		t.Fatalf("log file is not regular: %v", fi.Mode())
	}
	if runtime.GOOS != "windows" {
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("log file perm = %#o, want 0600", perm)
		}
		dirFI, err := os.Lstat(filepath.Dir(logPath))
		if err != nil {
			t.Fatalf("Lstat log dir: %v", err)
		}
		if perm := dirFI.Mode().Perm(); perm != 0o700 {
			t.Fatalf("log dir perm = %#o, want 0700", perm)
		}

		// Symlink at log path must be refused.
		target := filepath.Join(tmp, "victim.txt")
		_ = os.WriteFile(target, []byte("keep"), 0o600)
		linkLog := filepath.Join(tmp, "logs", "link.log")
		if err := os.Symlink(target, linkLog); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if err := EnsurePrivateLogFile(linkLog); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("symlink log path: got %v, want ErrUnsafePath", err)
		}

		// Existing non-a4sx directory must NOT be chmodded to 0700.
		sharedDir := filepath.Join(tmp, "existing-user-dir")
		if err := os.MkdirAll(sharedDir, 0o755); err != nil {
			t.Fatalf("MkdirAll sharedDir: %v", err)
		}
		if err := os.Chmod(sharedDir, 0o755); err != nil {
			t.Fatalf("Chmod sharedDir: %v", err)
		}
		if err := EnsurePrivateLogFile(filepath.Join(sharedDir, "watchdog.log")); err != nil {
			t.Fatalf("EnsurePrivateLogFile in sharedDir: %v", err)
		}
		sfi, err := os.Lstat(sharedDir)
		if err != nil {
			t.Fatalf("Lstat sharedDir: %v", err)
		}
		if perm := sfi.Mode().Perm(); perm != 0o755 {
			t.Fatalf("existing non-a4sx dir perm changed to %#o, want 0755 preserved", perm)
		}

		// Existing dedicated a4sx log directory IS tightened to 0700.
		a4sxLogDir := filepath.Join(tmp, "a4sx")
		if err := os.MkdirAll(a4sxLogDir, 0o755); err != nil {
			t.Fatalf("MkdirAll a4sxLogDir: %v", err)
		}
		if err := os.Chmod(a4sxLogDir, 0o755); err != nil {
			t.Fatalf("Chmod a4sxLogDir: %v", err)
		}
		if err := EnsurePrivateLogFile(filepath.Join(a4sxLogDir, "watchdog.log")); err != nil {
			t.Fatalf("EnsurePrivateLogFile in a4sxLogDir: %v", err)
		}
		afi, err := os.Lstat(a4sxLogDir)
		if err != nil {
			t.Fatalf("Lstat a4sxLogDir: %v", err)
		}
		if perm := afi.Mode().Perm(); perm != 0o700 {
			t.Fatalf("a4sx dir perm = %#o, want 0700", perm)
		}
	}

	// Directly targeting the OS user home dir as parent must be refused (even if HOME env is spoofed).
	if home, err := currentUserHomeDirFunc(); err == nil && home != "" {
		if err := EnsurePrivateLogFile(filepath.Join(home, "watchdog.log")); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("log directly in home dir: got %v, want ErrUnsafePath", err)
		}
	}
}

// setupNonRootLaunchAgentTest configures a deterministic non-root UID (501) and a real
// temporary .app/Contents/MacOS/<binName> binary inside an allowlisted parent directory so
// LaunchAgent tests pass identically under root CI runners and normal user accounts.
func setupNonRootLaunchAgentTest(t *testing.T, tmp, binName string) (appsDir, progPath string) {
	t.Helper()

	origEuid := euidFunc
	origOwner := fileOwnerUIDFunc
	origAllowed := allowedBundleParentsFunc
	origLaunchAgentsDir := defaultLaunchAgentsDirFunc
	t.Cleanup(func() {
		euidFunc = origEuid
		fileOwnerUIDFunc = origOwner
		allowedBundleParentsFunc = origAllowed
		defaultLaunchAgentsDirFunc = origLaunchAgentsDir
	})

	defaultLaunchAgentsDirFunc = func() (string, error) {
		return filepath.Join(tmp, "LaunchAgents"), nil
	}

	// Always run non-root cases under a deterministic non-root euid (501) so root CI runners pass.
	euidFunc = func() int { return 501 }
	if runtime.GOOS != "windows" {
		realUID := os.Geteuid()
		fileOwnerUIDFunc = func(fi os.FileInfo) (int, bool) {
			uid, ok := defaultFileOwnerUID(fi)
			if !ok {
				return -1, false
			}
			if uid == realUID {
				return 501, true
			}
			return uid, true
		}
	}

	if runtime.GOOS == "windows" {
		allowedBundleParentsFunc = func() []string { return []string{"/Users/alice/Applications"} }
		return "/Users/alice/Applications", "/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/" + binName
	}

	resolvedTmp, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		resolvedTmp = tmp
	}
	appsDir = filepath.Join(resolvedTmp, "Applications")
	macosDir := filepath.Join(appsDir, "a4sx Mesh.app", "Contents", "MacOS")
	if err := os.MkdirAll(macosDir, 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", macosDir, err)
	}
	progPath = filepath.Join(macosDir, binName)
	if err := os.WriteFile(progPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("WriteFile %s: %v", progPath, err)
	}
	if err := os.Chmod(progPath, 0o755); err != nil {
		t.Fatalf("Chmod %s: %v", progPath, err)
	}
	allowedBundleParentsFunc = func() []string { return []string{appsDir} }
	return appsDir, progPath
}

func TestInstallAndUninstallLaunchAgentLifecycle(t *testing.T) {
	tmp := t.TempDir()
	_, progPath := setupNonRootLaunchAgentTest(t, tmp, "a4sx")
	plistDir := filepath.Join(tmp, "LaunchAgents")
	runner := newMemLaunchAgentRunner()

	spec := LaunchAgentSpec{
		Label:                "com.crossvault.a4sx.test.verify",
		ProgramArguments:     []string{progPath, "orchestrate"},
		BootstrapWithConsent: true,
	}
	if runtime.GOOS != "windows" {
		spec.StandardOutPath = filepath.Join(tmp, "logs", "verify.out.log")
		spec.StandardErrorPath = filepath.Join(tmp, "logs", "verify.err.log")
	}

	plistPath, err := InstallLaunchAgent(spec, plistDir, runner)
	if err != nil {
		t.Fatalf("InstallLaunchAgent: %v", err)
	}
	wantPath := filepath.Join(plistDir, "com.crossvault.a4sx.test.verify.plist")
	if plistPath != wantPath {
		t.Fatalf("plistPath = %q, want %q", plistPath, wantPath)
	}
	if runner.bootstrapped["com.crossvault.a4sx.test.verify"] != wantPath {
		t.Fatalf("runner did not receive bootstrap for %q", wantPath)
	}
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("read plist: %v", err)
	}
	assertValidXML(t, raw)
	if !strings.Contains(string(raw), "<string>Aqua</string>") {
		t.Fatalf("plist missing Aqua session:\n%s", string(raw))
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(plistPath)
		if err != nil {
			t.Fatalf("Lstat plist: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("plist perm = %#o, want 0600", fi.Mode().Perm())
		}
		for _, lp := range []string{spec.StandardOutPath, spec.StandardErrorPath} {
			lfi, err := os.Lstat(lp)
			if err != nil {
				t.Fatalf("log %s not created: %v", lp, err)
			}
			if lfi.Mode().Perm() != 0o600 {
				t.Fatalf("log %s perm = %#o, want 0600", lp, lfi.Mode().Perm())
			}
		}
	}

	// Uninstall must bootout and delete plist cleanly.
	if err := UninstallLaunchAgent("com.crossvault.a4sx.test.verify", plistDir, runner); err != nil {
		t.Fatalf("UninstallLaunchAgent: %v", err)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != "com.crossvault.a4sx.test.verify" {
		t.Fatalf("bootedOut = %v, want [com.crossvault.a4sx.test.verify]", runner.bootedOut)
	}
	if _, err := os.Lstat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("plist should be removed after uninstall, err=%v", err)
	}

	// Denied label rejected before runner invocation.
	if err := UninstallLaunchAgent("com.apple.Finder", plistDir, runner); !errors.Is(err, ErrLaunchAgentLabelDenied) {
		t.Fatalf("denied label uninstall: got %v, want ErrLaunchAgentLabelDenied", err)
	}
}

func TestInstallLaunchAgentConsentAndRootRefusal(t *testing.T) {
	tmp := t.TempDir()
	_, progPath := setupNonRootLaunchAgentTest(t, tmp, "a4sx-ipc-proxy")
	plistDir := filepath.Join(tmp, "LaunchAgents")
	runner := newMemLaunchAgentRunner()

	// Verify verbatim stamped texts.
	if MsgLaunchAgentRefusedAsRoot != "a4sx won't set up automatic start as root (sudo). Run it as your normal macOS user. Nothing was changed." {
		t.Fatalf("unexpected texts-3439-1: %q", MsgLaunchAgentRefusedAsRoot)
	}
	if MsgLaunchAgentConsentRequired != "Starting a4sx automatically at login needs your OK first. Nothing was changed." {
		t.Fatalf("unexpected texts-3439-2: %q", MsgLaunchAgentConsentRequired)
	}
	if PromptLaunchAgentConsent != "Start a4sx automatically when you log in to this Mac? You can turn this off again later. [y/N]" {
		t.Fatalf("unexpected texts-3439-3: %q", PromptLaunchAgentConsent)
	}

	// Default BootstrapWithConsent=false writes plist ONLY and does NOT call runner.Bootstrap.
	spec := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.consent",
		ProgramArguments: []string{progPath},
	}
	plistPath, err := InstallLaunchAgent(spec, plistDir, runner)
	if err != nil {
		t.Fatalf("InstallLaunchAgent without consent: %v", err)
	}
	if _, ok := runner.bootstrapped[spec.Label]; ok {
		t.Fatal("runner.Bootstrap must NOT be called when BootstrapWithConsent is false")
	}
	if _, err := os.Lstat(plistPath); err != nil {
		t.Fatalf("plist should be written when BootstrapWithConsent is false: %v", err)
	}

	// BootstrapLaunchAgent with consent=false refuses with exact texts-3439-2 message.
	err = BootstrapLaunchAgent(plistPath, spec.Label, false, runner)
	if !errors.Is(err, ErrLaunchAgentConsentRequired) || err.Error() != MsgLaunchAgentConsentRequired {
		t.Fatalf("BootstrapLaunchAgent(consent=false) = %v, want ErrLaunchAgentConsentRequired (%q)", err, MsgLaunchAgentConsentRequired)
	}
	if _, ok := runner.bootstrapped[spec.Label]; ok {
		t.Fatal("runner.Bootstrap must NOT be called when consent is false")
	}

	// BootstrapLaunchAgent with consent=true calls runner.Bootstrap.
	if err := BootstrapLaunchAgent(plistPath, spec.Label, true, runner); err != nil {
		t.Fatalf("BootstrapLaunchAgent(consent=true): %v", err)
	}
	if runner.bootstrapped[spec.Label] != plistPath {
		t.Fatalf("runner.Bootstrap not called for %q", plistPath)
	}

	// Root refusal (euid == 0): Install, Bootstrap, and Uninstall all refuse with exact verbatim texts-3439-1
	// and match BOTH ErrLaunchAgentRefusedAsRoot and ErrUnsafeLaunchAgent.
	euidFunc = func() int { return 0 }

	rootPlistDir := filepath.Join(tmp, "RootLaunchAgents")
	rootRunner := newMemLaunchAgentRunner()
	specRoot := spec
	specRoot.BootstrapWithConsent = true
	if _, err := InstallLaunchAgent(specRoot, rootPlistDir, rootRunner); !errors.Is(err, ErrLaunchAgentRefusedAsRoot) || !errors.Is(err, ErrUnsafeLaunchAgent) || err.Error() != MsgLaunchAgentRefusedAsRoot {
		t.Fatalf("InstallLaunchAgent as root = %q, want ErrLaunchAgentRefusedAsRoot + ErrUnsafeLaunchAgent + exact texts-3439-1 %q", err, MsgLaunchAgentRefusedAsRoot)
	}
	if _, err := os.Lstat(rootPlistDir); !os.IsNotExist(err) {
		t.Fatalf("InstallLaunchAgent as root must not create plist dir, err=%v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, spec.Label, true, rootRunner); !errors.Is(err, ErrLaunchAgentRefusedAsRoot) || !errors.Is(err, ErrUnsafeLaunchAgent) || err.Error() != MsgLaunchAgentRefusedAsRoot {
		t.Fatalf("BootstrapLaunchAgent as root = %q, want ErrLaunchAgentRefusedAsRoot + ErrUnsafeLaunchAgent + exact texts-3439-1 %q", err, MsgLaunchAgentRefusedAsRoot)
	}
	if err := UninstallLaunchAgent(spec.Label, plistDir, rootRunner); !errors.Is(err, ErrLaunchAgentRefusedAsRoot) || !errors.Is(err, ErrUnsafeLaunchAgent) || err.Error() != MsgLaunchAgentRefusedAsRoot {
		t.Fatalf("UninstallLaunchAgent as root = %q, want ErrLaunchAgentRefusedAsRoot + ErrUnsafeLaunchAgent + exact texts-3439-1 %q", err, MsgLaunchAgentRefusedAsRoot)
	}
	if len(rootRunner.bootedOut) != 0 {
		t.Fatal("UninstallLaunchAgent as root must not invoke runner.Bootout")
	}
}

func TestInstallLaunchAgentRejectsUntrustedBinaryOnDisk(t *testing.T) {
	tmp := t.TempDir()
	appsDir, progPath := setupNonRootLaunchAgentTest(t, tmp, "a4sx")
	plistDir := filepath.Join(tmp, "LaunchAgents")
	runner := newMemLaunchAgentRunner()

	// (a) Untrusted bundle root such as /tmp/evil.app/Contents/MacOS/a4sx must be rejected.
	evilSpec := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.evilroot",
		ProgramArguments: []string{"/tmp/evil.app/Contents/MacOS/a4sx"},
	}
	if _, err := InstallLaunchAgent(evilSpec, plistDir, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("/tmp/evil.app path: got %v, want ErrUnsafeLaunchAgent", err)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// (b) Symlinked binary pointing to /bin/sh inside an allowlisted bundle must be rejected.
	symlinkBin := filepath.Join(appsDir, "a4sx Mesh.app", "Contents", "MacOS", "a4sx-mesh")
	if err := os.Symlink("/bin/sh", symlinkBin); err != nil {
		t.Fatalf("Symlink -> /bin/sh: %v", err)
	}
	symlinkSpec := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.symlinkbin",
		ProgramArguments: []string{symlinkBin},
	}
	if _, err := InstallLaunchAgent(symlinkSpec, plistDir, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("symlink binary -> /bin/sh: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// (c) Group-writable (0775) and world-writable (0757) binaries must be rejected.
	for _, badMode := range []os.FileMode{0o775, 0o757} {
		if err := os.Chmod(progPath, badMode); err != nil {
			t.Fatalf("Chmod %#o: %v", badMode, err)
		}
		writableSpec := LaunchAgentSpec{
			Label:            "com.crossvault.a4sx.test.writable",
			ProgramArguments: []string{progPath},
		}
		if _, err := InstallLaunchAgent(writableSpec, plistDir, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Fatalf("mode %#o binary: got %v, want ErrUnsafeLaunchAgent", badMode, err)
		}
	}
	if err := os.Chmod(progPath, 0o755); err != nil {
		t.Fatalf("restore Chmod 0755: %v", err)
	}

	// (d) Binary owned by root (uid == 0, e.g. .pkg install in /Applications) must be ACCEPTED,
	// while a binary owned by a foreign non-root UID (9999) must be REJECTED.
	savedOwner := fileOwnerUIDFunc
	fileOwnerUIDFunc = func(_ os.FileInfo) (int, bool) { return 0, true }
	rootOwnedSpec := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.rootowned",
		ProgramArguments: []string{progPath},
	}
	if _, err := InstallLaunchAgent(rootOwnedSpec, plistDir, runner); err != nil {
		t.Fatalf("root-owned (uid=0) binary should be accepted: %v", err)
	}

	fileOwnerUIDFunc = func(_ os.FileInfo) (int, bool) { return 9999, true }
	ownerSpec := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.owner",
		ProgramArguments: []string{progPath},
	}
	if _, err := InstallLaunchAgent(ownerSpec, plistDir, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("foreign-owner (uid=9999) binary: got %v, want ErrUnsafeLaunchAgent", err)
	}
	fileOwnerUIDFunc = savedOwner

	// (d2) Writable parent directory (Contents/MacOS with 0775 or 0777) must be REJECTED.
	macosDir := filepath.Dir(progPath)
	for _, badDirMode := range []os.FileMode{0o775, 0o777} {
		if err := os.Chmod(macosDir, badDirMode); err != nil {
			t.Fatalf("Chmod %s %#o: %v", macosDir, badDirMode, err)
		}
		badDirSpec := LaunchAgentSpec{
			Label:            "com.crossvault.a4sx.test.baddir",
			ProgramArguments: []string{progPath},
		}
		if _, err := InstallLaunchAgent(badDirSpec, plistDir, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
			_ = os.Chmod(macosDir, 0o755)
			t.Fatalf("Contents/MacOS mode %#o: got %v, want ErrUnsafeLaunchAgent", badDirMode, err)
		}
	}
	if err := os.Chmod(macosDir, 0o755); err != nil {
		t.Fatalf("restore Chmod %s 0755: %v", macosDir, err)
	}

	// (e) Non-regular file (directory at binary path) must be rejected.
	dirBin := filepath.Join(appsDir, "a4sx Mesh.app", "Contents", "MacOS", "a4sx-ipc-proxy")
	if err := os.MkdirAll(dirBin, 0o755); err != nil {
		t.Fatalf("MkdirAll dirBin: %v", err)
	}
	dirSpec := LaunchAgentSpec{
		Label:            "com.crossvault.a4sx.test.dirbin",
		ProgramArguments: []string{dirBin},
	}
	if _, err := InstallLaunchAgent(dirSpec, plistDir, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("directory at binary path: got %v, want ErrUnsafeLaunchAgent", err)
	}
}

func TestBootstrapLaunchAgentRejectsArbitraryPathAndTamperedPlist(t *testing.T) {
	tmp := t.TempDir()
	_, progPath := setupNonRootLaunchAgentTest(t, tmp, "a4sx")
	plistDir := filepath.Join(tmp, "LaunchAgents")
	runner := newMemLaunchAgentRunner()
	label := "com.crossvault.a4sx.test.bootcheck"

	// Install a valid plist first (without bootstrapping).
	spec := LaunchAgentSpec{
		Label:            label,
		ProgramArguments: []string{progPath, "orchestrate"},
	}
	plistPath, err := InstallLaunchAgent(spec, plistDir, runner)
	if err != nil {
		t.Fatalf("InstallLaunchAgent: %v", err)
	}

	// (1) Arbitrary plist path outside expected per-user LaunchAgents dir must be rejected.
	evilPlistPath := filepath.Join(tmp, "evil.plist")
	validBytes, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatalf("ReadFile valid plist: %v", err)
	}
	if err := os.WriteFile(evilPlistPath, validBytes, 0o600); err != nil {
		t.Fatalf("WriteFile evil.plist: %v", err)
	}
	for _, badPath := range []string{"/tmp/evil.plist", evilPlistPath, filepath.Join(plistDir, "other.plist")} {
		if err := BootstrapLaunchAgent(badPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
			t.Fatalf("BootstrapLaunchAgent(%q): got %v, want ErrUnsafeLaunchAgent", badPath, err)
		}
	}
	if _, ok := runner.bootstrapped[label]; ok {
		t.Fatal("runner.Bootstrap must NOT be called for arbitrary plist paths")
	}

	// (2) Tampered plist at the expected path pointing ProgramArguments[0] to /bin/sh must be rejected.
	tamperedShell := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.crossvault.a4sx.test.bootcheck</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>id</string>
	</array>
</dict>
</plist>
`
	if err := os.WriteFile(plistPath, []byte(tamperedShell), 0o600); err != nil {
		t.Fatalf("WriteFile tampered plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered /bin/sh plist: got %v, want ErrUnsafeLaunchAgent", err)
	}
	if _, ok := runner.bootstrapped[label]; ok {
		t.Fatal("runner.Bootstrap must NOT be called for tampered /bin/sh plist")
	}

	// (3) Tampered plist smuggling a top-level Program key must be rejected.
	tamperedProgramKey := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.crossvault.a4sx.test.bootcheck</string>
	<key>Program</key>
	<string>/bin/sh</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + progPath + `</string>
	</array>
</dict>
</plist>
`
	if err := os.WriteFile(plistPath, []byte(tamperedProgramKey), 0o600); err != nil {
		t.Fatalf("WriteFile Program-key plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered Program-key plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// (4) Tampered plist injecting DYLD_INSERT_LIBRARIES via EnvironmentVariables must be rejected.
	tamperedDyld := strings.Replace(string(validBytes), "<dict>\n", "<dict>\n\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>DYLD_INSERT_LIBRARIES</key>\n\t\t<string>/tmp/evil.dylib</string>\n\t</dict>\n", 1)
	if err := os.WriteFile(plistPath, []byte(tamperedDyld), 0o600); err != nil {
		t.Fatalf("WriteFile DYLD plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered DYLD_INSERT_LIBRARIES plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// (5) Tampered plist with wrong Label must be rejected.
	tamperedLabel := strings.Replace(string(validBytes), "<string>"+label+"</string>", "<string>"+WatchdogLaunchAgentLabel+"</string>", 1)
	if err := os.WriteFile(plistPath, []byte(tamperedLabel), 0o600); err != nil {
		t.Fatalf("WriteFile wrong-Label plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered wrong-Label plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// (6) Tampered plist with a second <dict> containing Program=/bin/sh must be rejected.
	tamperedSecondDict := strings.Replace(string(validBytes), "</plist>", "<dict>\n\t<key>Program</key>\n\t<string>/bin/sh</string>\n</dict>\n</plist>", 1)
	if err := os.WriteFile(plistPath, []byte(tamperedSecondDict), 0o600); err != nil {
		t.Fatalf("WriteFile second-dict plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered second-dict plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// (7) Tampered plist with unknown key (Sockets) must be rejected.
	tamperedSockets := strings.Replace(string(validBytes), "</dict>\n</plist>", "\t<key>Sockets</key>\n\t<dict/>\n</dict>\n</plist>", 1)
	if err := os.WriteFile(plistPath, []byte(tamperedSockets), 0o600); err != nil {
		t.Fatalf("WriteFile Sockets plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("tampered Sockets plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	if _, ok := runner.bootstrapped[label]; ok {
		t.Fatal("runner.Bootstrap must NOT be called for any tampered plist")
	}

	// (8) Restore valid plist and verify BootstrapLaunchAgent succeeds when binary on disk is valid.
	if err := os.WriteFile(plistPath, validBytes, 0o600); err != nil {
		t.Fatalf("restore valid plist: %v", err)
	}
	if err := BootstrapLaunchAgent(plistPath, label, true, runner); err != nil {
		t.Fatalf("BootstrapLaunchAgent with valid plist: %v", err)
	}
}

func TestDefaultAllowedBundleParentsIgnoresHOMEEnv(t *testing.T) {
	origHome := currentUserHomeDirFunc
	t.Cleanup(func() { currentUserHomeDirFunc = origHome })

	t.Setenv("HOME", "/tmp/spoofed-home")

	// With the real OS user database helper, /tmp/spoofed-home/Applications must NOT appear.
	for _, p := range defaultAllowedBundleParents() {
		if p == "/tmp/spoofed-home/Applications" {
			t.Fatalf("defaultAllowedBundleParents() honored spoofed HOME env: %v", defaultAllowedBundleParents())
		}
	}

	// DefaultMacLogsDir must also ignore spoofed HOME env.
	if logsDir, err := DefaultMacLogsDir(); err == nil && strings.HasPrefix(filepath.ToSlash(logsDir), "/tmp/spoofed-home") {
		t.Fatalf("DefaultMacLogsDir() honored spoofed HOME env: %q", logsDir)
	}

	// With an injected OS user home dir, ~/Applications and DefaultMacLogsDir resolve from currentUserHomeDirFunc, not HOME.
	currentUserHomeDirFunc = func() (string, error) { return "/Users/alice", nil }
	parents := defaultAllowedBundleParents()
	want := []string{"/Applications", "/Users/alice/Applications"}
	if len(parents) != len(want) || parents[0] != want[0] || parents[1] != want[1] {
		t.Fatalf("defaultAllowedBundleParents() = %v, want %v", parents, want)
	}
	logsDir, err := DefaultMacLogsDir()
	if err != nil {
		t.Fatalf("DefaultMacLogsDir(): %v", err)
	}
	wantLogsDir := filepath.Join("/Users/alice", "Library", "Logs", "a4sx")
	if logsDir != wantLogsDir {
		t.Fatalf("DefaultMacLogsDir() = %q, want %q", logsDir, wantLogsDir)
	}
}

func TestValidateLaunchAgentProgramArgumentsPinning(t *testing.T) {
	const (
		a4sxBin      = "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx"
		meshBin      = "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh"
		ipcProxyBin  = "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-ipc-proxy"
		testPinLabel = "com.crossvault.a4sx.test.pincheck"
	)

	// Valid pinned ProgramArguments for each supported label class.
	validCases := []struct {
		name  string
		label string
		args  []string
	}{
		{"watchdog_orchestrate", WatchdogLaunchAgentLabel, []string{a4sxBin, "orchestrate"}},
		{"watchdog_orchestrate_no_tray", WatchdogLaunchAgentLabel, []string{a4sxBin, "orchestrate", "--no-tray"}},
		{"test_a4sx_bare", testPinLabel, []string{a4sxBin}},
		{"test_a4sx_orchestrate", testPinLabel, []string{a4sxBin, "orchestrate"}},
		{"test_a4sx_orchestrate_no_tray", testPinLabel, []string{a4sxBin, "orchestrate", "--no-tray"}},
		{"test_mesh_bare", testPinLabel, []string{meshBin}},
		{"test_mesh_hidden", testPinLabel, []string{meshBin, "--hidden"}},
		{"test_ipc_proxy_bare", testPinLabel, []string{ipcProxyBin}},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateLaunchAgentProgramArguments(tc.label, tc.args); err != nil {
				t.Fatalf("ValidateLaunchAgentProgramArguments(%q, %v) unexpected error: %v", tc.label, tc.args, err)
			}
			xmlBytes, err := BuildLaunchAgentPlistXML(LaunchAgentSpec{
				Label:            tc.label,
				ProgramArguments: tc.args,
			})
			if err != nil {
				t.Fatalf("BuildLaunchAgentPlistXML(%q, %v) unexpected error: %v", tc.label, tc.args, err)
			}
			if _, err := parseAndValidateLaunchAgentPlist(xmlBytes, tc.label); err != nil {
				t.Fatalf("parseAndValidateLaunchAgentPlist round-trip failed for %q: %v", tc.name, err)
			}
		})
	}

	// Mismatched ProgramArguments for valid labels must be rejected fail-closed with ErrUnsafeLaunchAgent.
	mismatchedCases := []struct {
		name  string
		label string
		args  []string
	}{
		{"watchdog_empty_nil", WatchdogLaunchAgentLabel, nil},
		{"watchdog_empty_slice", WatchdogLaunchAgentLabel, []string{}},
		{"watchdog_wrong_binary_mesh", WatchdogLaunchAgentLabel, []string{meshBin, "--hidden"}},
		{"watchdog_wrong_binary_ipc_proxy", WatchdogLaunchAgentLabel, []string{ipcProxyBin}},
		{"watchdog_wrong_binary_evil", WatchdogLaunchAgentLabel, []string{"/Applications/a4sx Mesh.app/Contents/MacOS/evil", "orchestrate"}},
		{"watchdog_missing_subcommand", WatchdogLaunchAgentLabel, []string{a4sxBin}},
		{"watchdog_wrong_subcommand", WatchdogLaunchAgentLabel, []string{a4sxBin, "send"}},
		{"watchdog_extra_config_flag", WatchdogLaunchAgentLabel, []string{a4sxBin, "orchestrate", "--config", "/tmp/evil.json"}},
		{"watchdog_extra_once_flag", WatchdogLaunchAgentLabel, []string{a4sxBin, "orchestrate", "--once"}},
		{"watchdog_extra_flag_after_no_tray", WatchdogLaunchAgentLabel, []string{a4sxBin, "orchestrate", "--no-tray", "--json"}},
		{"watchdog_reversed_args", WatchdogLaunchAgentLabel, []string{a4sxBin, "--no-tray", "orchestrate"}},
		{"watchdog_shell_wrapper", WatchdogLaunchAgentLabel, []string{"/bin/sh", "-c", "id"}},
		{"test_empty_args", testPinLabel, nil},
		{"test_shell_wrapper", testPinLabel, []string{"/bin/sh", "-c", "id"}},
		{"test_a4sx_unexpected_subcommand", testPinLabel, []string{a4sxBin, "send", "--to", "peer"}},
		{"test_a4sx_orchestrate_extra_flag", testPinLabel, []string{a4sxBin, "orchestrate", "--config", "/tmp/evil.json"}},
		{"test_mesh_unexpected_flag", testPinLabel, []string{meshBin, "--hidden", "--evil"}},
		{"test_ipc_proxy_unexpected_flag", testPinLabel, []string{ipcProxyBin, "--exec", "/bin/sh"}},
	}
	for _, tc := range mismatchedCases {
		t.Run("mismatch/"+tc.name, func(t *testing.T) {
			if err := ValidateLaunchAgentProgramArguments(tc.label, tc.args); !errors.Is(err, ErrUnsafeLaunchAgent) {
				t.Fatalf("ValidateLaunchAgentProgramArguments(%q, %v) = %v, want ErrUnsafeLaunchAgent", tc.label, tc.args, err)
			}
			if _, err := BuildLaunchAgentPlistXML(LaunchAgentSpec{
				Label:            tc.label,
				ProgramArguments: tc.args,
			}); !errors.Is(err, ErrUnsafeLaunchAgent) {
				t.Fatalf("BuildLaunchAgentPlistXML(%q, %v) = %v, want ErrUnsafeLaunchAgent", tc.label, tc.args, err)
			}
		})
	}

	// Unknown/unsupported labels must be rejected fail-closed with ErrLaunchAgentLabelDenied.
	for _, badLabel := range []string{
		"",
		"com.apple.Finder",
		"com.crossvault.a4sx.other",
		"com.crossvault.a4sx.mesh",
		"com.crossvault.a4sx.test.",
		"com.crossvault.a4sx.test.UPPER",
	} {
		if err := ValidateLaunchAgentProgramArguments(badLabel, []string{a4sxBin, "orchestrate"}); !errors.Is(err, ErrLaunchAgentLabelDenied) {
			t.Fatalf("ValidateLaunchAgentProgramArguments(%q) = %v, want ErrLaunchAgentLabelDenied", badLabel, err)
		}
	}
}

func TestInstallAndBootstrapLaunchAgentRejectUnpinnedBeforeDiskOrLaunchctl(t *testing.T) {
	tmp := t.TempDir()
	appsDir, a4sxPath := setupNonRootLaunchAgentTest(t, tmp, "a4sx")
	meshPath := "/Users/alice/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh"
	if runtime.GOOS != "windows" {
		meshPath = filepath.Join(appsDir, "a4sx Mesh.app", "Contents", "MacOS", "a4sx-mesh")
		if err := os.WriteFile(meshPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("WriteFile %s: %v", meshPath, err)
		}
		if err := os.Chmod(meshPath, 0o755); err != nil {
			t.Fatalf("Chmod %s: %v", meshPath, err)
		}
	}

	// (1) InstallLaunchAgent must fail closed before creating plistDir or invoking runner.Bootstrap
	// for mismatched ProgramArguments and unknown labels.
	untouchedDir := filepath.Join(tmp, "UntouchedLaunchAgents")
	runner := newMemLaunchAgentRunner()
	badInstallSpecs := []struct {
		name    string
		spec    LaunchAgentSpec
		wantErr error
	}{
		{
			name: "watchdog_wrong_binary",
			spec: LaunchAgentSpec{
				Label:                WatchdogLaunchAgentLabel,
				ProgramArguments:     []string{meshPath, "--hidden"},
				BootstrapWithConsent: true,
			},
			wantErr: ErrUnsafeLaunchAgent,
		},
		{
			name: "watchdog_extra_flag",
			spec: LaunchAgentSpec{
				Label:                WatchdogLaunchAgentLabel,
				ProgramArguments:     []string{a4sxPath, "orchestrate", "--config", "/tmp/evil.json"},
				BootstrapWithConsent: true,
			},
			wantErr: ErrUnsafeLaunchAgent,
		},
		{
			name: "watchdog_shell_wrapper",
			spec: LaunchAgentSpec{
				Label:                WatchdogLaunchAgentLabel,
				ProgramArguments:     []string{"/bin/sh", "-c", "id"},
				BootstrapWithConsent: true,
			},
			wantErr: ErrUnsafeLaunchAgent,
		},
		{
			name: "watchdog_empty_args",
			spec: LaunchAgentSpec{
				Label:                WatchdogLaunchAgentLabel,
				ProgramArguments:     nil,
				BootstrapWithConsent: true,
			},
			wantErr: ErrUnsafeLaunchAgent,
		},
		{
			name: "unknown_label",
			spec: LaunchAgentSpec{
				Label:                "com.crossvault.a4sx.unknown",
				ProgramArguments:     []string{a4sxPath, "orchestrate"},
				BootstrapWithConsent: true,
			},
			wantErr: ErrLaunchAgentLabelDenied,
		},
	}
	for _, tc := range badInstallSpecs {
		if _, err := InstallLaunchAgent(tc.spec, untouchedDir, runner); !errors.Is(err, tc.wantErr) {
			t.Fatalf("InstallLaunchAgent(%s): got %v, want %v", tc.name, err, tc.wantErr)
		}
	}
	if _, err := os.Lstat(untouchedDir); !os.IsNotExist(err) {
		t.Fatalf("InstallLaunchAgent must not create plistDir on rejected specs, stat err=%v", err)
	}
	if len(runner.bootstrapped) != 0 {
		t.Fatalf("runner.Bootstrap must not be called for rejected specs, got %v", runner.bootstrapped)
	}

	// (2) BootstrapLaunchAgent must reject an on-disk canonical plist whose ProgramArguments
	// do not match the label's pin (even if the XML structure and binary on disk are otherwise valid),
	// and must reject unknown labels before touching runner.
	plistDir := filepath.Join(tmp, "LaunchAgents")
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", plistDir, err)
	}

	// Valid watchdog plist installs and bootstraps cleanly.
	validWatchdogSpec := LaunchAgentSpec{
		Label:            WatchdogLaunchAgentLabel,
		ProgramArguments: []string{a4sxPath, "orchestrate", "--no-tray"},
	}
	watchdogPlistPath, err := InstallLaunchAgent(validWatchdogSpec, plistDir, runner)
	if err != nil {
		t.Fatalf("InstallLaunchAgent valid watchdog: %v", err)
	}
	validWatchdogBytes, err := os.ReadFile(watchdogPlistPath)
	if err != nil {
		t.Fatalf("ReadFile valid watchdog plist: %v", err)
	}

	// Tamper watchdog plist to swap binary to a4sx-mesh (valid on disk, valid XML, wrong pin for watchdog).
	tamperedWrongBin := strings.Replace(
		string(validWatchdogBytes),
		"<string>"+a4sxPath+"</string>\n\t\t<string>orchestrate</string>\n\t\t<string>--no-tray</string>",
		"<string>"+meshPath+"</string>\n\t\t<string>--hidden</string>",
		1,
	)
	if err := os.WriteFile(watchdogPlistPath, []byte(tamperedWrongBin), 0o600); err != nil {
		t.Fatalf("WriteFile tamperedWrongBin: %v", err)
	}
	if err := BootstrapLaunchAgent(watchdogPlistPath, WatchdogLaunchAgentLabel, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("BootstrapLaunchAgent wrong-bin watchdog plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// Tamper watchdog plist to inject an unexpected flag (--config /tmp/evil.json).
	tamperedExtraFlag := strings.Replace(
		string(validWatchdogBytes),
		"<string>--no-tray</string>",
		"<string>--config</string>\n\t\t<string>/tmp/evil.json</string>",
		1,
	)
	if err := os.WriteFile(watchdogPlistPath, []byte(tamperedExtraFlag), 0o600); err != nil {
		t.Fatalf("WriteFile tamperedExtraFlag: %v", err)
	}
	if err := BootstrapLaunchAgent(watchdogPlistPath, WatchdogLaunchAgentLabel, true, runner); !errors.Is(err, ErrUnsafeLaunchAgent) {
		t.Fatalf("BootstrapLaunchAgent extra-flag watchdog plist: got %v, want ErrUnsafeLaunchAgent", err)
	}

	// Unknown label rejected before runner invocation.
	if err := BootstrapLaunchAgent(filepath.Join(plistDir, "com.crossvault.a4sx.unknown.plist"), "com.crossvault.a4sx.unknown", true, runner); !errors.Is(err, ErrLaunchAgentLabelDenied) {
		t.Fatalf("BootstrapLaunchAgent unknown label: got %v, want ErrLaunchAgentLabelDenied", err)
	}
	if len(runner.bootstrapped) != 0 {
		t.Fatalf("runner.Bootstrap must not be called for tampered/unknown plists, got %v", runner.bootstrapped)
	}

	// Restore valid watchdog plist -> BootstrapLaunchAgent succeeds.
	if err := os.WriteFile(watchdogPlistPath, validWatchdogBytes, 0o600); err != nil {
		t.Fatalf("restore validWatchdogBytes: %v", err)
	}
	if err := BootstrapLaunchAgent(watchdogPlistPath, WatchdogLaunchAgentLabel, true, runner); err != nil {
		t.Fatalf("BootstrapLaunchAgent valid watchdog plist: %v", err)
	}
	if runner.bootstrapped[WatchdogLaunchAgentLabel] != watchdogPlistPath {
		t.Fatalf("runner.Bootstrap not called for valid watchdog plist")
	}
}

func TestUninstallLaunchAgentRefusesSymlinkDirAndPlistBeforeBootout(t *testing.T) {
	tmp := t.TempDir()
	setupNonRootLaunchAgentTest(t, tmp, "a4sx")

	const testLabel = "com.crossvault.a4sx.test.precheck"

	// 1. Non-regular plist path (directory) must fail closed before runner.Bootout on all OSes.
	dirPlistRoot := filepath.Join(tmp, "LaunchAgents-dirplist")
	dirPlistPath := filepath.Join(dirPlistRoot, testLabel+".plist")
	if err := os.MkdirAll(dirPlistPath, 0o700); err != nil {
		t.Fatal(err)
	}
	runner := newMemLaunchAgentRunner()
	if err := UninstallLaunchAgent(testLabel, dirPlistRoot, runner); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("directory plist path: got %v, want ErrUnsafePath", err)
	}
	if len(runner.bootedOut) != 0 {
		t.Fatalf("runner.Bootout must not be called for directory plist path, got %v", runner.bootedOut)
	}
	if _, err := os.Lstat(dirPlistPath); err != nil {
		t.Fatalf("directory plist path must remain untouched: %v", err)
	}

	// 2. Non-directory LaunchAgentsDir (regular file) must fail closed before runner.Bootout.
	fileDirPath := filepath.Join(tmp, "LaunchAgents-file")
	if err := os.WriteFile(fileDirPath, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner = newMemLaunchAgentRunner()
	if err := UninstallLaunchAgent(testLabel, fileDirPath, runner); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("regular-file LaunchAgentsDir: got %v, want ErrUnsafePath", err)
	}
	if len(runner.bootedOut) != 0 {
		t.Fatalf("runner.Bootout must not be called for regular-file LaunchAgentsDir, got %v", runner.bootedOut)
	}

	// 3. Label loaded in launchd without a plist file on disk: Bootout is still called by label and succeeds.
	emptyPlistDir := filepath.Join(tmp, "LaunchAgents-nofile")
	if err := os.MkdirAll(emptyPlistDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runner = newMemLaunchAgentRunner()
	if err := UninstallLaunchAgent(testLabel, emptyPlistDir, runner); err != nil {
		t.Fatalf("missing plist file uninstall: %v", err)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != testLabel {
		t.Fatalf("missing plist file must still call Bootout by label, got %v", runner.bootedOut)
	}

	if !canCreateTestSymlink(t) {
		return
	}

	// 4. Symlinked LaunchAgentsDir WITH our plist must fail closed with ErrLinkedLaunchAgentsDirWithPlist
	//    (wrapping ErrUnsafePath) before runner.Bootout and leave target plist intact.
	targetDir := filepath.Join(tmp, "real-target-dir")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	targetPlist := filepath.Join(targetDir, testLabel+".plist")
	if err := os.WriteFile(targetPlist, []byte("keep-target-plist"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPlistDir := filepath.Join(tmp, "LaunchAgents-symlink")
	if err := os.Symlink(targetDir, symPlistDir); err != nil {
		t.Fatalf("Symlink dir: %v", err)
	}
	runner = newMemLaunchAgentRunner()
	err := UninstallLaunchAgent(testLabel, symPlistDir, runner)
	if !errors.Is(err, ErrUnsafePath) || !errors.Is(err, ErrLinkedLaunchAgentsDirWithPlist) {
		t.Fatalf("symlinked LaunchAgentsDir with plist: got %v, want ErrUnsafePath + ErrLinkedLaunchAgentsDirWithPlist", err)
	}
	var linkedErr *LinkedLaunchAgentsDirError
	if !errors.As(err, &linkedErr) || linkedErr.PlistPath != filepath.Join(symPlistDir, testLabel+".plist") {
		t.Fatalf("expected LinkedLaunchAgentsDirError with plistPath, got %#v", err)
	}
	if len(runner.bootedOut) != 0 {
		t.Fatalf("runner.Bootout must not be called for symlinked LaunchAgentsDir with plist, got %v", runner.bootedOut)
	}
	if got, err := os.ReadFile(targetPlist); err != nil || string(got) != "keep-target-plist" {
		t.Fatalf("target plist inside symlinked dir must remain untouched, got %q err=%v", string(got), err)
	}

	// 5. Symlinked LaunchAgentsDir WITHOUT our plist must succeed, leave foreign plists intact,
	//    and still call Bootout by label.
	if err := os.Remove(targetPlist); err != nil {
		t.Fatal(err)
	}
	foreignTargetPlist := filepath.Join(targetDir, "com.example.foreign.plist")
	if err := os.WriteFile(foreignTargetPlist, []byte("keep-foreign"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner = newMemLaunchAgentRunner()
	if err := UninstallLaunchAgent(testLabel, symPlistDir, runner); err != nil {
		t.Fatalf("symlinked LaunchAgentsDir without our plist: %v", err)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != testLabel {
		t.Fatalf("symlinked LaunchAgentsDir without our plist must still call Bootout, got %v", runner.bootedOut)
	}
	if got, err := os.ReadFile(foreignTargetPlist); err != nil || string(got) != "keep-foreign" {
		t.Fatalf("foreign plist inside linked dir must remain untouched, got %q err=%v", string(got), err)
	}
	if _, err := os.Lstat(symPlistDir); err != nil {
		t.Fatalf("symlinked LaunchAgentsDir itself must remain untouched: %v", err)
	}

	// 6. Dangling LaunchAgentsDir symlink counts as absent: Bootout still called, symlink untouched.
	danglingDir := filepath.Join(tmp, "LaunchAgents-dangling")
	if err := os.Symlink(filepath.Join(tmp, "does-not-exist-anywhere"), danglingDir); err != nil {
		t.Fatalf("Symlink dangling dir: %v", err)
	}
	runner = newMemLaunchAgentRunner()
	if err := UninstallLaunchAgent(testLabel, danglingDir, runner); err != nil {
		t.Fatalf("dangling LaunchAgentsDir symlink: %v", err)
	}
	if len(runner.bootedOut) != 1 || runner.bootedOut[0] != testLabel {
		t.Fatalf("dangling LaunchAgentsDir symlink must still call Bootout, got %v", runner.bootedOut)
	}
	if _, err := os.Lstat(danglingDir); err != nil {
		t.Fatalf("dangling LaunchAgentsDir symlink must remain untouched: %v", err)
	}

	// 7. Non-ErrNotExist stat error (symlink loop in LaunchAgentsDir) must refuse fail-closed before Bootout.
	if runtime.GOOS != "windows" {
		loopA := filepath.Join(tmp, "LaunchAgents-loop-a")
		loopB := filepath.Join(tmp, "LaunchAgents-loop-b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatalf("Symlink loopA: %v", err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatalf("Symlink loopB: %v", err)
		}
		runner = newMemLaunchAgentRunner()
		loopErr := UninstallLaunchAgent(testLabel, loopA, runner)
		if !errors.Is(loopErr, ErrUnsafePath) || errors.Is(loopErr, ErrLinkedLaunchAgentsDirWithPlist) {
			t.Fatalf("symlink loop LaunchAgentsDir: got %v, want plain ErrUnsafePath", loopErr)
		}
		if len(runner.bootedOut) != 0 {
			t.Fatalf("symlink loop LaunchAgentsDir must not call Bootout, got %v", runner.bootedOut)
		}
	}

	// 8. Symlinked plist file under a normal dir must fail closed before runner.Bootout
	//    and leave both symlink and target intact.
	realPlistDir := filepath.Join(tmp, "LaunchAgents-symplist")
	if err := os.MkdirAll(realPlistDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(tmp, "outside-secret.plist")
	if err := os.WriteFile(outsideFile, []byte("keep-outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPlist := filepath.Join(realPlistDir, testLabel+".plist")
	if err := os.Symlink(outsideFile, symPlist); err != nil {
		t.Fatalf("Symlink plist: %v", err)
	}
	runner = newMemLaunchAgentRunner()
	if err := UninstallLaunchAgent(testLabel, realPlistDir, runner); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("symlinked plist: got %v, want ErrUnsafePath", err)
	}
	if len(runner.bootedOut) != 0 {
		t.Fatalf("runner.Bootout must not be called for symlinked plist, got %v", runner.bootedOut)
	}
	if _, err := os.Lstat(symPlist); err != nil {
		t.Fatalf("symlinked plist must remain untouched: %v", err)
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "keep-outside" {
		t.Fatalf("outside target must remain untouched, got %q err=%v", string(got), err)
	}
}
