package install

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

type memTaskRunner struct {
	created    map[string][]byte
	deleted    []string
	failCreate error
	failDelete error
	failQuery  error
}

func newMemTaskRunner() *memTaskRunner {
	return &memTaskRunner{created: map[string][]byte{}}
}

func (r *memTaskRunner) CreateFromXML(taskName string, xmlUTF16LE []byte) error {
	if r.failCreate != nil {
		return r.failCreate
	}
	cp := make([]byte, len(xmlUTF16LE))
	copy(cp, xmlUTF16LE)
	r.created[taskName] = cp
	return nil
}

func (r *memTaskRunner) Delete(taskName string) error {
	if r.failDelete != nil {
		return r.failDelete
	}
	delete(r.created, taskName)
	r.deleted = append(r.deleted, taskName)
	return nil
}

func (r *memTaskRunner) QueryXML(taskName string) ([]byte, bool, error) {
	if r.failQuery != nil {
		return nil, false, r.failQuery
	}
	raw, ok := r.created[taskName]
	if !ok {
		return nil, false, nil
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp, true, nil
}

func decodeUTF16LEWithBOM(t *testing.T, raw []byte) string {
	t.Helper()
	if len(raw) < 2 || raw[0] != 0xFF || raw[1] != 0xFE {
		t.Fatalf("missing UTF-16LE BOM: got len=%d head=%x", len(raw), raw[:min(4, len(raw))])
	}
	body := raw[2:]
	if len(body)%2 != 0 {
		t.Fatalf("odd UTF-16LE byte length: %d", len(body))
	}
	units := make([]uint16, len(body)/2)
	for i := range units {
		units[i] = uint16(body[i*2]) | uint16(body[i*2+1])<<8
	}
	return string(utf16.Decode(units))
}

func writePrivateTestExe(t *testing.T, dir, name string) string {
	t.Helper()
	if err := ensurePrivateDir(dir); err != nil {
		t.Fatalf("ensurePrivateDir(%s): %v", dir, err)
	}
	exe := filepath.Join(dir, name)
	if err := os.WriteFile(exe, []byte("a4sx-bin"), 0o700); err != nil {
		t.Fatalf("WriteFile(%s): %v", exe, err)
	}
	return exe
}

func TestBuildWatchdogTaskXMLDeterministicAndValid(t *testing.T) {
	userID := `S-1-5-21-100-200-300-1001`
	wantTaskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}
	if !strings.HasPrefix(wantTaskName, WatchdogTaskPrefix) {
		t.Fatalf("task name %q missing prefix %q", wantTaskName, WatchdogTaskPrefix)
	}
	otherTaskName, err := WatchdogTaskNameForUser(`S-1-5-21-100-200-300-1002`)
	if err != nil || otherTaskName == wantTaskName {
		t.Fatalf("distinct users must get distinct per-user task names: %q vs %q (err=%v)", wantTaskName, otherTaskName, err)
	}

	exeDir := filepath.Join(t.TempDir(), "native")
	exePath := writePrivateTestExe(t, exeDir, ExeName())
	spec := TaskSpec{
		Name:    wantTaskName,
		ExePath: exePath,
		UserID:  userID,
	}

	b1, err := BuildWatchdogTaskXML(spec)
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXML #1: %v", err)
	}
	b2, err := BuildWatchdogTaskXML(spec)
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXML #2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("BuildWatchdogTaskXML output is not deterministic")
	}

	decoded := decodeUTF16LEWithBOM(t, b1)
	if !strings.HasPrefix(decoded, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n") {
		t.Fatalf("unexpected XML header: %q", decoded[:min(80, len(decoded))])
	}

	// Strip the UTF-16 XML declaration for Go's UTF-8 xml.Unmarshal verification.
	xmlBody := strings.TrimPrefix(decoded, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n")
	var parsed taskXMLDocument
	if err := xml.Unmarshal([]byte(xmlBody), &parsed); err != nil {
		t.Fatalf("xml.Unmarshal failed: %v\nxml:\n%s", err, decoded)
	}

	if parsed.Version != "1.2" {
		t.Fatalf("version = %q, want 1.2", parsed.Version)
	}
	if parsed.Xmlns != taskSchemaNamespace {
		t.Fatalf("xmlns = %q, want %q", parsed.Xmlns, taskSchemaNamespace)
	}
	if parsed.RegistrationInfo.URI != wantTaskName {
		t.Fatalf("URI = %q, want %q", parsed.RegistrationInfo.URI, wantTaskName)
	}
	if !parsed.Triggers.LogonTrigger.Enabled {
		t.Fatal("LogonTrigger must be enabled")
	}
	if parsed.Triggers.LogonTrigger.UserId != spec.UserID {
		t.Fatalf("LogonTrigger.UserId = %q, want %q", parsed.Triggers.LogonTrigger.UserId, spec.UserID)
	}
	if parsed.Triggers.LogonTrigger.Repetition.Interval != "PT2M" {
		t.Fatalf("Repetition.Interval = %q, want PT2M", parsed.Triggers.LogonTrigger.Repetition.Interval)
	}
	if parsed.Triggers.LogonTrigger.Repetition.StopAtDurationEnd {
		t.Fatal("StopAtDurationEnd must be false")
	}
	if parsed.Principals.Principal.LogonType != "InteractiveToken" {
		t.Fatalf("LogonType = %q, want InteractiveToken", parsed.Principals.Principal.LogonType)
	}
	if parsed.Principals.Principal.RunLevel != "LeastPrivilege" {
		t.Fatalf("RunLevel = %q, want LeastPrivilege", parsed.Principals.Principal.RunLevel)
	}
	if parsed.Principals.Principal.UserId != spec.UserID {
		t.Fatalf("Principal.UserId = %q, want %q", parsed.Principals.Principal.UserId, spec.UserID)
	}
	if parsed.Settings.MultipleInstancesPolicy != "IgnoreNew" {
		t.Fatalf("MultipleInstancesPolicy = %q, want IgnoreNew", parsed.Settings.MultipleInstancesPolicy)
	}
	if parsed.Settings.RestartOnFailure.Interval != "PT1M" || parsed.Settings.RestartOnFailure.Count != 3 {
		t.Fatalf("RestartOnFailure = %+v, want PT1M/3", parsed.Settings.RestartOnFailure)
	}
	if parsed.Settings.ExecutionTimeLimit != "PT0S" {
		t.Fatalf("ExecutionTimeLimit = %q, want PT0S", parsed.Settings.ExecutionTimeLimit)
	}
	if parsed.Actions.Exec.Command != spec.ExePath {
		t.Fatalf("Exec.Command = %q, want %q", parsed.Actions.Exec.Command, spec.ExePath)
	}
	if parsed.Actions.Exec.Arguments != "orchestrate --no-tray" {
		t.Fatalf("Exec.Arguments = %q, want orchestrate --no-tray", parsed.Actions.Exec.Arguments)
	}
	if parsed.Actions.Exec.WorkingDirectory != exeDir {
		t.Fatalf("Exec.WorkingDirectory = %q, want %q", parsed.Actions.Exec.WorkingDirectory, exeDir)
	}
}

func TestBuildWatchdogTaskXMLRejectsMissingExe(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist", ExeName())
	_, err := BuildWatchdogTaskXML(TaskSpec{
		ExePath: missing,
		UserID:  "S-1-5-21-1-2-3-1001",
	})
	if !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask for missing exe (ENOENT), got %v", err)
	}
}

func TestTaskXMLRejectsForbiddenPrincipalsAndAllowlistViolations(t *testing.T) {
	validName, err := WatchdogTaskNameForUser("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}
	base := TaskSpec{
		Name:    validName,
		ExePath: `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`,
		UserID:  "S-1-5-21-1-2-3-1001",
	}

	for _, badUser := range []string{
		"SYSTEM",
		"system",
		`NT AUTHORITY\SYSTEM`,
		"LocalSystem",
		"S-1-5-18",
		"S-1-5-19",
		"S-1-5-20",
		`NT AUTHORITY\LOCAL SERVICE`,
		`NT AUTHORITY\NETWORK SERVICE`,
		`HOST\SYSTEM`,
		"alice\nbob",
	} {
		s := base
		s.UserID = badUser
		if _, err := BuildWatchdogTaskXML(s); !errors.Is(err, ErrUnsafeTask) {
			t.Errorf("UserID %q: got err=%v, want ErrUnsafeTask", badUser, err)
		}
	}

	for _, badName := range []string{
		"",
		"a4sx-host-watchdog",
		`\a4sx-host-watchdog`,
		`\a4sx\host-watchdog-`,
		`\a4sx\host-watchdog-ABCDEF123456`,
		`\a4sx\host-watchdog-1234`,
		`Microsoft\Windows\Defrag`,
		"A4SX-HOST-WATCHDOG",
		"../evil",
	} {
		if err := ValidateTaskName(badName); !errors.Is(err, ErrTaskNameDenied) {
			t.Errorf("ValidateTaskName(%q): got err=%v, want ErrTaskNameDenied", badName, err)
		}
		s := base
		s.Name = badName
		if badName != "" { // empty derives from UserID in BuildWatchdogTaskXML
			if _, err := BuildWatchdogTaskXML(s); !errors.Is(err, ErrTaskNameDenied) {
				t.Errorf("BuildWatchdogTaskXML(Name=%q): got err=%v, want ErrTaskNameDenied", badName, err)
			}
		}
		if err := UninstallWatchdogTask(badName, newMemTaskRunner()); !errors.Is(err, ErrTaskNameDenied) {
			t.Errorf("UninstallWatchdogTask(%q): got err=%v, want ErrTaskNameDenied", badName, err)
		}
	}

	for _, badExe := range []string{
		"",
		"relative\\a4sx.exe",
		`C:\Users\alice\a4sx.cmd`,
		`C:\Users\alice\a4sx.bat`,
		`C:\Users\alice\a4sx.ps1`,
		"C:\\Users\\alice\\a4sx.exe\r\n",
	} {
		s := base
		s.ExePath = badExe
		if _, err := BuildWatchdogTaskXML(s); !errors.Is(err, ErrUnsafeTask) {
			t.Errorf("ExePath %q: got err=%v, want ErrUnsafeTask", badExe, err)
		}
	}
}

func TestTaskXMLEscapesSpecialPathCharacters(t *testing.T) {
	specialDir := filepath.Join(t.TempDir(), "A&B 'test'", "native")
	exePath := writePrivateTestExe(t, specialDir, ExeName())
	spec := TaskSpec{
		ExePath: exePath,
		UserID:  `S-1-5-21-1-2-3-1001`,
	}
	raw, err := BuildWatchdogTaskXML(spec)
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXML: %v", err)
	}
	decoded := decodeUTF16LEWithBOM(t, raw)
	xmlBody := strings.TrimPrefix(decoded, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n")
	var parsed taskXMLDocument
	if err := xml.Unmarshal([]byte(xmlBody), &parsed); err != nil {
		t.Fatalf("xml.Unmarshal failed: %v", err)
	}
	if parsed.Actions.Exec.Command != spec.ExePath {
		t.Fatalf("round-trip Command = %q, want %q", parsed.Actions.Exec.Command, spec.ExePath)
	}
}

func TestInstallAndUninstallTracksAndDeletesWatchdogTask(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-watchdog-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	reg := newMemReg()
	tasks := newMemTaskRunner()
	userID := "S-1-5-21-9-8-7-1001"
	wantTaskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}

	res, err := Install(InstallOptions{
		InstallDir:         installDir,
		SourceExe:          srcExe,
		SkipStartMenu:      true,
		EnableWatchdogTask: true,
		TaskUserID:         userID,
		Reg:                reg,
		TaskRunner:         tasks,
	})
	if err != nil {
		t.Fatalf("Install with watchdog task failed: %v", err)
	}
	if res.Manifest.ScheduledTask != wantTaskName {
		t.Fatalf("manifest.ScheduledTask = %q, want %q", res.Manifest.ScheduledTask, wantTaskName)
	}
	xmlBytes, ok := tasks.created[wantTaskName]
	if !ok || len(xmlBytes) == 0 {
		t.Fatalf("expected mock task runner to receive %q", wantTaskName)
	}
	decoded := decodeUTF16LEWithBOM(t, xmlBytes)
	if !strings.Contains(decoded, "<LogonType>InteractiveToken</LogonType>") {
		t.Fatalf("generated XML missing InteractiveToken:\n%s", decoded)
	}

	// Re-read manifest from disk to confirm persistence.
	m, err := ReadManifest(res.ManifestPath)
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	if m.ScheduledTask != wantTaskName {
		t.Fatalf("persisted ScheduledTask = %q, want %q", m.ScheduledTask, wantTaskName)
	}

	// Uninstall must delete the tracked task via mock runner and remove manifest cleanly.
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		SkipStopProxies: true,
		Reg:             reg,
		TaskRunner:      tasks,
	})
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if ures.RemovedTask != wantTaskName {
		t.Fatalf("RemovedTask = %q, want %q", ures.RemovedTask, wantTaskName)
	}
	if len(tasks.deleted) != 1 || tasks.deleted[0] != wantTaskName {
		t.Fatalf("expected mock delete of %q, got %v", wantTaskName, tasks.deleted)
	}
	if _, err := os.Stat(res.ManifestPath); !os.IsNotExist(err) {
		t.Fatalf("manifest should be removed after uninstall, stat err=%v", err)
	}
}

func TestInstallDoesNotRecordScheduledTaskWhenCreationFails(t *testing.T) {
	tmp := t.TempDir()
	srcExe := writeFakeSourceExe(t, tmp, []byte("a4sx-watchdog-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	reg := newMemReg()
	tasks := newMemTaskRunner()
	tasks.failCreate = errors.New("schtasks create boom")

	_, err := Install(InstallOptions{
		InstallDir:         installDir,
		SourceExe:          srcExe,
		SkipStartMenu:      true,
		EnableWatchdogTask: true,
		TaskUserID:         "S-1-5-21-9-8-7-1001",
		Reg:                reg,
		TaskRunner:         tasks,
	})
	if err == nil {
		t.Fatal("expected Install to fail when TaskRunner.CreateFromXML fails")
	}
	m, rerr := ReadManifest(filepath.Join(installDir, ManifestFileName))
	if rerr != nil {
		t.Fatalf("ReadManifest after failed task creation: %v", rerr)
	}
	if m.ScheduledTask != "" {
		t.Fatalf("manifest.ScheduledTask must remain empty when task creation fails, got %q", m.ScheduledTask)
	}
}

func TestBuildWatchdogTaskXMLRejectsUnsafeExePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("covered by Windows DACL test in task_windows_test.go")
	}
	tmp := t.TempDir()
	if err := os.Chmod(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(tmp, "a4sx")
	if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exe, 0o777); err != nil {
		t.Fatal(err)
	}
	_, err := BuildWatchdogTaskXML(TaskSpec{
		ExePath: exe,
		UserID:  "alice",
	})
	if !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask for world-writable exe, got %v", err)
	}

	// Tightening permissions to 0755 (not group/world writable) must succeed.
	if err := os.Chmod(exe, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildWatchdogTaskXML(TaskSpec{
		ExePath: exe,
		UserID:  "alice",
	}); err != nil {
		t.Fatalf("expected 0755 exe in 0700 dir to succeed, got %v", err)
	}
}

func TestValidateManifestScopeRejectsTamperedScheduledTask(t *testing.T) {
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "native")
	exePath := filepath.Join(installDir, ExeName())
	m := &Manifest{
		V:             ManifestVersion,
		InstallDir:    installDir,
		ExePath:       exePath,
		Files:         []string{exePath},
		ScheduledTask: `Microsoft\Windows\WindowsUpdate\Scheduled Start`,
	}
	err := ValidateManifestScope(m, ManifestScope{InstallDir: installDir})
	if !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid for tampered scheduled_task, got %v", err)
	}
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestWatchdogCommandPrefersSiblingWatchdogBinary(t *testing.T) {
	exeDir := filepath.Join(t.TempDir(), "native")
	cliExe := writePrivateTestExe(t, exeDir, ExeName())
	wdPayload := []byte("a4sx-watchdog-bin a4sx-release-stamp:0.59.196")
	wdSHA := sha256HexBytes(wdPayload)

	// 1. Without sibling a4sx-watchdog[.exe], falls back to a4sx[.exe] orchestrate --no-tray.
	gotCmd, gotArgs := WatchdogCommand(cliExe, "", []string{cliExe})
	if gotCmd != cliExe || gotArgs != "orchestrate --no-tray" {
		t.Fatalf("fallback WatchdogCommand = (%q, %q), want (%q, %q)", gotCmd, gotArgs, cliExe, "orchestrate --no-tray")
	}

	// 2. B1: With expectedWatchdogSHA256 unset (default), even a recorded sibling MUST fail closed.
	wdExe := filepath.Join(exeDir, WatchdogExeName())
	if err := os.WriteFile(wdExe, wdPayload, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyWatchdogStamp(wdExe); !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask when expectedWatchdogSHA256 is unset, got %v", err)
	}
	gotCmd, gotArgs = WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
	if gotCmd != cliExe || gotArgs != "orchestrate --no-tray" {
		t.Fatalf("unset sha256 WatchdogCommand = (%q, %q), want fallback to %q", gotCmd, gotArgs, cliExe)
	}

	// 3. H2: Unrecorded sibling on disk (even with matching SHA-256) MUST NOT be adopted.
	restore := SetExpectedWatchdogSHA256ForTest(wdSHA)
	defer restore()
	gotCmd, gotArgs = WatchdogCommand(cliExe, "", []string{cliExe})
	if gotCmd != cliExe || gotArgs != "orchestrate --no-tray" {
		t.Fatalf("unrecorded sibling WatchdogCommand = (%q, %q), want fallback to %q", gotCmd, gotArgs, cliExe)
	}

	// 4. B1: Manifest-recorded sibling with MISMATCHED SHA-256 MUST NOT be adopted.
	restoreWrong := SetExpectedWatchdogSHA256ForTest(strings.Repeat("a", 64))
	gotCmd, gotArgs = WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
	restoreWrong()
	if gotCmd != cliExe || gotArgs != "orchestrate --no-tray" {
		t.Fatalf("mismatched sha256 WatchdogCommand = (%q, %q), want fallback to %q", gotCmd, gotArgs, cliExe)
	}

	// 5. H2+B1: Manifest-recorded sibling passing security + matching SHA-256 IS adopted with empty default args.
	gotCmd, gotArgs = WatchdogCommand(cliExe, "", []string{cliExe, wdExe})
	if gotCmd != wdExe || gotArgs != "" {
		t.Fatalf("verified sibling WatchdogCommand = (%q, %q), want (%q, \"\")", gotCmd, gotArgs, wdExe)
	}

	raw, err := BuildWatchdogTaskXML(TaskSpec{
		ExePath:       cliExe,
		UserID:        "S-1-5-21-100-200-300-1001",
		ManifestFiles: []string{cliExe, wdExe},
	})
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXML with verified sibling watchdog: %v", err)
	}
	decoded := decodeUTF16LEWithBOM(t, raw)
	xmlBody := strings.TrimPrefix(decoded, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n")
	var parsed taskXMLDocument
	if err := xml.Unmarshal([]byte(xmlBody), &parsed); err != nil {
		t.Fatalf("xml.Unmarshal failed: %v", err)
	}
	if parsed.Actions.Exec.Command != wdExe {
		t.Fatalf("Exec.Command = %q, want %q", parsed.Actions.Exec.Command, wdExe)
	}
	if parsed.Actions.Exec.Arguments != "" {
		t.Fatalf("Exec.Arguments = %q, want empty for windowless watchdog binary", parsed.Actions.Exec.Arguments)
	}
	if strings.Contains(decoded, "<Arguments>") {
		t.Fatalf("expected <Arguments> to be omitted for windowless watchdog binary:\n%s", decoded)
	}
}

func TestInstallCopiesSiblingWatchdogAndUsesItForTask(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := ensurePrivateDir(srcDir); err != nil {
		t.Fatal(err)
	}
	srcExe := writeFakeSourceExe(t, srcDir, []byte("a4sx-cli-binary"))
	wdPayload := []byte("a4sx-gui-watchdog-binary a4sx-release-stamp:0.59.196")
	srcWatchdog := filepath.Join(srcDir, WatchdogExeName())
	if err := os.WriteFile(srcWatchdog, wdPayload, 0o700); err != nil {
		t.Fatal(err)
	}
	restore := SetExpectedWatchdogSHA256ForTest(sha256HexBytes(wdPayload))
	defer restore()

	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	reg := newMemReg()
	tasks := newMemTaskRunner()
	userID := "S-1-5-21-9-8-7-1002"
	wantTaskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}

	res, err := Install(InstallOptions{
		InstallDir:         installDir,
		SourceExe:          srcExe,
		SkipStartMenu:      true,
		EnableWatchdogTask: true,
		TaskUserID:         userID,
		Reg:                reg,
		TaskRunner:         tasks,
	})
	if err != nil {
		t.Fatalf("Install with verified sibling watchdog failed: %v", err)
	}

	wantWatchdog := filepath.Join(installDir, WatchdogExeName())
	if _, err := os.Stat(wantWatchdog); err != nil {
		t.Fatalf("expected installed sibling watchdog at %s: %v", wantWatchdog, err)
	}
	foundWatchdogInManifest := false
	for _, f := range res.Manifest.Files {
		if sameCleanPath(f, wantWatchdog) {
			foundWatchdogInManifest = true
			break
		}
	}
	if !foundWatchdogInManifest {
		t.Fatalf("expected manifest.Files to include %q, got %v", wantWatchdog, res.Manifest.Files)
	}

	decoded := decodeUTF16LEWithBOM(t, tasks.created[wantTaskName])
	xmlBody := strings.TrimPrefix(decoded, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n")
	var parsed taskXMLDocument
	if err := xml.Unmarshal([]byte(xmlBody), &parsed); err != nil {
		t.Fatalf("xml.Unmarshal failed: %v", err)
	}
	if parsed.Actions.Exec.Command != wantWatchdog {
		t.Fatalf("Scheduled Task Command = %q, want %q", parsed.Actions.Exec.Command, wantWatchdog)
	}
	if parsed.Actions.Exec.Arguments != "" {
		t.Fatalf("Scheduled Task Arguments = %q, want empty", parsed.Actions.Exec.Arguments)
	}

	stopWatchdogCalled := false
	ures, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		SkipStopProxies: true,
		StopWatchdog: func() error {
			stopWatchdogCalled = true
			return nil
		},
		Reg:        reg,
		TaskRunner: tasks,
	})
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if !stopWatchdogCalled {
		t.Fatal("expected Uninstall to invoke StopWatchdog before deleting files")
	}
	if ures.RemovedTask != wantTaskName {
		t.Fatalf("RemovedTask = %q, want %q", ures.RemovedTask, wantTaskName)
	}
	if _, err := os.Stat(wantWatchdog); !os.IsNotExist(err) {
		t.Fatalf("expected watchdog binary to be removed by Uninstall, stat err=%v", err)
	}
}

func TestInstallFailsLoudlyOnUnverifiedSiblingWatchdog(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := ensurePrivateDir(srcDir); err != nil {
		t.Fatal(err)
	}
	srcExe := writeFakeSourceExe(t, srcDir, []byte("a4sx-cli-binary"))
	srcWatchdog := filepath.Join(srcDir, WatchdogExeName())
	// Even with a spoofed ASCII stamp string, mismatched/unset SHA-256 MUST fail closed (B1).
	if err := os.WriteFile(srcWatchdog, []byte("spoofed a4sx-release-stamp:0.59.196"), 0o700); err != nil {
		t.Fatal(err)
	}

	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	_, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
		TaskRunner:    newMemTaskRunner(),
	})
	if !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask when expectedWatchdogSHA256 is unset, got %v", err)
	}

	restore := SetExpectedWatchdogSHA256ForTest(strings.Repeat("0", 64))
	defer restore()
	_, err = Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
		TaskRunner:    newMemTaskRunner(),
	})
	if !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask when watchdog SHA-256 mismatches, got %v", err)
	}
}

func TestInstallCleansUpLeftoverUnrecordedWatchdog(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := ensurePrivateDir(srcDir); err != nil {
		t.Fatal(err)
	}
	srcExe := writeFakeSourceExe(t, srcDir, []byte("a4sx-cli-binary"))
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	if err := ensurePrivateDir(installDir); err != nil {
		t.Fatal(err)
	}
	staleWatchdog := filepath.Join(installDir, WatchdogExeName())
	if err := os.WriteFile(staleWatchdog, []byte("stale-leftover"), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := Install(InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		SkipStartMenu: true,
		Reg:           newMemReg(),
		TaskRunner:    newMemTaskRunner(),
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if _, err := os.Stat(staleWatchdog); !os.IsNotExist(err) {
		t.Fatalf("expected Install to clean up unrecorded leftover watchdog at %s, stat err=%v", staleWatchdog, err)
	}
}
