package install

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func appBundleOptions(dir, exe string, hashes map[string]string, reg RegBackend, tr TaskRunner) InstallOptions {
	return InstallOptions{
		InstallDir:                dir,
		SourceExe:                 exe,
		SkipStartMenu:             true,
		EnableAutostart:           true,
		EnableWatchdogTask:        true,
		RequireAllDesktopBinaries: true,
		ExpectedHashes: map[string]string{
			ExeName():         hashes[ExeName()],
			ProxyExeName():    hashes[ProxyExeName()],
			WatchdogExeName(): hashes[WatchdogExeName()],
		},
		SourceCLIVersion: "1.0.2",
		SourceAppVersion: "0.1.4-beta",
		TaskUserID:       "S-1-5-21-1000-2000-3000-1007",
		Reg:              reg,
		TaskRunner:       tr,
	}
}

func createdTaskCommand(t *testing.T, tr *memTaskRunner) string {
	t.Helper()
	if len(tr.created) != 1 {
		t.Fatalf("expected exactly one task, got %d", len(tr.created))
	}
	for _, raw := range tr.created {
		cmd, ok := ExtractTaskXMLCommand(raw)
		if !ok {
			t.Fatal("task XML without a command")
		}
		return cmd
	}
	return ""
}

// The desktop app carries no build-time watchdog stamp: its verified pin must reach the task code, or the task
// quietly runs the console program (`a4sx.exe orchestrate --no-tray`).
func TestInstallFromAppWithoutStampRegistersWatchdogTask(t *testing.T) {
	defer SetExpectedWatchdogSHA256ForTest("")()
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "src"), "app")
	dir := filepath.Join(tmp, "native")
	tr := newMemTaskRunner()
	res, err := Install(appBundleOptions(dir, exe, hashes, newMemReg(), tr))
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if got, want := createdTaskCommand(t, tr), filepath.Join(dir, WatchdogExeName()); got != want {
		t.Fatalf("task command = %q, want the windowless watchdog %q", got, want)
	}
	if !manifestHasFile(res.Manifest, filepath.Join(dir, WatchdogExeName())) || res.Manifest.ScheduledTask == "" {
		t.Fatalf("manifest without watchdog or task: %+v", res.Manifest)
	}
}

func TestRequireWatchdogRefusesInsteadOfFallingBack(t *testing.T) {
	defer SetExpectedWatchdogSHA256ForTest("")()
	dir := filepath.Join(t.TempDir(), "native")
	cli := writePrivateTestExe(t, dir, ExeName())
	wd := filepath.Join(dir, WatchdogExeName())
	payload := []byte("watchdog-r7")
	if err := os.WriteFile(wd, payload, 0o700); err != nil {
		t.Fatal(err)
	}
	spec := TaskSpec{ExePath: cli, UserID: "S-1-5-21-1000-2000-3000-1007", ManifestFiles: []string{cli, wd}, RequireWatchdog: true}
	for name, digest := range map[string]string{
		"unset":     "",
		"mismatch":  strings.Repeat("a", 64),
		"malformed": "not-a-digest",
	} {
		spec.WatchdogSHA256 = digest
		if _, err := BuildWatchdogTaskXML(spec); !errors.Is(err, ErrUnsafeTask) {
			t.Errorf("%s digest: err = %v, want ErrUnsafeTask", name, err)
		}
	}
	spec.WatchdogSHA256 = sha256HexBytes(payload)
	raw, err := BuildWatchdogTaskXML(spec)
	if err != nil {
		t.Fatalf("verified digest: %v", err)
	}
	if cmd, _ := ExtractTaskXMLCommand(raw); cmd != wd {
		t.Fatalf("command = %q, want %q", cmd, wd)
	}
	// A caller's wrong digest is never replaced by a matching build-time stamp.
	defer SetExpectedWatchdogSHA256ForTest(sha256HexBytes(payload))()
	spec.WatchdogSHA256 = strings.Repeat("b", 64)
	if _, err := BuildWatchdogTaskXML(spec); !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("wrong digest with a matching stamp: err = %v, want ErrUnsafeTask", err)
	}
}

// `a4sx install` in a folder like Downloads must not adopt a file only because it is called a4sx-mesh.exe.
func TestPlainInstallAdoptsAppAndProxyOnlyWithChecksum(t *testing.T) {
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "Downloads"), "dl")
	defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()
	runKey := RunKeyPath + `\` + RunValueName

	plain := func(dir string, expected map[string]string) (*InstallResult, *memReg, error) {
		reg := newMemReg()
		res, err := Install(InstallOptions{
			InstallDir: dir, SourceExe: exe, SkipStartMenu: true, EnableAutostart: true, ExpectedHashes: expected,
			SourceCLIVersion: "1.0.2", SourceAppVersion: "0.1.4-beta", Reg: reg,
		})
		return res, reg, err
	}

	dir := filepath.Join(tmp, "plain")
	res, reg, err := plain(dir, nil)
	if err != nil {
		t.Fatalf("plain install: %v", err)
	}
	for _, name := range []string{TrayExeName(), ProxyExeName()} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s was adopted without a checksum (err=%v)", name, err)
		}
	}
	if got, want := reg.vals[runKey], `"`+filepath.Join(dir, ExeName())+`" orchestrate`; got != want {
		t.Errorf("Run value = %q, want %q", got, want)
	}
	if res.DesktopInstall != nil && res.DesktopInstall.AppVersion != "" {
		t.Errorf("app_version %q recorded for an app that wasn't installed", res.DesktopInstall.AppVersion)
	}

	dir = filepath.Join(tmp, "pinned")
	_, reg, err = plain(dir, map[string]string{TrayExeName(): hashes[TrayExeName()], ProxyExeName(): hashes[ProxyExeName()]})
	if err != nil {
		t.Fatalf("install with checksums: %v", err)
	}
	if got, want := reg.vals[runKey], `"`+filepath.Join(dir, TrayExeName())+`" --hidden --signin`; got != want {
		t.Errorf("Run value with a matching checksum = %q, want %q", got, want)
	}

	dir = filepath.Join(tmp, "wrong")
	if _, _, err = plain(dir, map[string]string{TrayExeName(): strings.Repeat("c", 64)}); !errors.Is(err, ErrChecksumMismatch) {
		t.Errorf("wrong checksum: err = %v, want ErrChecksumMismatch", err)
	}
}

// The app has its own version: a newer source CLI must not carry an older app over a newer installed one.
func TestOlderAppNeverReplacesNewerApp(t *testing.T) {
	tmp := t.TempDir()
	newExe, newHashes := writeFourBinaryBundle(t, filepath.Join(tmp, "new"), "new")
	oldExe, oldHashes := writeFourBinaryBundle(t, filepath.Join(tmp, "old"), "old")
	seed := func(name string) string {
		dir := filepath.Join(tmp, name)
		opts := appBundleOptions(dir, newExe, newHashes, newMemReg(), newMemTaskRunner())
		opts.SourceCLIVersion, opts.SourceAppVersion = "1.0.2", "0.1.6-beta"
		if _, err := Install(opts); err != nil {
			t.Fatalf("seed: %v", err)
		}
		return dir
	}
	refused := func(t *testing.T, dir string, opts InstallOptions) {
		t.Helper()
		_, err := Install(opts)
		var de *DowngradeError
		if !errors.As(err, &de) || de.Component != "app" || de.Installed != "0.1.6-beta" || de.Source != "0.1.5-beta" {
			t.Fatalf("err = %v, want an app DowngradeError 0.1.6-beta > 0.1.5-beta", err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, TrayExeName())); string(got) != "mesh-new" {
			t.Fatalf("installed app replaced: %q", got)
		}
	}

	t.Run("source CLI newer", func(t *testing.T) {
		dir := seed("cli-newer")
		opts := appBundleOptions(dir, oldExe, oldHashes, newMemReg(), newMemTaskRunner())
		opts.SourceCLIVersion, opts.SourceAppVersion = "1.0.3", "0.1.5-beta"
		opts.ProbeInstalledCLIVersion = staticProbeVersion("1.0.2", nil)
		refused(t, dir, opts)
	})
	t.Run("installed CLI gone, app still there", func(t *testing.T) {
		dir := seed("cli-gone")
		if err := os.Remove(filepath.Join(dir, ExeName())); err != nil {
			t.Fatal(err)
		}
		opts := appBundleOptions(dir, oldExe, oldHashes, newMemReg(), newMemTaskRunner())
		opts.SourceCLIVersion, opts.SourceAppVersion = "1.0.3", "0.1.5-beta"
		refused(t, dir, opts)
	})
	olderSource := func(dir string) InstallOptions {
		opts := appBundleOptions(dir, oldExe, oldHashes, newMemReg(), newMemTaskRunner())
		opts.SourceCLIVersion, opts.SourceAppVersion = "1.0.2", "0.1.5-beta"
		opts.ProbeInstalledCLIVersion = staticProbeVersion("1.0.2", nil)
		return opts
	}
	t.Run("record with a field of a later version", func(t *testing.T) {
		dir := seed("future-field")
		p := filepath.Join(dir, DesktopInstallFileName)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(strings.Replace(string(raw), "{", `{"later_field": 1,`, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, olderSource(dir))
	})
	t.Run("damaged record", func(t *testing.T) {
		dir := seed("damaged")
		if err := os.WriteFile(filepath.Join(dir, DesktopInstallFileName), []byte("{damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Install(olderSource(dir)); !errors.Is(err, ErrVersionUnknown) {
			t.Fatalf("err = %v, want ErrVersionUnknown", err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, TrayExeName())); string(got) != "mesh-new" {
			t.Fatalf("installed app replaced: %q", got)
		}
	})
	t.Run("newer app and CLI still install", func(t *testing.T) {
		dir := seed("upgrade")
		opts := appBundleOptions(dir, oldExe, oldHashes, newMemReg(), newMemTaskRunner())
		opts.SourceCLIVersion, opts.SourceAppVersion = "1.0.3", "0.1.7-beta"
		opts.ProbeInstalledCLIVersion = staticProbeVersion("1.0.2", nil)
		res, err := Install(opts)
		if err != nil || res.DesktopInstall.AppVersion != "0.1.7-beta" {
			t.Fatalf("upgrade: res=%+v err=%v", res, err)
		}
	})
}

// Switching on in the installed folder after the watchdog was removed: refused before anything is written.
func TestInPlaceAutostartRefusesWithoutRecordedWatchdog(t *testing.T) {
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "src"), "av")
	defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()
	dir := filepath.Join(tmp, "native")
	if _, err := Install(appBundleOptions(dir, exe, hashes, newMemReg(), newMemTaskRunner())); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, WatchdogExeName())); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, ManifestFileName))
	if err != nil {
		t.Fatal(err)
	}
	reg, tr := newMemReg(), newMemTaskRunner()
	_, err = Install(InstallOptions{
		InstallDir: dir, SourceExe: filepath.Join(dir, ExeName()), SkipStartMenu: true, EnableAutostart: true,
		EnableWatchdogTask: true, SourceCLIVersion: "1.0.2", TaskUserID: "S-1-5-21-1000-2000-3000-1007", Reg: reg, TaskRunner: tr,
	})
	if !errors.Is(err, ErrUnsafeTask) || len(tr.created) != 0 || len(reg.vals) != 0 {
		t.Fatalf("err = %v, tasks = %d, sign-in entries = %v; want a refusal and nothing written", err, len(tr.created), reg.vals)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, ManifestFileName)); string(after) != string(before) {
		t.Fatal("manifest changed by a refused install")
	}
}

// The watchdog disappears between copying and registering the task: the install fails and rolls back, it doesn't
// register the console program.
func TestInstallFailsWhenWatchdogVanishesBeforeTheTask(t *testing.T) {
	defer SetExpectedWatchdogSHA256ForTest("")()
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "src"), "gone")
	dir := filepath.Join(tmp, "native")
	reg, tr := newMemReg(), newMemTaskRunner()
	opts := appBundleOptions(dir, exe, hashes, reg, tr)
	opts.SkipStartMenu, opts.StartMenuDir = false, filepath.Join(tmp, "menu")
	opts.CreateShortcut = func(string, string) error { return os.Remove(filepath.Join(dir, WatchdogExeName())) }
	if _, err := Install(opts); !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("err = %v, want ErrUnsafeTask", err)
	}
	if len(tr.created) != 0 || len(reg.vals) != 0 {
		t.Fatalf("left behind: tasks=%d entries=%v", len(tr.created), reg.vals)
	}
}

// a4sx.exe is gone but the app is still there: repairing only the CLI keeps the app's recorded version.
func TestPlainInstallKeepsRecordedAppVersion(t *testing.T) {
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "src"), "keep")
	defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()
	dir := filepath.Join(tmp, "native")
	if _, err := Install(appBundleOptions(dir, exe, hashes, newMemReg(), newMemTaskRunner())); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ExeName())); err != nil {
		t.Fatal(err)
	}
	res, err := Install(InstallOptions{InstallDir: dir, SourceExe: exe, SkipStartMenu: true, SourceCLIVersion: "1.0.3", Reg: newMemReg()})
	if err != nil {
		t.Fatal(err)
	}
	if res.DesktopInstall == nil || res.DesktopInstall.AppVersion != "0.1.4-beta" {
		t.Fatalf("record = %+v, want app_version 0.1.4-beta kept", res.DesktopInstall)
	}
}

// The app refuses to replace a manifest it can't read, instead of forgetting what that recorded.
func TestAppInstallRefusesUnreadableManifest(t *testing.T) {
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "src"), "dm")
	dir := filepath.Join(tmp, "native")
	if err := ensurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	p, damaged := filepath.Join(dir, ManifestFileName), `{"v":1,"plugin_registered":true,"later_field":1}`
	if err := os.WriteFile(p, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(appBundleOptions(dir, exe, hashes, newMemReg(), newMemTaskRunner())); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("err = %v, want ErrManifestInvalid", err)
	}
	if got, _ := os.ReadFile(p); string(got) != damaged {
		t.Fatalf("manifest replaced: %s", got)
	}
}

// An entry from an older a4sx is written anew when the start at sign-in is switched on: the flag is added, --hidden stays,
// and there is only one entry afterwards.
func TestAutostartWritesAnOlderEntryAnew(t *testing.T) {
	tmp := t.TempDir()
	exe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "Downloads"), "dl")
	defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()
	dir, reg := filepath.Join(tmp, "installed"), newMemReg()
	key, mesh := RunKeyPath+`\`+RunValueName, RunKeyPath+`\`+DesktopAutostartValueName
	old := `"` + filepath.Join(dir, TrayExeName()) + `" --hidden`
	reg.vals[key], reg.vals[mesh] = old, `"C:\old\a4sx-mesh.exe" --hidden`
	if _, err := Install(InstallOptions{
		InstallDir: dir, SourceExe: exe, SkipStartMenu: true, EnableAutostart: true, Reg: reg,
		ExpectedHashes:   map[string]string{TrayExeName(): hashes[TrayExeName()], ProxyExeName(): hashes[ProxyExeName()]},
		SourceCLIVersion: "1.0.4", SourceAppVersion: "0.1.4-beta",
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := reg.vals[key], old+" "+SignInFlag; got != want {
		t.Errorf("Run value = %q, want %q", got, want)
	}
	if got, there := reg.vals[mesh]; there {
		t.Errorf("the old name's entry is still there: %q", got)
	}
}

// Switching on: the old beta's entry only goes when the new one is there and active.
func TestRemoveLegacyAutostartOnlyWhenReplaced(t *testing.T) {
	const legacy = `"C:\old\a4sx-mesh.exe" --hidden`
	a4sx, mesh, off := RunKeyPath+`\`+RunValueName, RunKeyPath+`\`+DesktopAutostartValueName, StartupApprovedKeyPath+`\`+RunValueName
	for _, c := range []struct {
		name, entry string
		disabled    bool
		only, stays bool
	}{
		{"no new entry", "", false, true, true},
		{"new entry of another program", `"C:\x\other.exe"`, false, true, true},
		{"new entry switched off in Task Manager", `"C:\new\a4sx-mesh.exe" --hidden`, true, true, true},
		{"new entry active", `"C:\new\a4sx-mesh.exe" --hidden`, false, true, false},
		{"new entry active, with --signin", `"C:\new\a4sx-mesh.exe" --hidden --signin`, false, true, false},
		{"the same, switched off", `"C:\new\a4sx-mesh.exe" --hidden --signin`, true, true, true},
		{"switching off", "", false, false, false},
	} {
		reg := newMemReg()
		reg.vals[mesh] = legacy
		if c.entry != "" {
			reg.vals[a4sx] = c.entry
		}
		if c.disabled {
			reg.bins[off] = []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		}
		if err := RemoveLegacyAutostart(reg, c.only); err != nil {
			t.Fatal(err)
		}
		if _, there := reg.vals[mesh]; there != c.stays {
			t.Errorf("%s: old entry there = %v, want %v", c.name, there, c.stays)
		}
	}
}

func buildGoTestExe(t *testing.T, dir, name, src string) string {
	t.Helper()
	main := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(main, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, name)
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goExe += ".exe"
	}
	if _, err := os.Stat(goExe); err != nil {
		t.Skipf("no Go toolchain to build the stand-in: %v", err)
	}
	cmd := exec.Command(goExe, "build", "-o", exe, main)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GO111MODULE=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return exe
}

// The stand-in's `--version` hangs like the real one without a network; its offline `__version-plain` answers at once.
func TestProbeInstalledVersionStaysOffline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "native")
	if err := ensurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	exe := buildGoTestExe(t, dir, ExeName(), `package main
import ("fmt"; "os"; "time")
func main() {
	if len(os.Args) == 2 && os.Args[1] == "__version-plain" { fmt.Println("1.0.2 impl:go"); return }
	time.Sleep(time.Minute)
}`)
	got, err := probeInstalledCLIVersion(context.Background(), exe)
	if err != nil || got != "1.0.2" {
		t.Fatalf("probe = (%q, %v), want 1.0.2 without asking the server", got, err)
	}
}
