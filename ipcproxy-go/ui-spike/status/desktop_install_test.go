package status

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

type memWinRunStore struct {
	runVals      map[string]string
	approvedVals map[string][]byte
	readErr      error
}

func (m *memWinRunStore) ReadRunValue(name string) (string, bool, error) {
	if m.readErr != nil {
		return "", false, m.readErr
	}
	v, ok := m.runVals[name]
	return v, ok, nil
}

func (m *memWinRunStore) WriteRunValue(name, val string) error {
	if m.runVals == nil {
		m.runVals = map[string]string{}
	}
	m.runVals[name] = val
	return nil
}

func (m *memWinRunStore) ReadStartupApproved(name string) ([]byte, bool, error) {
	if m.readErr != nil {
		return nil, false, m.readErr
	}
	v, ok := m.approvedVals[name]
	return v, ok, nil
}

func TestReadWindowsRunAutostartStatusTruthAndStartupApproved(t *testing.T) {
	names := []string{install.RunValueName, DesktopAutostartID}

	// 1. Off when missing.
	en, p, err := readWindowsRunAutostartStatus(&memWinRunStore{}, names, existsAlways)
	if err != nil || en || p != "" {
		t.Fatalf("empty store = (%v, %q, %v), want (false, \"\", nil)", en, p, err)
	}

	// 2. On regardless of which folder app was opened from (entry points to native dir).
	nativeExe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx-mesh.exe`
	store := &memWinRunStore{
		runVals:      map[string]string{"a4sx": `"` + nativeExe + `" --hidden`},
		approvedVals: map[string][]byte{"a4sx": {0x02, 0, 0, 0}},
	}
	en, p, err = readWindowsRunAutostartStatus(store, names, existsAlways)
	if err != nil || !en || !strings.EqualFold(p, nativeExe) {
		t.Fatalf("enabled store = (%v, %q, %v), want (true, %q, nil)", en, p, err, nativeExe)
	}

	// 3. StartupApproved disabled bit (0x03) turns status OFF even though Run value exists.
	store.approvedVals["a4sx"] = []byte{0x03, 0, 0, 0}
	en, p, err = readWindowsRunAutostartStatus(store, names, existsAlways)
	if err != nil || en {
		t.Fatalf("StartupApproved disabled = (%v, %q, %v), want (false, _, nil)", en, p, err)
	}

	// 3a. First (a4sx) disabled + second (a4sx-mesh) enabled => ON!
	meshExe := `C:\Users\alice\AppData\Local\Programs\a4sx\old\a4sx-mesh.exe`
	bothFirstOff := &memWinRunStore{
		runVals: map[string]string{
			"a4sx":      `"` + nativeExe + `" --hidden`,
			"a4sx-mesh": `"` + meshExe + `" --hidden`,
		},
		approvedVals: map[string][]byte{
			"a4sx":      {0x03, 0, 0, 0},
			"a4sx-mesh": {0x02, 0, 0, 0},
		},
	}
	en, p, err = readWindowsRunAutostartStatus(bothFirstOff, names, existsAlways)
	if err != nil || !en || !strings.EqualFold(p, meshExe) {
		t.Fatalf("first disabled + second enabled = (%v, %q, %v), want (true, %q, nil)", en, p, err, meshExe)
	}

	// 3b. First (a4sx) enabled + second (a4sx-mesh) disabled => ON!
	bothSecondOff := &memWinRunStore{
		runVals: map[string]string{
			"a4sx":      `"` + nativeExe + `" --hidden`,
			"a4sx-mesh": `"` + meshExe + `" --hidden`,
		},
		approvedVals: map[string][]byte{
			"a4sx":      {0x02, 0, 0, 0},
			"a4sx-mesh": {0x03, 0, 0, 0},
		},
	}
	en, p, err = readWindowsRunAutostartStatus(bothSecondOff, names, existsAlways)
	if err != nil || !en || !strings.EqualFold(p, nativeExe) {
		t.Fatalf("first enabled + second disabled = (%v, %q, %v), want (true, %q, nil)", en, p, err, nativeExe)
	}

	// 3c. Both disabled => OFF!
	bothOff := &memWinRunStore{
		runVals: map[string]string{
			"a4sx":      `"` + nativeExe + `" --hidden`,
			"a4sx-mesh": `"` + meshExe + `" --hidden`,
		},
		approvedVals: map[string][]byte{
			"a4sx":      {0x03, 0, 0, 0},
			"a4sx-mesh": {0x03, 0, 0, 0},
		},
	}
	en, _, err = readWindowsRunAutostartStatus(bothOff, names, existsAlways)
	if err != nil || en {
		t.Fatalf("both disabled = (%v, %v), want (false, nil)", en, err)
	}

	// 4. Foreign binary named "a4sx" is ignored.
	foreign := &memWinRunStore{runVals: map[string]string{"a4sx": `"C:\Evil\notepad.exe" --hidden`}}
	en, _, err = readWindowsRunAutostartStatus(foreign, names, existsAlways)
	if err != nil || en {
		t.Fatalf("foreign entry = (%v, %v), want (false, nil)", en, err)
	}

	// 5. Read error fails closed (returns error).
	_, _, err = readWindowsRunAutostartStatus(&memWinRunStore{readErr: errors.New("access denied")}, names, existsAlways)
	if err == nil {
		t.Fatal("expected error on registry read failure")
	}
}

func TestReadWindowsRunAutostartStatusRequiresAppExe(t *testing.T) {
	names := []string{install.RunValueName, DesktopAutostartID}
	cliExe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx.exe`
	appExe := `C:\Users\alice\AppData\Local\Programs\a4sx\native\a4sx-mesh.exe`

	// 1. CLI orchestrate entry without the app => OFF (so "Turn on" can offer "Install a4sx").
	cliOnly := &memWinRunStore{
		runVals: map[string]string{install.RunValueName: `"` + cliExe + `" orchestrate`},
	}
	if en, p, err := readWindowsRunAutostartStatus(cliOnly, names, existsAlways); err != nil || en || !strings.EqualFold(p, cliExe) {
		t.Fatalf("cli orchestrate only = (%v, %q, %v), want (false, %q, nil)", en, p, err, cliExe)
	}

	// 2. CLI orchestrate entry alongside an enabled app entry => ON (app entry wins).
	cliAndApp := &memWinRunStore{
		runVals: map[string]string{
			install.RunValueName: `"` + cliExe + `" orchestrate`,
			DesktopAutostartID:   `"` + appExe + `" --hidden`,
		},
	}
	if en, p, err := readWindowsRunAutostartStatus(cliAndApp, names, existsAlways); err != nil || !en || !strings.EqualFold(p, appExe) {
		t.Fatalf("cli orchestrate + app = (%v, %q, %v), want (true, %q, nil)", en, p, err, appExe)
	}

	// 3. App entry pointing at an existing a4sx-mesh.exe => ON.
	appOnly := &memWinRunStore{
		runVals: map[string]string{install.RunValueName: `"` + appExe + `" --hidden --signin`},
	}
	if en, p, err := readWindowsRunAutostartStatus(appOnly, names, existsAlways); err != nil || !en || !strings.EqualFold(p, appExe) {
		t.Fatalf("app entry = (%v, %q, %v), want (true, %q, nil)", en, p, err, appExe)
	}

	// 4. App entry whose file is gone => OFF (unchanged behavior).
	if en, p, err := readWindowsRunAutostartStatus(appOnly, names, goneAlways); err != nil || en || !strings.EqualFold(p, appExe) {
		t.Fatalf("app entry gone = (%v, %q, %v), want (false, %q, nil)", en, p, err, appExe)
	}
}

func TestCheckInstalledNativeCLIDistinguishesMissingFromCorruptAndAllowsUpdateDrift(t *testing.T) {
	tmp := t.TempDir()

	// 1. Non-existent install directory -> missing = true.
	_, ok, missing := CheckInstalledNativeCLI(filepath.Join(tmp, "does-not-exist"))
	if ok || !missing {
		t.Fatalf("missing dir = (ok=%v, missing=%v), want (false, true)", ok, missing)
	}

	// 2. Existing private dir without install-manifest.json -> missing = true.
	emptyDir := filepath.Join(tmp, "empty-private")
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, emptyDir)
	_, ok, missing = CheckInstalledNativeCLI(emptyDir)
	if ok || !missing {
		t.Fatalf("missing manifest = (ok=%v, missing=%v), want (false, true)", ok, missing)
	}

	// 3. Existing corrupt install-manifest.json -> ok=false, missing=false (fail closed!).
	if err := os.WriteFile(filepath.Join(emptyDir, installManifestFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ok, missing = CheckInstalledNativeCLI(emptyDir)
	if ok || missing {
		t.Fatalf("corrupt manifest = (ok=%v, missing=%v), want (false, false)", ok, missing)
	}

	// 4. Post-`a4sx update` hash drift inside a verified private ACL-checked directory MUST still
	// find the installed CLI cleanly (NOT mark it damaged/unusable).
	exePath := filepath.Join(emptyDir, nativeExeName())
	if err := os.WriteFile(exePath, []byte("updated-cli-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	oldSum := sha256.Sum256([]byte("original-before-update"))
	oldHash := hex.EncodeToString(oldSum[:])
	// Clean 1.0.1/1.0.2 install-manifest.json + stale companion desktop-install.json.
	rawM := `{"v":1,"install_dir":` + jsonQuote(emptyDir) + `,"exe_path":` + jsonQuote(exePath) + `,"files":[` + jsonQuote(exePath) + `]}`
	if err := os.WriteFile(filepath.Join(emptyDir, installManifestFileName), []byte(rawM), 0o600); err != nil {
		t.Fatal(err)
	}
	rawD := `{"v":1,"cli_version":"1.0.1","file_hashes":{` + jsonQuote(nativeExeName()) + `:` + jsonQuote(oldHash) + `}}`
	if err := os.WriteFile(filepath.Join(emptyDir, install.DesktopInstallFileName), []byte(rawD), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok, missing := CheckInstalledNativeCLI(emptyDir)
	if !ok || missing || !sameCleanPath(got, exePath) {
		t.Fatalf("post-update drift in private dir = (%q, ok=%v, missing=%v), want (%q, true, false)", got, ok, missing, exePath)
	}

	// 5. Legacy r1 install-manifest.json with stale file_hashes inside verified private dir also stays usable.
	rawLegacy := `{"v":1,"install_dir":` + jsonQuote(emptyDir) + `,"exe_path":` + jsonQuote(exePath) + `,"files":[` + jsonQuote(exePath) + `],"file_hashes":{` + jsonQuote(nativeExeName()) + `:` + jsonQuote(oldHash) + `}}`
	if err := os.WriteFile(filepath.Join(emptyDir, installManifestFileName), []byte(rawLegacy), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok, missing = CheckInstalledNativeCLI(emptyDir)
	if !ok || missing || !sameCleanPath(got, exePath) {
		t.Fatalf("legacy file_hashes drift in private dir = (%q, ok=%v, missing=%v), want (%q, true, false)", got, ok, missing, exePath)
	}

	// 6. A valid manifest whose binary is gone counts as not installed: the app offers the installation again.
	if err := os.Remove(exePath); err != nil {
		t.Fatal(err)
	}
	if _, ok, missing = CheckInstalledNativeCLI(emptyDir); ok || missing {
		t.Fatalf("missing binary, manifest the installer refuses = (ok=%v, missing=%v), want (false, false)", ok, missing)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, installManifestFileName), []byte(rawM), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ok, missing = CheckInstalledNativeCLI(emptyDir)
	if ok || !missing {
		t.Fatalf("missing binary with manifest = (ok=%v, missing=%v), want (false, true)", ok, missing)
	}
}

func TestDesktopInstallNeeded(t *testing.T) {
	cli, app, wd := install.ExeName(), install.TrayExeName(), install.WatchdogExeName()
	for _, c := range []struct {
		name   string
		listed []string
		onDisk []string
		raw    string
		want   bool
	}{
		{name: "complete", listed: []string{cli, app, wd}, onDisk: []string{cli, app, wd}, want: false},
		{name: "watchdog removed", listed: []string{cli, app, wd}, onDisk: []string{cli, app}, want: true},
		{name: "watchdog dropped from the manifest", listed: []string{cli, app}, onDisk: []string{cli, app}, want: true},
		{name: "CLI only", listed: []string{cli}, onDisk: []string{cli}, want: true},
		{name: "app on disk but not listed", listed: []string{cli, wd}, onDisk: []string{cli, app, wd}, want: true},
		{name: "app deleted", listed: []string{cli, app, wd}, onDisk: []string{cli, wd}, want: true},
		{name: "CLI deleted", listed: []string{cli, app}, onDisk: []string{app}, want: true},
		{name: "interrupted before copying", listed: []string{cli, app}, want: true},
		{name: "CLI not listed", listed: []string{app}, onDisk: []string{cli, app}, want: true},
		{name: "damaged manifest", raw: "{corrupt", onDisk: []string{cli, app}, want: false},
		{name: "manifest of another folder", raw: `{"v":1,"install_dir":"/elsewhere","exe_path":"/elsewhere/a4sx","files":[]}`, onDisk: []string{cli}, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "native")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			makePrivateTestDir(t, dir)
			for _, n := range c.onDisk {
				if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			raw := c.raw
			if raw == "" {
				quoted := make([]string, len(c.listed))
				for i, n := range c.listed {
					quoted[i] = jsonQuote(filepath.Join(dir, n))
				}
				raw = `{"v":1,"install_dir":` + jsonQuote(dir) + `,"exe_path":` + jsonQuote(filepath.Join(dir, cli)) + `,"files":[` + strings.Join(quoted, ",") + `]}`
			}
			if err := os.WriteFile(filepath.Join(dir, installManifestFileName), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := DesktopInstallNeeded(dir, t.TempDir()); got != c.want {
				t.Fatalf("DesktopInstallNeeded = %v, want %v", got, c.want)
			}
		})
	}
	if !DesktopInstallNeeded(filepath.Join(t.TempDir(), "never"), t.TempDir()) {
		t.Fatal("nothing installed must offer the installation")
	}
}

// The stand-in's `--version` hangs like the real one without a network; its offline `__version-plain` answers at once.
func TestSourceCLIVersionProbeStaysOffline(t *testing.T) {
	goExe := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goExe += ".exe"
	}
	if _, err := os.Stat(goExe); err != nil {
		t.Skipf("no Go toolchain to build the stand-in: %v", err)
	}
	// The tests' own root: the guard allows it even when the home folder lies below the temp folder.
	dir, err := os.MkdirTemp(testiso.Root(), "cli-*")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(`package main
import ("fmt"; "os"; "time")
func main() {
	if len(os.Args) == 2 && os.Args[1] == "__version-plain" { fmt.Println("1.0.2 impl:go"); return }
	time.Sleep(time.Minute)
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, install.ExeName())
	cmd := exec.Command(goExe, "build", "-o", exe, src)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GO111MODULE=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	t.Cleanup(install.AllowProgramInTests(exe))
	if got := (&DesktopInstaller{}).probeCLIVersion(context.Background(), exe); got != "1.0.2" {
		t.Fatalf("source CLI version = %q, want 1.0.2 without asking the server", got)
	}
}

func writeInstallState(t *testing.T, manifest map[string]any, onDisk ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "native")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, dir)
	files := []string{}
	for _, n := range manifest["files"].([]string) {
		files = append(files, filepath.Join(dir, n))
	}
	m := map[string]any{"v": 1, "installed_at": "2026-12-22T00:00:00Z", "install_dir": dir, "exe_path": filepath.Join(dir, install.ExeName())}
	for k, v := range manifest {
		m[k] = v
	}
	m["files"] = files
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, installManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, n := range onDisk {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// install-native.ps1 up to 1.0.2 puts all four programs into the folder and lists only a4sx.exe. The app that runs from
// there can't install itself over itself, so its switch must keep using the installed CLI.
func TestDesktopInstallNeededInsideTheInstallation(t *testing.T) {
	cli, app, wd, proxy := install.ExeName(), install.TrayExeName(), install.WatchdogExeName(), install.ProxyExeName()
	dir := writeInstallState(t, map[string]any{"files": []string{cli}}, cli, app, wd, proxy)
	if DesktopInstallNeeded(dir, dir) {
		t.Error("the app inside an install-native.ps1 installation must not offer to install itself")
	}
	if !DesktopInstallNeeded(dir, t.TempDir()) {
		t.Error("an app from another folder must offer the installation over it")
	}
	dir = writeInstallState(t, map[string]any{"files": []string{cli, app, wd}}, cli, app, proxy)
	if !DesktopInstallNeeded(dir, dir) {
		t.Error("a listed watchdog that is gone must not be passed to the CLI, which may run the console program instead")
	}
}

// A manifest the installer can't carry over must not lead to a new one that forgets the registered plugin.
func TestInstallNotOfferedOverManifestTheInstallerRefuses(t *testing.T) {
	cli, app, wd := install.ExeName(), install.TrayExeName(), install.WatchdogExeName()
	for name, extra := range map[string]map[string]any{
		"unknown field":       {"plugin_registered": true, "later_field": 1},
		"foreign plugin path": {"plugin_registered": true, "marketplace_dir": "/somewhere/else"},
	} {
		extra["files"] = []string{cli, app, wd}
		dir := writeInstallState(t, extra, app, wd) // a4sx.exe is gone
		if _, ok, missing := CheckInstalledNativeCLI(dir); ok || missing {
			t.Errorf("%s: (ok=%v, missing=%v), want a refusal", name, ok, missing)
		}
		if DesktopInstallNeeded(dir, t.TempDir()) {
			t.Errorf("%s: installation offered over it", name)
		}
	}
}

func TestInstallFromInsideZipAsksToExtract(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMP", temp)
	t.Setenv("TEMP", temp)
	t.Setenv("TMPDIR", temp)
	for name, want := range map[string]string{
		"Temp1_a4sx-mesh-0.1.4-beta-windows-x64.zip":                                    MsgInstallExtractFirst,
		"0f8fad5b-d9cb-469f-a165-70867728950e_a4sx-mesh-0.1.4-beta-windows-x64.zip.50e": MsgInstallExtractFirst,
		"unpacked": MsgInstallFilesChanged,
	} {
		dir := filepath.Join(temp, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		pin := strings.Repeat("a", 64)
		d := &DesktopInstaller{
			ExecPathFn:     func() (string, error) { return filepath.Join(dir, install.TrayExeName()), nil },
			InstallDir:     filepath.Join(temp, "native"),
			PinsFn:         func() BundledPins { return BundledPins{CLI: pin, Proxy: pin, Watchdog: pin} },
			IsTrustedDirFn: func(string) bool { return true },
			InstallFn: func(install.InstallOptions) (*install.InstallResult, error) {
				t.Error("must not install")
				return nil, errors.New("unreachable")
			},
		}
		if res := d.InstallAndEnableAutostart(context.Background()); res.OK || res.Summary != want {
			t.Errorf("%s: %+v, want %q", name, res, want)
		}
	}
}

func jsonQuote(s string) string {
	b := strings.ReplaceAll(s, `\`, `\\`)
	b = strings.ReplaceAll(b, `"`, `\"`)
	return `"` + b + `"`
}

func writeTestDesktopBundle(t *testing.T, dir string) (appExe string, pins BundledPins) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, dir)
	cliBytes := []byte("cli-payload")
	proxyBytes := []byte("proxy-payload")
	wdBytes := []byte("wd-payload")
	appBytes := []byte("app-payload")
	hashHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	for name, data := range map[string][]byte{
		install.ExeName():         cliBytes,
		install.ProxyExeName():    proxyBytes,
		install.WatchdogExeName(): wdBytes,
		install.TrayExeName():     appBytes,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, install.TrayExeName()), BundledPins{
		CLI:      hashHex(cliBytes),
		Proxy:    hashHex(proxyBytes),
		Watchdog: hashHex(wdBytes),
	}
}

func TestDesktopInstallerRefusalsAndSuccessVerbatimTexts(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	appExe, pins := writeTestDesktopBundle(t, srcDir)
	installDir := filepath.Join(tmp, "native")

	// 1. Unpinned dev build (BundledCLISHA256 == "") refuses cleanly with exact MsgInstallFilesChanged.
	d := &DesktopInstaller{
		ExecPathFn:         func() (string, error) { return appExe, nil },
		InstallDir:         installDir,
		SourceCLIVersion:   "1.0.1",
		SourceAppVersionFn: func() string { return "0.1.4-beta" },
		PinsFn:             func() BundledPins { return BundledPins{} },
		IsTrustedDirFn:     func(string) bool { return true },
		SkipStartMenu:      true,
	}
	res := d.InstallAndEnableAutostart(context.Background())
	if res.OK || res.Summary != MsgInstallFilesChanged || res.ErrorCode != "checksum_mismatch" {
		t.Fatalf("unpinned build = %+v, want MsgInstallFilesChanged", res)
	}

	// 2. Untrusted/writable source folder refuses cleanly with exact MsgInstallFolderWritable.
	d.PinsFn = func() BundledPins { return pins }
	d.IsTrustedDirFn = func(string) bool { return false }
	res = d.InstallAndEnableAutostart(context.Background())
	if res.OK || res.Summary != MsgInstallFolderWritable || res.ErrorCode != "source_untrusted" {
		t.Fatalf("untrusted folder = %+v, want MsgInstallFolderWritable", res)
	}

	// 3. Tampered sibling SHA-256 refuses cleanly with exact MsgInstallFilesChanged.
	d.IsTrustedDirFn = func(string) bool { return true }
	d.PinsFn = func() BundledPins {
		bad := pins
		bad.Proxy = strings.Repeat("f", 64)
		return bad
	}
	res = d.InstallAndEnableAutostart(context.Background())
	if res.OK || res.Summary != MsgInstallFilesChanged || res.ErrorCode != "checksum_mismatch" {
		t.Fatalf("tampered proxy = %+v, want MsgInstallFilesChanged", res)
	}

	// 4. Downgrade error maps to exact MsgInstallNewerExistsTemplate.
	d.PinsFn = func() BundledPins { return pins }
	d.InstallFn = func(opts install.InstallOptions) (*install.InstallResult, error) {
		return nil, &install.DowngradeError{Component: "app", Installed: "0.1.5-beta", Source: "0.1.4-beta", InstallDir: installDir}
	}
	res = d.InstallAndEnableAutostart(context.Background())
	wantNewer := "A newer a4sx is already installed (0.1.5-beta), so nothing was changed. Open that one, or download the current app."
	if res.OK || !res.AlreadyNewer || res.Summary != wantNewer {
		t.Fatalf("downgrade = %+v, want %q", res, wantNewer)
	}

	// 5. CLI-only-newer missing-app mismatch gives distinct message naming session-exchange.com.
	d.InstallFn = func(opts install.InstallOptions) (*install.InstallResult, error) {
		return nil, &install.DowngradeError{Component: "cli", Installed: "1.0.2", Source: "1.0.1", InstallDir: installDir, MissingApp: true}
	}
	res = d.InstallAndEnableAutostart(context.Background())
	if res.OK || !res.AlreadyNewer || res.ErrorCode != "cli_version_mismatch" || !strings.Contains(res.Summary, "session-exchange.com") {
		t.Fatalf("CLI missing-app mismatch = %+v", res)
	}

	// 6. Unexpected copy error with clean rollback maps to plain one-sentence Summary (no raw text leaked in Summary), keeping sanitized detail in Error.
	d.InstallFn = func(opts install.InstallOptions) (*install.InstallResult, error) {
		return nil, errors.New("disk full")
	}
	res = d.InstallAndEnableAutostart(context.Background())
	if res.OK || res.Summary != MsgInstallFailedDiskFull || res.Error != "disk full" || strings.Contains(res.Summary, "disk full") {
		t.Fatalf("copy failure (disk full) = %+v, want Summary=%q Error=%q", res, MsgInstallFailedDiskFull, "disk full")
	}

	// 6b. Generic copy error maps to MsgInstallFailedGeneric with raw detail kept only in Error.
	d.InstallFn = func(opts install.InstallOptions) (*install.InstallResult, error) {
		return nil, errors.New("boom on C:\\secret\\path")
	}
	res = d.InstallAndEnableAutostart(context.Background())
	if res.OK || res.Summary != MsgInstallFailedGeneric || strings.Contains(res.Summary, "boom") || strings.Contains(res.Summary, "secret") || res.Error == "" {
		t.Fatalf("generic copy failure = %+v, want Summary=%q without raw leak", res, MsgInstallFailedGeneric)
	}

	// 7. Incomplete rollback maps to plain one-sentence Summary without raw cause or full path in Summary, keeping Error and InstallDir structured.
	d.InstallFn = func(opts install.InstallOptions) (*install.InstallResult, error) {
		return nil, &install.InstallRollbackError{
			Cause:      errors.New("reg denied"),
			InstallDir: installDir,
			RollbackOK: false,
		}
	}
	res = d.InstallAndEnableAutostart(context.Background())
	if res.OK || res.ErrorCode != "install_rollback_incomplete" || res.Summary != MsgInstallRollbackIncomplete ||
		strings.Contains(res.Summary, "reg denied") || strings.Contains(res.Summary, installDir) ||
		strings.Contains(res.Summary, "Nothing was changed") || res.Error != "reg denied" || res.InstallDir != installDir {
		t.Fatalf("incomplete rollback = %+v, want Summary=%q with structured Error/InstallDir", res, MsgInstallRollbackIncomplete)
	}

	// 8. Full end-to-end real install.Install through DesktopInstaller succeeds.
	d.InstallFn = nil
	enableWD := false
	d.EnableWatchdogTask = &enableWD
	d.Reg = &memInstallReg{vals: map[string]string{}}
	res = d.InstallAndEnableAutostart(context.Background())
	if !res.OK || res.Summary != MsgInstallSuccess || !res.AutostartOn {
		t.Fatalf("real DesktopInstaller = %+v, want OK + MsgInstallSuccess", res)
	}
	if got := d.Reg.(*memInstallReg).vals[install.RunKeyPath+"\\"+install.RunValueName]; got != `"`+filepath.Join(installDir, install.TrayExeName())+`" --hidden --signin` {
		t.Fatalf("Run value = %q", got)
	}
}

func TestTaskManagerDisabledAfterSelfUpdateVsExplicitInstall(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "unzipped")
	appExe, pins := writeTestDesktopBundle(t, srcDir)
	installDir := filepath.Join(tmp, "native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, installDir)

	// Seed companion desktop-install.json with v0.1.4-beta.
	desktopPath := filepath.Join(installDir, install.DesktopInstallFileName)
	if err := install.WriteDesktopInstall(desktopPath, &install.DesktopInstall{
		V:          install.DesktopInstallVersion,
		CLIVersion: "1.0.1",
		AppVersion: "0.1.4-beta",
		ExtraFiles: []string{filepath.Join(installDir, install.ProxyExeName())},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate user having switched Run\a4sx OFF in Windows Task Manager (StartupApproved 0x03).
	disabledBytes := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	reg := &memInstallReg{
		vals: map[string]string{
			install.RunKeyPath + "\\" + install.RunValueName: `"` + filepath.Join(installDir, install.TrayExeName()) + `" --hidden`,
		},
		bins: map[string][]byte{
			install.StartupApprovedKeyPath + "\\" + install.RunValueName: disabledBytes,
		},
	}
	bridgeStore := &memWinRunStore{
		runVals:      map[string]string{},
		approvedVals: map[string][]byte{},
	}
	normalizeMockWinPath := func(p string) string {
		if runtime.GOOS == "windows" {
			return p
		}
		winPath := p
		if !isWindowsAbsPath(winPath) {
			norm := strings.ReplaceAll(winPath, "/", `\`)
			if !strings.HasPrefix(norm, `\`) {
				norm = `\` + norm
			}
			winPath = `C:` + norm
		}
		if !strings.HasSuffix(strings.ToLower(winPath), ".exe") {
			winPath += ".exe"
		}
		return winPath
	}
	normalizeMockWinRunCmd := func(raw string) string {
		if runtime.GOOS == "windows" {
			return raw
		}
		exe, rest, ok := splitWindowsRunCommand(raw)
		if !ok || exe == "" {
			return raw
		}
		winExe := normalizeMockWinPath(exe)
		if rest != "" {
			return `"` + winExe + `" ` + rest
		}
		return `"` + winExe + `"`
	}
	syncBridge := func() {
		bridgeStore.runVals = map[string]string{}
		bridgeStore.approvedVals = map[string][]byte{}
		if v, ok := reg.vals[install.RunKeyPath+"\\"+install.RunValueName]; ok {
			bridgeStore.runVals[install.RunValueName] = normalizeMockWinRunCmd(v)
		}
		if v, ok := reg.vals[install.RunKeyPath+"\\"+DesktopAutostartID]; ok {
			bridgeStore.runVals[DesktopAutostartID] = normalizeMockWinRunCmd(v)
		}
		if b, ok := reg.bins[install.StartupApprovedKeyPath+"\\"+install.RunValueName]; ok {
			bridgeStore.approvedVals[install.RunValueName] = b
		}
		if b, ok := reg.bins[install.StartupApprovedKeyPath+"\\"+DesktopAutostartID]; ok {
			bridgeStore.approvedVals[DesktopAutostartID] = b
		}
	}

	// 1. Self-update updates desktop-install.json app_version to 0.1.5-beta
	//    AND MUST NOT clear StartupApproved or switch autostart back ON!
	updater := &DesktopUpdater{
		AppVersionFn:    func() string { return "0.1.4-beta" },
		GOOS:            "windows",
		GOARCH:          "amd64",
		TargetPath:      installDir,
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		StateDir:        filepath.Join(tmp, "state"),
		ApplyFunc: func(_ context.Context, _ string) (*install.DesktopV2UpdateAndApplyResult, error) {
			return &install.DesktopV2UpdateAndApplyResult{
				Download: &install.DesktopUpdateResult{
					Applied:    true,
					Version:    "1.0.1",
					AppVersion: "0.1.5-beta",
				},
				Applied: &install.DesktopApplyResult{
					TargetPath:   installDir,
					RelaunchPath: filepath.Join(installDir, install.TrayExeName()),
				},
			}, nil
		},
	}
	ures := updater.Apply(context.Background())
	if !ures.OK {
		t.Fatalf("updater.Apply failed: %+v", ures)
	}
	updatedD, err := install.ReadDesktopInstall(desktopPath)
	if err != nil {
		t.Fatalf("ReadDesktopInstall after self-update: %v", err)
	}
	if updatedD.AppVersion != "0.1.5-beta" {
		t.Fatalf("desktop-install.json app_version after self-update = %q, want 0.1.5-beta", updatedD.AppVersion)
	}
	syncBridge()
	if en, disabledPath, err := readWindowsRunAutostartStatus(bridgeStore, []string{install.RunValueName, DesktopAutostartID}, existsAlways); err != nil || en || disabledPath == "" {
		t.Fatalf("after self-update, Task-Manager-disabled entry MUST stay OFF: enabled=%v disabledPath=%q err=%v", en, disabledPath, err)
	}

	// Self-heal also refuses to re-enable a disabled entry.
	healed, herr := healWindowsRunAutostartAll(bridgeStore, []string{DesktopAutostartID, install.RunValueName}, normalizeMockWinPath(appExe), func(string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}, trustedAlways)
	if herr != nil || healed {
		t.Fatalf("healWindowsRunAutostartAll must leave disabled entry alone: healed=%v err=%v", healed, herr)
	}

	// 2. When user explicitly presses "Install a4sx", it clears StartupApproved\Run\a4sx
	//    so autostart DOES switch ON as promised by the dialog.
	enableWD := false
	installer := &DesktopInstaller{
		ExecPathFn:         func() (string, error) { return appExe, nil },
		InstallDir:         installDir,
		SourceCLIVersion:   "1.0.1",
		SourceAppVersionFn: func() string { return "0.1.5-beta" },
		PinsFn:             func() BundledPins { return pins },
		IsTrustedDirFn:     func(string) bool { return true },
		SkipStartMenu:      true,
		EnableWatchdogTask: &enableWD,
		Reg:                reg,
	}
	ires := installer.InstallAndEnableAutostart(context.Background())
	if !ires.OK || !ires.AutostartOn {
		t.Fatalf("explicit InstallAndEnableAutostart failed: %+v", ires)
	}
	if _, stillDisabled := reg.bins[install.StartupApprovedKeyPath+"\\"+install.RunValueName]; stillDisabled {
		t.Fatalf("explicit Install a4sx must clear StartupApproved\\Run\\%s", install.RunValueName)
	}
	syncBridge()
	if en, _, err := readWindowsRunAutostartStatus(bridgeStore, []string{install.RunValueName, DesktopAutostartID}, existsAlways); err != nil || !en {
		t.Fatalf("after explicit Install a4sx, autostart MUST be ON: enabled=%v err=%v", en, err)
	}
}

type memInstallReg struct {
	vals map[string]string
	bins map[string][]byte
}

func (m *memInstallReg) SetString(keyPath, name, value string) error {
	if m.vals == nil {
		m.vals = map[string]string{}
	}
	m.vals[keyPath+"\\"+name] = value
	return nil
}

func (m *memInstallReg) GetString(keyPath, name string) (string, bool, error) {
	v, ok := m.vals[keyPath+"\\"+name]
	return v, ok, nil
}

func (m *memInstallReg) GetBinary(keyPath, name string) ([]byte, bool, error) {
	b, ok := m.bins[keyPath+"\\"+name]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), b...), true, nil
}

func (m *memInstallReg) SetBinary(keyPath, name string, data []byte) error {
	if m.bins == nil {
		m.bins = map[string][]byte{}
	}
	m.bins[keyPath+"\\"+name] = append([]byte(nil), data...)
	return nil
}

func (m *memInstallReg) DeleteValue(keyPath, name string) error {
	k := keyPath + "\\" + name
	delete(m.vals, k)
	delete(m.bins, k)
	return nil
}
