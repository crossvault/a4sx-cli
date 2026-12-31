//go:build !windows

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
)

// The macOS commands on real files: macos_lifecycle_test.go replaces the install, uninstall and update steps, here they
// run, with the default folders below testiso's home. Only launchctl is replaced.

type macDisk struct {
	bundle, exe, link, plist string // the default places
	keys, cells              string // what uninstall keeps unless asked
	calls                    *[]string
	loaded                   *bool
}

func setupMacDisk(t *testing.T) macDisk {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("the macOS commands refuse root")
	}
	root := setupDarwinCLITest(t)
	macRefuseRootFunc = install.RefuseRootEUID
	home, err := hostpath.UserHome()
	if err != nil || !testiso.Under(home) {
		t.Fatalf("home %q %v", home, err)
	}
	t.Cleanup(func() { // the home is this test binary's, not this test's
		for _, d := range []string{"Applications", "Library", ".local"} {
			_ = os.RemoveAll(filepath.Join(home, d))
		}
	})
	if err := os.MkdirAll(filepath.Join(home, "Applications"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := macDisk{bundle: filepath.Join(home, "Applications", install.DefaultMacAppDirName),
		link:  filepath.Join(home, ".local", "bin", "a4sx"),
		plist: filepath.Join(home, "Library", "LaunchAgents", install.WatchdogLaunchAgentLabel+".plist"),
		keys:  filepath.Join(cli.StateA4sx(), "keys", "cell.key"), cells: cli.CellsListPath(),
		calls: new([]string), loaded: new(bool)}
	d.exe = filepath.Join(d.bundle, "Contents", "MacOS", "a4sx")
	for p, body := range map[string]string{d.keys: "secret", d.cells: `{"cells":[]}`, filepath.Join(root, "a4sx"): "version one"} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(root, "a4sx")
	if err := os.Chmod(src, 0o755); err != nil {
		t.Fatal(err)
	}
	lc := memLaunchctl{d.calls, d.loaded}
	installHooks = installTestHooks{sourceExe: src, launchAgentRunner: lc}
	uninstallHooks = uninstallTestHooks{launchAgentRunner: lc}
	updateHooks = updateTestHooks{launchAgentRunner: lc}
	stdinIsTTYFunc = func() bool { return false }
	return d
}

func (d macDisk) run(t *testing.T, args ...string) map[string]any {
	t.Helper()
	rc, out, errOut := runCapture(append(args, "--json"))
	if rc != 0 || errOut != "" {
		t.Fatalf("%v: rc=%d out=%s err=%q", args, rc, out, errOut)
	}
	return decodeJSONMap(t, out)
}

func (d macDisk) refused(t *testing.T, code string, args ...string) {
	t.Helper()
	rc, out, _ := runCapture(append(args, "--json"))
	if rc != 1 || decodeJSONMap(t, out)["error"].(map[string]any)["code"] != code {
		t.Fatalf("%v: want %s, rc=%d out=%s", args, code, rc, out)
	}
}

// desktopApp puts a stand-in for the desktop app at the place of a4sx's own bundle and returns its program.
func (d macDisk) desktopApp(t *testing.T) string {
	t.Helper()
	macOS := filepath.Dir(d.exe)
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatal(err)
	}
	plist, err := install.BuildInfoPlistXML(install.BundleSpec{BundleName: install.DefaultMacBundleName, BundleID: install.DefaultMacBundleID, Version: "0.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(macOS, install.DefaultMacExecutable)
	for p, body := range map[string]string{d.exe: "app's a4sx", app: "app", filepath.Join(d.bundle, "Contents", "Info.plist"): string(plist)} {
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return app
}

func there(t *testing.T, want bool, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); (err == nil) != want {
			t.Fatalf("%s: there=%v, want %v (%v)", p, err == nil, want, err)
		}
	}
}

// Install without and with autostart, update, autostart off, uninstall: the files after each step.
func TestMacInstallUpdateUninstallOnDisk(t *testing.T) {
	d := setupMacDisk(t)

	if doc := d.run(t, "install", "--yes"); doc["bundle_path"] != d.bundle || doc["launch_agent_installed"] != false {
		t.Fatalf("install: %v", doc)
	}
	there(t, true, d.exe, d.link)
	there(t, false, d.plist)
	if got, err := filepath.EvalSymlinks(d.link); err != nil || got != d.exe {
		t.Fatalf("the command links to %q (%v), want %q", got, err, d.exe)
	}
	if len(*d.calls) != 0 {
		t.Fatalf("--yes touched launchctl: %v", *d.calls)
	}

	d.run(t, "install", "--autostart")
	there(t, true, d.exe, d.plist)
	if !*d.loaded {
		t.Fatal("autostart isn't loaded")
	}

	next := filepath.Join(t.TempDir(), "a4sx")
	if err := os.WriteFile(next, []byte("version two"), 0o755); err != nil {
		t.Fatal(err)
	}
	updateRunFunc = func(context.Context, update.Options) (*update.Result, error) {
		return &update.Result{Version: "0.59.220", ExePath: next, PrevPath: next + ".prev",
			Manifest: &release.ReleaseManifest{Version: "0.59.220", KeyID: "k"}}, nil
	}
	*d.calls = nil
	if doc := d.run(t, "update"); doc["launch_agent_restarted"] != true {
		t.Fatalf("update: %v", doc)
	}
	if b, err := os.ReadFile(d.exe); err != nil || string(b) != "version two" {
		t.Fatalf("the app holds %q after the update (%v)", b, err)
	}
	l := install.WatchdogLaunchAgentLabel
	if !slices.Equal(*d.calls, []string{"bootout " + l, "bootstrap " + l}) || !*d.loaded {
		t.Fatalf("update restarted autostart like this: %v", *d.calls)
	}

	d.run(t, "install", "--no-autostart")
	there(t, true, d.exe, d.link)
	there(t, false, d.plist)
	if *d.loaded {
		t.Fatal("autostart is still loaded")
	}

	d.run(t, "install", "--autostart")
	if doc := d.run(t, "uninstall", "--skip-stop-proxies"); doc["bundle_removed"] != true || doc["keys_deleted"] != false {
		t.Fatalf("uninstall: %v", doc)
	}
	there(t, false, d.bundle, d.link, d.plist)
	there(t, true, d.keys, d.cells)
	if *d.loaded {
		t.Fatal("autostart is still loaded after the uninstall")
	}
	d.run(t, "uninstall", "--skip-stop-proxies") // once more: nothing there, no error
}

// macOS names a program by the path it was started with, so after the first install that is the command's link. The
// texts recommend `a4sx install --autostart`, and people run it by that link.
func TestMacInstallByItsOwnLinkOnDisk(t *testing.T) {
	d := setupMacDisk(t)
	d.run(t, "install", "--yes")
	oldExe := executablePathFunc
	t.Cleanup(func() { executablePathFunc = oldExe })
	installHooks.sourceExe = ""
	executablePathFunc = func() (string, error) { return d.link, nil }
	d.run(t, "install", "--autostart")
	there(t, true, d.exe, d.link, d.plist)
	if raw, err := os.ReadFile(d.exe); err != nil || string(raw) != "version one" {
		t.Fatalf("%q, %v", raw, err)
	}
	if got, err := filepath.EvalSymlinks(d.link); err != nil || got != d.exe {
		t.Fatalf("the command links to %q (%v), want %q", got, err, d.exe)
	}

	asked := ""
	updateRunFunc = func(_ context.Context, o update.Options) (*update.Result, error) {
		asked = o.ExePath
		return nil, update.ErrPlatformNotServed
	}
	d.refused(t, "platform_not_served", "update")
	if asked != d.exe {
		t.Fatalf("update was asked to replace %q, want %q", asked, d.exe)
	}
}

// The desktop app at the place of a4sx's own bundle: every command says that it stays, and nobody is told otherwise.
func TestMacCommandsKeepTheDesktopAppOnDisk(t *testing.T) {
	d := setupMacDisk(t)
	app := d.desktopApp(t)
	unchanged := func() {
		t.Helper()
		there(t, true, app)
		if raw, err := os.ReadFile(d.exe); err != nil || string(raw) != "app's a4sx" {
			t.Fatalf("the app's a4sx: %q, %v", raw, err)
		}
	}
	say := func(want string, args ...string) {
		t.Helper()
		rc, out, errOut := runCapture(args)
		if rc != 0 || errOut != "" || !strings.HasPrefix(out, want+"\n") || strings.Contains(out, "installed "+d.bundle) {
			t.Fatalf("%v: rc=%d err=%q\nout  %q\nwant %q", args, rc, errOut, out, want)
		}
		unchanged()
	}
	kept := cli.Format(cli.InstallTextMacAppKept, "prog", cli.Prog, "bundle", d.bundle)

	if doc := d.run(t, "install", "--yes"); doc["desktop_app_kept"] != true || doc["exe_path"] != d.exe {
		t.Fatalf("install: %v", doc)
	}
	say(kept, "install", "--yes")
	say(kept, "install", "--autostart")
	there(t, true, d.link, d.plist)
	if raw, err := os.ReadFile(d.plist); err != nil || !strings.Contains(string(raw), "<string>"+d.exe+"</string>") {
		t.Fatalf("LaunchAgent: %v\n%s", err, raw)
	}
	say(cli.Format(cli.UninstallTextMacBundleKept, "prog", cli.Prog, "bundle", d.bundle, "count", "2"), "uninstall", "--skip-stop-proxies")
	there(t, false, d.link, d.plist)
	there(t, true, d.keys, d.cells)
	if doc := d.run(t, "uninstall", "--skip-stop-proxies"); doc["bundle_kept"] != true || doc["bundle_removed"] != false {
		t.Fatalf("uninstall: %v", doc)
	}

	// An update of the a4sx inside the app is refused before it starts.
	oldExe := executablePathFunc
	t.Cleanup(func() { executablePathFunc = oldExe })
	executablePathFunc = func() (string, error) { return d.exe, nil }
	started := false
	updateRunFunc = func(_ context.Context, o update.Options) (*update.Result, error) {
		if err := o.BeforeStart(); err != nil {
			return nil, err
		}
		started = true
		return nil, update.ErrPlatformNotServed
	}
	d.refused(t, "update_in_app", "update")
	if started {
		t.Fatal("the update started")
	}
	unchanged()

	if err := os.Remove(d.exe); err != nil { // a damaged app
		t.Fatal(err)
	}
	rc, out, errOut := runCapture([]string{"install", "--autostart"})
	if want := cli.Format(cli.InstallTextMacNotOurs, "prog", cli.Prog, "bundle", d.bundle); rc != 1 || !strings.Contains(out+errOut, want) {
		t.Fatalf("damaged app: rc=%d out=%q err=%q", rc, out, errOut)
	}
	d.refused(t, "unsafe_path", "install", "--yes")
	there(t, true, app)
	there(t, false, d.exe, d.link, d.plist)
}

// uninstall takes the Antigravity plugin out. It says so once more when the desktop app stays, and only then.
func TestMacUninstallSaysThatAntigravityIsDisconnected(t *testing.T) {
	for _, c := range []struct {
		name                   string
		app, damaged, plugin   bool
		args                   []string
		wantGone, wantSentence bool
	}{
		{"app and plugin", true, false, true, nil, true, true},
		{"app without plugin", true, false, false, nil, false, false},
		{"plugin kept", true, false, true, []string{"--keep-plugin"}, false, false},
		{"a damaged app", true, true, true, nil, true, false},
		{"a4sx's own bundle", false, false, true, nil, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := setupMacDisk(t)
			if c.app {
				d.desktopApp(t)
			}
			d.run(t, "install", "--yes")
			plugin := filepath.Join(t.TempDir(), "a4sx-mesh")
			uninstallHooks.agyPluginRoot = plugin
			if c.plugin {
				if _, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{ExePath: d.exe, PluginRoot: plugin}); err != nil {
					t.Fatal(err)
				}
				there(t, true, filepath.Join(plugin, "plugin.json"))
			}
			if c.damaged {
				if err := os.Remove(filepath.Join(filepath.Dir(d.exe), install.DefaultMacExecutable)); err != nil {
					t.Fatal(err)
				}
			}
			rc, out, errOut := runCapture(append([]string{"uninstall", "--skip-stop-proxies"}, c.args...))
			if rc != 0 || errOut != "" {
				t.Fatalf("rc=%d err=%q", rc, errOut)
			}
			there(t, c.app, d.bundle)
			there(t, c.plugin && !c.wantGone, filepath.Join(plugin, "plugin.json"))
			if got := strings.Contains(out, cli.UninstallTextMacAppWithoutAgy+"\n"); got != c.wantSentence {
				t.Errorf("sentence there: %v, want %v\n%s", got, c.wantSentence, out)
			}
			kept := cli.Format(cli.UninstallTextMacAgyHookOutPluginKept, "file", filepath.Join(plugin, "hooks.json")) + "\n"
			if got, want := strings.Contains(out, kept), c.app && c.plugin && !c.wantGone; got != want || strings.Contains(out, "can't work without a4sx") {
				t.Errorf("says that the plugin was kept: %v, want %v\n%s", got, want, out)
			}
		})
	}
}

// A file of the person's own replaces the command's link while the cells are stopping: it stays, and uninstall says so.
func TestMacUninstallNamesWhatReplacedTheLink(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		t.Run(map[bool]string{false: "text", true: "json"}[asJSON], func(t *testing.T) {
			d := setupMacDisk(t)
			d.run(t, "install", "--yes")
			uninstallHooks.stopProxies = func() error {
				if err := os.Remove(d.link); err != nil {
					return err
				}
				return os.WriteFile(d.link, []byte("theirs"), 0o755)
			}
			args := []string{"uninstall"}
			want := cli.Format(cli.UninstallTextMacLinkNotOurs, "link", d.link) + "\n"
			if asJSON {
				args, want = append(args, "--json"), `"cli_symlink_kept"`
			}
			rc, out, errOut := runCapture(args)
			uninstallHooks.stopProxies = nil
			if rc != 0 || errOut != "" || !strings.Contains(out, want) {
				t.Errorf("rc=%d err=%q\n%s", rc, errOut, out)
			}
			if raw, err := os.ReadFile(d.link); err != nil || string(raw) != "theirs" {
				t.Errorf("theirs: %q, %v", raw, err)
			}
			there(t, false, d.bundle)
		})
	}
}

// --delete-keys deletes only after a person typed "delete" in a terminal; a refusal leaves everything in place.
func TestMacUninstallDeleteKeysOnDisk(t *testing.T) {
	d := setupMacDisk(t)
	d.run(t, "install", "--autostart")
	all := []string{d.exe, d.link, d.plist, d.keys, d.cells}
	typed := func(tty bool, s string) {
		stdinIsTTYFunc = func() bool { return tty }
		stdinReaderFunc = func() io.Reader { return strings.NewReader(s) }
	}
	del := []string{"uninstall", "--skip-stop-proxies", "--delete-keys"}

	typed(true, "delete\n")
	d.refused(t, "key_delete_denied", del...) // with --json there is no question, so never a yes
	there(t, true, all...)
	for _, c := range []struct {
		tty bool
		s   string
	}{{false, "delete\n"}, {true, "yes\n"}, {true, "DELETE\n"}, {true, "\n"}, {true, ""}} {
		typed(c.tty, c.s)
		if rc, out, errOut := runCapture(del); rc != 1 {
			t.Fatalf("tty=%v %q: rc=%d out=%q err=%q", c.tty, c.s, rc, out, errOut)
		}
		there(t, true, all...)
	}
	if !*d.loaded {
		t.Fatal("a refused uninstall stopped autostart")
	}

	typed(true, "delete\n")
	if rc, out, errOut := runCapture(del); rc != 0 || !strings.Contains(out, "were deleted") {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	there(t, false, d.bundle, d.link, d.plist, filepath.Dir(d.keys), d.cells)
}

// macOS has no install manifest. What can be tampered with are the places themselves: a file or link that isn't ours
// stops the uninstall before it removes anything.
func TestMacUninstallRefusesForeignFilesOnDisk(t *testing.T) {
	d := setupMacDisk(t)
	other := filepath.Join(t.TempDir(), "important.txt")
	if err := os.WriteFile(other, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	moved := d.bundle + ".moved"
	for name, tamper := range map[string]func() error{
		"a file as the command": func() error { return os.WriteFile(d.link, []byte("somebody's own"), 0o755) },
		"a link somewhere else": func() error { return os.Symlink(other, d.link) },
		"a link as the app":     func() error { return os.Symlink(filepath.Dir(other), d.bundle) },
	} {
		t.Run(name, func(t *testing.T) {
			d.run(t, "install", "--autostart")
			kept := []string{d.link, d.bundle, d.plist, d.keys, d.cells, other}
			if name == "a link as the app" {
				if err := os.Rename(d.bundle, moved); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(d.link); err != nil {
				t.Fatal(err)
			}
			if err := tamper(); err != nil {
				t.Fatal(err)
			}
			d.refused(t, "unsafe_path", "uninstall", "--skip-stop-proxies")
			there(t, true, kept...)
			if !*d.loaded {
				t.Fatal("a refused uninstall stopped autostart")
			}
			_ = os.Remove(d.link) // tidy for the next case
			if name == "a link as the app" {
				_ = os.Remove(d.bundle)
				_ = os.RemoveAll(moved)
			}
		})
	}
}

// A cell launched from the app stops the uninstall; an attached cell is stopped first; other programs' cells stay.
func TestMacUninstallStopsProxiesOnDisk(t *testing.T) {
	d := setupMacDisk(t)
	oRun, oProc, oSig, oMark, oWait := runningCellsFunc, procLookupFunc, signalVerifiedFunc, attachStopMarkFunc, stopProxyWaitDuration
	t.Cleanup(func() {
		runningCellsFunc, procLookupFunc, signalVerifiedFunc, attachStopMarkFunc, stopProxyWaitDuration = oRun, oProc, oSig, oMark, oWait
	})
	stopProxyWaitDuration = 200 * time.Millisecond
	const start = "Wed Dec 23 10:00:00 2026"
	procs := map[int]*cli.ProcFacts{
		4242: {Argv: []string{d.exe, "run"}, Start: start, Mine: true},
		6161: {Argv: []string{"/opt/other/python3", "ipc_proxy.py"}, Start: start, Mine: true},
	}
	procLookupFunc = func(pid int) *cli.ProcFacts { return procs[pid] }
	attached := false
	runningCellsFunc = func() []cli.RunningCell {
		return []cli.RunningCell{{InstanceID: "ins_mine", Name: "worker", ProxyPid: 4242, ProxyStart: start, Attached: attached},
			{InstanceID: "ins_other", Name: "other", ProxyPid: 6161, ProxyStart: start}}
	}
	var signaled []int
	signalVerifiedFunc = func(pid int, s string) string {
		signaled = append(signaled, pid)
		if s != start {
			return "another start"
		}
		delete(procs, pid)
		return ""
	}
	var marked []string
	attachStopMarkFunc = func(iid string, on bool) {
		if on {
			marked = append(marked, iid)
		}
	}

	d.run(t, "install", "--autostart")
	d.refused(t, "launched_proxy_running", "uninstall")
	there(t, true, d.exe, d.link, d.plist)
	if len(signaled) != 0 || !*d.loaded {
		t.Fatalf("a refused uninstall stopped something: %v, autostart loaded %v", signaled, *d.loaded)
	}

	attached = true
	if doc := d.run(t, "uninstall"); doc["proxies_stopped"] != true {
		t.Fatalf("uninstall: %v", doc)
	}
	there(t, false, d.bundle, d.link, d.plist)
	if !slices.Equal(signaled, []int{4242}) || !slices.Equal(marked, []string{"ins_mine"}) {
		t.Fatalf("stopped %v, marked %v", signaled, marked)
	}
}
