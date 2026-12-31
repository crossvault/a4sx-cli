package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
)

// folderContents maps every path below root to its content, a link to its target.
func folderContents(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case d.IsDir():
			got[rel] = "folder"
		case d.Type()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			got[rel] = "link " + target
			return err
		default:
			raw, err := os.ReadFile(p)
			got[rel] = string(raw)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// fakeDesktopApp puts a stand-in for the desktop app at the place where `a4sx install` builds its bundle.
func fakeDesktopApp(t *testing.T, appsDir string) (macOSDir string) {
	t.Helper()
	contents := filepath.Join(appsDir, DefaultMacAppDirName, "Contents")
	macOSDir = filepath.Join(contents, "MacOS")
	for _, dir := range []string{macOSDir, filepath.Join(contents, "_CodeSignature")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a4sx", "a4sx-ipc-proxy", DefaultMacExecutable} {
		writeFakeA4sxBinary(t, macOSDir, name, "app-"+name)
	}
	plist, err := BuildInfoPlistXML(BundleSpec{BundleName: DefaultMacBundleName, BundleID: DefaultMacBundleID, Version: "0.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"Info.plist": plist, "_CodeSignature/CodeResources": []byte("signature")} {
		if err := os.WriteFile(filepath.Join(contents, filepath.FromSlash(name)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return macOSDir
}

// The desktop app has the same name and place as the bundle for the CLI. Installing and updating the CLI leave it alone,
// and the CLI link and the LaunchAgent use the a4sx inside it.
func TestMacInstallAndUpdateKeepTheDesktopApp(t *testing.T) {
	link := canCreateTestSymlink(t)
	for _, source := range []string{"inside the app", "elsewhere"} {
		for _, autostart := range []bool{true, false} {
			t.Run(source+map[bool]string{true: ", autostart"}[autostart], func(t *testing.T) {
				_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
				cli := filepath.Join(fakeDesktopApp(t, appsDir), "a4sx")
				before := folderContents(t, appsDir)
				src := cli
				if source == "elsewhere" {
					src = writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "another-a4sx")
				}
				runner := newMemLaunchAgentRunner()

				res, err := InstallMacOS(MacInstallOptions{
					AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LogsDir: logsDir,
					SourceExe: src, Version: "1.0.3", InstallLaunchAgent: autostart, LaunchAgentConsent: autostart,
					LaunchAgentRunner: runner, SkipCLISymlink: !link,
				})
				if err != nil {
					t.Fatal(err)
				}
				if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
					t.Errorf("install changed the app:\nbefore %v\nafter  %v", before, after)
				}
				if !res.DesktopAppKept || res.BinaryPath != cli || res.LaunchAgentInstalled != autostart || (runner.bootstrapped[WatchdogLaunchAgentLabel] != "") != autostart {
					t.Errorf("install: %+v, started %v", res, runner.bootstrapped)
				}
				if link {
					if target, err := os.Readlink(binLink); err != nil || target != cli {
						t.Errorf("CLI link: %q, %v", target, err)
					}
				}
				if autostart {
					raw, err := os.ReadFile(res.LaunchAgentPlistPath)
					if err != nil || !strings.Contains(string(raw), "<string>"+launchAgentProgramPathFunc(cli)+"</string>") {
						t.Errorf("LaunchAgent: %v\n%s", err, raw)
					}
				}

				upd, err := ApplyMacOSUpdate(MacUpdateOptions{
					AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, SourceExe: src, Version: "1.0.4",
					LaunchAgentRunner: runner, SkipCLISymlink: !link,
				})
				if err != nil {
					t.Fatal(err)
				}
				if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
					t.Errorf("update changed the app:\nbefore %v\nafter  %v", before, after)
				}
				if upd.BinaryPath != cli || upd.LaunchAgentRestarted != autostart {
					t.Errorf("update: %+v", upd)
				}
			})
		}
	}
}

// When the watchdog can't be restarted after an update, the app stays too.
func TestMacUpdateKeepsTheDesktopAppWhenTheRestartFails(t *testing.T) {
	_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	cli := filepath.Join(fakeDesktopApp(t, appsDir), "a4sx")
	before := folderContents(t, appsDir)
	runner := newMemLaunchAgentRunner()
	if _, err := InstallMacOS(MacInstallOptions{
		AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir, SourceExe: cli, Version: "1.0.3",
		InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner, SkipCLISymlink: true,
	}); err != nil {
		t.Fatal(err)
	}
	runner.failBoot = errors.New("bootstrap failed")
	if _, err := ApplyMacOSUpdate(MacUpdateOptions{
		AppsDir: appsDir, LaunchAgentsDir: plistDir, SourceExe: cli, Version: "1.0.4", LaunchAgentRunner: runner, SkipCLISymlink: true,
	}); err == nil {
		t.Fatal("no error")
	}
	if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
		t.Errorf("changed the app:\nbefore %v\nafter  %v", before, after)
	}
}

// What a4sx didn't build and can't use stays as it is, for install, update and uninstall: a damaged app, somebody
// else's folder, a link, its own bundle with something added.
func TestMacCommandsLeaveWhatIsNotTheirs(t *testing.T) {
	remove := func(rel string) func(*testing.T, string) {
		return func(t *testing.T, bundle string) {
			if err := os.RemoveAll(filepath.Join(bundle, filepath.FromSlash(rel))); err != nil {
				t.Fatal(err)
			}
		}
	}
	write := func(rel, text string) func(*testing.T, string) {
		return func(t *testing.T, bundle string) {
			p := filepath.Join(bundle, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	otherID := func(t *testing.T, bundle string) {
		p := filepath.Join(bundle, "Contents", "Info.plist")
		raw, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(raw), DefaultMacBundleID) {
			t.Fatal(err, string(raw))
		}
		if err := os.WriteFile(p, []byte(strings.Replace(string(raw), DefaultMacBundleID, "org.example.other", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		app    bool // start from the desktop app, otherwise from a4sx's own bundle
		change func(t *testing.T, bundle string)
	}{
		{"app without a4sx", true, remove("Contents/MacOS/a4sx")},
		{"app without its program", true, remove("Contents/MacOS/a4sx-mesh")},
		{"app without programs", true, remove("Contents/MacOS")},
		{"app without Info.plist", true, remove("Contents/Info.plist")},
		{"app with half an Info.plist", true, write("Contents/Info.plist", "<plist><dict><key>CFBundleIdentifier</key>")},
		{"another app", true, otherID},
		{"empty folder", true, remove("Contents")},
		{"own bundle with another id", false, otherID},
		{"own bundle with a file of the person", false, write("Contents/Resources/notes.txt", "mine")},
		{"own bundle with another program", false, write("Contents/MacOS/a4sx-mesh", "half an app")},
		{"own bundle with a folder of the person", false, write("Documents/notes.txt", "mine")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
			bundle := filepath.Join(appsDir, DefaultMacAppDirName)
			src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "another-a4sx")
			runner := newMemLaunchAgentRunner()
			ins := MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir, SourceExe: src, Version: "1.0.3",
				InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner, SkipCLISymlink: true}
			if tc.app {
				fakeDesktopApp(t, appsDir)
			} else {
				ins.InstallLaunchAgent = false
				if _, err := InstallMacOS(ins); err != nil {
					t.Fatal(err)
				}
				ins.InstallLaunchAgent = true
			}
			tc.change(t, bundle)
			before := folderContents(t, appsDir)
			same := func(what string) {
				t.Helper()
				if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
					t.Errorf("%s changed it:\nbefore %v\nafter  %v", what, before, after)
				}
			}

			var notOurs *MacBundleNotOursError
			if _, err := InstallMacOS(ins); !errors.As(err, &notOurs) || notOurs.BundlePath != bundle || !errors.Is(err, ErrUnsafePath) {
				t.Errorf("install: %v", err)
			}
			same("install")
			if _, err := ApplyMacOSUpdate(MacUpdateOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, SourceExe: src, Version: "1.0.4",
				LaunchAgentRunner: runner, SkipCLISymlink: true}); !errors.As(err, &notOurs) {
				t.Errorf("update: %v", err)
			}
			same("update")
			if len(runner.bootstrapped) != 0 {
				t.Errorf("started %v", runner.bootstrapped)
			}
			res, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner})
			if err != nil || res.BundleRemoved || !res.BundleKept {
				t.Errorf("uninstall: %+v, %v", res, err)
			}
			same("uninstall")
		})
	}
}

// A link at that place is refused, and what it points to stays.
func TestMacInstallRefusesALinkAsTheApp(t *testing.T) {
	if !canCreateTestSymlink(t) {
		t.Skip("no links here")
	}
	home, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	elsewhere := filepath.Join(home, "elsewhere")
	fakeDesktopApp(t, elsewhere)
	if err := os.MkdirAll(appsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, DefaultMacAppDirName), filepath.Join(appsDir, DefaultMacAppDirName)); err != nil {
		t.Fatal(err)
	}
	before := folderContents(t, home)
	src := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "another-a4sx")
	_, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir, SourceExe: src,
		Version: "1.0.3", LaunchAgentRunner: newMemLaunchAgentRunner(), SkipCLISymlink: true})
	if after := folderContents(t, home); !errors.Is(err, ErrUnsafePath) || !reflect.DeepEqual(after, before) {
		t.Errorf("%v\nbefore %v\nafter  %v", err, before, after)
	}
}

// Uninstall removes the link and the LaunchAgent, never the desktop app. Cells keep running, unless their keys go away.
func TestMacUninstallKeepsTheDesktopApp(t *testing.T) {
	for _, deleteKeys := range []bool{false, true} {
		home, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
		link := canCreateTestSymlink(t)
		cli := filepath.Join(fakeDesktopApp(t, appsDir), "a4sx")
		before := folderContents(t, appsDir)
		keys := filepath.Join(home, "state", "keys")
		if err := os.MkdirAll(keys, 0o700); err != nil {
			t.Fatal(err)
		}
		runner := newMemLaunchAgentRunner()
		ins, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LogsDir: logsDir,
			SourceExe: cli, Version: "1.0.3", InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner, SkipCLISymlink: !link})
		if err != nil {
			t.Fatal(err)
		}
		stopped := 0
		res, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir,
			LaunchAgentRunner: runner, StopProxies: func() error { stopped++; return nil }, KeysDir: keys, DeleteKeys: deleteKeys,
			ConfirmDeleteKeys: func() (bool, error) { return true, nil }})
		if err != nil {
			t.Fatal(err)
		}
		if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
			t.Errorf("uninstall changed the app:\nbefore %v\nafter  %v", before, after)
		}
		if !res.BundleKept || res.BundleRemoved || !res.LaunchAgentRemoved || res.CLISymlinkRemoved != link {
			t.Errorf("uninstall: %+v", res)
		}
		if (stopped == 1) != deleteKeys || res.KeysDeleted != deleteKeys {
			t.Errorf("delete keys %v: stopped the cells %d times, %+v", deleteKeys, stopped, res)
		}
		for _, p := range []string{binLink, ins.LaunchAgentPlistPath} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Errorf("%s is still there: %v", p, err)
			}
		}
	}
}

// The desktop app stays, and deleting the keys fails at the end. The guard hook doesn't come back then: the plugin and the
// command are gone already. When uninstall fails before that, it does come back.
func TestMacUninstallPutsTheHookBackOnlyBeforeThePluginIsGone(t *testing.T) {
	if !canCreateTestSymlink(t) {
		t.Skip("this account can't create links")
	}
	for _, early := range []bool{false, true} {
		home, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
		cli := filepath.Join(fakeDesktopApp(t, appsDir), "a4sx")
		runner := newMemLaunchAgentRunner()
		if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LogsDir: logsDir,
			SourceExe: cli, Version: "1.0.3", InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner,
			AgyPluginRoot: filepath.Join(home, "none")}); err != nil {
			t.Fatal(err)
		}
		plugin := filepath.Join(home, "a4sx-mesh")
		if _, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{ExePath: cli, PluginRoot: plugin}); err != nil {
			t.Fatal(err)
		}
		hooks := filepath.Join(plugin, "hooks.json")
		command, err := json.Marshal(fmt.Sprintf("%q agy-plugin hook pre-tool-guard", cli))
		if err != nil {
			t.Fatal(err)
		}
		guard := fmt.Sprintf(`{"a4sx-mesh-guard": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": %s, "timeout": 10}]}]}}`, command)
		if err := os.WriteFile(hooks, []byte(guard), 0o600); err != nil {
			t.Fatal(err)
		}
		keys := filepath.Join(home, "state", "keys")
		if err := os.MkdirAll(keys, 0o700); err != nil {
			t.Fatal(err)
		}
		during := appArrivesRunner{LaunchAgentRunner: runner, arrive: func() {
			if raw, _ := os.ReadFile(hooks); strings.Contains(string(raw), "pre-tool-guard") {
				t.Error("the hook is still there while a4sx is taken out")
			}
			if early { // the LaunchAgent can't be removed: a folder with something in it is there now
				plist := filepath.Join(plistDir, WatchdogLaunchAgentLabel+".plist")
				_ = os.Remove(plist)
				_ = os.MkdirAll(filepath.Join(plist, "x"), 0o700)
				return
			}
			_ = os.Remove(keys) // the keys can't be deleted: a link is there now
			_ = os.Symlink(home, keys)
		}}
		_, err = UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LaunchAgentRunner: during,
			KeysDir: keys, DeleteKeys: true, ConfirmDeleteKeys: func() (bool, error) { return true, nil }, AgyPluginRoot: plugin})
		if err == nil {
			t.Fatal("no error")
		}
		raw, _ := os.ReadFile(hooks)
		if back := strings.Contains(string(raw), "pre-tool-guard"); back != early {
			t.Errorf("failed early %v (%v): hook there %v\n%s", early, err, back, raw)
		}
	}
}

// uninstall fails while a4sx's own bundle is still there. The guard hook only comes back when the a4sx it runs is there
// and is the one in the bundle; the command's link comes back before it. What somebody else put at the link's place stays.
func TestMacUninstallPutsBackOnlyAHookThatWorks(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that this account can't write to")
	}
	for _, c := range []struct {
		name                         string
		byBundle                     bool   // the hook runs the a4sx in the bundle, not the link
		linkGone                     string // "before" uninstall or while the cells are "stopping"
		linkFails, theirs, appComes  bool
		wantHook, wantLink, wantFile bool
	}{
		{name: "the link comes back", wantHook: true, wantLink: true},
		{name: "the link can't come back", linkFails: true},
		{name: "their program at the link's place", theirs: true, wantFile: true},
		{name: "the link was gone before", linkGone: "before"},
		{name: "the link went while the cells stopped", linkGone: "stopping"},
		{name: "no link, but the hook doesn't need it", linkGone: "before", byBundle: true, wantHook: true},
		{name: "the link can't come back, but the hook doesn't need it", linkFails: true, byBundle: true, wantHook: true},
		{name: "the desktop app arrives", appComes: true, wantHook: true, wantLink: true},
		{name: "the desktop app arrives, no link", appComes: true, linkGone: "before"},
	} {
		t.Run(c.name, func(t *testing.T) {
			home, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
			runner := newMemLaunchAgentRunner()
			if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LogsDir: logsDir,
				SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "own"), Version: "1.0.3", InstallLaunchAgent: true, LaunchAgentConsent: true,
				LaunchAgentRunner: runner, AgyPluginRoot: filepath.Join(home, "none")}); err != nil {
				t.Fatal(err)
			}
			target, err := os.Readlink(binLink)
			if err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(appsDir, DefaultMacAppDirName)
			hookExe := binLink
			if c.byBundle {
				hookExe = MacAppBundleCLIBinary(bundle)
			}
			plugin := filepath.Join(home, "a4sx-mesh")
			if _, err := agyplugin.InstallAntigravity(agyplugin.InstallOpts{ExePath: hookExe, PluginRoot: plugin}); err != nil {
				t.Fatal(err)
			}
			hooks := filepath.Join(plugin, "hooks.json")
			before, err := os.ReadFile(hooks)
			if err != nil || !strings.Contains(string(before), hookExe) {
				t.Fatalf("the hook doesn't run %s: %v\n%s", hookExe, err, before)
			}
			orig := putLinkBack
			t.Cleanup(func() { putLinkBack = orig })
			if c.linkFails {
				putLinkBack = func(string, string) error { return errors.New("no link") }
			}
			if c.theirs {
				putLinkBack = func(target, link string) error {
					writeFakeA4sxBinary(t, filepath.Dir(link), filepath.Base(link), "theirs")
					return orig(target, link)
				}
			}
			if c.linkGone == "before" {
				if err := os.Remove(binLink); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { _ = os.Chmod(appsDir, 0o755) })
			during := appArrivesRunner{LaunchAgentRunner: runner, arrive: func() {
				if c.appComes {
					if err := os.RemoveAll(bundle); err != nil {
						t.Error(err)
					}
					fakeDesktopApp(t, appsDir)
					return
				}
				_ = os.Chmod(appsDir, 0o555)
			}}
			_, err = UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir,
				LaunchAgentRunner: during, AgyPluginRoot: plugin, StopProxies: func() error {
					if c.linkGone == "stopping" {
						return os.Remove(binLink)
					}
					return nil
				}})
			var notOurs *MacBundleNotOursError
			if !errors.Is(err, os.ErrPermission) && !(c.appComes && errors.As(err, &notOurs)) {
				t.Fatalf("uninstall: %v", err)
			}
			var hookOut *AgyHookRestoreFailedError
			if errors.As(err, &hookOut) == c.wantHook {
				t.Errorf("uninstall says that the hook is gone: %v, want %v", !c.wantHook, c.wantHook)
			}
			after, err := os.ReadFile(hooks)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if c.wantHook != (string(after) == string(before)) || !c.wantHook && strings.Contains(string(after), hookExe) {
				t.Errorf("hook back, want %v:\n%s", c.wantHook, after)
			}
			if got, _ := os.Readlink(binLink); (got == target) != c.wantLink {
				t.Errorf("link %q, want it back: %v", got, c.wantLink)
			}
			if raw, _ := os.ReadFile(binLink); (string(raw) == "theirs") != c.wantFile {
				t.Errorf("at the link's place: %q", raw)
			}
			if c.wantHook {
				if _, err := os.Stat(hookExe); err != nil {
					t.Errorf("the hook runs nothing: %v", err)
				}
			}
		})
	}
}

// While the cells are stopping, somebody puts something of their own at the place of the command's link. It stays, and
// uninstall takes out the rest.
func TestMacUninstallLeavesWhatReplacedTheLink(t *testing.T) {
	if !canCreateTestSymlink(t) {
		t.Skip("this account can't create links")
	}
	for _, kind := range []string{"file", "link"} {
		t.Run(kind, func(t *testing.T) {
			_, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
			runner := newMemLaunchAgentRunner()
			if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LogsDir: logsDir,
				SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "own"), Version: "1.0.3", LaunchAgentRunner: runner}); err != nil {
				t.Fatal(err)
			}
			theirs := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "theirs")
			res, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner,
				StopProxies: func() error {
					if err := os.Remove(binLink); err != nil {
						return err
					}
					if kind == "link" {
						return os.Symlink(theirs, binLink)
					}
					writeFakeA4sxBinary(t, filepath.Dir(binLink), filepath.Base(binLink), "theirs")
					return nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			if raw, err := os.ReadFile(binLink); err != nil || string(raw) != "theirs" {
				t.Errorf("theirs: %q, %v", raw, err)
			}
			if !res.CLISymlinkKept || res.CLISymlinkRemoved || !res.BundleRemoved {
				t.Errorf("%+v", res)
			}
		})
	}
}

// The desktop app arrives after install or update has looked, right before the new bundle takes the old one's place.
func TestMacInstallAndUpdateKeepAnAppThatArrivesBeforeTheSwap(t *testing.T) {
	for _, update := range []bool{false, true} {
		t.Run(map[bool]string{false: "install", true: "update"}[update], func(t *testing.T) {
			_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
			runner := newMemLaunchAgentRunner()
			install := MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir,
				SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "own"), Version: "1.0.3", LaunchAgentRunner: runner, SkipCLISymlink: true}
			if _, err := InstallMacOS(install); err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(appsDir, DefaultMacAppDirName)
			var before map[string]string
			beforeMacBundleSwap = func() {
				if err := os.RemoveAll(bundle); err != nil {
					t.Error(err)
				}
				fakeDesktopApp(t, appsDir)
				before = folderContents(t, bundle)
			}
			t.Cleanup(func() { beforeMacBundleSwap = nil })
			var err error
			if update {
				_, err = ApplyMacOSUpdate(MacUpdateOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, SourceExe: install.SourceExe, Version: "1.0.4",
					LaunchAgentRunner: runner, SkipCLISymlink: true})
			} else {
				_, err = InstallMacOS(install)
			}
			var notOurs *MacBundleNotOursError
			if !errors.As(err, &notOurs) {
				t.Errorf("error: %v", err)
			}
			if after := folderContents(t, bundle); before == nil || !reflect.DeepEqual(after, before) {
				t.Errorf("before %v\nafter  %v", before, after)
			}
			if left, _ := filepath.Glob(filepath.Join(appsDir, ".a4sx-bundle-*")); len(left) != 0 {
				t.Errorf("left over: %v", left)
			}
		})
	}
}

// a4sx's own bundle is still replaced and removed, with the files that an update and Finder leave in it.
func TestMacOwnBundleIsStillReplacedAndRemoved(t *testing.T) {
	_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	runner := newMemLaunchAgentRunner()
	bundle := filepath.Join(appsDir, DefaultMacAppDirName)
	leave := func() {
		for _, rel := range []string{".DS_Store", "Contents/.DS_Store", "Contents/MacOS/a4sx.prev", "Contents/MacOS/a4sx.prev-2", "Contents/MacOS/a4sx.failed",
			"Contents/MacOS/a4sx-update-00ff.tmp", "Contents/MacOS/update.lock", "Contents/MacOS/NOTICE",
			"Contents/MacOS/_a4sx-1.0.4-0123abcd/lib/x.so", "Contents/MacOS/1.0.4-0123abcd.part/a4sx", "Contents/MacOS/.old._a4sx-1.0.3-0123abcd.89abcdef/y"} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(bundle, filepath.FromSlash(rel))), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bundle, filepath.FromSlash(rel)), []byte("left"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, text := range []string{"one", "two"} {
		res, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir,
			SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", text), Version: "1.0.3", LaunchAgentRunner: runner, SkipCLISymlink: true})
		if err != nil || res.DesktopAppKept {
			t.Fatalf("%s: %+v, %v", text, res, err)
		}
		if raw, err := os.ReadFile(res.BinaryPath); err != nil || string(raw) != text {
			t.Fatalf("%q, %v", raw, err)
		}
		leave()
	}
	if err := os.Remove(filepath.Join(bundle, "Contents", "MacOS", "a4sx")); err != nil { // an interrupted removal
		t.Fatal(err)
	}
	res, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner})
	if err != nil || !res.BundleRemoved || res.BundleKept {
		t.Fatalf("%+v, %v", res, err)
	}
	if left := folderContents(t, appsDir); len(left) != 1 {
		t.Fatalf("left behind: %v", left)
	}
}

// Earlier versions moved the old bundle to "a4sx Mesh.app.prev" and deleted what was there. After an interrupted install
// that can be the desktop app, and it can be a folder of the person. Only a4sx's own bundle is tidied up there.
func TestMacInstallLeavesWhatLiesAtTheOldBackupName(t *testing.T) {
	for _, kind := range []string{"desktop app", "folder of the person", "own bundle"} {
		t.Run(kind, func(t *testing.T) {
			_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
			bundle := filepath.Join(appsDir, DefaultMacAppDirName)
			prev := bundle + ".prev"
			install := func(text string) {
				t.Helper()
				if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir,
					SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", text), Version: "1.0.3",
					LaunchAgentRunner: newMemLaunchAgentRunner(), SkipCLISymlink: true}); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "desktop app":
				fakeDesktopApp(t, appsDir)
			case "own bundle":
				install("old")
			default:
				if err := os.MkdirAll(bundle, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(bundle, "notes.txt"), []byte("mine"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(bundle, prev); err != nil {
				t.Fatal(err)
			}
			before := folderContents(t, prev)
			install("one")
			install("two")
			if kind == "own bundle" {
				if _, err := os.Lstat(prev); !os.IsNotExist(err) {
					t.Errorf("still there: %v", err)
				}
			} else if after := folderContents(t, prev); !reflect.DeepEqual(after, before) {
				t.Errorf("before %v\nafter  %v", before, after)
			}
			entries, err := os.ReadDir(appsDir)
			if want := map[bool]int{true: 1, false: 2}[kind == "own bundle"]; err != nil || len(entries) != want {
				t.Errorf("in the folder: %v, %v", entries, err)
			}
		})
	}
}

// The app was put there after the first check: it goes back to its place.
func TestMacBundleMovedAsideGoesBackWhenItIsNotOurs(t *testing.T) {
	_, appsDir, _, _, _ := setupMacLifecycleTestEnv(t)
	fakeDesktopApp(t, appsDir)
	before := folderContents(t, appsDir)
	var notOurs *MacBundleNotOursError
	if aside, err := moveMacBundleAside(filepath.Join(appsDir, DefaultMacAppDirName), true); aside != "" || !errors.As(err, &notOurs) {
		t.Errorf("%q, %v", aside, err)
	}
	if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}

func TestCheckMacUpdate(t *testing.T) {
	home, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	outside := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "outside")
	elsewhere := filepath.Join(home, "elsewhere")
	inApp := filepath.Join(fakeDesktopApp(t, elsewhere), "a4sx")
	check := func(what, exe string, want error) {
		t.Helper()
		if err := CheckMacUpdate(appsDir, exe); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	check("nothing there", outside, nil)
	check("inside an app elsewhere", inApp, ErrMacUpdateInApp)
	if canCreateTestSymlink(t) {
		if err := os.MkdirAll(filepath.Dir(binLink), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(inApp, binLink); err != nil {
			t.Fatal(err)
		}
		check("by the link into the app", binLink, ErrMacUpdateInApp)
		if err := os.Remove(binLink); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(elsewhere, DefaultMacAppDirName, "Contents", "Info.plist")); err != nil {
		t.Fatal(err)
	}
	check("inside a damaged app", inApp, ErrMacUpdateInApp)

	res, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir, SourceExe: outside,
		Version: "1.0.3", LaunchAgentRunner: newMemLaunchAgentRunner(), SkipCLISymlink: true})
	if err != nil {
		t.Fatal(err)
	}
	check("own bundle", res.BinaryPath, nil)
	if err := os.WriteFile(filepath.Join(res.BundlePath, "notes.txt"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	check("own bundle with something added", res.BinaryPath, ErrUnsafePath)
}

// The app is put there while the uninstall stops the cells: a4sx's own bundle was there at the first look.
func TestMacUninstallKeepsAnAppThatArrivesMeanwhile(t *testing.T) {
	_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	runner := newMemLaunchAgentRunner()
	if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir,
		SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "own"), Version: "1.0.3", LaunchAgentRunner: runner, SkipCLISymlink: true}); err != nil {
		t.Fatal(err)
	}
	var before map[string]string
	_, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner, StopProxies: func() error {
		if err := os.RemoveAll(filepath.Join(appsDir, DefaultMacAppDirName)); err != nil {
			return err
		}
		fakeDesktopApp(t, appsDir)
		before = folderContents(t, appsDir)
		return nil
	}})
	var notOurs *MacBundleNotOursError
	if !errors.As(err, &notOurs) {
		t.Errorf("uninstall: %v", err)
	}
	if after := folderContents(t, appsDir); before == nil || !reflect.DeepEqual(after, before) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}

// An interrupted run leaves a bundle, or half of one, at a name of moveMacBundleAside. The next install or uninstall
// removes it, but only with nothing in it that isn't a4sx's own.
func TestMacLeftoversOfAnInterruptedRunAreTidiedUp(t *testing.T) {
	orig := macLeftoverAge
	t.Cleanup(func() { macLeftoverAge = orig })
	for _, uninstall := range []bool{false, true} {
		macLeftoverAge = orig
		_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
		runner := newMemLaunchAgentRunner()
		install := func() {
			t.Helper()
			if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir,
				SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "own"), Version: "1.0.3", LaunchAgentRunner: runner, SkipCLISymlink: true}); err != nil {
				t.Fatal(err)
			}
		}
		bundle := filepath.Join(appsDir, DefaultMacAppDirName)
		install()
		aside := func(name string) string { // a copy: another install would tidy up already
			t.Helper()
			to := filepath.Join(appsDir, name)
			if err := os.CopyFS(to, os.DirFS(bundle)); err != nil {
				t.Fatal(err)
			}
			return to
		}
		whole, half := aside(".a4sx-bundle-old-1"), aside(".a4sx-bundle-old-2")
		if err := os.Remove(filepath.Join(half, "Contents", "Info.plist")); err != nil {
			t.Fatal(err)
		}
		note, otherName := aside(".a4sx-bundle-old-3"), aside(".a4sx-bundle-old-mine")
		if err := os.WriteFile(filepath.Join(note, "notes.txt"), []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
		other := t.TempDir()
		fakeDesktopApp(t, other)
		app := filepath.Join(appsDir, ".a4sx-bundle-old-4")
		if err := os.Rename(filepath.Join(other, DefaultMacAppDirName), app); err != nil {
			t.Fatal(err)
		}
		keep := []string{note, otherName, app}
		if canCreateTestSymlink(t) {
			link := filepath.Join(appsDir, ".a4sx-bundle-old-5")
			if err := os.Symlink(otherName, link); err != nil {
				t.Fatal(err)
			}
			keep = append(keep, link)
		}
		before := map[string]map[string]string{}
		for _, p := range keep {
			before[p] = folderContents(t, p)
		}
		// Moved aside just now, with an old modification time as a move leaves it: another run may still need it.
		old := time.Now().Add(-72 * time.Hour)
		if err := os.Chtimes(whole, old, old); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" { // there is no change time there, and none of this runs there
			install()
			if _, err := os.Lstat(whole); err != nil {
				t.Errorf("a fresh one is gone: %v", err)
			}
		}
		macLeftoverAge = 0
		if uninstall {
			if _, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LaunchAgentRunner: runner}); err != nil {
				t.Fatal(err)
			}
		} else {
			install()
		}
		for _, p := range []string{whole, half} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Errorf("uninstall %v: %s is still there: %v", uninstall, filepath.Base(p), err)
			}
		}
		for _, p := range keep {
			if after := folderContents(t, p); !reflect.DeepEqual(after, before[p]) {
				t.Errorf("uninstall %v: %s\nbefore %v\nafter  %v", uninstall, filepath.Base(p), before[p], after)
			}
		}
	}
}

// The restart after an update fails, and the desktop app has taken the bundle's place by then: it isn't deleted for the
// old bundle.
func TestMacUpdateRollbackKeepsAnAppThatArrivesMeanwhile(t *testing.T) {
	_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	runner := newMemLaunchAgentRunner()
	exe := writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "own")
	if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir, SourceExe: exe, Version: "1.0.3",
		InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner, SkipCLISymlink: true}); err != nil {
		t.Fatal(err)
	}
	var before map[string]string
	bundle := filepath.Join(appsDir, DefaultMacAppDirName)
	arrives := appArrivesRunner{LaunchAgentRunner: runner, arrive: func() {
		if before != nil {
			return
		}
		if err := os.RemoveAll(bundle); err != nil {
			t.Error(err)
		}
		fakeDesktopApp(t, appsDir)
		before = folderContents(t, bundle)
	}}
	runner.failBoot = errors.New("bootstrap failed")
	if _, err := ApplyMacOSUpdate(MacUpdateOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, SourceExe: exe, Version: "1.0.4",
		LaunchAgentRunner: arrives, SkipCLISymlink: true}); err == nil {
		t.Fatal("no error")
	}
	if after := folderContents(t, bundle); before == nil || !reflect.DeepEqual(after, before) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}

// appArrivesRunner calls arrive when the LaunchAgent is stopped.
type appArrivesRunner struct {
	LaunchAgentRunner
	arrive func()
}

func (r appArrivesRunner) Bootout(label, plistPath string) error {
	r.arrive()
	return r.LaunchAgentRunner.Bootout(label, plistPath)
}

// The restart after an update fails: the old bundle is back, and nothing is left next to it.
func TestMacUpdateRollbackBringsTheOldBundleBack(t *testing.T) {
	_, appsDir, _, plistDir, logsDir := setupMacLifecycleTestEnv(t)
	runner := newMemLaunchAgentRunner()
	if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir, LogsDir: logsDir,
		SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "old"), Version: "1.0.3",
		InstallLaunchAgent: true, LaunchAgentConsent: true, LaunchAgentRunner: runner, SkipCLISymlink: true}); err != nil {
		t.Fatal(err)
	}
	before := folderContents(t, appsDir)
	runner.failBoot = errors.New("bootstrap failed")
	if _, err := ApplyMacOSUpdate(MacUpdateOptions{AppsDir: appsDir, LaunchAgentsDir: plistDir,
		SourceExe: writeFakeA4sxBinary(t, t.TempDir(), "a4sx", "new"), Version: "1.0.4", LaunchAgentRunner: runner, SkipCLISymlink: true}); err == nil {
		t.Fatal("no error")
	}
	if after := folderContents(t, appsDir); !reflect.DeepEqual(after, before) {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}
