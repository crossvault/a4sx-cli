package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// How the cells were started last names folders and settings of the person: it goes with a4sx, also when the desktop app stays.
func TestMacUninstallTakesTheLastStartsAlong(t *testing.T) {
	for _, app := range []bool{false, true} {
		home, appsDir, binLink, plistDir, logsDir := setupMacLifecycleTestEnv(t)
		exe := filepath.Join(home, "a4sx")
		if app {
			exe = filepath.Join(fakeDesktopApp(t, appsDir), "a4sx")
		} else if err := os.WriteFile(exe, []byte("exe"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := InstallMacOS(MacInstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir, LogsDir: logsDir,
			SourceExe: exe, Version: "1.0.4", LaunchAgentRunner: newMemLaunchAgentRunner(), SkipCLISymlink: true}); err != nil {
			t.Fatal(err)
		}
		state := filepath.Join(home, "state")
		started := filepath.Join(state, cli.BrandSlug, "agents", "a", "state", cli.CellLastStartFile)
		if err := os.MkdirAll(filepath.Dir(started), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(started, []byte(`{"v":1,"cells":{"ins_1":{}}}`)); err != nil {
			t.Fatal(err)
		}
		res, err := UninstallMacOS(MacUninstallOptions{AppsDir: appsDir, CLISymlinkPath: binLink, LaunchAgentsDir: plistDir,
			LaunchAgentRunner: newMemLaunchAgentRunner(), SkipStopProxies: true, StateDir: state})
		if err != nil || res.BundleKept != app {
			t.Fatalf("%v, %+v", err, res)
		}
		if _, err := os.Lstat(started); !os.IsNotExist(err) {
			t.Errorf("with the app %v: still there: %v", app, err)
		}
	}
}
