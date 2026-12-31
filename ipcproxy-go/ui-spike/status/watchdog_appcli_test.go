package status

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func fakeMacApp(t *testing.T, appsDir, name string, files ...string) string {
	t.Helper()
	dir := filepath.Join(appsDir, name, "Contents", "MacOS")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "a4sx-mesh")
}

func TestMacAppCLIOnlyAtTheInstalledPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("macOS bundle paths")
	}
	apps, other := t.TempDir(), t.TempDir()
	good := fakeMacApp(t, apps, "a4sx Mesh.app", "a4sx-mesh", "a4sx")
	if got, ok := macAppCLI(good, apps); !ok || got != filepath.Join(filepath.Dir(good), "a4sx") {
		t.Errorf("installed app: %q %v", got, ok)
	}
	loose := fakeMacApp(t, t.TempDir(), "a4sx Mesh.app", "a4sx-mesh", "a4sx")
	if err := os.Chmod(filepath.Join(filepath.Dir(loose), "a4sx"), 0o777); err != nil {
		t.Fatal(err)
	}
	linkApps := t.TempDir()
	link := fakeMacApp(t, linkApps, "a4sx Mesh.app", "a4sx-mesh")
	if err := os.Symlink(filepath.Join(filepath.Dir(good), "a4sx"), filepath.Join(filepath.Dir(link), "a4sx")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ exe, apps string }{
		"app somewhere else":            {fakeMacApp(t, other, "a4sx Mesh.app", "a4sx-mesh", "a4sx"), apps},
		"app with another name":         {fakeMacApp(t, apps, "a4sx Mesh 2.app", "a4sx-mesh", "a4sx"), apps},
		"app without a4sx":              {fakeMacApp(t, other, "x/a4sx Mesh.app", "a4sx-mesh"), filepath.Join(other, "x")},
		"a4sx that others can change":   {loose, filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(loose))))},
		"a4sx is a link out of the app": {link, linkApps},
		"program that isn't in an app":  {filepath.Join(apps, "a4sx-mesh"), apps},
		"no path":                       {"", apps},
	} {
		if got, ok := macAppCLI(c.exe, c.apps); ok {
			t.Errorf("%s: accepted %q", name, got)
		}
	}
}

func TestWatchdogUsesTheCLIInsideTheMacApp(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "never-installed")
	for _, c := range []struct {
		name, goos string
		inApp, ran bool
	}{
		{"Mac, app in its place", "darwin", true, true},
		{"Mac, app somewhere else", "darwin", false, false},
		{"Windows never looks in an app", "windows", true, false},
		{"Linux never looks in an app", "linux", true, false},
	} {
		for _, on := range []bool{true, false} {
			var ran []string
			m := &WatchdogManager{GOOS: c.goos, ManifestDir: missing, EUIDFn: func() int { return 501 },
				QueryFn:  func(context.Context) WatchdogStatus { return WatchdogStatus{Supported: true} },
				AppCLIFn: func() (string, bool) { return "/apps/a4sx", c.inApp },
				RunCLIFn: func(_ context.Context, exe string, args []string) (string, error) {
					ran = append([]string{exe}, args...)
					return "", nil
				}}
			if got, want := m.Status(context.Background()).NoCLI, c.goos == "darwin" && !c.inApp; got != want {
				t.Errorf("%s: NoCLI %v, want %v", c.name, got, want)
			}
			st := m.Set(context.Background(), on)
			var want []string
			if c.ran {
				want = []string{"/apps/a4sx", "install", "--no-autostart", "--yes"}
				if on {
					want[2] = "--autostart"
				}
			}
			if !reflect.DeepEqual(ran, want) || (st.Error == "") != c.ran {
				t.Errorf("%s, on=%v: ran %q, want %q; error %q", c.name, on, ran, want, st.Error)
			}
		}
	}
}
