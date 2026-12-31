package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

// asProgramEnv makes this test binary an installed a4sx (TestMain): it runs its arguments as main does, on the code
// path of the system named here.
const asProgramEnv = "A4SX_TEST_AS_PROGRAM_ON"

// testLaunchAgentsDir is the test's own: the default one belongs to the person's account whatever HOME says.
func testLaunchAgentsDir() string { return filepath.Join(os.Getenv("HOME"), "Library", "LaunchAgents") }

type ownFolder struct {
	t         *testing.T
	goos      string
	root, own string // own: the folder given with --dir
}

func newOwnFolder(t *testing.T, goos string) *ownFolder {
	root := isolateW5Env(t)
	hooks, target := installHooks, targetOSFunc
	t.Cleanup(func() { installHooks, targetOSFunc = hooks, target })
	targetOSFunc = func() string { return goos }
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	seedAutostartCell(t)
	installHooks = installTestHooks{sourceExe: self, reg: newTestMemReg(), taskRunner: newTestMemTaskRunner(),
		taskUserID: "S-1-5-21-9-8-7-1009", skipStartMenu: true}
	return &ownFolder{t: t, goos: goos, root: root, own: filepath.Join(root, "own")}
}

func (o *ownFolder) install(args ...string) {
	o.t.Helper()
	if rc, out, errOut := runCapture(append([]string{"install"}, args...)); rc != 0 {
		o.t.Fatalf("install %v: %d %s %s", args, rc, out, errOut)
	}
}

// seedAutostartCell sets up the attached cell «mycell», for `cell autostart`.
func seedAutostartCell(t *testing.T) {
	t.Helper()
	const mesh, iid = "msh_0123456789abcdef", "ins_ownfolder00001"
	kd := filepath.Join(cli.CellsRoot(), mesh)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ccattach.Root(), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{
		filepath.Join(kd, "mycell.key"): "ge_read_" + strings.Repeat("k", 40) + "\n",
		filepath.Join(kd, "mycell.json"): `{"name":"mycell","scopes":["mesh:join"],"meshes":["` + mesh +
			`"],"instance_id":"` + iid + `","cells":["` + iid + `"],"mesh_name":"lab"}`,
		filepath.Join(ccattach.Root(), "bindings.json"): `{"v":1,"seq":1,"sessions":{"s":{"instance_id":"` + iid +
			`","cell":"mycell","harness":"agy-attach","comes_back_after_restart":true,"seq":1}}}`,
	} {
		if err := cli.WritePrivate(path, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
}

// says starts the program exe for real and returns what it answers to key.
func (o *ownFolder) says(exe, key string, argv ...string) bool {
	o.t.Helper()
	cmd := exec.Command(exe, argv...)
	cmd.Env = append(os.Environ(), asProgramEnv+"="+o.goos)
	out, err := cmd.Output()
	if err != nil {
		o.t.Fatalf("%v: %v %s", argv, err, out)
	}
	on, ok := decodeJSONMap(o.t, string(out))[key].(bool)
	if !ok {
		o.t.Fatalf("%v: %s", argv, out)
	}
	return on
}

func (o *ownFolder) want(exe string, on bool) {
	o.t.Helper()
	for _, q := range [][]string{{"autostart_enabled", "orchestrate", "--once", "--no-tray", "--json"},
		{"autostart_enabled", "host-status", "--json"},
		{"machine_autostart", "cell", "autostart", "--as", "mycell", "on", "--json"}} {
		if got := o.says(exe, q[0], q[1:]...); got != on {
			o.t.Errorf("%v: %v, want %v", q, got, on)
		}
	}
}

// `install --dir X --autostart`: the watchdog that starts from X finds the record in X.
func TestWatchdogReadsTheRecordOfItsOwnFolder(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			o := newOwnFolder(t, goos)
			o.install("--dir", o.own, "--autostart")
			o.want(filepath.Join(o.own, install.ExeName()), true)
		})
	}
	t.Run("darwin", func(t *testing.T) { // the LaunchAgent decides, wherever the program is
		o := newOwnFolder(t, "darwin")
		exe := filepath.Join(o.own, install.ExeName())
		targetOSFunc = func() string { return "linux" } // only to put the program there
		o.install("--dir", o.own)
		o.want(exe, false)
		plist, err := install.LaunchAgentPlistPath(testLaunchAgentsDir(), install.WatchdogLaunchAgentLabel)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(plist, o.root+string(filepath.Separator)) {
			t.Fatalf("not in the test's folder: %s", plist)
		}
		if err := os.MkdirAll(filepath.Dir(plist), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plist, []byte("<plist/>"), 0o600); err != nil {
			t.Fatal(err)
		}
		o.want(exe, true)
	})
}

// Another copy's autostart, in the default folder, says nothing about this one.
func TestWatchdogOfACopyWithoutAutostartIgnoresTheDefaultFolder(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			o := newOwnFolder(t, goos)
			o.install("--autostart")
			o.install("--dir", o.own)
			o.want(filepath.Join(o.own, install.ExeName()), false)
		})
	}
}

// As before: without a record beside the program the default folder counts, and an install_dir in the host config
// comes first.
func TestWatchdogFallsBackToTheDefaultFolder(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		t.Run(goos, func(t *testing.T) {
			o := newOwnFolder(t, goos)
			o.install("--autostart")
			o.install("--dir", o.own)
			record := filepath.Join(o.own, install.ManifestFileName)
			exe := filepath.Join(o.own, install.ExeName())
			def, err := install.DefaultInstallDir()
			if err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(orchestrator.DefaultDir(), orchestrator.DefaultConfigName)
			if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg, []byte(cli.DumpsPy(cli.Obj{{K: "v", V: orchestrator.HostConfigVersion},
				{K: "install_dir", V: def}}, -1)), 0o600); err != nil {
				t.Fatal(err)
			}
			o.want(exe, true)
			if err := os.Remove(cfg); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(record, record+".away"); err != nil {
				t.Fatal(err)
			}
			o.want(exe, true)
		})
	}
}
