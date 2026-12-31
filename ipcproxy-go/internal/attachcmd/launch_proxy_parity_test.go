package attachcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func buildParityStubProxy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "stub_proxy.go")
	bin := filepath.Join(dir, "a4sx-ipc-proxy")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	code := `package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mesh-capabilities" {
		fmt.Println("{\"impl\":\"go\",\"mesh\":[\"a4sx-mesh/0.1\"],\"cell\":true,\"claude_attach\":true,\"client_info\":true,\"launch_mode\":true,\"keep_signins\":true,\"relay_on_demand\":true,\"presence_notices\":true,\"lan_interface\":true}")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "identity" {
		fmt.Println("{\"aid\":\"Iaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"short_id\":\"abcd1234\"}")
		return
	}
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("go build parity stub proxy: %v\n%s", err, string(out))
	}
	return bin
}

type parsedProxyFlags struct {
	values map[string][]string
	bools  map[string]bool
}

func parseProxyArgvFlags(t *testing.T, argv []string) parsedProxyFlags {
	t.Helper()
	if len(argv) < 2 || argv[1] != "run" {
		t.Fatalf("expected argv[1]==\"run\", got %v", argv)
	}
	boolFlags := map[string]bool{
		"--mesh-keep-signins":            true,
		"--mesh-presence-notices":        true,
		"--mesh-lan-share-cross-account": true,
		"--mesh-relay":                   true,
		"--mesh-via":                     true,
	}
	res := parsedProxyFlags{
		values: map[string][]string{},
		bools:  map[string]bool{},
	}
	for i := 2; i < len(argv); i++ {
		f := argv[i]
		if !strings.HasPrefix(f, "--") {
			t.Fatalf("unexpected positional arg %q in proxy argv: %v", f, argv)
		}
		if boolFlags[f] {
			res.bools[f] = true
			continue
		}
		if i+1 >= len(argv) {
			t.Fatalf("flag %q missing value in proxy argv: %v", f, argv)
		}
		res.values[f] = append(res.values[f], argv[i+1])
		i++
	}
	return res
}

// TestLaunchAttachProxyArgvParity compares the full proxy argument list built by launch.BuildProxyArgv
// against attachcmd.proxyArgv for the exact same stored cell, explicitly whitelisting only intentional
// differences so future drift on shared flags (e.g. --mesh-registry, --mesh-key-root, --island, --state)
// is caught automatically.
func TestLaunchAttachProxyArgvParity(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot(), cli.CfgDir())

	proxyBin := buildParityStubProxy(t)
	cases := []struct {
		name    string
		base    string
		wantReg string
	}{
		{name: "remote_https", base: "reg.example", wantReg: "https://reg.example"},
		{name: "loopback_http", base: "127.0.0.1:9", wantReg: "http://127.0.0.1:9"},
	}

	// Explicit whitelists of intentional differences between launch and attach proxy invocations.
	launchOnlyFlags := map[string]bool{
		"--mesh-settings":         true, // launched Claude Code settings layer
		"--sender-notices-dir":    true, // launched Claude Code SendMessage hook notices dir
		"--mesh-presence-notices": true, // optional launch CLI flag
		"--mesh-lan-interface":    true, // optional launch CLI flag
	}
	attachOnlyFlags := map[string]bool{
		"--harness-kind":        true, // attach harness kind (claude-attach / agy-attach / mcp-attach)
		"--harness":             true, // optional display harness name for mcp-attach
		"--attach-dir":          true, // attach state directory
		"--mesh-key-fd":         true, // attach appends inline; launch supervisePlatform appends fd 3
		"--mesh-key-handle":     true, // attach appends inline on Windows; launch supervisePlatform appends handle
		"--mesh-client-version": true, // capability-gated attach metadata
		"--mesh-launch-mode":    true, // attach fixed launch mode
		"--mesh-relay-pin":      true, // attach relay pins
	}
	intentionalValueDiffs := map[string]bool{
		"--config-dir":  true, // launch uses harness overlay; attach uses <attachDir>/<iid>/claude
		"--runtime-dir": true, // launch uses short hrun dir; attach uses <attachDir>/<iid>/run
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iso := t.TempDir()
			cfgHome := filepath.Join(iso, "cfg")
			stateHome := filepath.Join(iso, "state")
			for _, d := range []string{cfgHome, stateHome} {
				if err := pf.MkdirAllPrivate(d); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HOME", iso)
			t.Setenv("USERPROFILE", iso)
			t.Setenv("XDG_CONFIG_HOME", cfgHome)
			t.Setenv("XDG_STATE_HOME", stateHome)
			t.Setenv("A4SX_CONFIG", "")
			t.Setenv("A4SX_IPC_PROXY_BIN", proxyBin)
			if cli.Win() {
				localApp := filepath.Join(iso, "localappdata")
				roamApp := filepath.Join(iso, "appdata")
				for _, d := range []string{localApp, roamApp} {
					if err := pf.MkdirAllPrivate(d); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("LOCALAPPDATA", localApp)
				t.Setenv("APPDATA", roamApp)
			}

			// Keep attachDir short so AF_UNIX sun_path check (103 Darwin / 107 Windows & Linux) passes.
			var attachBase string
			if runtime.GOOS == "darwin" {
				shortDir, err := os.MkdirTemp("/tmp", "a4sx-par-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
				_ = os.Chmod(shortDir, 0o700)
				attachBase = shortDir
			} else {
				shortDir, err := os.MkdirTemp("", "a4p-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
				attachBase = filepath.Join(shortDir, "a")
				if err := pf.MkdirAllPrivate(attachBase); err != nil {
					t.Fatal(err)
				}
			}

			const (
				meshID  = "msh_0123456789abcdef0123456789abcdef"
				cellIID = "ins_0123456789abcdef0123456789abcdef"
				cellKey = "a4sx_mcl_0123456789abcdef0123456789abcdef"
			)
			cellDir := filepath.Join(cli.CellsRoot(), meshID)
			if err := pf.SecureDir(cellDir, cli.StateHome()); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(cellDir, "parcell.key")
			metaPath := filepath.Join(cellDir, "parcell.json")
			if err := cli.WritePrivate(keyPath, []byte(cellKey+"\n")); err != nil {
				t.Fatal(err)
			}
			meta, _ := json.MarshalIndent(map[string]any{
				"scopes":      []string{"mesh:join"},
				"meshes":      []string{meshID},
				"name":        "parcell",
				"instance_id": cellIID,
				"cells":       []string{cellIID},
				"base":        tc.base,
				"mesh_name":   "paritymesh",
			}, "", "  ")
			if err := cli.WritePrivate(metaPath, meta); err != nil {
				t.Fatal(err)
			}
			cell := cli.Cell{
				StoredCell: cli.StoredCell{
					MeshID:     meshID,
					Name:       "parcell",
					InstanceID: cellIID,
					Key:        keyPath,
					MeshName:   "paritymesh",
				},
				Base:    tc.base,
				HasBase: true,
			}

			// First let launch resolve/create the default island; attach must pick up the exact same one.
			isl, err := launch.ResolveDefaultIsland("")
			if err != nil {
				t.Fatalf("launch.ResolveDefaultIsland: %v", err)
			}

			var outBuf, errBuf bytes.Buffer
			attachArgv, keyFile, err := proxyArgvHarnessInDir(cli.Streams{Out: &outBuf, Err: &errBuf}, cell, cli.CellAttachHarness, attachBase)
			if err != nil {
				t.Fatalf("attachcmd.proxyArgvHarnessInDir: %v", err)
			}
			defer keyFile.Close()

			ov := launch.OverlayResult{
				Overlay: filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", cell.Name, "claude"),
				Hrun:    filepath.Join(attachBase, "hrun"),
			}
			stateDir := launch.AgentStateDir(cell.Name)
			launchArgv := launch.BuildProxyArgv(proxyBin, &cell, &launch.Options{HasCell: true}, isl, ov, stateDir, filepath.Join(ov.Overlay, launch.SettingsFile), filepath.Join(stateDir, launch.SenderNoticesDir), "reduced")

			if launchArgv[0] != attachArgv[0] || launchArgv[1] != attachArgv[1] {
				t.Fatalf("command prefix mismatch: launch=%v attach=%v", launchArgv[:2], attachArgv[:2])
			}

			lf := parseProxyArgvFlags(t, launchArgv)
			af := parseProxyArgvFlags(t, attachArgv)

			// Verify required shared flags exist in BOTH and match verbatim.
			mustMatch := []string{"--agent", "--island", "--state", "--mesh", "--mesh-tier", "--mesh-registry", "--mesh-key-root", "--mesh-cell"}
			for _, f := range mustMatch {
				lv, lok := lf.values[f]
				av, aok := af.values[f]
				if !lok || !aok {
					t.Fatalf("shared flag %s missing (launch=%v attach=%v)", f, lok, aok)
				}
				if !slices.Equal(lv, av) {
					t.Fatalf("shared flag %s drifted: launch=%v attach=%v", f, lv, av)
				}
			}
			if lf.values["--mesh-registry"][0] != tc.wantReg {
				t.Fatalf("--mesh-registry = %q, want %q", lf.values["--mesh-registry"][0], tc.wantReg)
			}
			wantKeyRoot := filepath.Join(cli.StateA4sx(), "keys")
			if lf.values["--mesh-key-root"][0] != wantKeyRoot {
				t.Fatalf("--mesh-key-root = %q, want %q", lf.values["--mesh-key-root"][0], wantKeyRoot)
			}

			// Verify EVERY value flag across both argvs either matches or is explicitly whitelisted.
			for f, lv := range lf.values {
				av, inAttach := af.values[f]
				if !inAttach {
					if !launchOnlyFlags[f] {
						t.Fatalf("unwhitelisted launch-only flag %q=%v (attach argv=%v)", f, lv, attachArgv)
					}
					continue
				}
				if !slices.Equal(lv, av) && !intentionalValueDiffs[f] {
					t.Fatalf("unwhitelisted value diff for %q: launch=%v attach=%v", f, lv, av)
				}
			}
			for f, av := range af.values {
				if _, inLaunch := lf.values[f]; !inLaunch && !attachOnlyFlags[f] {
					t.Fatalf("unwhitelisted attach-only flag %q=%v (launch argv=%v)", f, av, launchArgv)
				}
			}
			for f := range lf.bools {
				if !af.bools[f] && !launchOnlyFlags[f] {
					t.Fatalf("unwhitelisted launch-only bool flag %q", f)
				}
			}
			for f := range af.bools {
				if !lf.bools[f] && !attachOnlyFlags[f] {
					t.Fatalf("unwhitelisted attach-only bool flag %q", f)
				}
			}
		})
	}
}
