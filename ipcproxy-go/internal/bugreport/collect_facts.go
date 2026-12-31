// Package bugreport gathers read-only CLI facts for a4sx bugreport without
// ever opening protected state files (keys/, cells.json, mesh-join.key,
// binding.json, control.json, or raw message stores).
package bugreport

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

const maxDoctorWalkEntries = 4096

// CollectOptions configures read-only CLI fact gathering for support bundles.
type CollectOptions struct {
	StateDir   string
	CfgDir     string
	CLIVersion string
	LookPath   func(string) (string, error)
}

var harnessExecutables = []struct {
	key supportbundle.HarnessKey
	bin string
}{
	{supportbundle.HarnessClaudeCode, "claude"},
	{supportbundle.HarnessCodex, "codex"},
	{supportbundle.HarnessCursor, "cursor"},
	{supportbundle.HarnessAntigravity, "antigravity"},
	{supportbundle.HarnessOpenCode, "opencode"},
	{supportbundle.HarnessGrok, "grok"},
}

// Collect gathers read-only CLI facts, a dynamic privacy blocklist, and
// symlink-safe proxy.log paths. It never opens protected state files and never
// performs network I/O.
func Collect(opts CollectOptions) (supportbundle.Facts, *supportbundle.Blocklist, []string) {
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		stateDir = cli.StateA4sx()
	}
	cfgDir := strings.TrimSpace(opts.CfgDir)
	if cfgDir == "" {
		cfgDir = cli.CfgDir()
	}
	cliVer := strings.TrimSpace(opts.CLIVersion)
	if cliVer == "" {
		cliVer = cli.Version
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	bl := &supportbundle.Blocklist{}
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		bl.Add(host)
	}
	bl.AddAll(stateDir, cfgDir)
	if home := strings.TrimSpace(cli.Home()); home != "" {
		bl.Add(home)
	}

	byHarness := make(map[string]supportbundle.HarnessSummary, len(supportbundle.AllHarnessKeys))
	for _, k := range supportbundle.AllHarnessKeys {
		byHarness[string(k)] = supportbundle.HarnessSummary{WakeMode: "none"}
	}
	for _, h := range harnessExecutables {
		if _, err := lookPath(h.bin); err == nil {
			hs := byHarness[string(h.key)]
			hs.Installed = true
			byHarness[string(h.key)] = hs
		}
	}

	symlinkWarnings, permWarnings := scanDoctorDirs(stateDir, cfgDir)
	logPaths := discoverProxyLogPaths(stateDir, bl)

	locale := strings.TrimSpace(os.Getenv("LC_ALL"))
	if locale == "" {
		locale = strings.TrimSpace(os.Getenv("LANG"))
	}

	proxyMode := "none"
	for _, env := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		if strings.TrimSpace(os.Getenv(env)) != "" {
			proxyMode = "http_env"
			break
		}
	}

	facts := supportbundle.Facts{
		Versions: supportbundle.VersionsInfo{
			CLIVersion:     cliVer,
			CLISource:      "a4sx",
			CLIPresent:     true,
			ProxyImpl:      "go",
			WebView2Status: "not_applicable",
		},
		Environment: supportbundle.EnvironmentInfo{
			OS:                     runtime.GOOS,
			Arch:                   runtime.GOARCH,
			OSVersionFamily:        osVersionFamily(runtime.GOOS),
			Locale:                 locale,
			PathHasNonASCIIOrSpace: hasNonASCIIOrSpace(stateDir) || hasNonASCIIOrSpace(cfgDir),
		},
		Switches: supportbundle.SwitchStates{
			IPCProxyImplSetting: "auto",
		},
		CellsSummary: supportbundle.CellsSummary{
			CellsJSONStatus: "unknown",
			ManifestStatus:  "unknown",
			ByHarness:       byHarness,
		},
		HostServices: supportbundle.HostServicesInfo{
			UpdateState: "idle",
		},
		DoctorSummary: &supportbundle.DoctorSummary{
			SymlinkWarnings:     symlinkWarnings,
			PermWarnings:        permWarnings,
			RelayPreflightClass: supportbundle.ErrNone,
		},
		SystemProxyMode:  proxyMode,
		ConfiguredPublic: true,
	}

	return facts, bl, logPaths
}

// scanDoctorDirs walks roots using os.Lstat only (never following symlinks and
// never opening any files) to count symlink and overly-broad permission warnings.
func scanDoctorDirs(roots ...string) (symlinkWarnings int, permWarnings int) {
	seenRoots := map[string]bool{}
	visited := 0
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		clean := filepath.Clean(root)
		if seenRoots[clean] {
			continue
		}
		seenRoots[clean] = true

		todo := []string{clean}
		for len(todo) > 0 && visited < maxDoctorWalkEntries {
			p := todo[len(todo)-1]
			todo = todo[:len(todo)-1]

			fi, err := os.Lstat(p)
			if err != nil {
				continue
			}
			visited++
			if fi.Mode()&os.ModeSymlink != 0 {
				symlinkWarnings++
				continue
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
				permWarnings++
			}
			if fi.IsDir() {
				ents, err := os.ReadDir(p)
				if err != nil {
					continue
				}
				for _, e := range ents {
					todo = append(todo, filepath.Join(p, e.Name()))
				}
			}
		}
	}
	return symlinkWarnings, permWarnings
}

func discoverProxyLogPaths(stateDir string, bl *supportbundle.Blocklist) []string {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	var out []string
	// <stateDir>/agents/<cell>/state/proxy.log
	if ents, err := os.ReadDir(filepath.Join(stateDir, "agents")); err == nil {
		for _, e := range ents {
			if len(out) >= supportbundle.MaxLogFiles {
				return out
			}
			if !e.IsDir() {
				continue
			}
			bl.Add(e.Name())
			p := filepath.Join(stateDir, "agents", e.Name(), "state", "proxy.log")
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				out = append(out, p)
			}
		}
	}
	// <stateDir>/attach/p/<hash>/proxy.log
	if ents, err := os.ReadDir(filepath.Join(stateDir, "attach", "p")); err == nil {
		for _, e := range ents {
			if len(out) >= supportbundle.MaxLogFiles {
				return out
			}
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(stateDir, "attach", "p", e.Name(), "proxy.log")
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				out = append(out, p)
			}
		}
	}
	return out
}

func osVersionFamily(goos string) string {
	switch goos {
	case "darwin":
		return "macos"
	case "linux":
		return "linux"
	case "windows":
		return "windows-10"
	default:
		return "unknown"
	}
}

func hasNonASCIIOrSpace(s string) bool {
	for _, r := range s {
		if r == ' ' || r > 127 || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}
