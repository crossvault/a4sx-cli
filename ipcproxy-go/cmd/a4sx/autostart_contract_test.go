package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var shippedBinaries = map[string]bool{
	"a4sx":               true,
	"a4sx.exe":           true,
	"a4sx-mesh":          true,
	"a4sx-mesh.exe":      true,
	"a4sx-watchdog":      true,
	"a4sx-watchdog.exe":  true,
	"a4sx-ipc-proxy":     true,
	"a4sx-ipc-proxy.exe": true,
}

func parseQuotedCommandLine(t *testing.T, cmdLine string) (string, []string) {
	t.Helper()
	s := strings.TrimSpace(cmdLine)
	if !strings.HasPrefix(s, `"`) {
		t.Fatalf("autostart command line %q must start with quoted executable path", cmdLine)
	}
	end := strings.IndexByte(s[1:], '"')
	if end < 0 {
		t.Fatalf("autostart command line %q has unclosed quote", cmdLine)
	}
	exe := s[1 : 1+end]
	rest := strings.TrimSpace(s[2+end:])
	var args []string
	if rest != "" {
		args = strings.Fields(rest)
	}
	return exe, args
}

func assertValidShippedCommand(t *testing.T, label, bin string, args []string) {
	t.Helper()
	base := filepath.Base(bin)
	if !shippedBinaries[base] {
		t.Fatalf("%s: binary %q (base %q) is not a real shipped binary", label, bin, base)
	}
	switch strings.TrimSuffix(base, ".exe") {
	case "a4sx":
		if len(args) > 0 {
			h, word, _ := lookup(args)
			if h == nil {
				t.Fatalf("%s: a4sx args %v do not resolve to any registered subcommand", label, args)
			}
			if word != "orchestrate" {
				t.Fatalf("%s: unexpected a4sx autostart subcommand %q (args=%v)", label, word, args)
			}
		}
	case "a4sx-mesh":
		if len(args) > 0 && !slices.Equal(args, []string{"--hidden", install.SignInFlag}) {
			t.Fatalf("%s: unexpected a4sx-mesh autostart args %v", label, args)
		}
	case "a4sx-ipc-proxy":
		if len(args) != 0 {
			t.Fatalf("%s: unexpected a4sx-ipc-proxy LaunchAgent args %v", label, args)
		}
	}
}

func TestAutostartAndLaunchAgentCommandsMatchShippedBinariesAndSubcommands(t *testing.T) {
	// 1. Verify `orchestrate` is a registered subcommand of `a4sx`.
	if h, word, _ := lookup([]string{"orchestrate"}); h == nil || word != "orchestrate" {
		t.Fatalf("expected `orchestrate` to be a registered a4sx subcommand, got word=%q", word)
	}
	if h, word, _ := lookup([]string{"orchestrate", "--no-tray"}); h == nil || word != "orchestrate" {
		t.Fatalf("expected `orchestrate --no-tray` to resolve to `orchestrate`, got word=%q", word)
	}

	// 1b. N1: AutostartRunValue must refuse relative paths (fail closed).
	if got := install.AutostartRunValue(filepath.Join("relative", install.ExeName()), nil); got != "" {
		t.Fatalf("AutostartRunValue accepted relative path: got %q, want empty", got)
	}

	// 2. Windows HKCU\Run\a4sx — headless (no sibling tray binary) and desktop (with manifest-recorded sibling tray binary).
	tmp := t.TempDir()
	installDir := filepath.Join(tmp, "native")
	if err := pf.MkdirPrivate(installDir); err != nil {
		t.Fatal(err)
	}
	stableExe := filepath.Join(installDir, install.ExeName())
	if err := os.WriteFile(stableExe, []byte("a4sx-bin"), 0o700); err != nil {
		t.Fatal(err)
	}

	headlessCmd := install.AutostartRunValue(stableExe, []string{stableExe})
	exe, args := parseQuotedCommandLine(t, headlessCmd)
	assertValidShippedCommand(t, "win_hkcu_run_headless", exe, args)
	if len(args) != 1 || args[0] != "orchestrate" {
		t.Fatalf("headless HKCU\\Run args = %v, want [orchestrate]", args)
	}

	trayExe := filepath.Join(installDir, install.TrayExeName())
	if err := os.WriteFile(trayExe, []byte("a4sx-mesh-bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Unrecorded sibling must fall back to orchestrate (PRE-SIBLING-EXE-CHECKED).
	unrecordedCmd := install.AutostartRunValue(stableExe, []string{stableExe})
	exe, args = parseQuotedCommandLine(t, unrecordedCmd)
	assertValidShippedCommand(t, "win_hkcu_run_unrecorded_sibling", exe, args)
	if len(args) != 1 || args[0] != "orchestrate" {
		t.Fatalf("unrecorded sibling HKCU\\Run args = %v, want [orchestrate]", args)
	}
	// Explicitly manifest-recorded sibling launches a4sx-mesh --hidden --signin.
	trayCmd := install.AutostartRunValue(stableExe, []string{stableExe, trayExe})
	exe, args = parseQuotedCommandLine(t, trayCmd)
	assertValidShippedCommand(t, "win_hkcu_run_tray", exe, args)
	if !slices.Equal(args, []string{"--hidden", install.SignInFlag}) {
		t.Fatalf("tray HKCU\\Run args = %v, want [--hidden --signin]", args)
	}

	// 3. Windows Scheduled Task (\a4sx\host-watchdog-*) XML <Command> and <Arguments>.
	xmlStr, err := install.BuildWatchdogTaskXMLUTF8(install.TaskSpec{
		ExePath: stableExe,
		WorkDir: installDir,
		UserID:  "S-1-5-21-1000-2000-3000-1001",
	})
	if err != nil {
		t.Fatalf("BuildWatchdogTaskXMLUTF8: %v", err)
	}
	var parsed struct {
		Actions struct {
			Exec struct {
				Command   string `xml:"Command"`
				Arguments string `xml:"Arguments"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	// Strip the UTF-16 XML declaration so encoding/xml decodes the UTF-8 string cleanly.
	xmlBody := xmlStr
	if idx := strings.Index(xmlBody, "<Task"); idx >= 0 {
		xmlBody = xmlBody[idx:]
	}
	if err := xml.Unmarshal([]byte(xmlBody), &parsed); err != nil {
		t.Fatalf("unmarshal watchdog task XML: %v", err)
	}
	taskArgs := strings.Fields(parsed.Actions.Exec.Arguments)
	assertValidShippedCommand(t, "win_watchdog_task", parsed.Actions.Exec.Command, taskArgs)
	if parsed.Actions.Exec.Arguments != install.WatchdogTaskDefaultArgs() {
		t.Fatalf("watchdog task Arguments = %q, want %q", parsed.Actions.Exec.Arguments, install.WatchdogTaskDefaultArgs())
	}

	// 4. macOS LaunchAgent watchdog pins: real shipped binary + registered subcommand accepted,
	// non-existent `a4sx tray --hidden` rejected.
	macWatchdog := "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx"
	for _, args := range [][]string{{"orchestrate"}, {"orchestrate", "--no-tray"}} {
		if err := install.ValidateLaunchAgentProgramArguments(install.WatchdogLaunchAgentLabel, append([]string{macWatchdog}, args...)); err != nil {
			t.Fatalf("ValidateLaunchAgentProgramArguments(%v) failed: %v", args, err)
		}
		assertValidShippedCommand(t, "macos_watchdog", macWatchdog, args)
	}
	if err := install.ValidateLaunchAgentProgramArguments(install.WatchdogLaunchAgentLabel, []string{macWatchdog, "tray", "--hidden"}); err == nil {
		t.Fatal("ValidateLaunchAgentProgramArguments must reject non-existent `a4sx tray --hidden`")
	}
}
