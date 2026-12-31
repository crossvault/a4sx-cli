//go:build linux

package agyplugin

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// TestLinuxFaultHunt_PluginSpacesUnicodePaths verifies that installing hooks,
// executing the generated hook command through real /bin/sh, registering sessions,
// resolving bindings, and uninstalling all work cleanly with spaces, parentheses,
// single quotes, and multi-byte UTF-8 paths.
func TestLinuxFaultHunt_PluginSpacesUnicodePaths(t *testing.T) {
	base := t.TempDir()
	tricky := filepath.Join(base, "my project (v2)", "über-dir", "cell 'αβγ'")
	homeDir := filepath.Join(tricky, "home")
	binDir := filepath.Join(tricky, "bin")
	attachDir := filepath.Join(tricky, "attach")
	for _, d := range []string{homeDir, binDir, attachDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Create a real executable stub at the tricky path so we can execute the generated
	// hooks.json command under real /bin/sh -c and prove shell quoting never breaks!
	exePath := filepath.Join(binDir, "a4sx")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\"\n"
	if err := os.WriteFile(exePath, []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := InstallAntigravity(InstallOpts{
		ExePath: exePath,
		HomeDir: homeDir,
	})
	if err != nil {
		t.Fatalf("InstallAntigravity under spaces/unicode: %v", err)
	}

	// Parse hooks.json and execute the generated session-start command via /bin/sh -c.
	rawHooks, err := os.ReadFile(filepath.Join(res.PluginDir, "hooks.json"))
	if err != nil {
		t.Fatalf("read hooks.json: %v", err)
	}
	var hooksDoc map[string]any
	if err := json.Unmarshal(rawHooks, &hooksDoc); err != nil {
		t.Fatalf("parse hooks.json: %v", err)
	}
	hooksMap, _ := hooksDoc[agyHookGroupKey].(map[string]any)
	ssList, _ := hooksMap["SessionStart"].([]any)
	if len(ssList) == 0 {
		t.Fatalf("missing SessionStart hook in hooks.json: %s", rawHooks)
	}
	entry, _ := ssList[0].(map[string]any)
	cmdStr, _ := entry["command"].(string)
	if cmdStr == "" {
		t.Fatalf("empty SessionStart command in hooks.json: %s", rawHooks)
	}
	out, err := exec.Command("/bin/sh", "-c", cmdStr).CombinedOutput()
	if err != nil {
		t.Fatalf("executing hooks.json command %q via /bin/sh failed: %v\nout=%s", cmdStr, err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 4 || lines[0] != exePath || lines[1] != "agy-plugin" || lines[2] != "hook" || lines[3] != "session-start" {
		t.Fatalf("unexpected argv from /bin/sh for %q: got %q", cmdStr, lines)
	}

	// Verify mcp_config.json preserves the exact exe path.
	rawMCP, err := os.ReadFile(filepath.Join(res.PluginDir, "mcp_config.json"))
	if err != nil {
		t.Fatalf("read mcp_config.json: %v", err)
	}
	if !strings.Contains(string(rawMCP), exePath) {
		t.Fatalf("mcp_config.json missing exePath %q:\n%s", exePath, rawMCP)
	}

	// Verify RegisterSession works under spaces + Unicode attachDir and cwd.
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatalf("ProcStart: %v", err)
	}
	host := HostIdentity{PID: pid, Start: start}
	sid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if !RegisterSession(attachDir, host, sid, tricky, "startup", false) {
		t.Fatalf("RegisterSession failed under spaces/unicode attachDir")
	}
	if got := ActiveHostSession(attachDir, host); got != sid {
		t.Fatalf("ActiveHostSession = %q, want %q", got, sid)
	}

	// Verify UninstallAntigravity cleans up cleanly.
	if err := UninstallAntigravity(UninstallOpts{HomeDir: homeDir}); err != nil {
		t.Fatalf("UninstallAntigravity under spaces/unicode: %v", err)
	}
}

// TestLinuxFaultHunt_PluginSymlinkedParentVsUnsafeTarget verifies that a symlinked
// parent directory above HOME (e.g. /home -> /var/home) works cleanly for install
// and uninstall, while unsafe symlink targets inside HOME are refused.
func TestLinuxFaultHunt_PluginSymlinkedParentVsUnsafeTarget(t *testing.T) {
	base := t.TempDir()
	realHomes := filepath.Join(base, "var-home")
	linkHomes := filepath.Join(base, "home")
	if err := os.MkdirAll(filepath.Join(realHomes, "alice"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realHomes, linkHomes); err != nil {
		t.Fatal(err)
	}

	exePath := filepath.Join(base, "a4sx")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked parent (/home -> /var/home) with real user dir (/home/alice) succeeds.
	homeDir := filepath.Join(linkHomes, "alice")
	res, err := InstallAntigravity(InstallOpts{ExePath: exePath, HomeDir: homeDir})
	if err != nil {
		t.Fatalf("InstallAntigravity with symlinked parent /home -> /var/home failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(res.PluginDir, "hooks.json")); err != nil {
		t.Fatalf("hooks.json missing after install: %v", err)
	}
	if err := UninstallAntigravity(UninstallOpts{HomeDir: homeDir}); err != nil {
		t.Fatalf("UninstallAntigravity with symlinked parent failed: %v", err)
	}

	// 2. Unsafe symlink directly at hooks.json or plugin dir is refused.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(outside, "hooks.json")
	if err := os.WriteFile(decoy, []byte(`{"keep":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	badHome := filepath.Join(base, "bad-home")
	pluginDir := filepath.Join(badHome, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(pluginDir, "hooks.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAntigravity(InstallOpts{ExePath: exePath, HomeDir: badHome}); err == nil || !strings.Contains(err.Error(), "symlink_refused") {
		t.Fatalf("InstallAntigravity on symlinked hooks.json = %v, want symlink_refused", err)
	}
	rawDecoy, _ := os.ReadFile(decoy)
	if string(rawDecoy) != `{"keep":true}` {
		t.Fatalf("decoy modified through symlink: %s", rawDecoy)
	}
}

// TestLinuxFaultHunt_AgyPluginCorruptStateFiles verifies that corrupt, truncated,
// or zero-byte bindings.json, sessions.json, restored.json, and hooks.json never
// panic and fail closed or recover cleanly.
func TestLinuxFaultHunt_AgyPluginCorruptStateFiles(t *testing.T) {
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatalf("ProcStart: %v", err)
	}
	host := HostIdentity{PID: pid, Start: start}
	sid := "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"

	payloads := [][]byte{
		{},
		[]byte(`{"sessions":{"` + sid + `":{"instance_id":"ins_Broken`),
		{0x00, 0xff, 0xfe, 0x7f},
		[]byte(`[]`),
	}
	for _, raw := range payloads {
		dir := t.TempDir()
		for _, name := range []string{"bindings.json", "sessions.json", "restored.json"} {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, ok := ResolveHostBinding(dir, host); ok {
			t.Fatalf("ResolveHostBinding returned bound=true on corrupt state %q", raw)
		}
		if _, _, err := RegisterSessionForLatestBoundWithUndo(dir, host, "ins_Broken01", dir, "attach"); !errors.Is(err, ErrNoBoundConversation) {
			t.Fatalf("RegisterSessionForLatestBoundWithUndo on corrupt bindings = %v, want ErrNoBoundConversation", err)
		}
		// RegisterSession recovers cleanly from corrupt sessions.json without panicking.
		if !RegisterSession(dir, host, sid, dir, "startup", false) {
			t.Fatalf("RegisterSession failed to recover from corrupt sessions.json %q", raw)
		}
		if got := ActiveHostSession(dir, host); got != sid {
			t.Fatalf("ActiveHostSession after recovery = %q, want %q", got, sid)
		}
	}

	// Corrupt hooks.json during InstallAntigravity must fail closed with ErrInvalidJSON
	// and never clobber the existing file.
	home := t.TempDir()
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	truncHooks := `{"hooks":{"SessionStart":[{"type":"command"`
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(truncHooks), 0o600); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(home, "a4sx")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAntigravity(InstallOpts{ExePath: exePath, HomeDir: home}); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("InstallAntigravity on truncated hooks.json = %v, want ErrInvalidJSON", err)
	}
	after, _ := os.ReadFile(hooksPath)
	if string(after) != truncHooks {
		t.Fatalf("truncated hooks.json was clobbered: %q", after)
	}
}

// TestLinuxFaultHunt_AgyPluginReadOnlyDirs verifies explicit error/refusal (no panic,
// no silent success) when attachDir or pluginDir is read-only.
func TestLinuxFaultHunt_AgyPluginReadOnlyDirs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores 0500 directory permissions")
	}
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	host := HostIdentity{PID: pid, Start: start}
	sid := "cccccccc-dddd-eeee-ffff-000000000000"

	attachDir := t.TempDir()
	if err := os.Chmod(attachDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(attachDir, 0o700) })

	if RegisterSession(attachDir, host, sid, attachDir, "startup", false) {
		t.Fatalf("RegisterSession returned true on read-only attachDir")
	}
	if _, _, err := RegisterSessionForExplicitBindWithUndo(attachDir, host, "ins_RO01", sid, attachDir, "attach", false); err == nil {
		t.Fatalf("RegisterSessionForExplicitBindWithUndo succeeded on read-only attachDir")
	}
}
