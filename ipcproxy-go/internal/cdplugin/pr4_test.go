package cdplugin

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

func TestCheckStatusVerifiesCommandSHA256(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "Claude", ConfigFileName)
	fakeExe := filepath.Join(dir, "a4sx.exe")
	if err := os.WriteFile(fakeExe, []byte("original-a4sx-binary-v1"), 0o700); err != nil {
		t.Fatalf("write fake exe: %v", err)
	}

	res, err := Install(InstallOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    fakeExe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if res.CommandSHA256 == "" {
		t.Fatalf("expected non-empty CommandSHA256 on regular exe")
	}

	st, err := CheckStatus(StatusOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    fakeExe,
	})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if !st.CommandSHA256Matches {
		t.Fatalf("expected CommandSHA256Matches=true, issues=%v", st.Issues)
	}
	if slices.Contains(st.Issues, "command_sha256_mismatch") {
		t.Fatalf("unexpected command_sha256_mismatch: %v", st.Issues)
	}

	// Mutate binary bytes in-place: CheckStatus MUST flag command_sha256_mismatch.
	if err := os.WriteFile(fakeExe, []byte("replaced-a4sx-binary-v2"), 0o700); err != nil {
		t.Fatalf("overwrite fake exe: %v", err)
	}
	st2, err := CheckStatus(StatusOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    fakeExe,
	})
	if err != nil {
		t.Fatalf("CheckStatus after mutation: %v", err)
	}
	if st2.CommandSHA256Matches {
		t.Fatalf("expected CommandSHA256Matches=false after binary mutation")
	}
	// F2: Re-running Install WITHOUT --force repairs command_sha256_mismatch.
	res2, err := Install(InstallOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    fakeExe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Install repair: %v", err)
	}
	if res2.AlreadyInstalled {
		t.Fatalf("expected AlreadyInstalled=false when command_sha256 changed")
	}
	if res2.CommandSHA256 == res.CommandSHA256 {
		t.Fatalf("expected updated CommandSHA256, still %q", res2.CommandSHA256)
	}
	st3, err := CheckStatus(StatusOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    fakeExe,
	})
	if err != nil {
		t.Fatalf("CheckStatus after repair: %v", err)
	}
	if !st3.CommandSHA256Matches || slices.Contains(st3.Issues, "command_sha256_mismatch") {
		t.Fatalf("expected command_sha256_mismatch cleared after Install, st=%+v", st3)
	}
}

func TestSymlinkedBinaryPathHomebrewStyle(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "Claude", ConfigFileName)
	cellarDir := filepath.Join(dir, "Cellar", "a4sx", "0.59.196", "bin")
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(cellarDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realExe := filepath.Join(cellarDir, "a4sx")
	if err := os.WriteFile(realExe, []byte("homebrew-a4sx-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	symExe := filepath.Join(binDir, "a4sx")
	if err := os.Symlink(realExe, symExe); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}

	res, err := Install(InstallOpts{
		GOOS:       "darwin",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    symExe,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil {
		t.Fatalf("Install via symlinked exe: %v", err)
	}
	if res.CommandSHA256 == "" {
		t.Fatalf("expected non-empty CommandSHA256 for symlinked Homebrew binary")
	}

	// CheckStatus from the resolved Cellar path must match the symlinked command path cleanly.
	stReal, err := CheckStatus(StatusOpts{
		GOOS:       "darwin",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    realExe,
	})
	if err != nil {
		t.Fatalf("CheckStatus(realExe): %v", err)
	}
	if !stReal.CommandMatchesCurrentEx || !stReal.CommandSHA256Matches || len(stReal.Issues) != 0 {
		t.Fatalf("expected healthy status for resolved Cellar exe, got %+v", stReal)
	}

	// CheckStatus from the symlink path itself must also be healthy.
	stSym, err := CheckStatus(StatusOpts{
		GOOS:       "darwin",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    symExe,
	})
	if err != nil {
		t.Fatalf("CheckStatus(symExe): %v", err)
	}
	if !stSym.CommandMatchesCurrentEx || !stSym.CommandSHA256Matches || len(stSym.Issues) != 0 {
		t.Fatalf("expected healthy status for symlinked exe, got %+v", stSym)
	}
}

func seedTestBinding(t *testing.T, stateDir, sid, iid, harness string) {
	t.Helper()
	attachDir := filepath.Join(stateDir, "a4sx", "attach")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatalf("mkdir attachDir: %v", err)
	}
	bPath := filepath.Join(attachDir, "bindings.json")
	doc := `{"v":1,"seq":1,"sessions":{"` + sid + `":{"cell":"c1","instance_id":"` + iid + `","harness":"` + harness + `","proxy_kind":"mcp-attach","seq":1}}}`
	if prev, err := os.ReadFile(bPath); err == nil && len(prev) > 0 {
		// Merge into existing sessions map.
		doc = string(prev[:len(prev)-2]) + `,"` + sid + `":{"cell":"c2","instance_id":"` + iid + `","harness":"` + harness + `","proxy_kind":"mcp-attach","seq":2}}}`
	}
	if err := os.WriteFile(bPath, []byte(doc), 0o600); err != nil {
		t.Fatalf("write bindings.json: %v", err)
	}
}

func TestUninstallPurgesMCPInboxes(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "Claude", ConfigFileName)
	fakeExe := filepath.Join(dir, "a4sx.exe")
	if err := os.WriteFile(fakeExe, []byte("a4sx-bin"), 0o700); err != nil {
		t.Fatalf("write fake exe: %v", err)
	}

	if _, err := Install(InstallOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		ExePath:    fakeExe,
		Consent:    ConsentOpts{Yes: true},
	}); err != nil {
		t.Fatalf("Install: %v", err)
	}

	const cdIID = "ins_UninstallCD01"
	const otherIID = "ins_OtherHarness01"
	seedTestBinding(t, stateDir, "claude-desktop-"+cdIID, cdIID, HarnessName)
	seedTestBinding(t, stateDir, "cursor-"+otherIID, otherIID, "cursor")

	// Seed durable MCP inbox files + leftover .tmp for both cells.
	inboxDir := proxy.MCPInboxDir(stateDir)
	cdBox, err := proxy.NewMCPInbox(inboxDir, cdIID)
	if err != nil {
		t.Fatalf("NewMCPInbox cd: %v", err)
	}
	if err := cdBox.Append(proxy.MCPInboxMessage{MsgID: "m-uninst-1", From: "peerA", Body: "secret"}); err != nil {
		t.Fatalf("Append cd: %v", err)
	}
	cdTmp := cdBox.Path() + ".abcdef0123456789.tmp"
	if err := os.WriteFile(cdTmp, []byte("leftover"), 0o600); err != nil {
		t.Fatalf("write cdTmp: %v", err)
	}

	otherBox, err := proxy.NewMCPInbox(inboxDir, otherIID)
	if err != nil {
		t.Fatalf("NewMCPInbox other: %v", err)
	}
	if err := otherBox.Append(proxy.MCPInboxMessage{MsgID: "m-other-1", From: "peerB", Body: "keep"}); err != nil {
		t.Fatalf("Append other: %v", err)
	}

	// Verify stop runs BEFORE inbox purge and ONLY for Claude Desktop cells.
	var stopped []string
	var inboxExistedAtStop bool
	origStop := stopClaudeDesktopProxyFunc
	stopClaudeDesktopProxyFunc = func(attachDir, iid string) {
		stopped = append(stopped, iid)
		if iid == cdIID {
			if _, err := os.Lstat(cdBox.Path()); err == nil {
				inboxExistedAtStop = true
			}
		}
	}
	defer func() { stopClaudeDesktopProxyFunc = origStop }()

	res, err := Uninstall(UninstallOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent:    ConsentOpts{Yes: true},
	})
	if err != nil || !res.Removed {
		t.Fatalf("Uninstall res=%+v err=%v", res, err)
	}
	if len(stopped) != 1 || stopped[0] != cdIID {
		t.Fatalf("expected stop only for %s, got %v", cdIID, stopped)
	}
	if !inboxExistedAtStop {
		t.Fatalf("expected proxy stop to run BEFORE inbox purge")
	}
	if _, err := os.Lstat(cdBox.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected Claude Desktop inbox deleted on Uninstall, stat err=%v", err)
	}
	if _, err := os.Lstat(cdTmp); !os.IsNotExist(err) {
		t.Fatalf("expected Claude Desktop leftover .tmp deleted on Uninstall, stat err=%v", err)
	}
	if _, err := os.Lstat(otherBox.Path()); err != nil {
		t.Fatalf("expected unrelated harness inbox preserved on Uninstall, stat err=%v", err)
	}
}

func TestUninstallPurgesClaudeDesktopInboxWhenAlreadyAbsent(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "Claude", ConfigFileName)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	// Config exists without a4sx_mesh entry.
	if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	const cdIID = "ins_AbsentCD01"
	const otherIID = "ins_AbsentOther01"
	seedTestBinding(t, stateDir, "claude-desktop-"+cdIID, cdIID, HarnessName)
	seedTestBinding(t, stateDir, "cursor-"+otherIID, otherIID, "cursor")

	inboxDir := proxy.MCPInboxDir(stateDir)
	cdBox, err := proxy.NewMCPInbox(inboxDir, cdIID)
	if err != nil {
		t.Fatal(err)
	}
	if err := cdBox.Append(proxy.MCPInboxMessage{MsgID: "m-abs-1", From: "peerA", Body: "gone"}); err != nil {
		t.Fatal(err)
	}
	otherBox, err := proxy.NewMCPInbox(inboxDir, otherIID)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherBox.Append(proxy.MCPInboxMessage{MsgID: "m-abs-2", From: "peerB", Body: "keep"}); err != nil {
		t.Fatal(err)
	}

	var stopped []string
	origStop := stopClaudeDesktopProxyFunc
	stopClaudeDesktopProxyFunc = func(_ string, iid string) {
		stopped = append(stopped, iid)
	}
	defer func() { stopClaudeDesktopProxyFunc = origStop }()

	res, err := Uninstall(UninstallOpts{
		GOOS:       "windows",
		ConfigPath: cfgPath,
		StateDir:   stateDir,
		Consent:    ConsentOpts{Yes: false, IsTTY: func() bool { return false }},
	})
	if err != nil || res.Removed {
		t.Fatalf("expected Removed=false nil err, got res=%+v err=%v", res, err)
	}
	if len(stopped) != 1 || stopped[0] != cdIID {
		t.Fatalf("expected stop for %s even when entry absent, got %v", cdIID, stopped)
	}
	if _, err := os.Lstat(cdBox.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected Claude Desktop inbox deleted even when entry absent, stat err=%v", err)
	}
	if _, err := os.Lstat(otherBox.Path()); err != nil {
		t.Fatalf("expected unrelated harness inbox preserved, stat err=%v", err)
	}
}
