//go:build windows

package harness

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func setSDDLWin(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatal(err)
	}
}

func writePrivateFileWin(t *testing.T, path string, data []byte) {
	t.Helper()
	_ = os.Remove(path)
	f, err := pf.CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		t.Fatal(werr)
	}
	if cerr != nil {
		t.Fatal(cerr)
	}
}

func mkJunctionWin(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J %q %q failed: %v (%s)", link, target, err, out)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func TestGrokHomePrivateWindows(t *testing.T) {
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "gh")
	if err := pf.MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}
	if !GrokHomePrivate(home) {
		t.Fatal("private directory of ours was refused")
	}
	if GrokHomePrivate("") {
		t.Error("empty path taken")
	}
	if GrokHomePrivate(filepath.Join(dir, "missing")) {
		t.Error("missing path taken")
	}

	// Regular file must be refused.
	file := filepath.Join(dir, "file")
	writePrivateFileWin(t, file, []byte("x"))
	if GrokHomePrivate(file) {
		t.Error("regular file taken as GROK_HOME")
	}

	// Wide DACL (Everyone read, Everyone write) must be refused.
	for _, sddl := range []string{
		"D:P(A;OICI;FA;;;" + me + ")(A;OICI;FR;;;WD)",
		"D:P(A;OICI;FA;;;" + me + ")(A;OICI;FW;;;WD)",
	} {
		setSDDLWin(t, home, sddl)
		if GrokHomePrivate(home) {
			t.Errorf("wide DACL %q taken", sddl)
		}
	}
	// Restore private DACL.
	setSDDLWin(t, home, pf.PrivateSDDL(me, true))
	if !GrokHomePrivate(home) {
		t.Fatal("restored private directory refused")
	}

	// NTFS directory junction (reparse point) must be refused.
	junc := filepath.Join(dir, "gh-junc")
	mkJunctionWin(t, junc, home)
	if GrokHomePrivate(junc) {
		t.Error("NTFS junction to private directory taken")
	}

	// Directory symlink must be refused (when host permits symlink creation).
	t.Run("DirSymlink", func(t *testing.T) {
		sym := filepath.Join(dir, "gh-sym")
		if err := os.Symlink(home, sym); err != nil {
			t.Skipf("symlink creation not permitted: %v", err)
		}
		if GrokHomePrivate(sym) {
			t.Error("directory symlink to private directory taken")
		}
	})

	// pfUid error must fail closed.
	old := pfUid
	defer func() { pfUid = old }()
	pfUid = func() (int, error) { return -1, errors.New("no uid") }
	if GrokHomePrivate(home) {
		t.Error("taken on pfUid error")
	}
}

func TestOpenRegularAndNoFollowWindows(t *testing.T) {
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "gh")
	if err := pf.MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}

	priv := filepath.Join(home, "priv.txt")
	writePrivateFileWin(t, priv, []byte("ok"))
	f, err := openRegular(priv)
	if err != nil {
		t.Fatalf("openRegular(priv): %v", err)
	}
	_ = f.Close()

	// Missing file preserves os.ErrNotExist.
	if _, err := openRegular(filepath.Join(home, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file err = %v, want os.ErrNotExist", err)
	}

	// Directory refused.
	if f, err := openRegular(home); err == nil {
		_ = f.Close()
		t.Error("directory opened by openRegular")
	}

	// Device path (NUL) refused.
	if f, err := openRegular(`\\.\NUL`); err == nil {
		_ = f.Close()
		t.Error("NUL device opened by openRegular")
	}

	// Untrusted DACL (Everyone read / write) refused on open handle.
	for _, sddl := range []string{
		"D:P(A;;FA;;;" + me + ")(A;;FR;;;WD)",
		"D:P(A;;FA;;;" + me + ")(A;;FW;;;WD)",
	} {
		setSDDLWin(t, priv, sddl)
		if f, err := openNonblockNoFollow(priv); err == nil {
			_ = f.Close()
			t.Errorf("openNonblockNoFollow accepted untrusted DACL %q", sddl)
		}
		if f, err := openRegular(priv); err == nil {
			_ = f.Close()
			t.Errorf("openRegular accepted untrusted DACL %q", sddl)
		}
	}
	setSDDLWin(t, priv, pf.PrivateSDDL(me, false))

	// Non-directory reparse point (AF_UNIX socket) refused without needing symlink privileges.
	t.Run("ReparsePointAFUnix", func(t *testing.T) {
		sockPath := filepath.Join(home, "reparse.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Skipf("AF_UNIX not available: %v", err)
		}
		defer ln.Close()
		if f, err := openNonblockNoFollow(sockPath); err == nil {
			_ = f.Close()
			t.Error("openNonblockNoFollow accepted AF_UNIX reparse point")
		}
		if f, err := openRegular(sockPath); err == nil {
			_ = f.Close()
			t.Error("openRegular accepted AF_UNIX reparse point")
		}
	})

	// File symlink refused (when host permits symlink creation).
	t.Run("FileSymlink", func(t *testing.T) {
		sym := filepath.Join(home, "sym.txt")
		if err := os.Symlink(priv, sym); err != nil {
			t.Skipf("symlink creation not permitted: %v", err)
		}
		if f, err := openNonblockNoFollow(sym); err == nil {
			_ = f.Close()
			t.Error("openNonblockNoFollow followed symlink")
		}
		if f, err := openRegular(sym); err == nil {
			_ = f.Close()
			t.Error("openRegular followed symlink")
		}
	})

	// pfUid error fails closed.
	old := pfUid
	defer func() { pfUid = old }()
	pfUid = func() (int, error) { return -1, errors.New("no uid") }
	if f, err := openRegular(priv); err == nil {
		_ = f.Close()
		t.Error("openRegular succeeded on pfUid error")
	}
}

func TestGrokLeaderWhyWindows(t *testing.T) {
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	killStrays(t, dir)
	home := filepath.Join(dir, "gh")
	if err := pf.MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}
	exe := copyFakeGrokExe(t, dir)

	// Invalid home paths.
	for _, badHome := range []string{"", "relative\\gh", filepath.Join(dir, "missing")} {
		if why := GrokLeaderWhy(badHome); why != "leader_owner" {
			t.Errorf("GrokLeaderWhy(%q) = %q, want leader_owner", badHome, why)
		}
	}

	// Junction as GROK_HOME must be refused.
	junc := filepath.Join(dir, "junc")
	mkJunctionWin(t, junc, home)
	if why := GrokLeaderWhy(junc); why != "leader_owner" {
		t.Errorf("junction GROK_HOME: %q, want leader_owner", why)
	}

	// Missing leader.lock -> leader_missing.
	if why := GrokLeaderWhy(home); why != "leader_missing" {
		t.Fatalf("missing leader.lock: %q, want leader_missing", why)
	}

	lockPath := filepath.Join(home, GrokLeaderLock)

	// leader.lock as a directory -> leader_owner.
	if err := pf.MkdirPrivate(lockPath); err != nil {
		t.Fatal(err)
	}
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Errorf("directory leader.lock: %q, want leader_owner", why)
	}
	_ = os.Remove(lockPath)

	// Corrupt / invalid PID contents -> leader_owner.
	for _, bad := range []string{"", "   \r\n", "not-a-pid", "0", "-5", "123abc", "99999999999", strings.Repeat("9", 70)} {
		writePrivateFileWin(t, lockPath, []byte(bad))
		if why := GrokLeaderWhy(home); why != "leader_owner" {
			t.Errorf("corrupt leader.lock %q: %q, want leader_owner", bad, why)
		}
	}

	// Non-grok live PID (our own test binary harness.test.exe) -> leader_owner.
	writePrivateFileWin(t, lockPath, []byte(strconv.Itoa(os.Getpid())+"\n"))
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Errorf("non-grok PID %d: %q, want leader_owner", os.Getpid(), why)
	}

	// System PID 4 (another SID / access denied) -> leader_owner.
	writePrivateFileWin(t, lockPath, []byte("4\n"))
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Errorf("PID 4: %q, want leader_owner", why)
	}

	// Dead / exited grok.exe PID -> leader_missing.
	dead := exec.Command(exe)
	dead.Env = append(os.Environ(), grokWinHelperEnv+"=exit-now")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	writePrivateFileWin(t, lockPath, []byte(strconv.Itoa(dead.Process.Pid)+"\n"))
	if why := GrokLeaderWhy(home); why != "leader_missing" {
		t.Errorf("exited grok.exe PID %d: %q, want leader_missing", dead.Process.Pid, why)
	}

	// Live grok.exe owned by our SID -> "" (accepted).
	live, _ := startFakeGrokSleep(t, exe)
	writePrivateFileWin(t, lockPath, []byte(" "+strconv.Itoa(live.Process.Pid)+"\r\n"))
	if why := GrokLeaderWhy(home); why != "" {
		t.Fatalf("live grok.exe PID %d refused: %q", live.Process.Pid, why)
	}

	// Untrusted DACL on leader.lock -> leader_owner.
	setSDDLWin(t, lockPath, "D:P(A;;FA;;;"+me+")(A;;FR;;;WD)")
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Errorf("wide DACL leader.lock: %q, want leader_owner", why)
	}
	setSDDLWin(t, lockPath, pf.PrivateSDDL(me, false))
	if why := GrokLeaderWhy(home); why != "" {
		t.Fatalf("restored private leader.lock refused: %q", why)
	}

	// Untrusted DACL on GROK_HOME -> leader_owner.
	setSDDLWin(t, home, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FR;;;WD)")
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Errorf("wide DACL GROK_HOME: %q, want leader_owner", why)
	}
	setSDDLWin(t, home, pf.PrivateSDDL(me, true))

	// Reparse point at leader.lock (AF_UNIX socket) -> leader_owner (deterministic without symlink privilege).
	t.Run("ReparsePointLeaderLock", func(t *testing.T) {
		_ = os.Remove(lockPath)
		ln, err := net.Listen("unix", lockPath)
		if err != nil {
			t.Skipf("AF_UNIX not available: %v", err)
		}
		defer func() {
			_ = ln.Close()
			_ = os.Remove(lockPath)
			writePrivateFileWin(t, lockPath, []byte(strconv.Itoa(live.Process.Pid)+"\n"))
		}()
		if why := GrokLeaderWhy(home); why != "leader_owner" {
			t.Errorf("AF_UNIX reparse point leader.lock: %q, want leader_owner", why)
		}
	})

	// Symlink leader.lock -> leader_owner (when host permits symlink creation).
	t.Run("SymlinkLeaderLock", func(t *testing.T) {
		target := filepath.Join(dir, "real.lock")
		writePrivateFileWin(t, target, []byte(strconv.Itoa(live.Process.Pid)+"\n"))
		_ = os.Remove(lockPath)
		if err := os.Symlink(target, lockPath); err != nil {
			t.Skipf("symlink creation not permitted: %v", err)
		}
		if why := GrokLeaderWhy(home); why != "leader_owner" {
			t.Errorf("symlink leader.lock: %q, want leader_owner", why)
		}
		_ = os.Remove(lockPath)
		writePrivateFileWin(t, lockPath, []byte(strconv.Itoa(live.Process.Pid)+"\n"))
	})

	// pfUid error fails closed.
	old := pfUid
	defer func() { pfUid = old }()
	pfUid = func() (int, error) { return -1, errors.New("no uid") }
	if why := GrokLeaderWhy(home); why != "leader_owner" {
		t.Errorf("pfUid error: %q, want leader_owner", why)
	}
}

func TestReadGrokSessionWindows(t *testing.T) {
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	killStrays(t, dir)
	home := filepath.Join(dir, "gh")
	if err := pf.MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}
	exe := copyFakeGrokExe(t, dir)
	live, start := startFakeGrokSleep(t, exe)
	pid := live.Process.Pid
	sid := "11111111-2222-3333-4444-555555555555"
	sessPath := filepath.Join(home, "active_sessions.json")

	writeSess := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		writePrivateFileWin(t, sessPath, b)
	}

	// Valid entry with matching pid_start.
	writeSess([]any{map[string]any{"session_id": sid, "pid": pid, "pid_start": start, "cwd": home}})
	ent, ok := ReadGrokSession(home, pid)
	if !ok || ent.SessionID != sid || ent.PID != pid || ent.Cwd != home {
		t.Fatalf("valid entry: ent=%+v ok=%v", ent, ok)
	}

	// Valid entry without pid_start.
	writeSess([]any{map[string]any{"session_id": sid, "pid": pid, "cwd": home}})
	if _, ok := ReadGrokSession(home, pid); !ok {
		t.Error("entry without pid_start refused on Windows")
	}

	// Wrong pid_start refused.
	writeSess([]any{map[string]any{"session_id": sid, "pid": pid, "pid_start": start + 1}})
	if _, ok := ReadGrokSession(home, pid); ok {
		t.Error("wrong pid_start accepted")
	}

	// Non-grok PID (self) refused even with valid pid_start.
	selfStart := ownStart(t)
	writeSess([]any{map[string]any{"session_id": sid, "pid": os.Getpid(), "pid_start": selfStart}})
	if _, ok := ReadGrokSession(home, os.Getpid()); ok {
		t.Error("non-grok PID accepted in ReadGrokSession")
	}

	// Invalid cwd sanitized to empty.
	writeSess([]any{map[string]any{"session_id": sid, "pid": pid, "pid_start": start, "cwd": "rel\\dir"}})
	if ent, ok := ReadGrokSession(home, pid); !ok || ent.Cwd != "" {
		t.Errorf("relative cwd not cleared: ent=%+v ok=%v", ent, ok)
	}

	// Untrusted DACL on active_sessions.json refused.
	writeSess([]any{map[string]any{"session_id": sid, "pid": pid, "pid_start": start, "cwd": home}})
	setSDDLWin(t, sessPath, "D:P(A;;FA;;;"+me+")(A;;FR;;;WD)")
	if _, ok := ReadGrokSession(home, pid); ok {
		t.Error("wide DACL active_sessions.json accepted")
	}
}

func TestGrokBridgeEnvWindows(t *testing.T) {
	base := []string{
		"Path=C:\\Windows",
		"path=C:\\IgnoredDuplicate",
		"a4sx_token=secret",
		"Xai_Api_Key=secret",
		"grok_home=C:\\evil",
		"amdx_x=1",
		"polaris_y=1",
		"emit_token_file=C:\\tok",
		"LANG=C",
	}
	got := GrokBridgeEnv(`C:\gh`, `C:\auth`, base)
	want := []string{
		"Path=C:\\Windows",
		"LANG=C",
		"GROK_HOME=C:\\gh",
		"GROK_AUTH_PATH=C:\\auth",
		"GROK_CLAUDE_MCPS_ENABLED=0",
		"GROK_CLAUDE_HOOKS_ENABLED=0",
		"GROK_CLAUDE_SESSIONS_ENABLED=0",
		"GROK_CLAUDE_AGENTS_ENABLED=0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
