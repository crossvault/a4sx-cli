package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestTimingLogLocationForEnv(t *testing.T) {
	t.Run("windows LOCALAPPDATA default", func(t *testing.T) {
		got, base := timingLogLocationForEnv("", `C:\Users\alice\AppData\Local`, `C:\Users\alice`, "windows", `C:\Users\alice\AppData\Local\Temp`)
		want := `C:\Users\alice\AppData\Local\a4sx\logs\a4sx-mesh-timing.txt`
		if got != want || base != `C:\Users\alice\AppData\Local` {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, `C:\Users\alice\AppData\Local`)
		}
	})

	t.Run("windows custom XDG_STATE_HOME overrides LOCALAPPDATA", func(t *testing.T) {
		xdg := `D:\isolated\state`
		got, base := timingLogLocationForEnv(xdg, `C:\Users\alice\AppData\Local`, `C:\Users\alice`, "windows", `C:\Temp`)
		want := `D:\isolated\state\a4sx\logs\a4sx-mesh-timing.txt`
		if got != want || base != xdg {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, xdg)
		}
	})

	t.Run("windows USERPROFILE fallback when LOCALAPPDATA empty", func(t *testing.T) {
		got, base := timingLogLocationForEnv("", "", `C:\Users\alice`, "windows", `C:\Temp`)
		want := `C:\Users\alice\AppData\Local\a4sx\logs\a4sx-mesh-timing.txt`
		if got != want || base != `C:\Users\alice\AppData\Local` {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, `C:\Users\alice\AppData\Local`)
		}
	})

	t.Run("windows temp fallback when state envs unset", func(t *testing.T) {
		got, base := timingLogLocationForEnv("", "", "", "windows", `C:\Temp`)
		want := `C:\Temp\a4sx-logs\a4sx-mesh-timing.txt`
		if got != want || base != `C:\Temp` {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, `C:\Temp`)
		}
	})

	t.Run("posix HOME default", func(t *testing.T) {
		got, base := timingLogLocationForEnv("", "", "/home/alice", "linux", "/tmp")
		want := "/home/alice/.local/state/a4sx/logs/a4sx-mesh-timing.txt"
		if got != want || base != "/home/alice/.local/state" {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, "/home/alice/.local/state")
		}
	})

	t.Run("posix custom XDG_STATE_HOME", func(t *testing.T) {
		got, base := timingLogLocationForEnv("/var/lib/custom-state", "", "/home/alice", "darwin", "/tmp")
		want := "/var/lib/custom-state/a4sx/logs/a4sx-mesh-timing.txt"
		if got != want || base != "/var/lib/custom-state" {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, "/var/lib/custom-state")
		}
	})

	t.Run("posix temp fallback when state envs unset", func(t *testing.T) {
		got, base := timingLogLocationForEnv("", "", "", "linux", "/tmp")
		wantSub := timingTempSubdir("linux", os.Getuid())
		want := "/tmp/" + wantSub + "/a4sx-mesh-timing.txt"
		if got != want || base != "/tmp" {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, "/tmp")
		}
	})

	t.Run("relative XDG_STATE_HOME falls back to temp instead of live state", func(t *testing.T) {
		got, base := timingLogLocationForEnv("relative/state", `C:\Users\alice\AppData\Local`, `C:\Users\alice`, "windows", `C:\Temp`)
		want := `C:\Temp\a4sx-logs\a4sx-mesh-timing.txt`
		if got != want || base != `C:\Temp` {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, base, want, `C:\Temp`)
		}
	})

	t.Run("no state env and no temp returns empty", func(t *testing.T) {
		got, base := timingLogLocationForEnv("", "", "", "windows", "")
		if got != "" || base != "" {
			t.Fatalf("got (%q, %q), want empty", got, base)
		}
	})
}

func TestTimingLogCustomStateHomeIsolationAndPrivatePerms(t *testing.T) {
	customState := t.TempDir()
	t.Setenv("XDG_STATE_HOME", customState)

	logPath, base := defaultTimingLogLocation()
	wantPath := filepath.Join(customState, "a4sx", "logs", "a4sx-mesh-timing.txt")
	if logPath != wantPath || base != customState {
		t.Fatalf("defaultTimingLogLocation() = (%q, %q), want (%q, %q)", logPath, base, wantPath, customState)
	}

	// Held logger must not create directories or write before begin().
	tl := newTimingLogWithBase(logPath, base)
	tl.held = true
	tl.mark("held startup line")
	if _, err := os.Lstat(filepath.Dir(logPath)); !os.IsNotExist(err) {
		t.Fatalf("logs dir must not exist before begin(), stat err=%v", err)
	}

	tl.begin()
	tl.mark("after begin line")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read timing log: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "held startup line") || !strings.Contains(content, "after begin line") {
		t.Fatalf("timing log missing expected lines:\n%s", content)
	}
	if !cli.PrivateFileOK(logPath) {
		t.Fatalf("timing log %q is not private per cli.PrivateFileOK", logPath)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(logPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("timing log perm = %v (err=%v), want 0600", fi.Mode().Perm(), err)
		}
		di, err := os.Stat(filepath.Dir(logPath))
		if err != nil || di.Mode().Perm() != 0o700 {
			t.Fatalf("logs dir perm = %v (err=%v), want 0700", di.Mode().Perm(), err)
		}
	}
}

func TestTimingLogSymlinkRefusal(t *testing.T) {
	t.Run("symlink at log file", func(t *testing.T) {
		base := privateTestDir(t)
		logPath := filepath.Join(base, "a4sx", "logs", "a4sx-mesh-timing.txt")
		if err := ensureTimingLogDir(filepath.Dir(logPath), base); err != nil {
			t.Fatalf("ensureTimingLogDir: %v", err)
		}
		target := filepath.Join(t.TempDir(), "victim.txt")
		const sentinel = "do-not-overwrite"
		if err := os.WriteFile(target, []byte(sentinel), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, logPath); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}

		tl := newTimingLogWithBase(logPath, base)
		tl.mark("should not reach target")

		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != sentinel {
			t.Fatalf("symlink target was modified: got %q, want %q", string(got), sentinel)
		}
	})

	t.Run("symlink at logs parent directory", func(t *testing.T) {
		base := privateTestDir(t)
		a4sxDir := filepath.Join(base, "a4sx")
		if err := ensureTimingLogDir(a4sxDir, base); err != nil {
			t.Fatalf("ensureTimingLogDir(a4sx): %v", err)
		}
		targetDir := t.TempDir()
		logsDir := filepath.Join(a4sxDir, "logs")
		if err := os.Symlink(targetDir, logsDir); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}

		logPath := filepath.Join(logsDir, "a4sx-mesh-timing.txt")
		tl := newTimingLogWithBase(logPath, base)
		tl.mark("should not enter symlinked dir")

		if _, err := os.Lstat(filepath.Join(targetDir, "a4sx-mesh-timing.txt")); !os.IsNotExist(err) {
			t.Fatalf("timing log must not be created inside symlinked logs dir, err=%v", err)
		}
	})

	t.Run("directory at log file", func(t *testing.T) {
		base := privateTestDir(t)
		logPath := filepath.Join(base, "a4sx", "logs", "a4sx-mesh-timing.txt")
		if err := ensureTimingLogDir(filepath.Dir(logPath), base); err != nil {
			t.Fatalf("ensureTimingLogDir: %v", err)
		}
		if err := os.Mkdir(logPath, 0o700); err != nil {
			t.Fatal(err)
		}

		tl := newTimingLogWithBase(logPath, base)
		tl.mark("must not overwrite directory")

		fi, err := os.Lstat(logPath)
		if err != nil || !fi.IsDir() {
			t.Fatalf("directory at logPath was altered: fi=%v err=%v", fi, err)
		}
	})

	if runtime.GOOS == "windows" {
		t.Run("junction at logs parent directory", func(t *testing.T) {
			base := privateTestDir(t)
			a4sxDir := filepath.Join(base, "a4sx")
			if err := ensureTimingLogDir(a4sxDir, base); err != nil {
				t.Fatalf("ensureTimingLogDir(a4sx): %v", err)
			}
			targetDir := t.TempDir()
			logsDir := filepath.Join(a4sxDir, "logs")
			cmd := exec.Command("cmd", "/c", "mklink", "/J", logsDir, targetDir)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
			}
			t.Cleanup(func() { _ = os.Remove(logsDir) })

			logPath := filepath.Join(logsDir, "a4sx-mesh-timing.txt")
			tl := newTimingLogWithBase(logPath, base)
			tl.mark("should not enter junction dir")

			if _, err := os.Lstat(filepath.Join(targetDir, "a4sx-mesh-timing.txt")); !os.IsNotExist(err) {
				t.Fatalf("timing log must not be created inside junction logs dir, err=%v", err)
			}
		})
	}
}

func TestTimingLogMissingEnvFallback(t *testing.T) {
	tmp := privateTestDir(t)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LOCALAPPDATA", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("HOMEDRIVE", "")
	t.Setenv("HOMEPATH", "")
	t.Setenv("HOME", "")
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	t.Setenv("TMPDIR", tmp)

	logPath, base := defaultTimingLogLocation()
	if !filepath.IsAbs(logPath) || !strings.HasPrefix(logPath, tmp+string(os.PathSeparator)) {
		t.Fatalf("expected absolute temp fallback under %q, got (%q, %q)", tmp, logPath, base)
	}
	if base != tmp {
		t.Fatalf("base = %q, want %q", base, tmp)
	}

	tl := newTimingLogWithBase(logPath, base)
	tl.mark("fallback line")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read fallback timing log: %v", err)
	}
	if !strings.Contains(string(data), "fallback line") {
		t.Fatalf("fallback timing log missing line:\n%s", string(data))
	}
	if !cli.PrivateFileOK(logPath) {
		t.Fatalf("fallback timing log %q is not private per cli.PrivateFileOK", logPath)
	}
}

func TestTimingLogBoundedCapAndRotationInPrivateDir(t *testing.T) {
	base := t.TempDir()
	logPath := filepath.Join(base, "a4sx", "logs", "a4sx-mesh-timing.txt")

	first := newTimingLogWithBase(logPath, base)
	first.held = true
	first.mark("first-run-startup")
	for i := 0; i < 200; i++ {
		first.mark("filler-" + strings.Repeat("a", 200))
	}
	first.begin()

	firstBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read first timing log: %v", err)
	}
	if len(firstBytes) > timingMaxBytes {
		t.Fatalf("first timing log exceeded %d bytes: %d", timingMaxBytes, len(firstBytes))
	}
	if !strings.Contains(string(firstBytes), "first-run-startup") {
		t.Fatalf("first timing log evicted pinned startup mark")
	}

	second := newTimingLogWithBase(logPath, base)
	second.held = true
	second.mark("second-run-startup")
	second.begin()

	prevPath := previousLogPath(logPath)
	prevBytes, err := os.ReadFile(prevPath)
	if err != nil {
		t.Fatalf("read rotated previous timing log: %v", err)
	}
	if string(prevBytes) != string(firstBytes) {
		t.Fatalf("rotated previous log content mismatch")
	}
	if !cli.PrivateFileOK(prevPath) {
		t.Fatalf("rotated previous log %q is not private per cli.PrivateFileOK", prevPath)
	}

	secondBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read second timing log: %v", err)
	}
	if !strings.Contains(string(secondBytes), "second-run-startup") || strings.Contains(string(secondBytes), "first-run-startup") {
		t.Fatalf("unexpected second timing log contents:\n%s", string(secondBytes))
	}
}

func TestTimingLogEmptyPathNoOp(t *testing.T) {
	tl := newTimingLogWithBase("", "")
	tl.held = true
	tl.mark("before begin")
	tl.begin()
	tl.mark("after begin")
}
