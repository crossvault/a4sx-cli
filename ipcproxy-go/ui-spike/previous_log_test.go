package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const timingRoleEnv = "A4SX_TEST_TIMING_ROLE"

// TestTimingLogProcess is one start of the app, as far as its log goes; see TestRawTextIsReadableAfterTheRestart.
func TestTimingLogProcess(t *testing.T) {
	switch os.Getenv(timingRoleEnv) {
	case "running": // an internal error; the person is told to restart
		timing.begin()
		mark("application started")
		if got := (&UI{}).RestartApp().Error; got != status.MsgInternalError {
			t.Fatalf("a person sees %q", got)
		}
	case "handover": // a second start: application.New ends it, begin is never reached
		mark("handover line")
	case "gave up": // a restart that waited in vain: ends before application.New
		mark("startup aborted: previous instance still running after 60s timeout")
	case "restarted":
		mark("previous pid 1 exited after 2 ms")
		timing.begin()
		mark("application started again")
	default:
		t.Skip("only as a process of its own")
	}
}

func TestRawTextIsReadableAfterTheRestart(t *testing.T) {
	dir := t.TempDir()
	logsDir := filepath.Join(dir, "a4sx", "logs")
	cur := filepath.Join(logsDir, "a4sx-mesh-timing.txt")
	prev := filepath.Join(logsDir, "a4sx-mesh-timing-previous.txt")
	start := func(role string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestTimingLogProcess$")
		cmd.Env = append(os.Environ(), timingRoleEnv+"="+role, "XDG_STATE_HOME="+dir, "TMP="+dir, "TEMP="+dir, "TMPDIR="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", role, err, out)
		}
	}
	const raw = "internal error: relauncher is not configured"

	start("running")
	before := readLog(t, cur)
	if !strings.Contains(before, raw) {
		t.Fatalf("the raw text isn't in the log:\n%s", before)
	}
	start("handover")
	start("gave up")
	if after := readLog(t, cur); after != before {
		t.Fatalf("a start that isn't the running app changed its log:\n%s", after)
	}
	if _, err := os.Lstat(prev); err == nil {
		t.Fatal("a start that isn't the running app made a previous log")
	}

	start("restarted")
	if got := readLog(t, prev); got != before {
		t.Fatalf("the previous log is\n%s\nwant\n%s", got, before)
	}
	now := readLog(t, cur)
	if strings.Contains(now, raw) || !strings.Contains(now, "previous pid 1 exited") || !strings.Contains(now, "application started again") {
		t.Fatalf("the new log is\n%s", now)
	}
	if fi, err := os.Stat(prev); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("rights of the previous log: %v, %v", fi.Mode(), err)
	}
	if e, _ := os.ReadDir(logsDir); len(e) != 2 {
		t.Fatalf("files in the folder: %v, want the log and one previous", e)
	}
}

func TestPreviousLogIsOnlyReplacedByAUsefulNormalFile(t *testing.T) {
	setup := func(t *testing.T) (l *timingLog, prev string) {
		l = newTimingLog(filepath.Join(t.TempDir(), "log.txt"))
		l.held = true
		return l, previousLogPath(l.path)
	}
	run := func(l *timingLog) { l.mark("early line"); l.begin(); l.mark("late line") }
	link := func(t *testing.T, target, name string) {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("no links here: %v", err)
		}
	}

	t.Run("missing", func(t *testing.T) {
		l, prev := setup(t)
		writeLog(t, prev, "useful")
		run(l)
		wantLog(t, prev, "useful")
	})
	t.Run("empty", func(t *testing.T) {
		l, prev := setup(t)
		writeLog(t, prev, "useful")
		writeLog(t, l.path, "")
		run(l)
		wantLog(t, prev, "useful")
	})
	t.Run("replaces an older one", func(t *testing.T) {
		l, prev := setup(t)
		writeLog(t, prev, "older")
		writeLog(t, l.path, "last run")
		run(l)
		wantLog(t, prev, "last run")
	})
	t.Run("link at the log", func(t *testing.T) {
		l, prev := setup(t)
		target := filepath.Join(t.TempDir(), "target.txt")
		writeLog(t, target, "somebody's file")
		link(t, target, l.path)
		run(l)
		wantLog(t, target, "somebody's file")
		if _, err := os.Lstat(prev); err == nil {
			t.Error("the link was moved")
		}
	})
	t.Run("link at the previous log", func(t *testing.T) {
		l, prev := setup(t)
		target := filepath.Join(t.TempDir(), "target.txt")
		writeLog(t, target, "somebody's file")
		link(t, target, prev)
		writeLog(t, l.path, "last run")
		run(l)
		wantLog(t, target, "somebody's file")
		if fi, err := os.Lstat(prev); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link was replaced: %v %v", fi, err)
		}
		if got := readLog(t, l.path); !strings.Contains(got, "late line") {
			t.Errorf("the app's log is %q", got)
		}
	})
	t.Run("folder at the previous log", func(t *testing.T) {
		l, prev := setup(t)
		if err := os.Mkdir(prev, 0o700); err != nil {
			t.Fatal(err)
		}
		writeLog(t, l.path, "last run")
		run(l)
		if got := readLog(t, l.path); !strings.Contains(got, "early line") || !strings.Contains(got, "late line") {
			t.Errorf("the app's log is %q", got)
		}
	})
}

// main starts the log's file right after application.New, which ends a second start itself.
func TestLogFileStartsOnlyInTheRunningApp(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	newApp := bytes.Index(src, []byte("application.New(application.Options{"))
	begin := bytes.Index(src, []byte("\ttiming.begin()"))
	if newApp < 0 || begin < newApp || bytes.Count(src, []byte("timing.begin()")) != 1 || !timing.held {
		t.Fatalf("application.New at %d, timing.begin at %d, held=%v", newApp, begin, timing.held)
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeLog(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantLog(t *testing.T, path, want string) {
	t.Helper()
	if got := readLog(t, path); got != want {
		t.Errorf("%s holds %q, want %q", filepath.Base(path), got, want)
	}
}
