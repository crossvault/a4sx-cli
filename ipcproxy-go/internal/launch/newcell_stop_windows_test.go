//go:build windows

package launch

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestStopTreeHelper is Claude Code behind claude.cmd: a program of its own below cmd.exe.
func TestStopTreeHelper(t *testing.T) {
	place := os.Getenv("STOP_TREE")
	if place == "" {
		t.Skip("only as a helper process")
	}
	if err := os.WriteFile(place+".new", []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(place+".new", place); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Second)
}

// A stop in the moment of the start ends what claude.cmd has started too, not only its cmd.exe.
func TestAStopDuringTheStartEndsTheProgramBehindClaudeCmd(t *testing.T) {
	dir := t.TempDir()
	shim, place := filepath.Join(dir, "claude.cmd"), filepath.Join(dir, "pid")
	if err := os.WriteFile(shim, []byte("@\"%STOP_CHILD%\" \"-test.run=^TestStopTreeHelper$\"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(filepath.Join(dir, "out")) // a file, as the console is one: Wait doesn't wait for the program behind
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	var child windows.Handle
	ran := false
	rc, err := Supervise(SuperviseConfig{HarnessArgv: []string{shim}, HarnessEnv: append(os.Environ(), "STOP_CHILD="+os.Args[0], "STOP_TREE="+place),
		Streams: cli.Streams{Out: out, Err: out}, OnHarnessStart: func(int) { ran = true },
		StopAsked: func() (int, bool) {
			for end := time.Now().Add(20 * time.Second); child == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				raw, _ := os.ReadFile(place)
				if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil {
					child, _ = windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
				}
			}
			return 130, true
		}})
	if child == 0 {
		t.Fatal("the program behind claude.cmd never ran")
	}
	defer windows.CloseHandle(child)
	if ev, _ := windows.WaitForSingleObject(child, 5000); ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(child, 99)
		t.Error("the program behind claude.cmd goes on running")
	}
	var x *cli.ExitError
	if !errors.As(err, &x) || x.Status != 130 || ran {
		t.Errorf("rc %d, %v, ran %v", rc, err, ran)
	}
}
