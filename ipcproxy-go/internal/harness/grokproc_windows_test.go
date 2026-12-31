//go:build windows

package harness

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

const (
	grokWinHelperEnv       = "GO_WANT_GROK_WIN_HELPER"
	grokWinHelperChildFile = "GO_WANT_GROK_WIN_CHILD_FILE"
	grokWinHelperArgsFile  = "GO_WANT_GROK_WIN_ARGS_FILE"
	grokWinHelperModeEnv   = "GO_WANT_GROK_WIN_ACP_MODE"
	grokWinHelperSIDEnv    = "GO_WANT_GROK_WIN_ACP_SID"
)

// TestMain intercepts helper-process invocations when a Windows test copies the test binary to
// <tempdir>\grok.exe and spawns it directly (including via `grok.exe agent --leader stdio`).
func TestMain(m *testing.M) {
	if runStdioHelperIfRequested() {
		os.Exit(0)
	}
	mode := os.Getenv(grokWinHelperEnv)
	if mode == "" {
		os.Exit(testiso.Main(m))
	}
	runGrokWinHelper(mode)
	os.Exit(0)
}

func runGrokWinHelper(mode string) {
	switch mode {
	case "sleep":
		// Exits promptly when stdin closes, or after a 30s safety cap.
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
	case "exit-now":
		return
	case "ignore-stdin-with-child":
		// Spawns a grandchild grok.exe process, records its PID, and ignores stdin EOF.
		self, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		child := exec.Command(self)
		child.Env = append(os.Environ(), grokWinHelperEnv+"=sleep-no-stdin")
		if err := child.Start(); err != nil {
			os.Exit(3)
		}
		if out := os.Getenv(grokWinHelperChildFile); out != "" {
			tmp := out + ".tmp"
			_ = os.WriteFile(tmp, []byte(strconv.Itoa(child.Process.Pid)), 0o600)
			_ = os.Rename(tmp, out)
		}
		time.Sleep(30 * time.Second)
	case "sleep-no-stdin":
		time.Sleep(30 * time.Second)
	case "acp-stdio":
		if argsFile := os.Getenv(grokWinHelperArgsFile); argsFile != "" {
			raw, _ := json.Marshal(os.Args)
			_ = os.WriteFile(argsFile, raw, 0o600)
		}
		acpMode := os.Getenv(grokWinHelperModeEnv)
		sid := os.Getenv(grokWinHelperSIDEnv)
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), GrokLineMax)
		w := bufio.NewWriter(os.Stdout)
		writeMsg := func(v any) {
			b, _ := json.Marshal(v)
			_, _ = w.Write(append(b, '\n'))
			_ = w.Flush()
		}
		for sc.Scan() {
			var req map[string]any
			if json.Unmarshal(sc.Bytes(), &req) != nil {
				continue
			}
			id := req["id"]
			switch req["method"] {
			case "initialize":
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"protocolVersion": 1}})
			case "session/load":
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"loaded": true}})
			case "session/prompt":
				params, _ := req["params"].(map[string]any)
				promptText := ""
				if arr, ok := params["prompt"].([]any); ok && len(arr) > 0 {
					if m, ok := arr[0].(map[string]any); ok {
						promptText, _ = m["text"].(string)
					}
				}
				promptID := ""
				if meta, ok := params["_meta"].(map[string]any); ok {
					promptID, _ = meta["promptId"].(string)
				}
				switch acpMode {
				case "queued":
					writeMsg(map[string]any{
						"jsonrpc": "2.0",
						"method":  "_x.ai/queue/changed",
						"params":  map[string]any{"sessionId": sid, "items": []string{promptID}},
					})
					writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "end_turn"}})
				case "cancelled":
					writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "cancelled"}})
				default:
					writeMsg(map[string]any{
						"jsonrpc": "2.0",
						"method":  "session/update",
						"params": map[string]any{
							"sessionId": sid,
							"update": map[string]any{
								"sessionUpdate": "user_message_chunk",
								"content":       map[string]any{"text": promptText},
							},
						},
					})
					writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"stopReason": "end_turn"}})
				}
			}
		}
	}
}

// copyFakeGrokExe copies the compiled test binary to <dir>\grok.exe so its real Windows image
// basename (QueryFullProcessImageNameW) is grok.exe.
func copyFakeGrokExe(t *testing.T, dir string) string {
	t.Helper()
	src, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "grok.exe")
	if err := os.WriteFile(dst, raw, 0o700); err != nil {
		t.Fatal(err)
	}
	return dst
}

func startFakeGrokSleep(t *testing.T, exe string) (*exec.Cmd, int64) {
	t.Helper()
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), grokWinHelperEnv+"=sleep")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	ps, err := pf.ProcStart(cmd.Process.Pid)
	if err != nil {
		t.Fatalf("ProcStart(fake grok.exe): %v", err)
	}
	start, err := strconv.ParseInt(ps, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return cmd, start
}

func shortReapWin(t *testing.T, d time.Duration) {
	t.Helper()
	old := grokReapWait
	grokReapWait = d
	t.Cleanup(func() { grokReapWait = old })
}

func TestGrokLiveWindows(t *testing.T) {
	dir := t.TempDir()
	killStrays(t, dir)
	exe := copyFakeGrokExe(t, dir)

	cmd, start := startFakeGrokSleep(t, exe)
	pid := cmd.Process.Pid

	if !grokLive(pid, nil) {
		t.Fatalf("live grok.exe (nil start) refused: why=%q", grokLiveWhy(pid, nil))
	}
	zero := int64(0)
	if !grokLive(pid, &zero) {
		t.Fatalf("live grok.exe (0 start) refused: why=%q", grokLiveWhy(pid, &zero))
	}
	if !grokLive(pid, &start) {
		t.Fatalf("live grok.exe (matching start %d) refused: why=%q", start, grokLiveWhy(pid, &start))
	}
	wrong := start + 1
	if grokLive(pid, &wrong) || grokLiveWhy(pid, &wrong) != "leader_owner" {
		t.Errorf("wrong pid_start taken: why=%q", grokLiveWhy(pid, &wrong))
	}
	neg := int64(-1)
	if grokLive(pid, &neg) || grokLiveWhy(pid, &neg) != "leader_owner" {
		t.Errorf("negative pid_start taken: why=%q", grokLiveWhy(pid, &neg))
	}

	// Non-grok live process (our own test binary harness.test.exe) must be refused.
	if grokLive(os.Getpid(), nil) || grokLiveWhy(os.Getpid(), nil) != "leader_owner" {
		t.Errorf("non-grok PID %d taken: why=%q", os.Getpid(), grokLiveWhy(os.Getpid(), nil))
	}
	// System PID 4 / invalid PIDs / out-of-uint32-range PIDs must be refused.
	badPIDs := []int{-1, 0, 4}
	if strconv.IntSize == 64 {
		badPIDs = append(badPIDs, int(int64(math.MaxUint32)+1), int(int64(math.MaxUint32)+int64(pid)), math.MaxInt)
	}
	for _, bad := range badPIDs {
		if grokLive(bad, nil) || grokLiveWhy(bad, nil) != "leader_owner" {
			t.Errorf("bad PID %d taken: why=%q", bad, grokLiveWhy(bad, nil))
		}
	}

	// pfUid error must fail closed.
	old := pfUid
	pfUid = func() (int, error) { return -1, errors.New("no uid") }
	if grokLive(pid, nil) || grokLiveWhy(pid, nil) != "leader_owner" {
		t.Errorf("grokLive accepted on pfUid error")
	}
	pfUid = old

	// Exited grok.exe process must report leader_missing and grokLive=false.
	dead := exec.Command(exe)
	dead.Env = append(os.Environ(), grokWinHelperEnv+"=exit-now")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	if grokLive(dead.Process.Pid, nil) {
		t.Errorf("exited grok.exe pid %d reported live", dead.Process.Pid)
	}
	if why := grokLiveWhy(dead.Process.Pid, nil); why != "leader_missing" {
		t.Errorf("exited grok.exe pid %d: why=%q, want leader_missing", dead.Process.Pid, why)
	}
}

func TestGrokBridgeTeardownKillsTreeWindows(t *testing.T) {
	shortReapWin(t, 250*time.Millisecond)
	dir := t.TempDir()
	killStrays(t, dir)
	exe := copyFakeGrokExe(t, dir)
	out := filepath.Join(dir, "grandchild")

	t.Setenv(grokWinHelperEnv, "ignore-stdin-with-child")
	t.Setenv(grokWinHelperChildFile, out)

	if n := len(grokSlots); n != 0 {
		t.Fatalf("slots taken before start: %d", n)
	}
	b, err := startGrokBridge(exe, dir, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pid := b.cmd.Process.Pid
	var gpid int
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if raw, err := os.ReadFile(out); err == nil {
			gpid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if gpid > 0 {
				break
			}
		}
	}
	if gpid == 0 {
		b.close(true)
		t.Fatal("fake grok bridge never started its grandchild")
	}
	if len(grokSlots) != 1 {
		t.Fatalf("slots taken: %d", len(grokSlots))
	}

	b.Close()

	if !waitWinPidGone(pid, 5*time.Second) {
		t.Errorf("bridge pid %d still running after Close", pid)
	}
	if !waitWinPidGone(gpid, 5*time.Second) {
		t.Errorf("grandchild pid %d still running after Close (Job Object / tree stop failed)", gpid)
	}
	if len(grokSlots) != 0 {
		t.Errorf("slot still taken after Close: %d", len(grokSlots))
	}
	// Second Close is a safe no-op and does not double-free slot or job handle.
	b.Close()
	if len(grokSlots) != 0 {
		t.Errorf("slots after second Close: %d", len(grokSlots))
	}
}

func TestGrokBridgePoliteCloseWindows(t *testing.T) {
	shortReapWin(t, 5*time.Second)
	dir := t.TempDir()
	killStrays(t, dir)
	exe := copyFakeGrokExe(t, dir)

	t.Setenv(grokWinHelperEnv, "sleep")

	b, err := startGrokBridge(exe, dir, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	b.Close()
	if took := time.Since(t0); took > 3*time.Second {
		t.Errorf("polite close took %v", took)
	}
	if len(grokSlots) != 0 {
		t.Errorf("slot still taken: %d", len(grokSlots))
	}
}

func TestGrokBridgeUnreapableChildFreesSlotWindows(t *testing.T) {
	shortReapWin(t, 100*time.Millisecond)
	dir := t.TempDir()
	killStrays(t, dir)
	exe := copyFakeGrokExe(t, dir)

	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), grokWinHelperEnv+"=sleep-no-stdin")
	cmd.SysProcAttr = grokSysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	grokSlots <- struct{}{}
	b := &GrokBridge{cmd: cmd, proc: grokAttach(cmd.Process), hasSlot: true, done: make(chan struct{}), qsig: make(chan struct{}, 1)}
	b.Close()
	if len(grokSlots) != 0 {
		t.Fatalf("unreapable child kept its slot: %d", len(grokSlots))
	}
	if !waitWinPidGone(cmd.Process.Pid, 5*time.Second) {
		t.Errorf("unreapable child pid %d not terminated", cmd.Process.Pid)
	}
}

func TestGrokInjectWindowsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	killStrays(t, dir)
	home := filepath.Join(dir, "gh")
	if err := pf.MkdirPrivate(home); err != nil {
		t.Fatal(err)
	}
	exe := copyFakeGrokExe(t, dir)

	// Start a live grok.exe leader and write its PID into private GROK_HOME\leader.lock.
	leaderCmd, _ := startFakeGrokSleep(t, exe)
	writePrivateFileWin(t, filepath.Join(home, GrokLeaderLock), []byte(strconv.Itoa(leaderCmd.Process.Pid)+"\r\n"))

	sid := "11111111-2222-3333-4444-555555555555"
	argsFile := filepath.Join(dir, "bridge-argv.json")
	peerText := `hello "grok" & %PATH% $(whoami) --evil-flag`

	t.Setenv(grokWinHelperEnv, "acp-stdio")
	t.Setenv(grokWinHelperArgsFile, argsFile)
	t.Setenv(grokWinHelperSIDEnv, sid)
	t.Setenv(grokWinHelperModeEnv, "echo")

	how, err := GrokInject(exe, home, sid, home, peerText, "", 3*time.Second)
	if err != nil || (how != "echoed" && how != "answered:end_turn") {
		t.Fatalf("GrokInject echo: how=%q err=%v", how, err)
	}

	// Verify T2: peer text MUST NEVER be passed in process argv.
	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	var gotArgs []string
	if err := json.Unmarshal(rawArgs, &gotArgs); err != nil {
		t.Fatal(err)
	}
	if len(gotArgs) != 4 || gotArgs[1] != "agent" || gotArgs[2] != "--leader" || gotArgs[3] != "stdio" {
		t.Fatalf("unexpected bridge argv: %q", gotArgs)
	}
	if strings.Contains(string(rawArgs), "evil-flag") || strings.Contains(string(rawArgs), "whoami") {
		t.Fatalf("peer text leaked into bridge argv: %q", gotArgs)
	}

	// Verify queued confirmation mode.
	t.Setenv(grokWinHelperModeEnv, "queued")
	how, err = GrokInject(exe, home, sid, home, "queued msg", "", 3*time.Second)
	if err != nil || how != "queued" {
		t.Fatalf("GrokInject queued: how=%q err=%v", how, err)
	}

	// Verify cancelled stopReason returns UncertainErr("answered_cancelled").
	t.Setenv(grokWinHelperModeEnv, "cancelled")
	_, err = GrokInject(exe, home, sid, home, "cancel msg", "", 3*time.Second)
	var ue *UncertainErr
	if !errors.As(err, &ue) || ue.Kind != "answered_cancelled" {
		t.Fatalf("GrokInject cancelled: err=%v", err)
	}
}

func TestGrokEndFallbackKillsDescendantsWindows(t *testing.T) {
	dir := t.TempDir()
	killStrays(t, dir)
	exe := copyFakeGrokExe(t, dir)
	out := filepath.Join(dir, "grandchild")

	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(),
		grokWinHelperEnv+"=ignore-stdin-with-child",
		grokWinHelperChildFile+"="+out,
	)
	cmd.SysProcAttr = grokSysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := cmd.Process.Pid

	var gpid int
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if raw, err := os.ReadFile(out); err == nil {
			gpid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if gpid > 0 {
				break
			}
		}
	}
	if gpid == 0 {
		t.Fatal("fake grok child never spawned its grandchild")
	}
	if !grokLive(pid, nil) || !grokLive(gpid, nil) {
		t.Fatalf("expected live child %d and grandchild %d before grokEnd", pid, gpid)
	}

	// Directly invoke grokEnd (fallback path with NO Job Object) to verify single-handle
	// verified descendant termination kills both grandchild and child.
	grokEnd(cmd.Process, true)

	if !waitWinPidGone(pid, 5*time.Second) {
		t.Errorf("child pid %d still running after grokEnd fallback", pid)
	}
	if !waitWinPidGone(gpid, 5*time.Second) {
		t.Errorf("grandchild pid %d still running after grokEnd fallback", gpid)
	}
}

func TestGrokStartCmdSuspendedFailureCleanupWindows(t *testing.T) {
	dir := t.TempDir()
	killStrays(t, dir)
	exe := copyFakeGrokExe(t, dir)

	t.Run("assign_job_failure", func(t *testing.T) {
		out := filepath.Join(dir, "assign-fail-grandchild")
		t.Setenv(grokWinHelperEnv, "ignore-stdin-with-child")
		t.Setenv(grokWinHelperChildFile, out)

		oldAssign := grokAssignJobHook
		grokAssignJobHook = func(windows.Handle, windows.Handle) error {
			return errors.New("simulated assign failure")
		}
		t.Cleanup(func() { grokAssignJobHook = oldAssign })

		if _, err := startGrokBridge(exe, dir, "", time.Minute); err == nil {
			t.Fatal("expected startGrokBridge to fail when AssignProcessToJobObject fails")
		}
		if len(grokSlots) != 0 {
			t.Fatalf("slot leaked on assign failure: %d", len(grokSlots))
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatal("suspended child executed despite AssignProcessToJobObject failure")
		}
	})

	t.Run("resume_thread_failure", func(t *testing.T) {
		out := filepath.Join(dir, "resume-fail-grandchild")
		t.Setenv(grokWinHelperEnv, "ignore-stdin-with-child")
		t.Setenv(grokWinHelperChildFile, out)

		oldResume := grokResumeThreadHook
		grokResumeThreadHook = func(windows.Handle) (uint32, error) {
			return ^uint32(0), errors.New("simulated resume failure")
		}
		t.Cleanup(func() { grokResumeThreadHook = oldResume })

		if _, err := startGrokBridge(exe, dir, "", time.Minute); err == nil {
			t.Fatal("expected startGrokBridge to fail when ResumeThread fails")
		}
		if len(grokSlots) != 0 {
			t.Fatalf("slot leaked on resume failure: %d", len(grokSlots))
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatal("suspended child executed despite ResumeThread failure")
		}
	})
}
