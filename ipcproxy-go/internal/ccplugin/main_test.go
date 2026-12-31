package ccplugin

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

var testTempRoot string

func isInsideDir(candidate, root string) bool {
	if candidate == "" || root == "" {
		return false
	}
	absCand, err1 := filepath.Abs(candidate)
	absRoot, err2 := filepath.Abs(root)
	if err1 != nil || err2 != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(absCand); err == nil {
		absCand = r
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}
	rel, err := filepath.Rel(absRoot, absCand)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// guardedFindClaudeCLI resolves claude ONLY inside testTempRoot (never os.TempDir() and never ancestor walk; N1).
func guardedFindClaudeCLI() string {
	checkAllowed := func(p string) string {
		if p == "" {
			return ""
		}
		if isInsideDir(p, testTempRoot) {
			return p
		}
		panic(fmt.Sprintf("ccplugin test isolation violation: resolved claude binary outside testTempRoot (%q): %q", testTempRoot, p))
	}
	if env := strings.TrimSpace(os.Getenv("A4SX_CLAUDE")); env != "" {
		return checkAllowed(env)
	}
	if p, err := exec.LookPath("claude"); err == nil && p != "" {
		return checkAllowed(p)
	}
	// NEVER walk ancestor processes in tests!
	return ""
}

func TestMain(m *testing.M) {
	// Helper modes for S1 grandchild tree-kill and B1/N1/N2 pipe-writer tests.
	switch os.Getenv("A4SX_TEST_SLEEPER_HELPER") {
	case "child":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "parent":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		gc := exec.Command(exe)
		gc.Env = append(os.Environ(), "A4SX_TEST_SLEEPER_HELPER=child")
		if err := gc.Start(); err != nil {
			os.Exit(3)
		}
		if pidFile := os.Getenv("A4SX_TEST_GRANDCHILD_PID_FILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(gc.Process.Pid)), 0o600)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "pipe-writer-child":
		// Write for 10s (200 * 50ms) so removing WaitDelay fails decisively against the 3s test bound (S2).
		for i := 0; i < 200; i++ {
			_, _ = fmt.Fprintln(os.Stdout, "grandchild-stdout-line")
			_, _ = fmt.Fprintln(os.Stderr, "grandchild-stderr-line")
			time.Sleep(50 * time.Millisecond)
		}
		os.Exit(0)
	case "pipe-writer-parent-timeout":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		gc := exec.Command(exe)
		gc.Env = append(os.Environ(), "A4SX_TEST_SLEEPER_HELPER=pipe-writer-child")
		gc.Stdout = os.Stdout
		gc.Stderr = os.Stderr
		setDetachedSysProcAttr(gc)
		if err := gc.Start(); err != nil {
			os.Exit(3)
		}
		if pidFile := os.Getenv("A4SX_TEST_GRANDCHILD_PID_FILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(gc.Process.Pid)), 0o600)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "pipe-writer-parent-exit0":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		gc := exec.Command(exe)
		gc.Env = append(os.Environ(), "A4SX_TEST_SLEEPER_HELPER=pipe-writer-child")
		gc.Stdout = os.Stdout
		gc.Stderr = os.Stderr
		if err := gc.Start(); err != nil {
			os.Exit(3)
		}
		if pidFile := os.Getenv("A4SX_TEST_GRANDCHILD_PID_FILE"); pidFile != "" {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(gc.Process.Pid)), 0o600)
		}
		os.Exit(0)
	}

	// Helper modes for end-to-end RunMCP status tests with real FindClaudeHost() ancestor discovery.
	switch os.Getenv("A4SX_TEST_CC_MCP_HELPER") {
	case "mcp":
		os.Exit(RunMCP(os.Stdin, os.Stdout))
	case "host":
		start, err := pf.ProcStart(os.Getpid())
		if err != nil || start == "" {
			os.Exit(4)
		}
		d := AttachRoot()
		if d == "" {
			os.Exit(5)
		}
		if err := writeAttachJSON(filepath.Join(d, "sessions.json"), pyjson.Obj{
			{K: "v", V: 1},
			{K: "seq", V: 1},
			{K: "regs", V: []any{pyjson.Obj{
				{K: "host_pid", V: os.Getpid()},
				{K: "proc_start", V: start},
				{K: "session_id", V: "sess-mcp-status"},
				{K: "seq", V: 1},
			}}},
		}); err != nil {
			os.Exit(6)
		}
		exe, err := os.Executable()
		if err != nil {
			os.Exit(7)
		}
		cmd := exec.Command(exe)
		cmd.Env = append(os.Environ(), "A4SX_TEST_CC_MCP_HELPER=mcp")
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			os.Exit(8)
		}
		os.Exit(0)
	}

	watch := testiso.Watch()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ccplugin TestMain: %v\n", err)
		os.Exit(1)
	}
	testTempRoot = filepath.Join(testiso.Root(), "ccplugin") // a folder of its own: the temp folder itself counts as outside
	if err := os.MkdirAll(testTempRoot, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "ccplugin TestMain: %v\n", err)
		done()
		os.Exit(1)
	}

	// Default test isolation: never walk the real host process tree or invoke a host claude binary.
	findClaudeCLIFunc = guardedFindClaudeCLI
	findHostFunc = func() (HostIdentity, bool) { return HostIdentity{}, false }

	code := watch.Verify(m.Run())
	done()
	os.Exit(code)
}
