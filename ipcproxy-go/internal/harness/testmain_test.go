//go:build !windows

package harness

import (
	"os"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// TestMain isolates the tests (Windows: grokproc_windows_test.go) and sets the umask their folders are made with:
// SocketPath refuses a socket below a folder that a group can write to, and with a umask of 002 (Ubuntu's default) every
// t.TempDir() is such a folder.
func TestMain(m *testing.M) {
	if runStdioHelperIfRequested() {
		os.Exit(0)
	}
	syscall.Umask(0o022)
	for _, k := range []string{"CODEX_STDIO_HELPER_MODE", "GROK_STDIO_HELPER_MODE", "OPENCODE_STDIO_HELPER_MODE"} {
		if os.Getenv(k) != "" { // a stand-in program below a test: testiso would start `go env`, which writes into the test's home folder
			os.Exit(m.Run())
		}
	}
	os.Exit(testiso.Main(m))
}
