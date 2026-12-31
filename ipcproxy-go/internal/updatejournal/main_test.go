package updatejournal

import (
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// No test here reaches the person's real a4sx or Claude Code folders.
func TestMain(m *testing.M) { os.Exit(testiso.Main(m)) }
