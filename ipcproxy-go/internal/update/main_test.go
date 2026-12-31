package update

import (
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// No test here reaches the person's real a4sx or Claude Code folders.
func TestMain(m *testing.M) {
	if how := os.Getenv("A4SX_TEST_CELL"); how != "" { // started by inuse_linux_test.go
		os.Exit(testCell(how))
	}
	os.Exit(testiso.Main(m))
}
