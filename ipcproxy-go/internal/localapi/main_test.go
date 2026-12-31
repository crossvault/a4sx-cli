package localapi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	os.Exit(testiso.Main(m))
}

func TestIsolation(t *testing.T) {
	logPath := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "a4sx", "reasoning-proxy.log")
	testiso.Check(t, logPath)
}
