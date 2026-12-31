package supportbundle

import (
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	os.Exit(testiso.Main(m))
}
