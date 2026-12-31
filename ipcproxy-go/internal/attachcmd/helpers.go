package attachcmd

import (
	"crypto/rand"
	"runtime"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

var signalOne = cli.SignalVerified

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func isDarwin() bool   { return runtime.GOOS == "darwin" }
func isWinOrMac() bool { return cli.Win() || isDarwin() }
