//go:build windows

package mesh

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// filePrivateForTest: on Windows the mode bits mean nothing; private is the file's owner and DACL.
func filePrivateForTest(p string, _ os.FileInfo) bool { return pf.OwnedPrivatePath(p, 0o077) }
