//go:build windows

package agyattach

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// createPrivateTemp creates path with an explicit owner-only Windows DACL (pf.CreatePrivate),
// never inheriting a looser parent folder ACL (§41.J.3 Decision 8).
func createPrivateTemp(path string) (*os.File, error) {
	return pf.CreatePrivate(path)
}
