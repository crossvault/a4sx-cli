//go:build windows

package mcpplugin

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func assertPrivateFilePerm(t *testing.T, path string) {
	t.Helper()
	if !pf.OwnedPrivatePath(path, 0o077) {
		t.Fatalf("%s does not have private owner-only DACL on Windows", path)
	}
}
