//go:build windows

package proxy

import (
	"errors"
	"fmt"
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// winRuntimeBase is win_runtime_base: %LOCALAPPDATA%\a4sx-run, a private dir of ours, made here (private at create)
// when missing; an existing one that isn't private to us is refused, never tightened.
func winRuntimeBase(base string) {
	if err := pf.MkdirPrivate(base); err != nil && !errors.Is(err, os.ErrExist) {
		die(ExitConfig, fmt.Sprintf(CannotCreateText, base, pf.StrError(err)))
	}
	if !pf.OwnedPrivatePath(base, 0o077) { // pf_owned_private's default: no access at all for anyone else
		die(ExitConfig, fmt.Sprintf(WinRuntimeBaseNotPrivateText, base))
	}
}
