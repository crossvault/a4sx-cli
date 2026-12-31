//go:build windows

package launch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// openConfigReadOnly opens a config file read-only on Windows, following symlinks/junctions
// so the caller can inspect f.Stat() on the opened handle.
func openConfigReadOnly(path string) (*os.File, error) {
	return os.Open(path)
}

// checkAncestorDirLinks validates existing ancestor directories on Windows, permitting
// user junctions/symlinks whose resolved target is a real directory.
func checkAncestorDirLinks(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cur := filepath.Clean(abs)
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0 {
				if realCur, rerr := filepath.EvalSymlinks(cur); rerr != nil {
					return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(cur)))
				} else if rfi, serr := os.Stat(realCur); serr != nil || !rfi.IsDir() {
					return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(cur)))
				}
			} else if !fi.IsDir() {
				return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(cur)))
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// validateMeshDirTarget verifies that an existing meshDir (following user junctions) resolves
// to a real private directory owned by the running user.
func validateMeshDirTarget(meshDir string) error {
	if _, err := os.Lstat(meshDir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return cli.Exit(fmt.Sprintf("%s: %s", cli.Prog, cli.Clean(err.Error(), 200)))
	}
	realDir, err := filepath.EvalSymlinks(meshDir)
	if err != nil {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotRealText, cli.Tilde(meshDir)))
	}
	if !cli.PrivateDirOK(realDir) {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.DirNotPrivateText, cli.Tilde(meshDir)))
	}
	return nil
}

// checkAndTightenDefaultIslandFile validates ownership & private DACL on the opened default-island
// handle on Windows (matching Python's _a4sx_makedirs + os.open private inheritance).
func checkAndTightenDefaultIslandFile(f *os.File, st os.FileInfo, path string) error {
	if !pf.OwnedPrivateFile(f, st, 0, 0o077) {
		return cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.IslandFileBadText, cli.Tilde(path)))
	}
	return nil
}
