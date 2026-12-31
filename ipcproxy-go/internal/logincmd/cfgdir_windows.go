package logincmd

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// cfgDirPrivate is POSIX-only: on Windows winCfgDir repairs the DACL before something is saved.
func cfgDirPrivate(string) {}

// winCfgDir is amdx's _pf_win_cfg_dir: CFG_DIR exists and is private, made with the private DACL; an existing one
// of yours that others could only read is repaired (_pf_win_dir_private), said on stderr. Fails closed: nothing
// secret is written.
func winCfgDir(s cli.Streams) error {
	cfg, _ := filepath.Abs(cli.CfgDir())
	cannot := func(err error) error {
		return cli.Exit(sprintf(cli.LoginNotSavedDirText, cli.Prog, cli.Tilde(cfg), pf.StrError(err)))
	}
	if err := os.MkdirAll(filepath.Dir(cfg), 0o777); err != nil {
		return cannot(err)
	}
	if err := pf.MkdirPrivate(cfg); err != nil && !errors.Is(err, os.ErrExist) {
		return cannot(err)
	}
	fi, err := os.Lstat(cfg)
	if err != nil {
		return cannot(err)
	}
	refuse := func(r string) error { return cli.Exit(sprintf(cli.LoginNotSavedText, cli.Prog, r)) }
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || pf.IsReparsePoint(cfg) || !fi.IsDir() {
		return refuse(sprintf(cli.LoginDirNotRealText, cfg) + sprintf(cli.LoginDirNotRealRenameText, cfg,
			filepath.Base(cfg)) + cli.LoginDirNotRealTailText)
	}
	if pf.OwnedPrivatePath(cfg, 0o077) {
		return nil
	}
	// others could at most read it: the Windows chmod 0700 (the private DACL), checked again
	if pf.OwnedPrivatePath(cfg, 0o022) && pf.SecureDir(cfg, cfg) == nil && pf.OwnedPrivatePath(cfg, 0o077) {
		s.Eprintln(sprintf(cli.LoginMadePrivateText, cli.Prog, cli.Tilde(cfg)))
		return nil
	}
	return refuse(sprintf(pf.WinDirNotPrivateText, cfg))
}
