//go:build linux || darwin

package logincmd

import (
	"os"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// winCfgDir is Windows-only (POSIX makes CFG_DIR 0700 and the file itself 0600).
func winCfgDir(cli.Streams) error { return nil }

// cfgDirPrivate is amdx's _cfg_dir_private: a4sx's own config dir is for this account only, so group's and others'
// rights are taken off a dir an older version made. Only the dir itself, never its parents or the files in it. A link
// and a dir of another account stay as they are, and a failure (a read-only file system) never stops a4sx.
func cfgDirPrivate(d string) {
	fd, err := syscall.Open(d, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&0o077 == 0 {
		return
	}
	_ = syscall.Fchmod(fd, uint32(st.Mode)&0o7700)
}
