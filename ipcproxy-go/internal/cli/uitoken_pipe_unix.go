//go:build !windows

package cli

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// attachUITokenFilePlatform appends r to cmd.ExtraFiles (child fd = 3 + index)
// and returns A4SX_UI_TOKEN_FD and that fd number.
func attachUITokenFilePlatform(cmd *exec.Cmd, r *os.File) (envName, envVal string, err error) {
	fd := 3 + len(cmd.ExtraFiles)
	cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	return EnvUITokenFD, strconv.Itoa(fd), nil
}

// closeOnExecUITokenFD marks an inherited token pipe fd close-on-exec immediately
// so no child process spawned afterwards can inherit it.
func closeOnExecUITokenFD(fd uint64) {
	syscall.CloseOnExec(int(fd))
}
