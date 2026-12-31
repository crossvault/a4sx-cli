//go:build darwin

package cli

import (
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Proc is _proc_facts on macOS: argv through sysctl (pf.ProcArgv), the rest through ps.
func Proc(pid int) *ProcFacts {
	if pid <= 0 {
		return nil
	}
	argv, err := pf.ProcArgv(pid)
	if err != nil {
		return nil
	}
	ppid, err := pf.PPid(pid)
	if err != nil {
		return nil
	}
	start, err := pf.ProcStart(pid)
	if err != nil {
		return nil
	}
	cmd := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "uid=")
	cmd.Env = []string{"LC_ALL=C", "PATH=/bin:/usr/bin"}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return nil
	}
	return &ProcFacts{Argv: argv, PPid: ppid, Start: start, Mine: uid == os.Getuid()}
}
