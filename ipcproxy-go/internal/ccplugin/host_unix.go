//go:build unix

package ccplugin

import (
	"os"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func readProcFacts(pid int) (procFacts, bool) {
	argv, err := pf.ProcArgv(pid)
	if err != nil {
		return procFacts{}, false
	}
	start, err := pf.ProcStart(pid)
	if err != nil {
		return procFacts{}, false
	}
	ppid, err := pf.PPid(pid)
	if err != nil {
		return procFacts{}, false
	}
	return procFacts{
		argv:  argv,
		ppid:  ppid,
		start: start,
		mine:  procMine(pid),
	}, true
}

func parentGoneFunc() (func() bool, func()) {
	p0 := os.Getppid()
	return func() bool { return os.Getppid() != p0 }, func() {}
}
