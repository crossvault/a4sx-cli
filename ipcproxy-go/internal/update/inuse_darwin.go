//go:build darwin

package update

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// unusedBuilds names those of `paths` no running process uses: the kernel lists the processes, pf.ExePath names each
// one's program (it follows a rename). In a folder unpacked by hand the program lies beside the contents folders and
// doesn't show which one it uses: all stay while another a4sx runs from there. A process called like a4sx whose
// program isn't named: all stay.
func unusedBuilds(paths []string, exeName string, end time.Time) []string {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil
	}
	var exes []string
	self := false
	for i := range procs {
		if time.Now().After(end) {
			return nil
		}
		pid := int(procs[i].Proc.P_pid)
		if pid == os.Getpid() {
			self = true
			continue
		}
		if pid <= 0 {
			continue
		}
		exe, err := pf.ExePath(pid)
		if err == nil {
			exes = append(exes, exe)
		} else if !errors.Is(err, unix.ESRCH) && namedLikeUs(exeName, unix.ByteSliceToString(procs[i].Proc.P_comm[:])) {
			return nil
		}
	}
	if !self {
		return nil
	}
	var out []string
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		beside, used := strings.Contains(filepath.Base(real), "_a4sx-"), false
		for _, x := range exes {
			used = used || strings.HasPrefix(x, real+"/") ||
				beside && filepath.Dir(x) == filepath.Dir(real) && namedLikeUs(exeName, x)
		}
		if !used {
			out = append(out, p)
		}
	}
	return out
}
