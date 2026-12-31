//go:build !linux

package cellcmd

import (
	"strconv"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func stopSignalPlatformPOSIX(s cli.Streams, c cli.Cell, t cli.RunningCell) (int, error) {
	pid := t.LauncherPid
	if e := cli.SignalVerified(pid, t.LauncherStart); e != "" {
		return 0, refuse(cli.Format(cli.MeshTextStopFailed, "name", c.Name, "pid", strconv.Itoa(pid), "err", e))
	}
	s.Println(cli.Format(cli.MeshTextStopSent, "name", c.Name, "pid", strconv.Itoa(pid)))
	end := time.Now().Add(stopWait)
	for time.Now().Before(end) {
		if p := cli.Proc(pid); p == nil || p.Start != t.LauncherStart {
			s.Println(cli.Format(cli.MeshTextStopDone, "name", c.Name))
			return 0, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	s.Eprintln(cli.Prog + ": " + cli.Format(cli.MeshTextStopStill, "prog", cli.Prog, "name", c.Name,
		"pid", strconv.Itoa(pid), "s", strconv.Itoa(int(stopWait/time.Second))))
	return 1, nil
}
