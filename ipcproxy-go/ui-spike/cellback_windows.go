package main

import (
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

var backPrograms = sync.OnceValue(status.NewOpenAgain)

func openCellsHere(started time.Time) *openCells {
	return newOpenCells(againSystem(started).(cellOpener))
}

func cellsOpenHere() *cellsOpen {
	return newCellsOpen(func() string { return backPrograms().SessionKey() }, status.SessionEnding)
}

// programOpen only looks at the running programs.
func programOpen(kind string) (open, known bool) {
	look := backPrograms().Look(kind)
	return look.State == openagain.Running, look.State != openagain.Look{}.State
}
