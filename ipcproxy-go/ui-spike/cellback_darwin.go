//go:build cgo

package main

import "time"

func openCellsHere(started time.Time) *openCells { return newOpenCells(newAgainMac(started)) }

// cellsOpenHere: a4sx can't tell yet whether the person quits it or macOS does at a sign-out.
func cellsOpenHere() *cellsOpen { return nil }

// programOpen only looks at the running apps.
func programOpen(kind string) (open, known bool) {
	app, ok := againApps[kind]
	return ok && againAppRunning(app), ok
}
