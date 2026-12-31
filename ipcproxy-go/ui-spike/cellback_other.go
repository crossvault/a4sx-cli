//go:build !windows && !(darwin && cgo)

package main

import "time"

// openCellsHere: Linux has no part of its own yet.
func openCellsHere(time.Time) *openCells { return nil }

// cellsOpenHere: Linux has no part of its own yet.
func cellsOpenHere() *cellsOpen { return nil }

// programOpen: Linux has no part of its own yet.
func programOpen(string) (open, known bool) { return false, false }
