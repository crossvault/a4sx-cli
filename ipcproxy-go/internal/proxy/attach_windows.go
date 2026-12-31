//go:build windows

package proxy

// attachONonblock: Windows has no FIFOs in the file system to wait on.
const attachONonblock = 0

// attachWin: attach_resolve's Windows rule: a start of "" or "0" is none.
const attachWin = true
