//go:build windows

package mesh

// oNonblock: Windows has no FIFOs in the file system to wait on (and pf.Uid refuses first there anyway).
const oNonblock = 0
