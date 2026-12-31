package main

import "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cellcmd"

// M2b-1c & A5: `cell diagnose`, `cell who`, `cell detach`, `mesh cell stop`, `mesh cell forget`,
// and local `mesh cell` settings (`default`, `pin`, `unpin`, `local-login`, `auto-allow`, `self-guard`, `follow`).
func init() {
	register("cell detach", cellcmd.Detach)
	register("cell diagnose", cellcmd.Diagnose)
	register("cell status", cellcmd.Status)
	register("cell who", cellcmd.Who)
	register("mesh cell stop", cellcmd.MeshCellStop)
	register("mesh cell forget", cellcmd.MeshCellForget)
	register("mesh cell default", cellcmd.MeshCellDefault)
	register("mesh cell pin", cellcmd.MeshCellPin)
	register("mesh cell unpin", cellcmd.MeshCellUnpin)
	register("mesh cell local-login", cellcmd.MeshCellLocalLogin)
	register("cell wake", cellcmd.CellWake)
	register("cell slow-down-replies", cellcmd.CellSlowDownReplies)
	register("mesh cell auto-allow", cellcmd.MeshCellAutoAllow)
	register("mesh cell self-guard", cellcmd.MeshCellSelfGuard)
	register("mesh cell follow", cellcmd.MeshCellFollow)
}
