package main

import "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshcmd"

// M2b: the mesh reads the tray and the person use.
func init() {
	register("mesh list", meshcmd.List)
	register("mesh show", meshcmd.Show)
	register("mesh peers", meshcmd.Peers)
	register("mesh members", meshcmd.Members)
	register("mesh me", meshcmd.Me)
	register("mesh usage", meshcmd.Usage)
}

func init() {
	register("mesh cells", meshcmd.Cells)
	register("mesh cell create", meshcmd.CellCreate)
	register("mesh create", meshcmd.Create)
	register("mesh cell rename", meshcmd.CellRename)
	register("mesh cell approve", meshcmd.CellApprove)
	register("mesh cell deny", meshcmd.CellDeny)
	register("mesh cell revoke", meshcmd.CellRevoke)
	register("mesh settings", meshcmd.Settings)
	register("mesh policy", meshcmd.Policy)
	register("mesh permit", meshcmd.Permit)
	register("mesh invite", meshcmd.Invite)
	register("mesh join", meshcmd.Join)
	register("mesh requests", meshcmd.Requests)
	register("mesh approve", meshcmd.Approve)
	register("mesh leave", meshcmd.Leave)
	register("mesh archive", meshcmd.Archive)
	register("mesh restore", meshcmd.Restore)
	register("mesh transfer", meshcmd.Transfer)
	register("mesh member", meshcmd.Member)
	register("mesh group", meshcmd.Group)
}
