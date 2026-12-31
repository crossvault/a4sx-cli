package main

import "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/logincmd"

// M2b-2 (W3): sign in and out, so a desktop with only a4sx.exe can.
func init() {
	register("login", logincmd.Login)
	register("logout", logincmd.Logout)
}
