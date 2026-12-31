package cli

import "path/filepath"

// DeployHeld says why a stored cell set up with `cell deploy` answers nobody, and since when as recorded: its Claude
// sign-in is missing ("needs_signin") or expired ("signin_expired"), as amdx's _deploy_signin_held, or its Claude plan is
// used up ("limited"); else "". Its proxy can run on meanwhile; "limited" counts only while it does, else the record can
// be older than the reset. A cell on a launch profile has no sign-in to renew, and its limit can be the router's.
func DeployHeld(name, instanceID string) (state, since string) {
	if !MeshCellNameRE.MatchString(name) || instanceID == "" {
		return "", ""
	}
	read := func(file string) any {
		raw, err := ReadSmall(filepath.Join(StateA4sx(), "deploy", name, file)) // amdx's _deploy_cell_dir
		if err != nil {
			return nil
		}
		v, _ := LoadsOrdered([]byte(raw))
		return v
	}
	cell := read("cell.json")
	if GetStr(cell, "instance_id") != instanceID {
		return "", "" // none, or another mesh's cell of this name
	}
	if access := GetStr(cell, "model_access"); access != "" && access != "host-signin" {
		return "", ""
	}
	st := read("status.json")
	switch state = GetStr(st, "state"); {
	case state == "stopped" && GetStr(st, "detail") == "limited":
		state = "limited"
	case state != "needs_signin" && state != "signin_expired":
		return "", ""
	}
	return state, GetStr(st, "since")
}
