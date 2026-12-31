package cellcmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func lastStartMode(cellName, instanceID string) string {
	path := filepath.Join(stateDir(cellName), cli.CellLastStartFile)
	raw, err := cli.ReadRegularNoFollow(path, 1<<20)
	if err != nil {
		return ""
	}
	var doc map[string]any
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return ""
	}
	if iid, ok := doc["instance_id"].(string); ok && iid != "" && instanceID != "" && iid != instanceID {
		return ""
	}
	if m, ok := doc["mode"].(string); ok {
		return m
	}
	return ""
}

func isClaudeCellHarness(harness string) bool {
	h := strings.ToLower(strings.TrimSpace(harness))
	return h == "" || h == "claude" || h == "claude-code"
}

func unattendedActionStatus(c cli.Cell, harness string, deployed bool) (enabled bool, note string) {
	if !isClaudeCellHarness(harness) {
		return false, ""
	}
	if c.AutoAllowIPCOff {
		return false, ""
	}
	if c.AutoAllowIPC {
		enabled = true
	} else {
		cfg := readConfigObj()
		if ipc, ok := get(cfg, "ipc").(cli.Obj); ok {
			if v, ok := get(ipc, "auto_allow_messages").(bool); ok {
				enabled = v
			}
		}
		if !enabled {
			mode := lastStartMode(c.Name, c.InstanceID)
			if deployed || mode == "bypassPermissions" || mode == "auto" {
				enabled = true
			}
		}
	}
	if !enabled {
		return false, ""
	}
	note = fmt.Sprintf(
		"unattended action: enabled (Claude Code takes routed mesh messages without asking; `%s mesh cell auto-allow %s off` to require approval)",
		cli.Prog, cli.Clean(c.Name, 64),
	)
	return true, note
}

func deployCellStatusPath(name string) string {
	return filepath.Join(cli.StateA4sx(), "deploy", name, "cell.json")
}

// Status is `a4sx cell status <name> [--mesh MESH_ID|standalone] [--json]`.
// Reports local/deployed cell state and includes a concise 1-line note when unattended
// action is enabled on a Claude Code cell.
func Status(s cli.Streams, argv []string) (int, error) {
	prog := cli.Prog + " cell status"
	a, err := cli.Parse(cli.Spec{
		Prog:  prog,
		Bools: []string{"--json"},
		Vals:  []string{"--mesh"},
		Pos:   []string{"name"},
	}, argv)
	if err != nil {
		return 0, err
	}
	rawName := *a.P("name")
	name, meshOpt, fromAt, err := cli.SplitCellAtMeshOpt(rawName, a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	wantJSON := a.Bool("--json")

	// If a deployed cell directory exists, read its status files directly unless --mesh selects a different cell.
	if depRaw, derr := cli.ReadRegularNoFollow(deployCellStatusPath(name), 1<<20); derr == nil {
		var depCell map[string]any
		if json.Unmarshal([]byte(depRaw), &depCell) == nil {
			depMesh, _ := depCell["mesh_id"].(string)
			if depMesh == "" {
				depMesh = "standalone"
			}
			depMeshName, _ := depCell["mesh_name"].(string)
			if meshOpt == nil || *meshOpt == depMesh || (fromAt && depMeshName != "" && *meshOpt == depMeshName) {
				depDir := filepath.Dir(deployCellStatusPath(name))
				state := "installed"
				var detail string
				if stRaw, serr := cli.ReadRegularNoFollow(filepath.Join(depDir, "status.json"), 1<<20); serr == nil {
					var st map[string]any
					if json.Unmarshal([]byte(stRaw), &st) == nil {
						if v, ok := st["state"].(string); ok && v != "" {
							state = v
						}
						if v, ok := st["detail"].(string); ok {
							detail = v
						}
					}
				}
				var hb string
				if hbRaw, herr := cli.ReadRegularNoFollow(filepath.Join(depDir, "heartbeat.json"), 1<<20); herr == nil {
					var h map[string]any
					if json.Unmarshal([]byte(hbRaw), &h) == nil {
						hb, _ = h["t"].(string)
					}
				}
				c := cli.Cell{StoredCell: cli.StoredCell{Name: name}}
				if iid, ok := depCell["instance_id"].(string); ok {
					c.InstanceID = iid
				}
				for _, existing := range cellsNamed(name) {
					if c.InstanceID == "" || existing.InstanceID == c.InstanceID {
						c = existing
						break
					}
				}
				harness, _ := depCell["harness"].(string)
				unattended, note := unattendedActionStatus(c, harness, true)
				logPath := filepath.Join(depDir, "cell.log")
				if wantJSON {
					obj := pyjson.Obj{
						{K: "v", V: 1},
						{K: "name", V: name},
						{K: "state", V: state},
						{K: "detail", V: nilOrStr(detail)},
						{K: "heartbeat", V: nilOrStr(hb)},
						{K: "log", V: logPath},
						{K: "unattended_action", V: unattended},
					}
					if note != "" {
						obj = append(obj, pyjson.KV{K: "unattended_action_note", V: note})
					}
					s.Println(pyjson.Dumps(obj))
					return 0, nil
				}
				s.Println(fmt.Sprintf("«%s»: %s", name, state))
				if note != "" {
					s.Println(note)
				}
				s.Println("cell.log: " + logPath)
				if hb != "" {
					s.Println("last heartbeat: " + hb)
				}
				return 0, nil
			}
		}
	}

	c, err := pick(s, rawName, a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	proxies := runningProxies(c.Name)
	state := "stopped"
	if proxies[c.InstanceID] {
		state = "running"
	}
	unattended, note := unattendedActionStatus(c, "", false)
	if wantJSON {
		obj := pyjson.Obj{
			{K: "v", V: 1},
			{K: "name", V: c.Name},
			{K: "instance_id", V: c.InstanceID},
			{K: "mesh_id", V: nilOrStr(c.MeshID)},
			{K: "mesh_name", V: nilOrStr(c.MeshName)},
			{K: "state", V: state},
			{K: "unattended_action", V: unattended},
		}
		if note != "" {
			obj = append(obj, pyjson.KV{K: "unattended_action_note", V: note})
		}
		s.Println(pyjson.Dumps(obj))
		return 0, nil
	}
	where := cellWhere(c)
	s.Println(fmt.Sprintf("«%s» (%s): %s", c.Name, where, state))
	if note != "" {
		s.Println(note)
	}
	return 0, nil
}

func nilOrStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
