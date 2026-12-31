package main

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func init() {
	register("cell autostart", cmdCellAutostart)
}

func cmdCellAutostart(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " cell autostart",
		Bools: []string{"--json"},
		Vals:  []string{"--as", "--mesh"},
		Pos:   []string{"mode"},
	}, argv)
	if err != nil {
		return 0, &cli.UsageError{
			Prog: cli.Prog + " cell autostart",
			Msg:  cli.Format(cli.CellAutostartTextMissingArgs, "prog", cli.Prog),
		}
	}
	asVal := a.Val("--as")
	modeVal := a.P("mode")
	if asVal == nil || strings.TrimSpace(*asVal) == "" || modeVal == nil {
		return 0, &cli.UsageError{
			Prog: cli.Prog + " cell autostart",
			Msg:  cli.Format(cli.CellAutostartTextMissingArgs, "prog", cli.Prog),
		}
	}
	mode := strings.ToLower(strings.TrimSpace(*modeVal))
	if mode != "on" && mode != "off" {
		return 0, &cli.UsageError{
			Prog: cli.Prog + " cell autostart",
			Msg:  cli.Format(cli.CellAutostartTextMissingArgs, "prog", cli.Prog),
		}
	}
	wantOn := mode == "on"
	name := strings.TrimSpace(*asVal)

	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runCellAutostart(js, name, a.Val("--mesh"), wantOn, true)
		}), nil
	}
	return runCellAutostart(s, name, a.Val("--mesh"), wantOn, false)
}

func runCellAutostart(s cli.Streams, name string, mesh *string, wantOn, asJSON bool) (int, error) {
	lst, err := cli.CellsList(s)
	if err != nil {
		return 0, err
	}
	var matches []cli.Cell
	for _, c := range lst.Cells {
		m := c.MeshID
		if m == "" {
			m = "standalone"
		}
		if c.Name == name && (mesh == nil || m == strings.TrimSpace(*mesh) || c.MeshName == strings.TrimSpace(*mesh)) {
			matches = append(matches, c)
		}
	}
	if len(matches) == 0 {
		return 0, &cli.Refusal{
			Code:    "not_found",
			Message: cli.Format(cli.CellAutostartTextNotFound, "prog", cli.Prog, "name", name),
		}
	}
	if len(matches) > 1 {
		return 0, &cli.Refusal{
			Code:    "ambiguous_cell",
			Message: cli.Format("{prog}: more than one cell is named '{name}'; pass --mesh to pick one.", "prog", cli.Prog, "name", name),
		}
	}
	cell := matches[0]

	d, err := ccattach.Dir()
	if err != nil {
		return 0, &cli.Refusal{
			Code:    "not_found",
			Message: cli.Format(cli.CellAutostartTextNotFound, "prog", cli.Prog, "name", name),
		}
	}
	lk, err := ccattach.Lock(d, 2*time.Second)
	if err != nil {
		return 0, &cli.Refusal{
			Code:    "lock_failed",
			Message: cli.Format(cli.OrchestrateTextLockFailed, "prog", cli.Prog),
		}
	}
	defer lk.Unlock()

	b := ccattach.ReadBindings(d)
	bestSID := ""
	bestSeq := -1
	var bestEntry cli.Obj
	for _, kv := range b.Sessions {
		entry, ok := kv.V.(cli.Obj)
		if !ok || cli.GetStr(entry, "instance_id") != cell.InstanceID {
			continue
		}
		seq, _ := orchestrator.ObjInt(entry, "seq")
		if bestSID == "" || seq > bestSeq || (seq == bestSeq && kv.K > bestSID) {
			bestSID = kv.K
			bestSeq = seq
			bestEntry = entry
		}
	}
	if bestSID == "" {
		return 0, &cli.Refusal{
			Code:    "not_found",
			Message: cli.Format(cli.CellAutostartTextNotFound, "prog", cli.Prog, "name", name),
		}
	}

	harness := strings.TrimSpace(cli.GetStr(bestEntry, "harness"))
	if _, ok := orchestrator.NormalizeBoundHarness(harness); !ok {
		disp := harness
		switch harness {
		case "", cli.CellAttachHarness:
			disp = "Claude Code"
		case cli.OpenCodeHarness:
			disp = "OpenCode"
		case cli.ClaudeDesktopHarness:
			disp = "Claude Desktop"
		case cli.CursorHarness:
			disp = "Cursor"
		case cli.CodexHarness, cli.CodexCLIHarness, cli.CodexDesktopHarness:
			disp = "Codex"
		case cli.ChatGPTHarness:
			disp = "ChatGPT"
		case cli.GrokHarness, cli.GrokBuildHarness:
			disp = "Grok Build"
		}
		return 0, &cli.Refusal{
			Code:    "harness_unsupported",
			Message: cli.Format(cli.CellAutostartTextUnsupportedHarness, "prog", cli.Prog, "harness", disp),
		}
	}

	updated := bestEntry.Set("comes_back_after_restart", wantOn)
	b.Sessions = b.Sessions.Set(bestSID, updated)
	if err := ccattach.Write(filepath.Join(d, "bindings.json"), cli.Obj{
		{K: "v", V: 1},
		{K: "seq", V: b.Seq},
		{K: "sessions", V: b.Sessions},
	}); err != nil {
		return 0, err
	}

	cfg, _ := orchestrator.LoadHostConfig("", false) // an unreadable one doesn't matter here
	machineOn := machineAutostartCheckFunc(orchestrator.ResolveInstallDir(cfg))

	if asJSON {
		s.PrintJSON(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "cell", V: cell.Name},
			{K: "instance_id", V: cell.InstanceID},
			{K: "harness", V: harness},
			{K: "comes_back_after_restart", V: wantOn},
			{K: "machine_autostart", V: machineOn},
		})
		return 0, nil
	}

	if !wantOn {
		s.Println(cli.Format(cli.CellAutostartTextOff, "prog", cli.Prog, "name", cell.Name))
		return 0, nil
	}
	switch harness {
	case "", cli.CellAttachHarness:
		s.Println(cli.Format(cli.CellAutostartTextOnAttached, "prog", cli.Prog, "name", cell.Name, "harness", "Claude Code"))
	case cli.AgyAttachHarness:
		s.Println(cli.Format(cli.CellAutostartTextOnAttached, "prog", cli.Prog, "name", cell.Name, "harness", "Antigravity"))
	case "claude-desktop":
		s.Println(cli.Format(cli.CellAutostartTextOnAttached, "prog", cli.Prog, "name", cell.Name, "harness", "Claude Desktop"))
	default:
		if !machineOn {
			s.Println(cli.Format(cli.CellAutostartTextOnMachineOff, "prog", cli.Prog, "name", cell.Name))
		} else {
			s.Println(cli.Format(cli.CellAutostartTextOn, "prog", cli.Prog, "name", cell.Name))
		}
	}
	return 0, nil
}
