package cellcmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

// Detach implements `a4sx cell detach --as <name> [--mesh MESH_ID] [--json]`:
// detach a stopped cell from this computer by removing its local binding(s) in bindings.json
// and its after-restart entry in host-manifest.json, keeping/setting the `stopped` sentinel
// so a running orchestrator never revives the detached cell, while keeping its stored key intact.
func Detach(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " cell detach",
		Bools: []string{"--json"},
		Vals:  []string{"--as", "--mesh"},
	}, argv)
	if err != nil {
		return 0, err
	}
	if a.Bool("--json") {
		return cli.RunJSON(s, func(js cli.Streams) (int, error) {
			return runDetach(js, a, true)
		}), nil
	}
	return runDetach(s, a, false)
}

func runDetach(s cli.Streams, a *cli.Args, asJSON bool) (int, error) {
	as := a.Val("--as")
	if as == nil || strings.TrimSpace(*as) == "" {
		return 0, &cli.Refusal{
			Code:    "missing_as",
			Message: cli.Format(cli.CellDetachTextMissingAs, "prog", cli.Prog),
		}
	}
	c, err := pick(s, strings.TrimSpace(*as), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	if isCellRunning(c) {
		return 0, &cli.Refusal{
			Code:    "cell_running",
			Message: cli.Format(cli.CellDetachTextRunning, "prog", cli.Prog, "name", c.Name),
		}
	}

	manifestPath := orchestrator.DefaultHostManifestPath()
	// Pre-flight safety checks on BOTH stores AND pre-flight parse of host-manifest.json
	// BEFORE mutating bindings.json so unsafe-path or corrupt-manifest refusal strictly
	// guarantees "Nothing was changed."
	if badPath, err := ccattach.CheckBindingsPathSafe(); err != nil {
		if errors.Is(err, ccattach.ErrUnsafePath) {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.CellDetachTextUnsafePath, "prog", cli.Prog, "path", badPath),
			}
		}
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	if err := orchestrator.CheckHostManifestPathSafe(manifestPath); err != nil {
		if isUnsafeManifestErr(err) {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.CellDetachTextUnsafePath, "prog", cli.Prog, "path", manifestPath),
			}
		}
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	manifestBefore, err := orchestrator.LoadHostManifest(manifestPath)
	if err != nil {
		if isUnsafeManifestErr(err) {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.CellDetachTextUnsafePath, "prog", cli.Prog, "path", manifestPath),
			}
		}
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	hasManifestEntry := false
	for _, t := range manifestBefore.Targets {
		if t.InstanceID == c.InstanceID {
			hasManifestEntry = true
			break
		}
	}

	// Single attach.lock critical section: re-check running, unbind bindings.json,
	// and set/keep the `stopped` sentinel so a running orchestrator never revives
	// the detached cell. attach.lock is released BEFORE acquiring host-manifest.lock.
	removedBindings, err := detachBindingsAndStopMarkLocked(c, hasManifestEntry)
	if err != nil {
		return 0, err
	}

	removedManifest, err := orchestrator.RemoveHostManifestTargetByInstanceID(manifestPath, c.InstanceID)
	if err != nil {
		if isUnsafeManifestErr(err) {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.CellDetachTextUnsafePath, "prog", cli.Prog, "path", manifestPath),
			}
		}
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	if removedBindings == 0 && !removedManifest {
		return 0, &cli.Refusal{
			Code:    "not_attached",
			Message: cli.Format(cli.CellDetachTextNotAttached, "prog", cli.Prog, "name", c.Name),
		}
	}

	if asJSON {
		s.PrintJSON(cli.Obj{
			{K: "v", V: cli.JSONVersion},
			{K: "ok", V: true},
			{K: "detached", V: true},
			{K: "cell", V: c.Name},
			{K: "instance_id", V: c.InstanceID},
			{K: "removed_bindings", V: removedBindings},
			{K: "removed_manifest", V: removedManifest},
		})
		return 0, nil
	}
	s.Println(cli.Format(cli.CellDetachTextDone, "prog", cli.Prog, "name", c.Name))
	return 0, nil
}

// detachBindingsAndStopMarkLocked performs the entire attach-store phase under a single
// attach.lock acquisition: re-checks that c is not running, removes all bindings for
// c.InstanceID, and writes/keeps the `stopped` sentinel whenever a binding or manifest
// entry exists. Releases attach.lock before returning so host-manifest.lock is never nested.
func detachBindingsAndStopMarkLocked(c cli.Cell, hasManifestEntry bool) (int, error) {
	root := ccattach.Root()
	if _, err := os.Lstat(root); err != nil {
		if errors.Is(err, os.ErrNotExist) && !hasManifestEntry {
			return 0, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return 0, &cli.Refusal{
				Code:    "detach_failed",
				Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
			}
		}
	}
	d, err := ccattach.Dir()
	if err != nil {
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	lock, err := ccattach.Lock(d, -1)
	if err != nil {
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	defer lock.Unlock()

	if isCellRunning(c) {
		return 0, &cli.Refusal{
			Code:    "cell_running",
			Message: cli.Format(cli.CellDetachTextRunning, "prog", cli.Prog, "name", c.Name),
		}
	}

	removedBindings, err := ccattach.UnbindByInstanceIDLocked(d, c.InstanceID)
	if err != nil {
		if errors.Is(err, ccattach.ErrUnsafePath) {
			return 0, &cli.Refusal{
				Code:    "unsafe_path",
				Message: cli.Format(cli.CellDetachTextUnsafePath, "prog", cli.Prog, "path", filepath.Join(d, "bindings.json")),
			}
		}
		return 0, &cli.Refusal{
			Code:    "detach_failed",
			Message: cli.Format(cli.CellDetachTextFailed, "prog", cli.Prog, "name", c.Name, "why", plainOSErr(err, 200)),
		}
	}
	if removedBindings > 0 || hasManifestEntry {
		ccattach.StopMarkInDir(d, c.InstanceID, true)
	}
	return removedBindings, nil
}

var (
	detachRunningCells = cli.RunningCells
	detachInAgentHost  = inAgentHost
)

func isCellRunning(c cli.Cell) bool {
	if detachInAgentHost(c) != nil {
		return true
	}
	for _, r := range detachRunningCells() {
		if r.InstanceID == c.InstanceID {
			return true
		}
	}
	return false
}

func isUnsafeManifestErr(err error) bool {
	return errors.Is(err, orchestrator.ErrSymlinkRefused) ||
		errors.Is(err, orchestrator.ErrNotRegularFile) ||
		errors.Is(err, orchestrator.ErrPathEscape)
}
