package cellcmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

const forgetStopWait = 5 * time.Second

// Package-level hooks for deterministic cleanup ordering and fail-closed error-injection tests.
var (
	forgetUnbindFunc         = ccattach.UnbindForgottenCellInDir
	forgetRemoveManifestFunc = orchestrator.RemoveHostManifestTargetByInstanceID
	forgetPurgeMCPInboxFunc  = proxy.PurgeMCPInboxCounted
	forgetClearStopMarkFunc  = func(attachDir, iid string) {
		ccattach.StopMarkInDir(attachDir, iid, false)
	}
)

// MeshCellForget is `mesh cell forget NAME [--mesh MESH_ID|standalone]` (amdx's cmd_mesh_cell_forget):
// removes a stored cell from this host (its key file, sidecar, cells.json entry, last start, per-cell message stores,
// durable mcp-attach inbox, and any attached session bindings, stopping any live attached proxy first
// and recording a one-shot forgotten-session tombstone for each unbound session).
func MeshCellForget(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " mesh cell forget", Vals: []string{"--mesh"}, Pos: []string{"name"}}, argv)
	if err != nil {
		return 0, err
	}
	lst, err := cli.CellsList(s)
	if err != nil {
		return 0, err
	}
	c, err := pick(s, *a.P("name"), a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	dirName := c.MeshID
	if dirName == "" {
		dirName = "standalone"
	}
	wantDir := filepath.Join(cli.CellsRoot(), dirName)
	if !sameRealDir(filepath.Dir(c.Key), wantDir) {
		return 0, cli.Exit(fmt.Sprintf(cli.ForgetBadKeyPathText, cli.Prog, c.Name, cli.Prog))
	}

	// Stop any live attached proxy for this cell before purging its durable inbox and binding.
	stopAttachedForForget(c.InstanceID)

	sidecar := strings.TrimSuffix(c.Key, ".key") + ".json"
	if !strings.HasSuffix(c.Key, ".key") {
		sidecar = c.Key + ".json"
	}
	for _, p := range []string{c.Key, sidecar} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, cli.Exit(fmt.Sprintf(cli.ForgetRemoveFailedText, cli.Prog, cli.Tilde(p), plainOSErr(err, 120)))
		}
	}
	_, _ = cli.CellsListSet(s, func(l *cli.CellList) {
		keep := make([]cli.Cell, 0, len(l.Cells))
		for _, x := range l.Cells {
			if x.InstanceID != c.InstanceID {
				keep = append(keep, x)
			}
		}
		l.Cells = keep
		if l.Default == c.InstanceID {
			l.Default = ""
		}
	})

	_ = cli.ForgetLastStart(cli.StateHome(), c.Name, c.InstanceID)

	var kept string
	attachDir := ccattach.Root()
	if ccattach.IIDRE.MatchString(c.InstanceID) {
		// Unbind any attached session (including claude-desktop-*, codex-cli-*, codex-desktop-*,
		// grok-build-*, cursor-*) from bindings.json under attach.lock, remove host-manifest entry,
		// and purge durable stores/MCP inbox BEFORE clearing the `stopped` sentinel.
		// Fail closed: clear `stopped` ONLY if all 3 durable cleanup steps succeed so neither
		// the orchestrator nor MCP proxyStarter ever resurrects a half-forgotten cell.
		_, unbindErr := forgetUnbindFunc(attachDir, c.InstanceID, c.Name)
		_, manifestErr := forgetRemoveManifestFunc(orchestrator.DefaultHostManifestPath(), c.InstanceID)
		// Best-effort cleanup of per-cell message stores (refusing symlinks).
		if st := agyattach.NewStore(attachDir, c.InstanceID); st != nil {
			_ = st.Purge()
		}
		ccaMsgs := filepath.Join(attachDir, "cells", c.InstanceID+".msgs.json")
		if fi, err := os.Lstat(ccaMsgs); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(ccaMsgs)
		}
		purged, inboxErr := forgetPurgeMCPInboxFunc(cli.StateHome(), c.InstanceID)
		kept = keptText(purged, inboxErr, c.Name)
		if unbindErr == nil && manifestErr == nil && inboxErr == nil {
			forgetClearStopMarkFunc(attachDir, c.InstanceID)
		}
	} else {
		purged, inboxErr := forgetPurgeMCPInboxFunc(cli.StateHome(), c.InstanceID)
		kept = keptText(purged, inboxErr, c.Name)
	}

	s.Println(cli.Format(cli.MeshTextCellForgotten, "name", c.Name))
	if kept != "" {
		s.Println(kept)
	}
	if lst.Default == c.InstanceID {
		s.Println(fmt.Sprintf(cli.ForgetWasDefaultText, cli.Prog))
	}
	return 0, nil
}

// keptText is amdx's _kept_text: what became of the messages kept for the cell, "" when nothing waited.
func keptText(got proxy.PurgedInbox, err error, name string) string {
	switch {
	case errors.Is(err, proxy.ErrMCPInboxInUse):
		return cli.MeshTextKeptInUse + " " + cli.Format(cli.MeshTextKeptWayOut, "prog", cli.Prog, "name", name)
	case got.TextsLeft != "":
		return cli.Format(cli.MeshTextKeptLeft, "prog", cli.Prog, "name", name, "path", cli.Tilde(got.TextsLeft))
	case got.Messages == 1:
		return cli.MeshTextKeptDeletedOne
	case got.Messages > 1:
		return cli.Format(cli.MeshTextKeptDeletedMany, "n", strconv.Itoa(got.Messages))
	case got.Unread == 1:
		return cli.MeshTextKeptUnreadOne
	case got.Unread > 1:
		return cli.Format(cli.MeshTextKeptUnreadMany, "n", strconv.Itoa(got.Unread))
	case got.More:
		return cli.MeshTextKeptDeletedMaybe
	}
	return ""
}

func stopAttachedForForget(iid string) {
	for _, r := range cli.RunningCells() {
		if r.InstanceID != iid || !isAttachedTarget(r) {
			continue
		}
		ccattach.StopMark(iid, true)
		if endProxy(iid, r.ProxyPid, r.ProxyStart) != "" {
			continue
		}
		end := time.Now().Add(forgetStopWait)
		for time.Now().Before(end) {
			if p := cli.Proc(r.ProxyPid); p == nil || p.Start != r.ProxyStart {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func sameRealDir(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	if err1 != nil {
		ra, _ = filepath.Abs(a)
	}
	rb, err2 := filepath.EvalSymlinks(b)
	if err2 != nil {
		rb, _ = filepath.Abs(b)
	}
	if cli.Win() {
		return strings.EqualFold(filepath.Clean(ra), filepath.Clean(rb))
	}
	return filepath.Clean(ra) == filepath.Clean(rb)
}
