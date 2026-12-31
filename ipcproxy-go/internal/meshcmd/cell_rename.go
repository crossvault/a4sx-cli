package meshcmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

var cellRenameReserved = map[string]bool{"cells": true, "pinned": true}

type folderPlanItem struct {
	parent string
	kind   string
}

func lexists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func pickStoredCell(s cli.Streams, name string, mesh *string) (cli.Cell, error) {
	lst, err := cli.CellsList(s)
	if err != nil {
		return cli.Cell{}, err
	}
	name, mesh, fromAt, err := cli.SplitCellAtMeshOpt(name, mesh)
	if err != nil {
		return cli.Cell{}, err
	}
	if !cli.MeshCellNameRE.MatchString(name) {
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.PickNotCellNameText, cli.Prog, quoteRepr(cli.Clean(name, 64)), cli.Prog))
	}
	meshStr := ""
	if mesh != nil {
		meshStr = *mesh
	}
	if !cli.ValidMeshSelector(lst.Cells, meshStr, fromAt) {
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.PickBadMeshText, cli.Prog, cli.Prog))
	}
	var rows []cli.Cell
	for _, c := range lst.Cells {
		if c.Name == name && cli.CellMatchesMesh(c, meshStr) {
			rows = append(rows, c)
		}
	}
	if len(rows) == 0 {
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.PickNoneText, cli.Prog, name, cli.Prog))
	}
	if len(rows) > 1 {
		ids := make([]string, len(rows))
		for i, r := range rows {
			if r.MeshID == "" {
				ids[i] = "standalone"
			} else {
				ids[i] = r.MeshID
			}
		}
		return cli.Cell{}, cli.Exit(fmt.Sprintf(cli.AttachSeveralNamedText, cli.Prog, name) + strings.Join(ids, ", "))
	}
	return rows[0], nil
}

func cellWhere(c cli.Cell) string {
	if c.MeshID == "" {
		return "standalone"
	}
	if c.HasMeshName && c.MeshName != "" {
		return "mesh «" + c.MeshName + "»"
	}
	return "mesh " + c.MeshID
}

func cellBaseCheck(keyPath string) (string, error) {
	meta := cli.KeyMeta(keyPath)
	cur, err := cli.RegBase()
	if err != nil {
		return "", err
	}
	saved := cli.GetStr(meta, "base")
	if saved == "" {
		return cur, nil
	}
	if !cli.SameBase(saved, cur) {
		return "", cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextCellOtherBase,
			"prog", cli.Prog, "saved", cli.Clean(saved, 120), "cur", cli.Clean(cur, 120)))
	}
	return saved, nil
}

func cellFoldersPlan(oldName, newName string) ([]folderPlanItem, string, string) {
	root := cli.StateA4sx()
	parents := []folderPlanItem{
		{parent: filepath.Join(root, "agents"), kind: "agents"},
		{parent: filepath.Join(root, "keys"), kind: "keys"},
		{parent: filepath.Join(root, "harness"), kind: "harness"},
	}
	var plan []folderPlanItem
	var busy, linked string
	for _, p := range parents {
		dst := filepath.Join(p.parent, newName)
		if busy == "" && lexists(dst) {
			busy = dst
		}
		src := filepath.Join(p.parent, oldName)
		if isLinkOrReparse(src) {
			if linked == "" {
				linked = src
			}
		} else if fi, err := os.Lstat(src); err == nil && fi.IsDir() {
			plan = append(plan, p)
		}
	}
	return plan, busy, linked
}

func cellLaunchLockHeld(name string) bool {
	d := filepath.Join(cli.StateA4sx(), "agents", name, "state")
	ents, err := os.ReadDir(d)
	if err != nil {
		return false
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "launch-") || !strings.HasSuffix(n, ".lock") {
			continue
		}
		l, err := cli.TryLock(filepath.Join(d, n))
		if errors.Is(err, pf.ErrLocked) {
			return true
		}
		if l != nil {
			l.Unlock()
		}
	}
	return false
}

func cellFolderRename(parent, from, to string) error {
	dst := filepath.Join(parent, to)
	if lexists(dst) {
		return os.ErrExist
	}
	return os.Rename(filepath.Join(parent, from), dst)
}

func cellIdentityRename(path, oldName, newName string) error {
	raw, err := cli.ReadRegularNoFollow(path, 1<<20)
	if err != nil {
		return err
	}
	v, err := cli.LoadsOrdered([]byte(raw))
	if err != nil {
		return err
	}
	d, ok := v.(cli.Obj)
	if !ok || cli.GetStr(d, "name") != oldName || cli.GetStr(d, "aid") == "" {
		return fmt.Errorf(cli.MeshRenameIdentityMismatchText, cli.Tilde(path), oldName)
	}
	d = d.Set("name", newName)
	return cli.WritePrivate(path, []byte(cli.DumpsPy(d, -1)))
}

// plainOSErr turns an OS or library error into a short, printable, secret-scrubbed reason
// without repeating raw Go *os.PathError prefixes (e.g. "open C:\...\file: ").
// Scrubbing runs before truncation so a secret spanning the limit is fully redacted.
func plainOSErr(err error, limit int) string {
	if err == nil {
		return ""
	}
	return cli.Clean(cli.ScrubSecrets(pf.StrError(err)), limit)
}

func cellFoldersUndo(plan []folderPlanItem, oldName, newName string) string {
	firstErr := ""
	for i := len(plan) - 1; i >= 0; i-- {
		p := plan[i]
		ident := filepath.Join(p.parent, newName, "identity.json")
		if p.kind == "agents+id" {
			if fi, err := os.Lstat(ident); err == nil && fi.Mode().IsRegular() && !isLinkOrReparse(ident) {
				if err := cellIdentityRename(ident, newName, oldName); err != nil && firstErr == "" {
					firstErr = plainOSErr(err, 160)
				}
			}
		}
		if err := cellFolderRename(p.parent, newName, oldName); err != nil && firstErr == "" {
			firstErr = plainOSErr(err, 160)
		}
	}
	return firstErr
}

func cellFoldersUndoSaid(s cli.Streams, plan []folderPlanItem, oldName, newName, shownOld string) {
	if errStr := cellFoldersUndo(plan, oldName, newName); errStr != "" {
		var paths []string
		for _, p := range plan {
			np := filepath.Join(p.parent, newName)
			if lexists(np) {
				paths = append(paths, cli.Tilde(np))
			}
		}
		joined := "the folders"
		if len(paths) > 0 {
			joined = strings.Join(paths, ", ")
		}
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.MeshTextRenameUndoFailed,
			"old", shownOld, "new", newName, "err", errStr, "paths", joined))
	}
}

func cellFoldersMove(plan []folderPlanItem, oldName, newName string) ([]folderPlanItem, string) {
	var done []folderPlanItem
	for _, p := range plan {
		if err := cellFolderRename(p.parent, oldName, newName); err != nil {
			_ = cellFoldersUndo(done, oldName, newName)
			return nil, plainOSErr(err, 160)
		}
		done = append(done, p)
		ident := filepath.Join(p.parent, newName, "identity.json")
		if p.kind == "agents" {
			if fi, err := os.Lstat(ident); err == nil && fi.Mode().IsRegular() && !isLinkOrReparse(ident) {
				if err := cellIdentityRename(ident, oldName, newName); err != nil {
					_ = cellFoldersUndo(done, oldName, newName)
					return nil, plainOSErr(err, 160)
				}
				done[len(done)-1].kind = "agents+id"
			}
		}
	}
	return done, ""
}

// writePrivateExclusive creates path exclusively (O_CREAT|O_EXCL|O_WRONLY on POSIX, CREATE_NEW with
// private DACL on Windows), writes data, fsyncs, and closes. It returns created=true only when this
// call actually created path, so rollback never unlinks a pre-existing file.
func writePrivateExclusive(path string, data []byte) (bool, error) {
	f, err := cli.CreatePrivateFile(path)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return true, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return true, err
	}
	if err := f.Close(); err != nil {
		return true, err
	}
	return true, nil
}

func moveCellKey(s cli.Streams, c cli.Cell, newName string) string {
	oldPath := c.Key
	rawKey, err := cli.ReadSmall(oldPath)
	if err != nil {
		return plainOSErr(err, 160)
	}
	key := strings.TrimSpace(rawKey)
	oldMeta := cli.KeyMeta(oldPath)
	meta := append(cli.Obj(nil), oldMeta...)
	meta = meta.Set("name", newName)
	meta = meta.Set("renamed", time.Now().UTC().Format("2006-01-02T15:04:05Z"))

	newKeyPath := filepath.Join(cli.CellsRoot(), c.MeshID, newName+".key")
	newMetaPath := filepath.Join(cli.CellsRoot(), c.MeshID, newName+".json")
	oldMetaPath := strings.TrimSuffix(oldPath, ".key") + ".json"
	if !strings.HasSuffix(oldPath, ".key") {
		oldMetaPath = oldPath + ".json"
	}

	l, err := cli.CellsLock()
	if err != nil {
		return plainOSErr(err, 160)
	}
	defer l.Unlock()

	if lexists(newKeyPath) {
		return cli.Clean(cli.Tilde(newKeyPath)+": "+os.ErrExist.Error(), 160)
	}
	if lexists(newMetaPath) {
		return cli.Clean(cli.Tilde(newMetaPath)+": "+os.ErrExist.Error(), 160)
	}

	quiet := cli.Streams{Out: io.Discard, Err: io.Discard}
	wasDefault := cli.CellsListRW(quiet, false).Default == c.InstanceID

	if err := cli.EnsurePrivateDir(filepath.Dir(newKeyPath), cli.StateHome()); err != nil {
		return plainOSErr(err, 160)
	}

	var createdMeta, createdKey bool
	rollback := func() {
		if createdKey {
			_ = os.Remove(newKeyPath)
		}
		if createdMeta {
			_ = os.Remove(newMetaPath)
		}
	}

	createdMeta, err = writePrivateExclusive(newMetaPath, []byte(cli.DumpsPy(meta, 1)+"\n"))
	if err != nil {
		rollback()
		return plainOSErr(err, 160)
	}
	createdKey, err = writePrivateExclusive(newKeyPath, []byte(key+"\n"))
	if err != nil {
		rollback()
		return plainOSErr(err, 160)
	}
	if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		rollback()
		return plainOSErr(err, 160)
	}
	if err := os.Remove(oldMetaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(s.Err, "%s: %s: %s\n", cli.Prog, cli.Tilde(oldMetaPath), plainOSErr(err, 160))
	}

	lst := cli.CellsListRW(quiet, false)
	if wasDefault {
		lst.Default = c.InstanceID
	}
	if err := cli.SaveCellsList(lst); err != nil {
		fmt.Fprintf(s.Err, "%s: %s: %s\n", cli.Prog, cli.Tilde(cli.CellsListPath()), plainOSErr(err, 160))
	}
	return ""
}

// CellRename is `mesh cell rename <old> <new> [--mesh MESH_ID] [--no-browser] [--wait]` (amdx's cmd_mesh_cell_rename).
func CellRename(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{
		Prog:  cli.Prog + " mesh cell rename",
		Bools: []string{"--no-browser", "--wait"},
		Vals:  []string{"--mesh"},
		Pos:   []string{"old", "new"},
	}, argv)
	if err != nil {
		return 0, err
	}
	oldName, newName := *a.P("old"), *a.P("new")
	if !cli.MeshCellNameRE.MatchString(newName) {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameBad, "new", cli.Clean(newName, 64)))
	}
	c, err := pickStoredCell(s, oldName, a.Val("--mesh"))
	if err != nil {
		return 0, err
	}
	if newName == c.Name {
		fmt.Fprintln(s.Out, cli.Format(cli.MeshTextRenameSame, "new", newName))
		return 0, nil
	}
	if c.MeshID == "" {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameStandalone, "old", oldName))
	}
	mid, iid := c.MeshID, c.InstanceID
	newKeyPath := filepath.Join(cli.CellsRoot(), mid, newName+".key")
	newMetaPath := filepath.Join(cli.CellsRoot(), mid, newName+".json")
	if lexists(newKeyPath) || lexists(newMetaPath) {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameTakenHere,
			"prog", cli.Prog, "new", newName, "old", oldName, "mesh", mid))
	}
	for _, r := range cli.RunningCells() {
		if r.InstanceID == iid {
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameRunning, "prog", cli.Prog, "old", oldName))
		}
	}
	if cellRenameReserved[newName] {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameReserved, "old", oldName, "new", newName))
	}
	for _, x := range cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells {
		if x.Name == c.Name && x.InstanceID != iid {
			other := x.MeshID
			if other == "" {
				other = "standalone"
			}
			return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameShared,
				"prog", cli.Prog, "old", oldName, "other", cli.Clean(other, 64)))
		}
	}
	plan, busy, linked := cellFoldersPlan(c.Name, newName)
	if linked != "" {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameLinked, "old", oldName, "path", cli.Tilde(linked)))
	}
	if busy != "" {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameFolderTaken,
			"old", oldName, "new", newName, "path", cli.Tilde(busy)))
	}
	base, err := cellBaseCheck(c.Key)
	if err != nil {
		return 0, err
	}
	session, err := cli.MeshSession(s)
	if err != nil {
		return 0, err
	}
	if cellLaunchLockHeld(c.Name) {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameRunning, "prog", cli.Prog, "old", oldName))
	}
	moved, errStr := cellFoldersMove(plan, c.Name, newName)
	if errStr != "" {
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameMoveFailed,
			"old", oldName, "new", newName, "err", errStr))
	}
	res := cli.Call(cli.Request{
		Method:  "PATCH",
		Base:    base,
		Path:    "/meshes/" + cli.Q(mid) + "/instances/" + cli.Q(iid),
		Token:   session,
		Body:    cli.Obj{{K: "name", V: newName}},
		Timeout: 60 * time.Second,
	})
	st, r := res.Status, res.Body
	if st != 200 {
		code, smsg := cli.ServerError(r)
		if st == 409 && code == "needs_signin" {
			cellFoldersUndoSaid(s, moved, c.Name, newName, oldName)
			hrc, _ := humanStep(s, st, r, cli.MeshRenameWhat, base, a.Bool("--no-browser"), a.Bool("--wait"), nil, "")
			if hrc != 0 {
				return hrc, nil
			}
			// Server rename has now committed; re-check local preconditions before moving folders so
			// nothing created or launched during browser confirmation is clobbered.
			localFail := func(why string) error {
				return cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameLocalFailed,
					"prog", cli.Prog, "new", newName, "old", oldName, "err", why))
			}
			if lexists(newKeyPath) || lexists(newMetaPath) {
				return 0, localFail(cli.Tilde(newKeyPath))
			}
			for _, rcCell := range cli.RunningCells() {
				if rcCell.InstanceID == iid {
					return 0, localFail("running")
				}
			}
			if cellLaunchLockHeld(c.Name) {
				return 0, localFail("running")
			}
			plan, busy, linked = cellFoldersPlan(c.Name, newName)
			if linked != "" {
				return 0, localFail(cli.Tilde(linked))
			}
			if busy != "" {
				return 0, localFail(cli.Tilde(busy))
			}
			moved, errStr = cellFoldersMove(plan, c.Name, newName)
			if errStr != "" {
				return 0, localFail(errStr)
			}
		} else {
			cellFoldersUndoSaid(s, moved, c.Name, newName, oldName)
			var det cli.Obj
			if e, ok := cli.Get(r, "error"); ok {
				if d, ok := cli.Get(e, "details"); ok {
					det, _ = d.(cli.Obj)
				}
			}
			if st == 409 && code == "cell_name_taken" {
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameTaken, "new", newName, "old", oldName))
			}
			if st == 400 && (code == "bad_name" || (code == "bad_field" && cli.GetStr(det, "field") == "name")) {
				detail := smsg
				if detail == "" {
					detail = code
				}
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameInvalid,
					"new", newName, "old", oldName, "detail", cli.ServerText(detail, 160)))
			}
			if st == 404 && code == "instance_not_found" {
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameGone, "prog", cli.Prog, "old", oldName))
			}
			if st == 403 && code == "mesh_role_required" {
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameNotYours, "old", oldName))
			}
			meshErr(s, st, r, cli.MeshRenameWhat, session)
			fmt.Fprintf(s.Err, cli.MeshRenameNotRenamedText+"\n", cli.Prog, oldName)
			return 1, nil
		}
	} else {
		if ins, ok := cli.Get(r, "instance"); ok {
			if got := cli.GetStr(ins, "name"); got != "" && got != newName {
				cellFoldersUndoSaid(s, moved, c.Name, newName, oldName)
				return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameInvalid,
					"new", newName, "old", oldName, "detail", fmt.Sprintf(cli.MeshRenameBadAnswerText, cli.ServerText(got, 64))))
			}
		}
	}
	if errStr := moveCellKey(s, c, newName); errStr != "" {
		cellFoldersUndoSaid(s, moved, c.Name, newName, oldName)
		return 0, cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextRenameLocalFailed,
			"prog", cli.Prog, "new", newName, "old", oldName, "err", errStr))
	}
	fmt.Fprintln(s.Out, cli.Format(cli.MeshTextRenamed, "prog", cli.Prog, "old", oldName, "new", newName, "where", cellWhere(c)))
	var back []string
	for _, p := range plan {
		bp := filepath.Join(p.parent, c.Name)
		if lexists(bp) {
			back = append(back, cli.Tilde(bp))
		}
	}
	if len(back) > 0 {
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.MeshTextRenameOldBack,
			"prog", cli.Prog, "old", oldName, "new", newName, "paths", strings.Join(back, ", ")))
	}
	return 0, nil
}
