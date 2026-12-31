package main

import (
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/cellchat"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Unified W2b+W3 browser links ("Questions from your cells", "Talk", "Answer"),
// strictly switched OFF unless A4SX_TRY_CELL_CHAT is enabled.
const tryCellChatEnv = cellchat.EnvFlag

// CellKeyPageStatusView describes the general "Questions from your cells" entry
// and whether the connected server advertises the /you key page.
type CellKeyPageStatusView struct {
	Available  bool   `json:"available"`
	HasPage    bool   `json:"has_page"`
	KeyOrigin  string `json:"key_origin,omitempty"`
	KeyPageURL string `json:"key_page_url,omitempty"`
	Title      string `json:"title,omitempty"`
	Subtitle   string `json:"subtitle,omitempty"`
}

// CellKeyLinksView describes the per-cell "Talk" and "Answer" links derived from
// GET /me/mesh/overview (never containing chat or question text).
type CellKeyLinksView struct {
	Available    bool   `json:"available"`
	HasPage      bool   `json:"has_page"`
	MeshID       string `json:"mesh_id,omitempty"`
	KeyPageURL   string `json:"key_page_url,omitempty"`
	CanTalk      bool   `json:"can_talk"`
	AsksKnown    bool   `json:"asks_known"`
	AsksCount    int    `json:"asks_count,omitempty"`
	CanAnswer    bool   `json:"can_answer"`
	QuestionLine string `json:"question_line,omitempty"`
}

func (u *UI) snapshotMe() any {
	s := u.Snapshot()
	if s == nil {
		return nil
	}
	return s.Me
}

// snapshotHasMeshID reports whether meshID exists in the app's own snapshot lists
// (s.Meshes.meshes, s.Cells.cells, or s.Me.cells).
func snapshotHasMeshID(s *status.Snapshot, meshID string) bool {
	if s == nil || !cli.MeshIDRE.MatchString(meshID) {
		return false
	}
	checkList := func(root any, key string) bool {
		m, ok := root.(map[string]any)
		if !ok || m == nil {
			return false
		}
		list, ok := m[key].([]any)
		if !ok {
			return false
		}
		for _, item := range list {
			row, ok := item.(map[string]any)
			if !ok || row == nil {
				continue
			}
			if mid, _ := row["mesh_id"].(string); mid == meshID {
				return true
			}
		}
		return false
	}
	return checkList(s.Meshes, "meshes") || checkList(s.Cells, "cells") || checkList(s.Me, "cells")
}

// CellKeyPageStatus reports whether the gated browser-link feature is ON and
// whether the connected server supports the /you key page.
func (u *UI) CellKeyPageStatus() CellKeyPageStatusView {
	if u == nil || !u.cellChatEnabled {
		return CellKeyPageStatusView{Available: false}
	}
	srv := cellchat.ExtractKeyPageServer(u.snapshotMe())
	if !srv.HasPage {
		return CellKeyPageStatusView{
			Available: true,
			HasPage:   false,
			Title:     cellchat.TextQuestionsTitle,
			Subtitle:  cellchat.TextServerNoPage,
		}
	}
	genURL, err := cellchat.BuildGeneralKeyPageURL(srv.Host)
	if err != nil {
		return CellKeyPageStatusView{
			Available: true,
			HasPage:   false,
			Title:     cellchat.TextQuestionsTitle,
			Subtitle:  cellchat.TextServerNoPage,
		}
	}
	return CellKeyPageStatusView{
		Available:  true,
		HasPage:    true,
		KeyOrigin:  srv.Host,
		KeyPageURL: genURL,
		Title:      cellchat.TextQuestionsTitle,
		Subtitle:   cellchat.TextQuestionsSub,
	}
}

// CellKeyLinks returns Talk/Answer metadata for a single cell from the current
// snapshot's GET /me/mesh/overview data. Never touches disk or network.
func (u *UI) CellKeyLinks(instanceID, meshID, displayName string) CellKeyLinksView {
	if u == nil || !u.cellChatEnabled {
		return CellKeyLinksView{Available: false}
	}
	s := u.Snapshot()
	srv := cellchat.ExtractKeyPageServer(u.snapshotMe())
	ov, found := cellchat.FindCellOverview(u.snapshotMe(), instanceID)
	if !found {
		return CellKeyLinksView{
			Available: true,
			HasPage:   srv.HasPage,
		}
	}
	targetMesh := meshID
	if targetMesh == "" {
		targetMesh = ov.MeshID
	}
	if !snapshotHasMeshID(s, targetMesh) {
		targetMesh = ""
	}
	links := cellchat.DeriveCellLinks(srv, ov, targetMesh, displayName)
	return CellKeyLinksView{
		Available:    true,
		HasPage:      links.HasPage,
		MeshID:       links.MeshID,
		KeyPageURL:   links.KeyPageURL,
		CanTalk:      links.CanTalk,
		AsksKnown:    links.AsksKnown,
		AsksCount:    links.AsksCount,
		CanAnswer:    links.CanAnswer,
		QuestionLine: links.QuestionLine,
	}
}

// OpenQuestionsKeyPage opens https://<key host>/you in the default browser.
// Fails closed when A4SX_TRY_CELL_CHAT is OFF or the server doesn't advertise the page.
func (u *UI) OpenQuestionsKeyPage() status.ActionResult {
	if u == nil || !u.cellChatEnabled {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: cellchat.TextQuestionsTitle,
			Error:   cellchat.ErrDisabled.Error(),
		}
	}
	srv := cellchat.ExtractKeyPageServer(u.snapshotMe())
	if !srv.HasPage {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: cellchat.TextServerNoPage,
			Error:   cellchat.TextServerNoPage,
		}
	}
	target, err := cellchat.BuildGeneralKeyPageURL(srv.Host)
	if err != nil {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: cellchat.TextServerNoPage,
			Error:   cellchat.TextServerNoPage,
		}
	}
	return u.actionRunner().OpenURL(target)
}

// OpenCellKeyPage opens https://<key host>/you#m=<meshID> in the default browser.
// Key host comes strictly from the connected server's snapshot (never from caller),
// and meshID must pass cli.MeshIDRE and exist in the app's own snapshot list.
func (u *UI) OpenCellKeyPage(meshID string) status.ActionResult {
	if u == nil || !u.cellChatEnabled {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: cellchat.TextQuestionsTitle,
			Error:   cellchat.ErrDisabled.Error(),
		}
	}
	srv := cellchat.ExtractKeyPageServer(u.snapshotMe())
	if !srv.HasPage {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: cellchat.TextServerNoPage,
			Error:   cellchat.TextServerNoPage,
		}
	}
	if !cli.MeshIDRE.MatchString(meshID) {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: status.TextCouldntOpenLink,
			Error:   cellchat.ErrInvalidMeshID.Error(),
		}
	}
	if !snapshotHasMeshID(u.Snapshot(), meshID) {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: status.TextCouldntOpenLink,
			Error:   cellchat.ErrUnknownMeshID.Error(),
		}
	}
	target, err := cellchat.BuildCellKeyPageURL(srv.Host, meshID)
	if err != nil {
		return status.ActionResult{
			OK:      false,
			Action:  "open-url",
			Status:  status.ActionStatusError,
			Summary: status.TextCouldntOpenLink,
			Error:   err.Error(),
		}
	}
	return u.actionRunner().OpenURL(target)
}
