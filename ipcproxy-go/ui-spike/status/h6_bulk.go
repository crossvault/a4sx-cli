package status

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// MaxBulkCellTargets bounds how many cells a single bulk action request may target.
const MaxBulkCellTargets = 50

// Bulk item status values reported per target in BulkActionResult.Items.
const (
	BulkItemStatusOK      = "ok"
	BulkItemStatusError   = "error"
	BulkItemStatusTimeout = "timeout"
	BulkItemStatusApprove = ActionStatusApproveInBrowser // "approve_in_browser"
	BulkItemStatusSkipped = "skipped"
	BulkItemStatusCancel  = ActionStatusCancelled // "cancelled"
)

// CellTarget identifies a local cell for a bulk lifecycle action.
// MeshID is empty or "standalone" for standalone cells, or "msh_..." for mesh-bound cells.
type CellTarget struct {
	Name           string `json:"name"`
	MeshID         string `json:"mesh_id,omitempty"`
	AlreadyRunning *bool  `json:"already_running,omitempty"`
	NotNow         string                             `json:"-"` // set by the app itself: why starting it here is no use, for example its chat is closed
	StartFn        func(context.Context) ActionResult `json:"-"` // optional per-cell starter (used for macOS terminal cells)
}

// BulkActionItemResult is the sanitized per-cell outcome inside a BulkActionResult.
type BulkActionItemResult struct {
	Name       string `json:"name"`
	MeshID     string `json:"mesh_id,omitempty"`
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	Summary    string `json:"summary"`
	Error      string `json:"error,omitempty"`
	VerifyURL  string `json:"verify_url,omitempty"`
	VerifyCode string `json:"verify_code,omitempty"`
}

// BulkActionResult summarizes a sequential bulk start or stop operation.
type BulkActionResult struct {
	Action    string                 `json:"action"` // "bulk-start" | "bulk-stop"
	OK        bool                   `json:"ok"`
	Partial   bool                   `json:"partial"`
	Total     int                    `json:"total"`
	Succeeded int                    `json:"succeeded"`
	Failed    int                    `json:"failed"`
	Skipped   int                    `json:"skipped"`
	NeedsUser int                    `json:"needs_user"`
	Summary   string                 `json:"summary"`
	Items     []BulkActionItemResult `json:"items"`
	TookMS    int64                  `json:"took_ms"`
}

func normMeshKey(meshID string) string {
	trimmed := strings.TrimSpace(meshID)
	if trimmed == "" {
		return "standalone"
	}
	return trimmed
}

func normalizeBulkTargets(targets []CellTarget) ([]CellTarget, string) {
	if len(targets) == 0 {
		return nil, "No cells selected."
	}
	if len(targets) > MaxBulkCellTargets {
		return nil, fmt.Sprintf("Select up to %d cells at a time.", MaxBulkCellTargets)
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]CellTarget, 0, len(targets))
	for _, t := range targets {
		name := strings.TrimSpace(t.Name)
		meshID := strings.TrimSpace(t.MeshID)
		key := normMeshKey(meshID) + "::" + name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, CellTarget{
			Name:           name,
			MeshID:         meshID,
			AlreadyRunning: t.AlreadyRunning,
			NotNow:         t.NotNow,
			StartFn:        t.StartFn,
		})
	}
	return out, ""
}

func pluralCell(n int) string {
	if n == 1 {
		return "1 cell"
	}
	return fmt.Sprintf("%d cells", n)
}

func formatBulkSummary(verbPast, verbInf string, total, succeeded, failed, skipped, needsUser, cancelled int, singleFailMsg ...string) string {
	if total == 0 {
		return "No cells selected."
	}
	alreadySkipped := skipped - cancelled
	alreadyLabel := "already running"
	if verbInf == "stop" {
		alreadyLabel = "already stopped"
	}
	if failed == 0 && needsUser == 0 && cancelled == 0 {
		if succeeded == 0 && alreadySkipped > 0 {
			if verbInf == "start" {
				return fmt.Sprintf("Already running (%d skipped).", alreadySkipped)
			}
			return fmt.Sprintf("Already stopped (%d skipped).", alreadySkipped)
		}
		if alreadySkipped > 0 {
			return fmt.Sprintf("%s %s (%d %s).", verbPast, pluralCell(succeeded), alreadySkipped, alreadyLabel)
		}
		return fmt.Sprintf("%s %s.", verbPast, pluralCell(succeeded))
	}
	if succeeded == 0 && failed == total {
		if total == 1 && len(singleFailMsg) > 0 {
			if msg := strings.TrimSpace(singleFailMsg[0]); msg != "" {
				return msg
			}
		}
		return fmt.Sprintf("Could not %s any of the %d selected cells.", verbInf, total)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d of %s.", verbPast, succeeded, pluralCell(total))
	if alreadySkipped > 0 {
		fmt.Fprintf(&b, " %d %s.", alreadySkipped, alreadyLabel)
	}
	if failed > 0 {
		fmt.Fprintf(&b, " %d failed.", failed)
	}
	if needsUser == 1 {
		b.WriteString(" 1 needs approval in your browser.")
	} else if needsUser > 1 {
		fmt.Fprintf(&b, " %d need approval in your browser.", needsUser)
	}
	if cancelled > 0 {
		fmt.Fprintf(&b, " %d skipped (cancelled).", cancelled)
	}
	return b.String()
}

// StartCells starts selected local cells sequentially and suppresses extra browser tabs
// after the first approve_in_browser outcome.
func (r *ActionRunner) StartCells(ctx context.Context, targets []CellTarget) BulkActionResult {
	openedBrowser := false
	return r.runBulkLoop(ctx, "bulk-start", "Started", "start", targets, func(t CellTarget) BulkActionItemResult {
		if t.AlreadyRunning != nil && *t.AlreadyRunning {
			return BulkActionItemResult{
				Name:    t.Name,
				MeshID:  t.MeshID,
				OK:      true,
				Status:  BulkItemStatusSkipped,
				Summary: "Already running",
			}
		}
		if t.NotNow != "" {
			return BulkActionItemResult{Name: t.Name, MeshID: t.MeshID, Status: BulkItemStatusError, Summary: t.NotNow, Error: t.NotNow}
		}
		if t.StartFn != nil {
			ar := t.StartFn(ctx)
			return mapActionResultToBulkItem(t, ar, "Started")
		}
		ar := r.attachCell(ctx, t.Name, t.MeshID, !openedBrowser)
		if ar.Status == ActionStatusApproveInBrowser {
			openedBrowser = true
		}
		return mapActionResultToBulkItem(t, ar, "Started")
	})
}

// StopCells stops selected local cells sequentially via StopCellInMesh so cells with
// identical names in different meshes are always disambiguated.
func (r *ActionRunner) StopCells(ctx context.Context, targets []CellTarget) BulkActionResult {
	return r.runBulkLoop(ctx, "bulk-stop", "Stopped", "stop", targets, func(t CellTarget) BulkActionItemResult {
		if t.AlreadyRunning != nil && !*t.AlreadyRunning {
			return BulkActionItemResult{
				Name:    t.Name,
				MeshID:  t.MeshID,
				OK:      true,
				Status:  BulkItemStatusSkipped,
				Summary: "Already stopped",
			}
		}
		ar := r.StopCellInMesh(ctx, t.Name, t.MeshID)
		return mapActionResultToBulkItem(t, ar, "Stopped")
	})
}

func mapActionResultToBulkItem(t CellTarget, ar ActionResult, verbPast string) BulkActionItemResult {
	item := BulkActionItemResult{
		Name:   t.Name,
		MeshID: t.MeshID,
	}
	// Check approve_in_browser BEFORE ar.OK because maybeHandleApproveInBrowser sets OK=true.
	if ar.Status == ActionStatusApproveInBrowser {
		item.OK = false
		item.Status = BulkItemStatusApprove
		item.Summary = "Needs approval in your browser"
		if ar.Error != "" {
			item.Error = SanitizeOutputWithLimit(ar.Error, 512)
		}
		if ar.Data != nil {
			if u, ok := ar.Data["verification_url"].(string); ok {
				item.VerifyURL = u
			}
			if c, ok := ar.Data["user_code"].(string); ok {
				item.VerifyCode = c
			}
		}
		return item
	}
	if ar.Status == ActionStatusCancelled {
		item.OK = false
		item.Status = BulkItemStatusCancel
		item.Summary = "Skipped (cancelled)"
		return item
	}
	if ar.Status == ActionStatusTimeout {
		item.OK = false
		item.Status = BulkItemStatusTimeout
		item.Summary = SanitizeOutputWithLimit(ar.Summary, 512)
		item.Error = SanitizeOutputWithLimit(ar.Error, 512)
		return item
	}
	if !ar.OK {
		item.OK = false
		item.Status = BulkItemStatusError
		item.Summary = SanitizeOutputWithLimit(ar.Summary, 512)
		item.Error = SanitizeOutputWithLimit(ar.Error, 512)
		return item
	}
	item.OK = true
	item.Status = BulkItemStatusOK
	item.Summary = SanitizeOutputWithLimit(fmt.Sprintf("%s %s", verbPast, t.Name), 512)
	return item
}

func (r *ActionRunner) runBulkLoop(
	ctx context.Context,
	action, verbPast, verbInf string,
	targets []CellTarget,
	execOne func(CellTarget) BulkActionItemResult,
) BulkActionResult {
	t0 := time.Now()
	norm, errMsg := normalizeBulkTargets(targets)
	if errMsg != "" {
		return BulkActionResult{
			Action:  action,
			OK:      false,
			Summary: errMsg,
			TookMS:  time.Since(t0).Milliseconds(),
		}
	}

	res := BulkActionResult{
		Action: action,
		Total:  len(norm),
		Items:  make([]BulkActionItemResult, 0, len(norm)),
	}
	cancelled := 0

	for i, t := range norm {
		if ctx != nil && ctx.Err() != nil {
			for _, rem := range norm[i:] {
				res.Items = append(res.Items, BulkActionItemResult{
					Name:    rem.Name,
					MeshID:  rem.MeshID,
					OK:      false,
					Status:  BulkItemStatusCancel,
					Summary: "Skipped (cancelled)",
				})
				res.Skipped++
				cancelled++
			}
			break
		}

		if err := ValidateCellName(t.Name); err != nil {
			res.Items = append(res.Items, BulkActionItemResult{
				Name:    t.Name,
				MeshID:  t.MeshID,
				OK:      false,
				Status:  BulkItemStatusError,
				Summary: "Invalid cell name",
				Error:   SanitizeOutputWithLimit(err.Error(), 256),
			})
			res.Failed++
			continue
		}
		if t.MeshID != "" {
			if err := validateMeshIDOrStandalone(t.MeshID); err != nil {
				res.Items = append(res.Items, BulkActionItemResult{
					Name:    t.Name,
					MeshID:  t.MeshID,
					OK:      false,
					Status:  BulkItemStatusError,
					Summary: "Invalid mesh ID",
					Error:   SanitizeOutputWithLimit(err.Error(), 256),
				})
				res.Failed++
				continue
			}
		}

		item := execOne(t)
		res.Items = append(res.Items, item)
		switch item.Status {
		case BulkItemStatusOK:
			res.Succeeded++
		case BulkItemStatusSkipped:
			res.Skipped++
		case BulkItemStatusApprove:
			res.NeedsUser++
		case BulkItemStatusCancel:
			res.Skipped++
			cancelled++
		default:
			res.Failed++
		}
	}

	res.OK = res.Failed == 0 && res.NeedsUser == 0 && cancelled == 0 && res.Total > 0
	res.Partial = (res.Failed > 0 || res.NeedsUser > 0 || cancelled > 0) && res.Failed != res.Total
	singleFail := ""
	if res.Total == 1 && res.Failed == 1 && len(res.Items) == 1 {
		singleFail = strings.TrimSpace(res.Items[0].Error)
		if singleFail == "" {
			singleFail = strings.TrimSpace(res.Items[0].Summary)
		}
	}
	res.Summary = SanitizeOutputWithLimit(
		formatBulkSummary(verbPast, verbInf, res.Total, res.Succeeded, res.Failed, res.Skipped, res.NeedsUser, cancelled, singleFail),
		512,
	)
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}
