package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Restore dialog copy (the one place for these texts).
const (
	RestoreDialogCellModeLabel           = "Bring back as a cell"
	RestoreDialogProgramModeLabelFmt     = "Open plainly in %s"
	RestoreDialogRunningChatRefusedErr   = "This chat is running. Close it first, or bring the copy back as a new chat."
	RestoreDialogOverwriteConfirmErr     = "A chat with that name already exists on this computer. Confirm before replacing it, or bring the copy back as a new chat."
	RestoreDialogCheckAgainAction        = "Check again"
	RestoreDialogDetachUnreachableAction = "Detach unreachable cell"
)

var detectHarnessesFn = status.DetectHarnesses

var pickRestoreFolderDialogFn = defaultPickRestoreFolderDialog

func defaultPickRestoreFolderDialog(u *UI, defaultDir string) (string, error) {
	if u == nil || u.app == nil || u.app.Dialog == nil {
		return "", errors.New("folder picker is not available in this window")
	}
	dlg := u.app.Dialog.OpenFile().
		SetTitle("Choose folder to bring back into").
		CanChooseDirectories(true).
		CanChooseFiles(false).
		CanCreateDirectories(true)
	if dir := strings.TrimSpace(defaultDir); dir != "" {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			dlg.SetDirectory(dir)
		}
	}
	return dlg.PromptForSingleSelection()
}

// PickRestoreFolder opens a native folder picker so the user can choose an alternate
// folder when the original project folder is missing on this computer.
func (u *UI) PickRestoreFolder(defaultDir string) string {
	if !SavedBackupUIEnabled {
		return ""
	}
	dir, err := pickRestoreFolderDialogFn(u, defaultDir)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(dir)
}

// RestoreDialogProgramOption describes one selectable target program in the "Bring back" dialog.
type RestoreDialogProgramOption struct {
	Program         string `json:"program"`
	HarnessKey      string `json:"harness_key"`
	Default         bool   `json:"default"`
	SupportsCell    bool   `json:"supports_cell"`
	SupportsProgram bool   `json:"supports_program"`
	NativeImport    bool   `json:"native_import"`
	LimitationNote  string `json:"limitation_note,omitempty"`
}

// RestorePreflight summarizes the pre-flight checks run BEFORE any live cell stop.
type RestorePreflight struct {
	Checked        bool   `json:"checked"`
	OK             bool   `json:"ok"`
	OwnershipOK    bool   `json:"ownership_ok"`
	OwnershipError string `json:"ownership_error,omitempty"`
	SpaceOK        bool   `json:"space_ok"`
	SpaceError     string `json:"space_error,omitempty"`
	ProgramOK      bool   `json:"program_ok"`
	ProgramError   string `json:"program_error,omitempty"`
	FolderOK       bool   `json:"folder_ok"`
	FolderError    string `json:"folder_error,omitempty"`
}

// RestoreDialogState is returned by UI.GetRestoreDialog to populate the "Bring back" dialog.
type RestoreDialogState struct {
	OK                bool                         `json:"ok"`
	Item              *SavedItemView               `json:"item,omitempty"`
	DefaultProgram    string                       `json:"default_program,omitempty"`
	DefaultMode       string                       `json:"default_mode,omitempty"`
	SelectedVersionID string                       `json:"selected_version_id,omitempty"`
	BackupComputer    string                       `json:"backup_computer,omitempty"`
	SavedFromLabel    string                       `json:"saved_from_label,omitempty"`
	LiveCell          *LiveCellStatus              `json:"live_cell,omitempty"`
	LiveOnLabel       string                       `json:"live_on_label,omitempty"`
	Preflight         *RestorePreflight            `json:"preflight,omitempty"`
	CellModeLabel     string                       `json:"cell_mode_label"`
	ProgramModeLabel  string                       `json:"program_mode_label"`
	Programs          []RestoreDialogProgramOption `json:"programs"`
	SafetyNotice      string                       `json:"safety_notice"`
	OriginalFolder    string                       `json:"original_folder,omitempty"`
	FolderMissing     bool                         `json:"folder_missing,omitempty"`
	FolderNotice      string                       `json:"folder_notice,omitempty"`
	FolderActions     []string                     `json:"folder_actions,omitempty"`
	VersionMode       string                       `json:"version_mode,omitempty"`
	VersionWarning    string                       `json:"version_warning,omitempty"`
	VersionActions    []string                     `json:"version_actions,omitempty"`
	CanRestore        bool                         `json:"can_restore"`
	Error             string                       `json:"error,omitempty"`
}

// GetRestoreDialog returns the target program choices, default selection (matching the original
// program), mode labels, safety notice, missing-folder status, format-version status, and any
// 1-sentence program limitation notes for a saved item.
func (u *UI) GetRestoreDialog(id string) RestoreDialogState {
	if !SavedBackupUIEnabled {
		return RestoreDialogState{
			OK:           false,
			SafetyNotice: SavedBringBackSafetyNotice,
			Error:        ErrMsgSavedBackupDisabled,
		}
	}
	cat := u.savedCatalogRef()
	item, err := cat.Get(id)
	if err != nil {
		msg := "Could not open the bring-back options for this saved copy."
		if errors.Is(err, sessionbackup.ErrNotFound) {
			msg = "This saved copy could not be found."
		}
		return RestoreDialogState{
			OK:           false,
			SafetyNotice: SavedBringBackSafetyNotice,
			Error:        msg,
		}
	}

	view := savedItemToView(item, u.savedNow())
	defaultProgram := item.Program
	if norm, normErr := sessionbackup.NormalizeProgram(defaultProgram); normErr == nil {
		defaultProgram = norm
	} else {
		defaultProgram = sessionbackup.ProgramClaudeCode
	}

	defaultMode := string(sessionbackup.RestoreModeProgram)
	if item.Kind == sessionbackup.KindCell {
		defaultMode = string(sessionbackup.RestoreModeCell)
	}

	caps := sessionbackup.AllProgramCapabilities()
	opts := make([]RestoreDialogProgramOption, 0, len(caps))
	for _, c := range caps {
		opts = append(opts, RestoreDialogProgramOption{
			Program:         c.Program,
			HarnessKey:      c.HarnessKey,
			Default:         c.Program == defaultProgram,
			SupportsCell:    c.SupportsCell,
			SupportsProgram: c.SupportsProgram,
			NativeImport:    c.NativeImport,
			LimitationNote:  c.LimitationNote,
		})
	}

	_, verDec := sessionbackup.InspectSnapshotFormatVersionWithPolicy(item.SnapshotPath, u.savedVersionPolicy())

	originalFolder := firstNonEmpty(item.SourcePath, sessionbackup.ReadSnapshotManifestCwd(item.SnapshotPath))
	folderMissing := false
	folderNotice := ""
	var folderActions []string
	if originalFolder != "" {
		if _, folderErr := sessionbackup.CheckTargetFolder(originalFolder); folderErr != nil {
			folderMissing = true
			folderNotice = sessionbackup.HumanMessage(folderErr)
			var fe *sessionbackup.FailureError
			if errors.As(folderErr, &fe) {
				folderActions = fe.Actions
			}
		}
	}

	// Query live cell status independently of item.ComputerName ("Saved from").
	var liveCell *LiveCellStatus
	liveOnLabel := ""
	if item.Kind == sessionbackup.KindCell {
		live := u.checkLiveCellStatus(context.Background(), item)
		liveCell = &live
		if live.Running && strings.TrimSpace(live.LiveHost) != "" {
			view.LiveRunning = true
			view.LiveHost = strings.TrimSpace(live.LiveHost)
			view.LiveOnLabel = "Live on: " + view.LiveHost
			liveOnLabel = view.LiveOnLabel
		}
	}

	// Run non-destructive preflight checks so the dialog can display them before any stop.
	pf := u.runRestorePreflight(context.Background(), item, defaultProgram, originalFolder)

	return RestoreDialogState{
		OK:                true,
		Item:              &view,
		DefaultProgram:    defaultProgram,
		DefaultMode:       defaultMode,
		SelectedVersionID: view.DefaultVersionID,
		BackupComputer:    strings.TrimSpace(item.ComputerName),
		SavedFromLabel:    view.SavedFromLabel,
		LiveCell:          liveCell,
		LiveOnLabel:       liveOnLabel,
		Preflight:         &pf,
		CellModeLabel:     RestoreDialogCellModeLabel,
		ProgramModeLabel:  fmt.Sprintf(RestoreDialogProgramModeLabelFmt, defaultProgram),
		Programs:          opts,
		SafetyNotice:      SavedBringBackSafetyNotice,
		OriginalFolder:    originalFolder,
		FolderMissing:     folderMissing,
		FolderNotice:      folderNotice,
		FolderActions:     folderActions,
		VersionMode:       string(verDec.Mode),
		VersionWarning:    verDec.Warning,
		VersionActions:    verDec.Actions,
		CanRestore:        verDec.CanRestore && pf.OwnershipOK && pf.SpaceOK && pf.ProgramOK,
	}
}

func (u *UI) restoreHarnessPaths() sessionbackup.HarnessPaths {
	if u != nil && u.restorePathsFn != nil {
		return u.restorePathsFn()
	}
	return sessionbackup.HarnessPaths{
		StateDir: u.statePrefsDir(),
	}
}

func (u *UI) activeRunningSessionIDs() []string {
	if u != nil && u.activeSessionsFn != nil {
		return u.activeSessionsFn()
	}
	view := discoverOpenChatsFn()
	if len(view.Chats) == 0 {
		return nil
	}
	ids := make([]string, 0, len(view.Chats))
	for _, ch := range view.Chats {
		if sid := strings.TrimSpace(ch.SessionID); sid != "" {
			ids = append(ids, sid)
		}
	}
	return ids
}

// defaultBringBackHandler wires T1's SavedBringBackItem seam directly to the 5-program
// sessionbackup.RestoreSession adapter and T8's version-mismatch and missing-folder guards.
// It never touches a running chat, never overwrites an existing session without confirmation,
// and leaves zero half-state on cancel or error.
// checkLiveCellStatus queries where a cell is currently running right now.
// It NEVER infers the live running host from item.ComputerName (which is only where the backup came from).
func (u *UI) checkLiveCellStatus(ctx context.Context, item sessionbackup.SavedItem) LiveCellStatus {
	if u != nil && u.liveCellStatusFn != nil {
		return u.liveCellStatusFn(ctx, item)
	}
	if u == nil || strings.TrimSpace(item.Name) == "" {
		return LiveCellStatus{Checked: true, Running: false, Reachable: true}
	}
	snap := u.currentSnapshot()
	targetName := strings.TrimSpace(item.Name)

	// 1. Check live proxies on the current snapshot's live host.
	for cellName, ps := range snap.Proxies {
		if !strings.EqualFold(strings.TrimSpace(cellName), targetName) {
			continue
		}
		if ps.PID > 0 || ps.Reachable {
			host := strings.TrimSpace(snap.Host)
			if host == "" {
				host = "this computer"
			}
			return LiveCellStatus{
				Checked:   true,
				Running:   true,
				Reachable: true,
				LiveHost:  host,
			}
		}
	}

	// 2. Check live sessions attached to this cell on the current snapshot's live host.
	for _, sess := range snap.Sessions {
		if sess.Live && strings.EqualFold(strings.TrimSpace(sess.Cell), targetName) {
			host := strings.TrimSpace(snap.Host)
			if host == "" {
				host = "this computer"
			}
			return LiveCellStatus{
				Checked:   true,
				Running:   true,
				Reachable: true,
				LiveHost:  host,
			}
		}
	}

	// 3. Check live cell metadata records that explicitly report a live host.
	for _, cellMap := range extractLocalCells(snap.Cells) {
		name := firstNonEmpty(stringField(cellMap, "name"), stringField(cellMap, "cell_name"))
		if !strings.EqualFold(name, targetName) {
			continue
		}
		running, _ := cellMap["running"].(bool)
		statusStr := strings.ToLower(stringField(cellMap, "status"))
		if running || statusStr == "running" || statusStr == "online" {
			liveHost := firstNonEmpty(
				stringField(cellMap, "live_host"),
				stringField(cellMap, "running_host"),
				stringField(cellMap, "host"),
				snap.Host,
			)
			if liveHost != "" {
				return LiveCellStatus{
					Checked:   true,
					Running:   true,
					Reachable: true,
					LiveHost:  liveHost,
				}
			}
		}
	}

	return LiveCellStatus{Checked: true, Running: false, Reachable: true}
}

func (u *UI) checkRestoreOwnership(ctx context.Context, item sessionbackup.SavedItem) error {
	if u != nil && u.restoreOwnershipFn != nil {
		return u.restoreOwnershipFn(ctx, item)
	}
	if u == nil {
		return nil
	}
	snap := u.currentSnapshot()
	meID := extractCurrentUserID(snap.Me)
	if meID == "" {
		return nil
	}
	for _, cellMap := range extractLocalCells(snap.Cells) {
		name := firstNonEmpty(stringField(cellMap, "name"), stringField(cellMap, "cell_name"))
		if !strings.EqualFold(name, strings.TrimSpace(item.Name)) {
			continue
		}
		if ownerID := stringField(cellMap, "owner_id"); ownerID != "" && !strings.EqualFold(ownerID, meID) {
			return errors.New("This saved copy belongs to another account. Sign in with the account that saved it before bringing it back.")
		}
	}
	return nil
}

func harnessIDForProgram(program string) string {
	switch program {
	case sessionbackup.ProgramClaudeCode:
		return "claude-code"
	case sessionbackup.ProgramCodex:
		return "codex"
	case sessionbackup.ProgramOpenCode:
		return "opencode"
	case sessionbackup.ProgramGrok:
		return "grok"
	case sessionbackup.ProgramAntigravity:
		return "antigravity"
	default:
		return ""
	}
}

func (u *UI) checkProgramAvailable(program string) (bool, string) {
	if u != nil && u.programAvailableFn != nil {
		return u.programAvailableFn(program)
	}
	if strings.TrimSpace(program) == "" {
		return true, ""
	}
	capInfo, err := sessionbackup.ProgramCapabilityFor(program)
	if err != nil {
		return false, fmt.Sprintf("%s is not available on this computer. Install %s, then check again. Your saved chat stays untouched.", program, program)
	}
	wantID := harnessIDForProgram(capInfo.Program)
	var detected []status.HarnessInfo
	if u != nil && u.harnesses != nil {
		detected = u.harnesses.Get(context.Background(), false)
	} else {
		detected = detectHarnessesFn(context.Background(), false)
	}
	for _, h := range detected {
		if strings.EqualFold(strings.TrimSpace(h.ID), wantID) {
			if h.Installed {
				return true, ""
			}
			return false, fmt.Sprintf("%s is not available on this computer. Install %s, then check again. Your saved chat stays untouched.", capInfo.Program, capInfo.Program)
		}
	}
	return false, fmt.Sprintf("%s is not available on this computer. Install %s, then check again. Your saved chat stays untouched.", capInfo.Program, capInfo.Program)
}

func (u *UI) checkRestoreDiskSpace(dir string, sizeBytes int64) error {
	if sizeBytes <= 0 {
		return nil
	}
	checkDir := strings.TrimSpace(dir)
	if checkDir == "" {
		checkDir = u.savedSessionsDir()
	}
	var sc sessionbackup.DiskSpaceChecker
	if u != nil {
		sc = u.saveActionState().spaceChecker
	}
	return sessionbackup.CheckFreeSpace(checkDir, uint64(sizeBytes), sc)
}

func (u *UI) runRestorePreflight(ctx context.Context, item sessionbackup.SavedItem, targetProgram, originalFolder string) RestorePreflight {
	pf := RestorePreflight{
		Checked:     true,
		OwnershipOK: true,
		SpaceOK:     true,
		ProgramOK:   true,
		FolderOK:    true,
	}
	if err := u.checkRestoreOwnership(ctx, item); err != nil {
		pf.OwnershipOK = false
		pf.OwnershipError = sessionbackup.HumanMessage(err)
	}
	if ok, msg := u.checkProgramAvailable(targetProgram); !ok {
		pf.ProgramOK = false
		if msg == "" {
			msg = fmt.Sprintf("%s is missing on this computer. Install %s, then check again.", targetProgram, targetProgram)
		}
		pf.ProgramError = msg
	}
	if err := u.checkRestoreDiskSpace(originalFolder, item.SizeBytes); err != nil {
		pf.SpaceOK = false
		pf.SpaceError = sessionbackup.HumanMessage(err)
	}
	if originalFolder != "" {
		if _, err := sessionbackup.CheckTargetFolder(originalFolder); err != nil {
			pf.FolderOK = false
			pf.FolderError = sessionbackup.HumanMessage(err)
		}
	}
	pf.OK = pf.OwnershipOK && pf.SpaceOK && pf.ProgramOK && pf.FolderOK
	return pf
}

func (u *UI) defaultBringBackHandler(ctx context.Context, item sessionbackup.SavedItem, req SavedBringBackRequest) SavedBringBackResult {
	targetProgram := strings.TrimSpace(req.TargetProgram)
	if targetProgram == "" {
		targetProgram = item.Program
	}

	// ---- STEP 1: VALIDATE EVERYTHING FIRST BEFORE ANY LIVE CELL STOP ----
	// 1a. Check snapshot format version BEFORE touching any folder, file, or running cell.
	hdr, _ := sessionbackup.InspectSnapshotFormatVersionWithPolicy(item.SnapshotPath, u.savedVersionPolicy())
	verDec, verErr := sessionbackup.GuardSnapshotRestore(hdr, u.savedVersionPolicy())
	if verErr != nil {
		msg := sessionbackup.HumanMessage(verErr)
		return SavedBringBackResult{
			OK:               false,
			Mode:             req.Mode,
			VersionBlocked:   true,
			VersionWarning:   msg,
			OldChatPreserved: true,
			Error:            msg,
		}
	}

	// 1b. Reject locked encrypted snapshots before creating any folder or stopping anything.
	if item.Encrypted {
		return SavedBringBackResult{
			OK:               false,
			Mode:             req.Mode,
			OldChatPreserved: true,
			Error:            SavedEncryptedPreviewNotice,
		}
	}

	// 1c. Validate ownership / rights.
	if err := u.checkRestoreOwnership(ctx, item); err != nil {
		return SavedBringBackResult{
			OK:               false,
			Mode:             req.Mode,
			OwnershipDenied:  true,
			OldChatPreserved: true,
			Error:            sessionbackup.HumanMessage(err),
		}
	}

	// 1d. Validate target program availability.
	if ok, msg := u.checkProgramAvailable(targetProgram); !ok {
		if msg == "" {
			msg = fmt.Sprintf("%s is missing on this computer. Install %s, then check again. Your saved chat stays untouched.", targetProgram, targetProgram)
		}
		return SavedBringBackResult{
			OK:               false,
			Mode:             req.Mode,
			ProgramMissing:   true,
			OldChatPreserved: true,
			Error:            msg,
		}
	}

	// 1e. Validate free disk space BEFORE creating folders or stopping anything.
	originalFolder := firstNonEmpty(req.WorkDir, item.SourcePath, sessionbackup.ReadSnapshotManifestCwd(item.SnapshotPath))
	choice := sessionbackup.FolderResolutionChoice(strings.ToLower(strings.TrimSpace(req.FolderChoice)))
	spaceDir := originalFolder
	if choice == sessionbackup.FolderChoicePickOther && strings.TrimSpace(req.AlternateFolder) != "" {
		spaceDir = strings.TrimSpace(req.AlternateFolder)
	}
	if err := u.checkRestoreDiskSpace(spaceDir, item.SizeBytes); err != nil {
		return SavedBringBackResult{
			OK:                false,
			Mode:              req.Mode,
			SpaceInsufficient: true,
			OldChatPreserved:  true,
			Error:             sessionbackup.HumanMessage(err),
		}
	}

	// 1f. Validate target project folder existence / resolution (T8).
	folderCreated := false
	createdDir := ""
	if originalFolder != "" || choice != "" {
		var (
			fRes *sessionbackup.FolderResolution
			fErr error
		)
		if choice == "" {
			fRes, fErr = sessionbackup.CheckTargetFolder(originalFolder)
		} else {
			fRes, fErr = sessionbackup.ResolveTargetFolder(originalFolder, choice, strings.TrimSpace(req.AlternateFolder))
		}
		if fErr != nil {
			var fe *sessionbackup.FailureError
			var actions []string
			if errors.As(fErr, &fe) {
				actions = fe.Actions
			}
			return SavedBringBackResult{
				OK:               false,
				Mode:             req.Mode,
				FolderMissing:    true,
				OriginalFolder:   originalFolder,
				FolderActions:    actions,
				OldChatPreserved: true,
				Error:            sessionbackup.HumanMessage(fErr),
			}
		}
		if fRes != nil && fRes.Cancelled {
			return SavedBringBackResult{
				OK:               false,
				Mode:             req.Mode,
				Cancelled:        true,
				OldChatPreserved: true,
				Summary:          fRes.Message,
				Detail:           fRes.Message,
			}
		}
		if fRes != nil && fRes.Ready {
			req.WorkDir = fRes.ResolvedPath
			if fRes.Created {
				folderCreated = true
				createdDir = fRes.ResolvedPath
			}
		}
	}

	// ---- STEP 2: LIVE CELL CHECK & HANDOFF (ONLY AFTER ALL PREFLIGHT CHECKS PASS) ----
	// Always query where the cell is currently running right now — NEVER use item.ComputerName!
	detachedUnreachable := false
	targetCellName := strings.TrimSpace(req.CellName)
	sameCellIdentity := targetCellName == "" || strings.EqualFold(targetCellName, strings.TrimSpace(item.Name))
	if req.Mode == string(sessionbackup.RestoreModeCell) && item.Kind == sessionbackup.KindCell && sameCellIdentity {
		live := u.checkLiveCellStatus(ctx, item)
		if live.Running {
			liveHost := strings.TrimSpace(live.LiveHost)
			if liveHost == "" {
				liveHost = "another computer"
			}
			if !live.Reachable {
				unreachableActions := []string{RestoreDialogCheckAgainAction, RestoreDialogDetachUnreachableAction}
				if !req.DetachUnreachable {
					if folderCreated && createdDir != "" {
						_ = os.Remove(createdDir)
					}
					return SavedBringBackResult{
						OK:                 false,
						Mode:               req.Mode,
						LiveCell:           &live,
						StopUnconfirmed:    true,
						UnreachableActions: unreachableActions,
						OldChatPreserved:   true,
						Error:              fmt.Sprintf("We can't confirm the old cell stopped on %s. No second copy has started. Reconnect %s and check again, or detach the unreachable cell if %s is lost or broken.", liveHost, liveHost, liveHost),
					}
				}
				if u.detachUnreachableCellFn != nil {
					if detachErr := u.detachUnreachableCellFn(ctx, liveHost, item.Name); detachErr != nil {
						if folderCreated && createdDir != "" {
							_ = os.Remove(createdDir)
						}
						return SavedBringBackResult{
							OK:                 false,
							Mode:               req.Mode,
							LiveCell:           &live,
							StopUnconfirmed:    true,
							UnreachableActions: unreachableActions,
							OldChatPreserved:   true,
							Error:              fmt.Sprintf("Could not detach the unreachable cell on %s (%v). No second copy has started.", liveHost, detachErr),
						}
					}
				}
				detachedUnreachable = true
			} else {
				if !req.StopConfirmed {
					if folderCreated && createdDir != "" {
						_ = os.Remove(createdDir)
					}
					msg := fmt.Sprintf("%s is currently running on %s. Only one copy of this cell can run at a time. Stopping it interrupts its work; the old chat stays on %s.", item.Name, liveHost, liveHost)
					if live.HasUnsavedWork && strings.TrimSpace(live.UnsavedSummary) != "" {
						msg = msg + " " + strings.TrimSpace(live.UnsavedSummary)
					}
					return SavedBringBackResult{
						OK:               false,
						Mode:             req.Mode,
						LiveCell:         &live,
						NeedsStopConfirm: true,
						OldChatPreserved: true,
						Error:            msg,
					}
				}
				if u.stopLiveCellFn != nil {
					if stopErr := u.stopLiveCellFn(ctx, liveHost, item.Name); stopErr != nil {
						if folderCreated && createdDir != "" {
							_ = os.Remove(createdDir)
						}
						return SavedBringBackResult{
							OK:               false,
							Mode:             req.Mode,
							LiveCell:         &live,
							StopUnconfirmed:  true,
							OldChatPreserved: true,
							Error:            fmt.Sprintf("Could not confirm the old cell stopped on %s (%v). No second copy has started.", liveHost, stopErr),
						}
					}
				}
			}
		}
	}

	// ---- STEP 3: ACTIVATE / RESTORE LOCALLY (PRESERVE OLD CHAT & OFFER RECOVERY ON FAILURE) ----
	res, err := sessionbackup.RestoreSession(sessionbackup.RestoreRequest{
		Item:             item,
		TargetProgram:    targetProgram,
		Mode:             sessionbackup.RestoreMode(req.Mode),
		WorkDir:          req.WorkDir,
		CellName:         req.CellName,
		TargetSessionID:  req.TargetSessionID,
		AllowOverwrite:   req.AllowOverwrite,
		ActiveSessionIDs: u.activeRunningSessionIDs(),
		Paths:            u.restoreHarnessPaths(),
		Now:              u.savedNow,
	})
	if err != nil {
		if folderCreated && createdDir != "" {
			// Roll back newly created empty directory so zero half-state remains.
			_ = os.Remove(createdDir)
		}
		recoveryActions := []string{"Try again", SavedRestoreLocalCopyLabel}
		recoveryDetail := "Your old chat stays untouched. You can try again or restore a local copy."
		switch {
		case errors.Is(err, sessionbackup.ErrRunningChatProtected):
			return SavedBringBackResult{
				OK:               false,
				Mode:             req.Mode,
				OldChatPreserved: true,
				RecoveryOffered:  true,
				RecoveryActions:  recoveryActions,
				Detail:           recoveryDetail,
				Error:            RestoreDialogRunningChatRefusedErr,
			}
		case errors.Is(err, sessionbackup.ErrOverwriteConfirmationRequired):
			return SavedBringBackResult{
				OK:                    false,
				Mode:                  req.Mode,
				NeedsOverwriteConfirm: true,
				OldChatPreserved:      true,
				RecoveryOffered:       true,
				RecoveryActions:       recoveryActions,
				Detail:                recoveryDetail,
				Error:                 RestoreDialogOverwriteConfirmErr,
			}
		case errors.Is(err, sessionbackup.ErrEncryptedSnapshotLocked):
			return SavedBringBackResult{
				OK:               false,
				Mode:             req.Mode,
				OldChatPreserved: true,
				RecoveryOffered:  true,
				RecoveryActions:  recoveryActions,
				Detail:           recoveryDetail,
				Error:            SavedEncryptedPreviewNotice,
			}
		case errors.Is(err, sessionbackup.ErrNoTurnsToRestore):
			return SavedBringBackResult{
				OK:               false,
				Mode:             req.Mode,
				OldChatPreserved: true,
				RecoveryOffered:  true,
				RecoveryActions:  recoveryActions,
				Detail:           recoveryDetail,
				Error:            "This saved copy has no conversation turns to bring back yet.",
			}
		default:
			var fe *sessionbackup.FailureError
			if errors.As(err, &fe) || sessionbackup.IsNoSpaceError(err) {
				return SavedBringBackResult{
					OK:               false,
					Mode:             req.Mode,
					OldChatPreserved: true,
					RecoveryOffered:  true,
					RecoveryActions:  recoveryActions,
					Detail:           recoveryDetail,
					Error:            sessionbackup.HumanMessage(err),
				}
			}
			return SavedBringBackResult{
				OK:               false,
				Mode:             req.Mode,
				OldChatPreserved: true,
				RecoveryOffered:  true,
				RecoveryActions:  recoveryActions,
				Detail:           recoveryDetail,
				Error:            fmt.Sprintf("Could not bring back this saved copy: %v", err),
			}
		}
	}

	summary := fmt.Sprintf("Brought back %q in %s", item.Name, res.Program)
	if res.Mode == sessionbackup.RestoreModeCell {
		summary = fmt.Sprintf("Brought back %q as a cell in %s", item.Name, res.Program)
	}
	detail := res.SafetyNotice
	if res.LimitationNote != "" {
		detail = res.LimitationNote + " " + res.SafetyNotice
	}
	return SavedBringBackResult{
		OK:                  true,
		Mode:                string(res.Mode),
		Program:             res.Program,
		SessionID:           res.SessionID,
		RestoredPath:        res.RestoredPath,
		TurnsRestored:       res.TurnsRestored,
		LimitationNote:      res.LimitationNote,
		LaunchCommand:       res.LaunchCommand,
		FolderCreated:       folderCreated,
		VersionWarning:      verDec.Warning,
		DetachedUnreachable: detachedUnreachable,
		OldChatPreserved:    true,
		Summary:             summary,
		Detail:              detail,
	}
}
