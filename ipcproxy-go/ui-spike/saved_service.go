package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

// Safety, privacy, retention, and delete copy introduced by the Saved page (T1 + G4).
// Keep these constants as the one place for these texts.
const (
	SavedPrivacyNoticeText        = "Saved on this computer only. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too."
	SavedRetentionLineText        = "Copies saved on this computer don't expire."
	SavedRetentionHowItWorksLabel = "How it works"
	SavedRetentionHowItWorksBody  = "Copies saved on this computer don't expire. Bringing a saved copy back creates a separate copy on this computer without overwriting running chats or moving local project files."
	SavedRestoreFilesNote         = "Restoring creates a separate chat copy on this computer and does not move or change local project files."
	SavedRestoreLocalCopyLabel    = "Restore a local copy"
	SavedDeleteConfirmTitle       = "Delete saved copy?"
	SavedDeleteConfirmBodyFmt     = "This permanently deletes the saved copy %q (%s) from this computer. Your currently running chats are not affected, and this cannot be undone."
	SavedDeleteConfirmLibraryFmt  = "Delete %q (%s)? Removed from this computer now. Your currently running chats are not affected, and this cannot be undone."
	SavedDeleteNeedsConfirmErr    = "Please confirm before deleting a saved copy."
	SavedBringBackSafetyNotice    = "Bringing this back will not touch any chat that is currently running. Nothing on this computer will be overwritten without asking you first."
	SavedBringBackNeedsConfirmErr = "Please confirm how you want to bring this saved copy back."
	SavedEncryptedPreviewNotice   = "This saved copy is encrypted with your password. Its contents cannot be previewed until you unlock it."
	SavedLastSavedLabel           = "Last saved"
	SavedSearchScopeNote          = "Searches names and chats saved on this computer only. Nothing is sent."
)

// LiveCellStatus reports where a cell is currently running right now,
// queried independently of the backup's ComputerName ("Saved from").
type LiveCellStatus struct {
	Checked        bool   `json:"checked"`
	Running        bool   `json:"running"`
	Reachable      bool   `json:"reachable"`
	LiveHost       string `json:"live_host,omitempty"`
	HasUnsavedWork bool   `json:"has_unsaved_work,omitempty"`
	UnsavedSummary string `json:"unsaved_summary,omitempty"`
	Message        string `json:"message,omitempty"`
}

// SavedVersionView is the UI-ready representation of one confirmed backup version.
type SavedVersionView struct {
	VersionID      string `json:"version_id,omitempty"`
	SavedAt        string `json:"saved_at"`
	WhenLabel      string `json:"when_label"`
	ExactSavedAt   string `json:"exact_saved_at,omitempty"`
	ComputerName   string `json:"computer_name,omitempty"`
	SizeBytes      int64  `json:"size_bytes,omitempty"`
	SizeLabel      string `json:"size_label,omitempty"`
	DeletesOn      string `json:"deletes_on,omitempty"`
	DeletesOnLabel string `json:"deletes_on_label,omitempty"`
	IsOldest       bool   `json:"is_oldest,omitempty"`
	ReplacedNext   bool   `json:"replaced_next,omitempty"`
	ReplacedLabel  string `json:"replaced_label,omitempty"`
}

// SavedItemView is the UI-ready representation of one saved session or cell.
type SavedItemView struct {
	ID                string                        `json:"id"`
	Name              string                        `json:"name"`
	Kind              string                        `json:"kind"`
	KindLabel         string                        `json:"kind_label"`
	Program           string                        `json:"program"`
	SavedAt           string                        `json:"saved_at"`
	WhenLabel         string                        `json:"when_label"`
	ExactSavedAt      string                        `json:"exact_saved_at,omitempty"`
	SizeBytes         int64                         `json:"size_bytes"`
	SizeLabel         string                        `json:"size_label"`
	ComputerName      string                        `json:"computer_name"`
	SavedFromLabel    string                        `json:"saved_from_label,omitempty"`
	LiveHost          string                        `json:"live_host,omitempty"`
	LiveRunning       bool                          `json:"live_running,omitempty"`
	LiveOnLabel       string                        `json:"live_on_label,omitempty"`
	DefaultVersionID  string                        `json:"default_version_id,omitempty"`
	SourcePath        string                        `json:"source_path,omitempty"`
	Encrypted         bool                          `json:"encrypted"`
	ServerSnapshotID  string                        `json:"server_snapshot_id,omitempty"`
	HasConflict       bool                          `json:"has_conflict,omitempty"`
	ConflictPeer      string                        `json:"conflict_peer,omitempty"`
	ConflictMessage   string                        `json:"conflict_message,omitempty"`
	ConflictChoices   []string                      `json:"conflict_choices,omitempty"`
	StorageKind       string                        `json:"storage_kind"`
	StorageLabel      string                        `json:"storage_label"`
	VersionCount      int                           `json:"version_count,omitempty"`
	MaxVersions       int                           `json:"max_versions,omitempty"`
	OldestVersionAt   string                        `json:"oldest_version_at,omitempty"`
	DeletesOn         string                        `json:"deletes_on,omitempty"`
	LastCheckedAt     string                        `json:"last_checked_at,omitempty"`
	IsLastLibraryCopy bool                          `json:"is_last_library_copy,omitempty"`
	Offline           bool                          `json:"offline,omitempty"`
	Retention         sessionbackup.RetentionReport `json:"retention"`
	Versions          []SavedVersionView            `json:"versions,omitempty"`
	MatchSnippet      string                        `json:"match_snippet,omitempty"`
	DeleteConfirmBody string                        `json:"delete_confirm_body"`
}

// SavedListResponse is returned by UI.ListSaved.
type SavedListResponse struct {
	Items               []SavedItemView `json:"items"`
	Total               int             `json:"total"`
	LocalCount          int             `json:"local_count"`
	LibraryCount        int             `json:"library_count"`
	ConflictCount       int             `json:"conflict_count,omitempty"`
	Query               string          `json:"query"`
	SearchNote          string          `json:"search_note,omitempty"`
	PrivacyNote         string          `json:"privacy_note"`
	RetentionLine       string          `json:"retention_line"`
	RetentionHowItWorks string          `json:"retention_how_it_works"`
	Error               string          `json:"error,omitempty"`
}

// SavedOpenResponse is returned by UI.OpenSavedItem.
type SavedOpenResponse struct {
	OK                bool                        `json:"ok"`
	Item              *SavedItemView              `json:"item,omitempty"`
	SnapshotAvailable bool                        `json:"snapshot_available"`
	PreviewTurns      []sessionbackup.PreviewTurn `json:"preview_turns,omitempty"`
	PreviewNote       string                      `json:"preview_note,omitempty"`
	VersionMode       string                      `json:"version_mode,omitempty"`
	VersionWarning    string                      `json:"version_warning,omitempty"`
	VersionActions    []string                    `json:"version_actions,omitempty"`
	CanBringBack      bool                        `json:"can_bring_back"`
	Error             string                      `json:"error,omitempty"`
}

// SavedActionResponse is returned by UI.RenameSavedItem and UI.DeleteSavedItem.
type SavedActionResponse struct {
	OK      bool           `json:"ok"`
	Summary string         `json:"summary,omitempty"`
	Item    *SavedItemView `json:"item,omitempty"`
	Error   string         `json:"error,omitempty"`
}

// SavedBringBackRequest describes how the user wants to bring back a saved item.
type SavedBringBackRequest struct {
	ID                string `json:"id"`
	Mode              string `json:"mode"` // "cell" or "program"
	TargetProgram     string `json:"target_program,omitempty"`
	WorkDir           string `json:"work_dir,omitempty"`
	CellName          string `json:"cell_name,omitempty"`
	TargetSessionID   string `json:"target_session_id,omitempty"`
	AllowOverwrite    bool   `json:"allow_overwrite,omitempty"`
	FolderChoice      string `json:"folder_choice,omitempty"`      // "", "create", "pick_other", "cancel"
	AlternateFolder   string `json:"alternate_folder,omitempty"`   // used when folder_choice == "pick_other"
	VersionID         string `json:"version_id,omitempty"`         // selected version ID (defaults to newest)
	StopConfirmed     bool   `json:"stop_confirmed,omitempty"`     // true only after user explicitly confirms stopping live copy
	DetachUnreachable bool   `json:"detach_unreachable,omitempty"` // explicit escape hatch when old host is lost/unreachable
	Confirmed         bool   `json:"confirmed"`
}

// SavedBringBackResult is returned by UI.BringBackSavedItem.
type SavedBringBackResult struct {
	OK                    bool            `json:"ok"`
	Mode                  string          `json:"mode,omitempty"`
	Program               string          `json:"program,omitempty"`
	SessionID             string          `json:"session_id,omitempty"`
	RestoredPath          string          `json:"restored_path,omitempty"`
	TurnsRestored         int             `json:"turns_restored,omitempty"`
	LimitationNote        string          `json:"limitation_note,omitempty"`
	LaunchCommand         []string        `json:"launch_command,omitempty"`
	NeedsOverwriteConfirm bool            `json:"needs_overwrite_confirm,omitempty"`
	FolderMissing         bool            `json:"folder_missing,omitempty"`
	OriginalFolder        string          `json:"original_folder,omitempty"`
	FolderActions         []string        `json:"folder_actions,omitempty"`
	FolderCreated         bool            `json:"folder_created,omitempty"`
	Cancelled             bool            `json:"cancelled,omitempty"`
	VersionBlocked        bool            `json:"version_blocked,omitempty"`
	VersionWarning        string          `json:"version_warning,omitempty"`
	LiveCell              *LiveCellStatus `json:"live_cell,omitempty"`
	NeedsStopConfirm      bool            `json:"needs_stop_confirm,omitempty"`
	StopUnconfirmed       bool            `json:"stop_unconfirmed,omitempty"`
	UnreachableActions    []string        `json:"unreachable_actions,omitempty"`
	DetachedUnreachable   bool            `json:"detached_unreachable,omitempty"`
	ProgramMissing        bool            `json:"program_missing,omitempty"`
	SpaceInsufficient     bool            `json:"space_insufficient,omitempty"`
	OwnershipDenied       bool            `json:"ownership_denied,omitempty"`
	OldChatPreserved      bool            `json:"old_chat_preserved,omitempty"`
	RecoveryOffered       bool            `json:"recovery_offered,omitempty"`
	RecoveryActions       []string        `json:"recovery_actions,omitempty"`
	Summary               string          `json:"summary,omitempty"`
	Detail                string          `json:"detail,omitempty"`
	Error                 string          `json:"error,omitempty"`
}

func (u *UI) savedCatalogRef() *sessionbackup.Catalog {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.savedCatalog == nil {
		u.savedCatalog = sessionbackup.NewCatalog(filepath.Join(u.statePrefsDir(), "saved-sessions"))
	}
	return u.savedCatalog
}

func (u *UI) savedNow() time.Time {
	if u != nil && u.savedNowFn != nil {
		return u.savedNowFn()
	}
	return time.Now()
}

func (u *UI) savedVersionPolicy() sessionbackup.VersionPolicy {
	if u != nil && u.versionPolicyFn != nil {
		return u.versionPolicyFn()
	}
	return sessionbackup.DefaultVersionPolicy()
}

// FormatSavedDeleteConfirmBody formats the destructive delete confirmation copy
// naming both the backup and its version count (G4 honesty rule).
func FormatSavedDeleteConfirmBody(it sessionbackup.SavedItem) string {
	storageKind := sessionbackup.EffectiveStorageKind(it)
	count := it.VersionCount
	if count <= 0 && len(it.Versions) > 0 {
		count = len(it.Versions)
	}
	if count <= 0 {
		count = 1
	}
	if storageKind == sessionbackup.StorageLibrary {
		versionText := "1 version"
		if count > 1 {
			versionText = fmt.Sprintf("all %d versions", count)
		}
		return fmt.Sprintf(SavedDeleteConfirmLibraryFmt, it.Name, versionText)
	}
	versionText := "1 version"
	if count > 1 {
		versionText = fmt.Sprintf("%d versions", count)
	}
	return fmt.Sprintf(SavedDeleteConfirmBodyFmt, it.Name, versionText)
}

func savedItemToView(it sessionbackup.SavedItem, now time.Time) SavedItemView {
	kindLabel := "Chat"
	if it.Kind == sessionbackup.KindCell {
		kindLabel = "Cell"
	}
	savedAtISO := ""
	if sessionbackup.IsValidTimestamp(it.SavedAt) {
		savedAtISO = it.SavedAt.UTC().Format(time.RFC3339)
	}
	retention := sessionbackup.RetentionStatus(it, now)
	if retention.StorageKind == sessionbackup.StorageLibrary {
		retention.StorageLabel = "On this computer"
	}
	annVersions := sessionbackup.AnnotatedVersions(it, now)
	var versionViews []SavedVersionView
	if len(annVersions) > 0 {
		versionViews = make([]SavedVersionView, 0, len(annVersions))
		for _, v := range annVersions {
			vv := SavedVersionView{
				VersionID:    v.VersionID,
				WhenLabel:    sessionbackup.FormatSavedWhen(v.SavedAt, now),
				ExactSavedAt: sessionbackup.FormatExactLocalTimestamp(v.SavedAt),
				ComputerName: v.ComputerName,
				SizeBytes:    v.SizeBytes,
				IsOldest:     v.IsOldest,
				ReplacedNext: v.ReplacedNext,
			}
			if sessionbackup.IsValidTimestamp(v.SavedAt) {
				vv.SavedAt = v.SavedAt.UTC().Format(time.RFC3339)
			}
			if v.SizeBytes > 0 {
				vv.SizeLabel = sessionbackup.FormatSizeBytes(v.SizeBytes)
			}
			if sessionbackup.IsValidTimestamp(v.DeletesOn) && retention.StorageKind != sessionbackup.StorageLocal {
				vv.DeletesOn = v.DeletesOn.UTC().Format(time.RFC3339)
				if delDate := sessionbackup.FormatAbsoluteLocalDate(v.DeletesOn, now); delDate != "" {
					vv.DeletesOnLabel = fmt.Sprintf("Deletes %s unless used", delDate)
				}
			}
			if v.ReplacedNext {
				vv.ReplacedLabel = "Replaced next"
			}
			versionViews = append(versionViews, vv)
		}
	}
	savedFromLabel := ""
	if cn := strings.TrimSpace(it.ComputerName); cn != "" {
		savedFromLabel = "Saved from: " + cn
	}
	defaultVersionID := ""
	if len(versionViews) > 0 {
		defaultVersionID = versionViews[0].VersionID
	}
	return SavedItemView{
		ID:                it.ID,
		Name:              it.Name,
		Kind:              it.Kind,
		KindLabel:         kindLabel,
		Program:           it.Program,
		SavedAt:           savedAtISO,
		WhenLabel:         sessionbackup.FormatSavedWhen(it.SavedAt, now),
		ExactSavedAt:      sessionbackup.FormatExactLocalTimestamp(it.SavedAt),
		SizeBytes:         it.SizeBytes,
		SizeLabel:         sessionbackup.FormatSizeBytes(it.SizeBytes),
		ComputerName:      it.ComputerName,
		SavedFromLabel:    savedFromLabel,
		DefaultVersionID:  defaultVersionID,
		SourcePath:        it.SourcePath,
		Encrypted:         it.Encrypted,
		ServerSnapshotID:  it.ServerSnapshotID,
		StorageKind:       retention.StorageKind,
		StorageLabel:      retention.StorageLabel,
		VersionCount:      retention.VersionCount,
		MaxVersions:       retention.MaxVersions,
		OldestVersionAt:   retention.OldestVersionAt,
		DeletesOn:         retention.DeletesOn,
		LastCheckedAt:     retention.LastCheckedAt,
		IsLastLibraryCopy: it.IsLastLibraryCopy,
		Offline:           retention.Offline,
		Retention:         retention,
		Versions:          versionViews,
		DeleteConfirmBody: FormatSavedDeleteConfirmBody(it),
	}
}

func attachConflictMetadata(v *SavedItemView, it sessionbackup.SavedItem, rep *sessionbackup.ConflictReport) {
	if v == nil || rep == nil {
		return
	}
	v.HasConflict = true
	v.ConflictMessage = rep.Message
	v.ConflictChoices = rep.Choices
	if strings.EqualFold(strings.TrimSpace(it.ComputerName), strings.TrimSpace(rep.Existing.ComputerName)) {
		v.ConflictPeer = strings.TrimSpace(rep.Incoming.ComputerName)
	} else {
		v.ConflictPeer = strings.TrimSpace(rep.Existing.ComputerName)
	}
}

// ListSaved returns saved sessions and cells filtered by query (name, program, computer, kind, storage,
// and local unencrypted chat contents saved on this computer).
// Divergent saves of the same cell across two different computers are both kept visible with
// a non-destructive conflict badge and plain-English choice sentence.
func (u *UI) ListSaved(query string) SavedListResponse {
	if !SavedBackupUIEnabled {
		return SavedListResponse{
			Items:               []SavedItemView{},
			Query:               strings.TrimSpace(query),
			SearchNote:          SavedSearchScopeNote,
			PrivacyNote:         SavedPrivacyNoticeText,
			RetentionLine:       SavedRetentionLineText,
			RetentionHowItWorks: SavedRetentionHowItWorksBody,
			Error:               ErrMsgSavedBackupDisabled,
		}
	}
	cat := u.savedCatalogRef()
	trimmedQuery := strings.TrimSpace(query)
	all, err := cat.List()
	if err != nil {
		return SavedListResponse{
			Items:               []SavedItemView{},
			Query:               trimmedQuery,
			SearchNote:          SavedSearchScopeNote,
			PrivacyNote:         SavedPrivacyNoticeText,
			RetentionLine:       SavedRetentionLineText,
			RetentionHowItWorks: SavedRetentionHowItWorksBody,
			Error:               fmt.Sprintf("Could not read your saved items: %v", err),
		}
	}
	localCount := 0
	libraryCount := 0
	for _, it := range all {
		if sessionbackup.EffectiveStorageKind(it) == sessionbackup.StorageLibrary {
			libraryCount++
		} else {
			localCount++
		}
	}
	conflicts := sessionbackup.DetectDivergentSaves(all)
	terms := strings.Fields(strings.ToLower(trimmedQuery))
	now := u.savedNow()
	views := make([]SavedItemView, 0, len(all))
	for _, it := range all {
		snippet := ""
		if len(terms) > 0 && !savedItemMatchesMetadata(it, terms) {
			var ok bool
			snippet, ok = searchLocalSavedSnapshot(it, trimmedQuery, terms)
			if !ok {
				continue
			}
		}
		v := savedItemToView(it, now)
		v.MatchSnippet = snippet
		if rep, ok := conflicts[it.ID]; ok {
			attachConflictMetadata(&v, it, rep)
		}
		u.attachLiveCellView(&v, it)
		views = append(views, v)
	}
	return SavedListResponse{
		Items:               views,
		Total:               len(all),
		LocalCount:          localCount,
		LibraryCount:        libraryCount,
		ConflictCount:       len(conflicts),
		Query:               trimmedQuery,
		SearchNote:          SavedSearchScopeNote,
		PrivacyNote:         SavedPrivacyNoticeText,
		RetentionLine:       SavedRetentionLineText,
		RetentionHowItWorks: SavedRetentionHowItWorksBody,
	}
}

// OpenSavedItem returns full details and a safe preview of turns for one saved item.
// It checks the snapshot format version so older/newer snapshots display a plain-English
// notice cleanly without crashing or modifying the saved file.
func (u *UI) OpenSavedItem(id string) SavedOpenResponse {
	if !SavedBackupUIEnabled {
		return SavedOpenResponse{OK: false, Error: ErrMsgSavedBackupDisabled}
	}
	cat := u.savedCatalogRef()
	detail, err := cat.Inspect(id)
	if err != nil {
		msg := "Could not open this saved copy."
		if errors.Is(err, sessionbackup.ErrNotFound) {
			msg = "This saved copy could not be found."
		}
		return SavedOpenResponse{OK: false, Error: msg}
	}
	view := savedItemToView(detail.Item, u.savedNow())
	if all, listErr := cat.List(); listErr == nil {
		if rep, ok := sessionbackup.DetectDivergentSaves(all)[detail.Item.ID]; ok {
			attachConflictMetadata(&view, detail.Item, rep)
		}
	}
	u.attachLiveCellView(&view, detail.Item)
	_, verDec := sessionbackup.InspectSnapshotFormatVersionWithPolicy(detail.Item.SnapshotPath, u.savedVersionPolicy())
	note := detail.PreviewNote
	if detail.Item.Encrypted && note == "" {
		note = SavedEncryptedPreviewNotice
	}
	return SavedOpenResponse{
		OK:                true,
		Item:              &view,
		SnapshotAvailable: detail.SnapshotAvailable,
		PreviewTurns:      detail.PreviewTurns,
		PreviewNote:       note,
		VersionMode:       string(verDec.Mode),
		VersionWarning:    verDec.Warning,
		VersionActions:    verDec.Actions,
		CanBringBack:      verDec.CanRestore,
	}
}

// RenameSavedItem renames a saved item in the local catalog.
func (u *UI) RenameSavedItem(id, newName string) SavedActionResponse {
	if !SavedBackupUIEnabled {
		return SavedActionResponse{OK: false, Error: ErrMsgSavedBackupDisabled}
	}
	cat := u.savedCatalogRef()
	updated, err := cat.Rename(id, newName)
	if err != nil {
		switch {
		case errors.Is(err, sessionbackup.ErrNotFound):
			return SavedActionResponse{OK: false, Error: "This saved copy could not be found."}
		case errors.Is(err, sessionbackup.ErrInvalidItem):
			return SavedActionResponse{OK: false, Error: "Please enter a short name for this saved copy."}
		default:
			return SavedActionResponse{OK: false, Error: fmt.Sprintf("Could not rename this saved copy: %v", err)}
		}
	}
	view := savedItemToView(updated, u.savedNow())
	return SavedActionResponse{
		OK:      true,
		Summary: fmt.Sprintf("Renamed to %q", updated.Name),
		Item:    &view,
	}
}

// DeleteSavedItem permanently removes a saved item from the local catalog.
// It always requires confirmed == true and never deletes silently.
func (u *UI) DeleteSavedItem(id string, confirmed bool) SavedActionResponse {
	if !SavedBackupUIEnabled {
		return SavedActionResponse{OK: false, Error: ErrMsgSavedBackupDisabled}
	}
	if !confirmed {
		return SavedActionResponse{OK: false, Error: SavedDeleteNeedsConfirmErr}
	}
	cat := u.savedCatalogRef()
	existing, err := cat.Get(id)
	if err != nil {
		if errors.Is(err, sessionbackup.ErrNotFound) {
			return SavedActionResponse{OK: false, Error: "This saved copy could not be found."}
		}
		return SavedActionResponse{OK: false, Error: fmt.Sprintf("Could not check this saved copy: %v", err)}
	}
	if err := cat.Delete(id, true); err != nil {
		return SavedActionResponse{OK: false, Error: fmt.Sprintf("Could not delete this saved copy: %v", err)}
	}
	return SavedActionResponse{
		OK:      true,
		Summary: fmt.Sprintf("Deleted saved copy %q", existing.Name),
	}
}

// BringBackSavedItem invokes the restore hook for a saved session or cell.
// It always requires req.Confirmed == true and never touches a running chat.
func (u *UI) BringBackSavedItem(req SavedBringBackRequest) SavedBringBackResult {
	if !SavedBackupUIEnabled {
		return SavedBringBackResult{OK: false, Error: ErrMsgSavedBackupDisabled}
	}
	if strings.EqualFold(strings.TrimSpace(req.FolderChoice), string(sessionbackup.FolderChoiceCancel)) {
		msg := "Bring back cancelled. Nothing was created or changed on this computer."
		return SavedBringBackResult{
			OK:        false,
			Mode:      strings.ToLower(strings.TrimSpace(req.Mode)),
			Cancelled: true,
			Summary:   msg,
			Detail:    msg,
		}
	}
	if !req.Confirmed {
		return SavedBringBackResult{OK: false, Error: SavedBringBackNeedsConfirmErr}
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "cell"
	}
	if mode != "cell" && mode != "program" {
		return SavedBringBackResult{OK: false, Error: "Choose whether to bring this back as a cell or just in the program."}
	}
	cat := u.savedCatalogRef()
	item, err := cat.Get(req.ID)
	if err != nil {
		if errors.Is(err, sessionbackup.ErrNotFound) {
			return SavedBringBackResult{OK: false, Error: "This saved copy could not be found."}
		}
		return SavedBringBackResult{OK: false, Error: fmt.Sprintf("Could not read this saved copy: %v", err)}
	}
	req.Mode = mode
	if u.bringBackFn != nil {
		return u.bringBackFn(context.Background(), item, req)
	}
	target := "as a new cell"
	if mode == "program" {
		target = "in " + item.Program
	}
	return SavedBringBackResult{
		OK:      true,
		Mode:    mode,
		Summary: fmt.Sprintf("Ready to bring back %q %s", item.Name, target),
		Detail:  SavedBringBackSafetyNotice + " " + SavedRestoreFilesNote,
	}
}

func (u *UI) attachLiveCellView(v *SavedItemView, it sessionbackup.SavedItem) {
	if u == nil || v == nil || it.Kind != sessionbackup.KindCell {
		return
	}
	live := u.checkLiveCellStatus(context.Background(), it)
	if live.Running && strings.TrimSpace(live.LiveHost) != "" {
		v.LiveRunning = true
		v.LiveHost = strings.TrimSpace(live.LiveHost)
		v.LiveOnLabel = "Live on: " + v.LiveHost
	}
}

// CheckLiveCellStatus queries where a saved cell is currently running right now,
// independently of the backup's ComputerName ("Saved from").
func (u *UI) CheckLiveCellStatus(id string) LiveCellStatus {
	if !SavedBackupUIEnabled {
		return LiveCellStatus{
			Checked:   false,
			Running:   false,
			Reachable: false,
			Message:   ErrMsgSavedBackupDisabled,
		}
	}
	cat := u.savedCatalogRef()
	item, err := cat.Get(id)
	if err != nil {
		return LiveCellStatus{
			Checked:   true,
			Running:   false,
			Reachable: false,
			Message:   "Could not find this saved copy to check its live status.",
		}
	}
	return u.checkLiveCellStatus(context.Background(), item)
}
