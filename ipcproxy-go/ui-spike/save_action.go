package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func readProtectedSourceFile(path string, maxBytes int64) ([]byte, error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = sessionbackup.MaxSnapshotFileBytes
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

// SaveActionResult is returned to the UI when a user saves a cell or open chat.
type SaveActionResult struct {
	OK            bool   `json:"ok"`
	Kind          string `json:"kind"`
	Target        string `json:"target"`
	SnapshotID    string `json:"snapshot_id,omitempty"`
	SavedAt       string `json:"saved_at,omitempty"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
	FilePath      string `json:"file_path,omitempty"`
	Cancelled     bool   `json:"cancelled,omitempty"`
	Message       string `json:"message"`
	PrivacyNotice string `json:"privacy_notice"`
	Error         string `json:"error,omitempty"`
}

// SaveRedactionPreview summarizes what recognised keys or tokens will be removed
// before saving a copy to the Private library. It never returns raw secret text.
type SaveRedactionPreview struct {
	OK              bool   `json:"ok"`
	Kind            string `json:"kind"`
	Target          string `json:"target"`
	FilesScanned    int    `json:"files_scanned"`
	SecretsDetected int    `json:"secrets_detected"`
	Summary         string `json:"summary"`
	PrivacyNotice   string `json:"privacy_notice"`
}

const (
	protectedFileFormatV1   = "a4sx.protected-file/1"
	protectedFileKDF        = "pbkdf2-sha256"
	protectedFileIterations = 600000
	redactionPreviewMaxFile = 4 * 1024 * 1024
	saveChatFailedMsg       = "This chat couldn't be saved"
	protectedFileNoSpaceMsg = "There isn't enough free space on this drive to save the protected file. Free up some room and try again."
)

// ProtectedFileRestoreResult is returned when decrypting a .a4sx-backup file into a new private folder.
type ProtectedFileRestoreResult struct {
	OK          bool     `json:"ok"`
	OutputDir   string   `json:"output_dir,omitempty"`
	Files       []string `json:"files,omitempty"`
	Target      string   `json:"target,omitempty"`
	SavedAt     string   `json:"saved_at,omitempty"`
	Message     string   `json:"message,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type protectedFileEnvelope struct {
	Format        string `json:"format"`
	KDF           string `json:"kdf"`
	Iterations    int    `json:"iterations"`
	SaltB64       string `json:"salt_b64"`
	NonceB64      string `json:"nonce_b64"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

type protectedFilePayload struct {
	Format   string                 `json:"format"`
	Kind     string                 `json:"kind"`
	SavedAt  string                 `json:"saved_at"`
	Metadata sessionbackup.Metadata `json:"metadata"`
	Files    []protectedFileEntry   `json:"files"`
}

type protectedFileEntry struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// uiSaveAction owns the lazy-initialized daily auto-save scheduler and test hooks for UI.
type uiSaveAction struct {
	mu               sync.Mutex
	scheduler        *sessionbackup.DailyAutoSave
	nowFn            func() time.Time
	historyFilesFn   func(cellName, sessionID, cwd string) []string
	spaceChecker     sessionbackup.DiskSpaceChecker
	saveFileDialogFn      func(defaultName string) (string, error)
	progressFn            func(sessionbackup.SaveProgress)
	maxProtectedFileBytes int64
}

var loadSnapshotSummaryFn = sessionbackup.LoadTurnSummaryFromSnapshot

// setSaveProgressListener registers a non-blocking callback for large save progress updates (Go-only, not bound to page).
func (u *UI) setSaveProgressListener(fn func(sessionbackup.SaveProgress)) {
	st := u.saveActionState()
	st.mu.Lock()
	st.progressFn = fn
	st.mu.Unlock()
}

func (u *UI) emitSaveProgress(p sessionbackup.SaveProgress) {
	if u == nil {
		return
	}
	st := u.saveActionState()
	st.mu.Lock()
	fn := st.progressFn
	st.mu.Unlock()
	if fn != nil {
		fn(p)
	}
	if u.app != nil && u.app.Event != nil {
		u.app.Event.Emit("save:progress", p)
	}
}

func (u *UI) saveActionState() *uiSaveAction {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.saveAction == nil {
		u.saveAction = &uiSaveAction{}
	}
	return u.saveAction
}

func (u *UI) savedSessionsDir() string {
	return u.savedCatalogRef().SnapshotsDir()
}

func (u *UI) dailyAutoSaver() *sessionbackup.DailyAutoSave {
	st := u.saveActionState()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.scheduler == nil {
		opts := []sessionbackup.DailyAutoSaveOption{
			sessionbackup.WithCatalog(u.savedCatalogRef()),
		}
		if st.nowFn != nil {
			opts = append(opts, sessionbackup.WithNowFn(st.nowFn))
		}
		if st.spaceChecker != nil {
			opts = append(opts, sessionbackup.WithDiskSpaceChecker(st.spaceChecker))
		}
		st.scheduler = sessionbackup.NewDailyAutoSave(
			u.statePrefsDir(),
			u.savedSessionsDir(),
			u.enumerateOwnedCellRequests,
			opts...,
		)
	}
	return st.scheduler
}

// SavedBackupUIEnabled is the single switch gating Saved, backup, restore, and daily auto-save
// UI and timer. OFF: it isn't finished.
const SavedBackupUIEnabled = false

// ErrMsgSavedBackupDisabled is returned by Saved, backup, restore, delete, and daily auto-save
// bound RPCs while SavedBackupUIEnabled is false.
const ErrMsgSavedBackupDisabled = "not available in this version"

// SavedBackupEnabled reports whether Saved, backup, restore, and daily auto-save are enabled.
func (u *UI) SavedBackupEnabled() bool {
	return SavedBackupUIEnabled
}

// tickDailyAutoSave triggers a non-blocking daily auto-save check when snapshots refresh.
// If SavedBackupUIEnabled or daily auto-save is OFF (the default), this is a cheap no-op.
func (u *UI) tickDailyAutoSave(_ status.Snapshot) {
	if !SavedBackupUIEnabled || u == nil {
		return
	}
	sched := u.dailyAutoSaver()
	if !sched.Enabled() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, _ = sched.Tick(ctx)
	}()
}

// DailyAutoSaveStatus returns the current opt-in daily auto-save toggle state and honest notice.
func (u *UI) DailyAutoSaveStatus() sessionbackup.AutoSaveStatus {
	if u == nil {
		return sessionbackup.AutoSaveStatus{
			Enabled:       false,
			Label:         sessionbackup.AutoSaveLabel,
			Hint:          sessionbackup.AutoSaveHint,
			PrivacyNotice: sessionbackup.PrivacyNotice,
		}
	}
	return u.dailyAutoSaver().Status()
}

// GetDailyAutoSaveStatus returns the current daily auto-save status including the
// persisted LastAutoSaveStatus, LastAttemptAt, LastSuccessAt, and LastError fields.
func (u *UI) GetDailyAutoSaveStatus() sessionbackup.AutoSaveStatus {
	return u.DailyAutoSaveStatus()
}

// SetDailyAutoSave toggles once-a-day automatic private saving of owned cells and persists the setting.
func (u *UI) SetDailyAutoSave(enabled bool) sessionbackup.AutoSaveStatus {
	if !SavedBackupUIEnabled {
		return sessionbackup.AutoSaveStatus{
			Enabled:            false,
			Label:              sessionbackup.AutoSaveLabel,
			Hint:               sessionbackup.AutoSaveHint,
			PrivacyNotice:      sessionbackup.PrivacyNotice,
			LastError:          ErrMsgSavedBackupDisabled,
			LastAutoSaveStatus: ErrMsgSavedBackupDisabled,
		}
	}
	if u == nil {
		return sessionbackup.AutoSaveStatus{
			Enabled:       false,
			Label:         sessionbackup.AutoSaveLabel,
			Hint:          sessionbackup.AutoSaveHint,
			PrivacyNotice: sessionbackup.PrivacyNotice,
		}
	}
	st, err := u.dailyAutoSaver().SetEnabled(enabled)
	if err != nil {
		st.LastError = sessionbackup.PlainAutoSaveError(err)
		st.LastAutoSaveStatus = st.LastError
	}
	return st
}

// SaveCell saves a private, secret-free snapshot of one owned local cell without disturbing it.
func (u *UI) SaveCell(cellName string) SaveActionResult {
	if !SavedBackupUIEnabled {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindCell,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         ErrMsgSavedBackupDisabled,
		}
	}
	name := strings.TrimSpace(cellName)
	if name == "" {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindCell,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         "Choose a cell to save.",
		}
	}

	snap := u.currentSnapshot()
	req, ok := u.buildOwnedCellRequest(snap, name)
	if !ok {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindCell,
			Target:        name,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         "You can only save your own cells on this computer.",
		}
	}

	if len(req.ConversationFiles) == 0 && len(req.SourceDirs) == 0 {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindCell,
			Target:        name,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         "Could not find a conversation file for this cell, so nothing was saved.",
		}
	}

	requiredBytes := sessionbackup.EstimateSnapshotBytes(req.ConversationFiles, req.SourceDirs, req.InlineHistory)
	if err := sessionbackup.CheckFreeSpace(u.savedSessionsDir(), requiredBytes, u.saveActionState().spaceChecker); err != nil {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindCell,
			Target:        name,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         sessionbackup.HumanMessage(err),
		}
	}

	res, err := sessionbackup.SaveCellSnapshot(req)
	if err != nil {
		errMsg := "Could not save this cell right now."
		var fe *sessionbackup.FailureError
		switch {
		case errors.Is(err, sessionbackup.ErrNotOwned):
			errMsg = "You can only save your own cells on this computer."
		case errors.As(err, &fe) || sessionbackup.IsNoSpaceError(err):
			errMsg = sessionbackup.HumanMessage(err)
		}
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindCell,
			Target:        name,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         errMsg,
		}
	}

	return SaveActionResult{
		OK:            true,
		Kind:          sessionbackup.KindCell,
		Target:        name,
		SnapshotID:    res.ID,
		SavedAt:       res.Manifest.SavedAt,
		SizeBytes:     res.Manifest.SizeBytes,
		Message:       fmt.Sprintf("Saved %q privately on this computer.", name),
		PrivacyNotice: sessionbackup.PrivacyNotice,
	}
}

// SaveChat saves a private, secret-free snapshot of one open local chat without disturbing it.
func (u *UI) SaveChat(sessionID string) SaveActionResult {
	if !SavedBackupUIEnabled {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         ErrMsgSavedBackupDisabled,
		}
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         "Choose an open chat to save.",
		}
	}

	snap := u.currentSnapshot()
	var matched *status.Session
	for i := range snap.Sessions {
		if strings.TrimSpace(snap.Sessions[i].SessionID) == sid {
			matched = &snap.Sessions[i]
			break
		}
	}
	if matched == nil {
		// Fall back to saving a closed / disk-only chat strictly by exact SessionID.
		return u.saveClosedChatBySessionID(snap, sid)
	}

	chatName := strings.TrimSpace(matched.Name)
	if chatName == "" {
		if len(sid) > 8 {
			chatName = sid[:8]
		} else {
			chatName = sid
		}
	}

	program := firstNonEmpty(matched.Harness, matched.Entrypoint)
	files := u.resolveChatTranscriptFiles(program, matched.Cell, sid, matched.Cwd, "")
	return u.saveChatFiles(snap, sid, matched.Name, program, matched.Cell, matched.Mesh, matched.Cwd, files, nil)
}

// PreviewSaveRedaction scans the target's conversation files in memory and reports
// how many lines contain recognised keys or tokens that will be removed before saving
// to the Private library. It writes nothing to disk and never returns raw secret text.
func (u *UI) PreviewSaveRedaction(kind, target string) SaveRedactionPreview {
	if !SavedBackupUIEnabled {
		return SaveRedactionPreview{
			OK:            false,
			Kind:          strings.ToLower(strings.TrimSpace(kind)),
			Target:        strings.TrimSpace(target),
			Summary:       ErrMsgSavedBackupDisabled,
			PrivacyNotice: sessionbackup.PrivacyNotice,
		}
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	t := strings.TrimSpace(target)
	out := SaveRedactionPreview{
		OK:            true,
		Kind:          k,
		Target:        t,
		PrivacyNotice: sessionbackup.PrivacyNotice,
	}
	if t == "" {
		out.Summary = "Pre-save check: Recognised keys and tokens are blacked out before saving. Check before you rely on that."
		return out
	}

	snap := u.currentSnapshot()
	var files []string
	var inline []byte
	switch k {
	case "cell":
		if req, ok := u.buildOwnedCellRequest(snap, t); ok {
			files = req.ConversationFiles
			inline = req.InlineHistory
		}
	default:
		for i := range snap.Sessions {
			if strings.TrimSpace(snap.Sessions[i].SessionID) == t {
				m := &snap.Sessions[i]
				program := firstNonEmpty(m.Harness, m.Entrypoint)
				files = u.resolveConversationFiles(program, m.Cell, t, m.Cwd)
				inline = u.buildInlineChatMetadataJSONL(m)
				break
			}
		}
	}

	secretsDetected := 0
	filesScanned := 0
	scanText := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			if line == "" {
				continue
			}
			if sessionbackup.StripSecrets(line) != line {
				secretsDetected++
			}
		}
	}
	for _, fp := range files {
		f, err := os.Open(fp)
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(f, redactionPreviewMaxFile))
		_ = f.Close()
		if err != nil {
			continue
		}
		filesScanned++
		scanText(string(b))
	}
	if len(inline) > 0 {
		scanText(string(inline))
	}

	out.FilesScanned = filesScanned
	out.SecretsDetected = secretsDetected
	switch {
	case secretsDetected == 1:
		out.Summary = "Pre-save check: 1 recognised key or token will be blacked out before saving. Names and folder paths are checked too."
	case secretsDetected > 1:
		out.Summary = fmt.Sprintf("Pre-save check: %d recognised keys or tokens will be blacked out before saving. Names and folder paths are checked too.", secretsDetected)
	default:
		out.Summary = "Pre-save check: No recognised keys or tokens spotted. Check before you rely on that — passwords written in chat stay in it."
	}
	return out
}

// SaveProtectedFile saves an exact local copy (preserving original names and folder paths,
// excluding a4sx keys, program sign-ins, and project files) encrypted with the user's password.
// The password is never logged, stored, or echoed back in any response.
func (u *UI) SaveProtectedFile(kind, target, password, outPath string) SaveActionResult {
	if !SavedBackupUIEnabled {
		return SaveActionResult{
			OK:            false,
			Kind:          strings.ToLower(strings.TrimSpace(kind)),
			Target:        strings.TrimSpace(target),
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         ErrMsgSavedBackupDisabled,
		}
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	t := strings.TrimSpace(target)
	if t == "" {
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         "Choose a chat or cell to save.",
		}
	}
	if password == "" {
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        t,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         "Enter a password to lock this file.",
		}
	}

	snap := u.currentSnapshot()
	var meta sessionbackup.Metadata
	var files []string
	var inline []byte
	var displayName string

	switch k {
	case "cell":
		req, ok := u.buildOwnedCellRequest(snap, t)
		if !ok {
			return SaveActionResult{
				OK:            false,
				Kind:          sessionbackup.KindCell,
				Target:        t,
				PrivacyNotice: sessionbackup.PrivacyNotice,
				Error:         "You can only save your own cells on this computer.",
			}
		}
		meta = req.Metadata
		files = req.ConversationFiles
		inline = req.InlineHistory
		displayName = t
	default:
		k = sessionbackup.KindSession
		var matched *status.Session
		for i := range snap.Sessions {
			if strings.TrimSpace(snap.Sessions[i].SessionID) == t {
				matched = &snap.Sessions[i]
				break
			}
		}
		if matched == nil {
			return SaveActionResult{
				OK:            false,
				Kind:          sessionbackup.KindSession,
				Target:        t,
				PrivacyNotice: sessionbackup.PrivacyNotice,
				Error:         "That open chat is no longer available on this computer.",
			}
		}
		displayName = strings.TrimSpace(matched.Name)
		if displayName == "" {
			displayName = t
		}
		program := firstNonEmpty(matched.Harness, matched.Entrypoint)
		files = u.resolveConversationFiles(program, matched.Cell, t, matched.Cwd)
		inline = u.buildInlineChatMetadataJSONL(matched)
		meta = sessionbackup.Metadata{
			Name:      displayName,
			Program:   program,
			Computer:  snap.Host,
			CellName:  matched.Cell,
			SessionID: t,
			Mesh:      matched.Mesh,
			Cwd:       matched.Cwd,
		}
	}

	dest := strings.TrimSpace(outPath)
	if dest == "" {
		defaultName := sanitizeProtectedFileName(displayName) + ".a4sx-backup"
		dialogFn := u.saveActionState().saveFileDialogFn
		if dialogFn == nil {
			dialogFn = u.defaultSaveProtectedFileDialog
		}
		chosen, err := dialogFn(defaultName)
		if err != nil {
			return SaveActionResult{
				OK:            false,
				Kind:          k,
				Target:        displayName,
				PrivacyNotice: sessionbackup.PrivacyNotice,
				Error:         "Could not open the save file dialog.",
			}
		}
		dest = strings.TrimSpace(chosen)
		if dest == "" {
			return SaveActionResult{
				OK:            false,
				Kind:          k,
				Target:        displayName,
				Cancelled:     true,
				PrivacyNotice: sessionbackup.PrivacyNotice,
			}
		}
	}

	now := time.Now().UTC()
	if fn := u.saveActionState().nowFn; fn != nil {
		now = fn().UTC()
	}
	meta.SavedAt = now

	limitBytes := int64(sessionbackup.MaxLocalSavedCopyBytes)
	if u.saveActionState().maxProtectedFileBytes > 0 {
		limitBytes = u.saveActionState().maxProtectedFileBytes
	}
	sources, unreadable, tooLargeErr := inspectProtectedSources(files, int64(len(inline)), limitBytes)
	if tooLargeErr != "" {
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         tooLargeErr,
		}
	}
	if len(unreadable) > 0 {
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         fmt.Sprintf("Could not read %s, so the protected file was not saved.", strings.Join(unreadable, ", ")),
		}
	}

	destDir := filepath.Dir(dest)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		msg := "Could not create the folder for this file."
		if sessionbackup.IsNoSpaceError(err) {
			msg = protectedFileNoSpaceMsg
		}
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         msg,
		}
	}
	outFile, err := os.CreateTemp(destDir, ".a4sx-backup-*.tmp")
	if err != nil {
		msg := "Could not write the protected file to that location."
		if sessionbackup.IsNoSpaceError(err) {
			msg = protectedFileNoSpaceMsg
		}
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         msg,
		}
	}
	tmpFile := outFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpFile)
		}
	}()
	_ = outFile.Chmod(0o600)

	streamMeta := protectedFileStreamMeta{
		Format:   protectedFileFormatV2,
		Kind:     k,
		SavedAt:  now.Format(time.RFC3339),
		Metadata: meta,
	}
	writtenBytes, err := writeProtectedFileV2Stream(outFile, streamMeta, sources, inline, password)
	if err != nil {
		_ = outFile.Close()
		msg := "Could not lock the protected file right now."
		if sessionbackup.IsNoSpaceError(err) {
			msg = protectedFileNoSpaceMsg
		}
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         msg,
		}
	}
	if err := outFile.Sync(); err != nil {
		_ = outFile.Close()
		msg := "Could not write the protected file to that location."
		if sessionbackup.IsNoSpaceError(err) {
			msg = protectedFileNoSpaceMsg
		}
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         msg,
		}
	}
	if err := outFile.Close(); err != nil {
		msg := "Could not finish saving the protected file."
		if sessionbackup.IsNoSpaceError(err) {
			msg = protectedFileNoSpaceMsg
		}
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         msg,
		}
	}
	if err := os.Rename(tmpFile, dest); err != nil {
		msg := "Could not finish saving the protected file."
		if sessionbackup.IsNoSpaceError(err) {
			msg = protectedFileNoSpaceMsg
		}
		return SaveActionResult{
			OK:            false,
			Kind:          k,
			Target:        displayName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         msg,
		}
	}
	committed = true

	return SaveActionResult{
		OK:            true,
		Kind:          k,
		Target:        displayName,
		SavedAt:       now.Format(time.RFC3339),
		SizeBytes:     writtenBytes,
		FilePath:      dest,
		Message:       fmt.Sprintf("Saved protected file to %s. Only your password opens it.", dest),
		PrivacyNotice: sessionbackup.PrivacyNotice,
	}
}

// RestoreProtectedFile decrypts a .a4sx-backup file into a brand-new private folder inside
// destParent, never writing to the paths stored inside the archive and removing any partial
// output if decryption fails.
func (u *UI) restoreProtectedFile(srcPath, password, destParent string) ProtectedFileRestoreResult {
	if !SavedBackupUIEnabled {
		return ProtectedFileRestoreResult{OK: false, Error: ErrMsgSavedBackupDisabled}
	}
	src := strings.TrimSpace(srcPath)
	if src == "" {
		return ProtectedFileRestoreResult{OK: false, Error: "Choose a protected saved file to open."}
	}
	if password == "" {
		return ProtectedFileRestoreResult{OK: false, Error: "Enter the password for this protected file."}
	}
	meta, outDir, files, err := extractProtectedFileSafely(src, password, strings.TrimSpace(destParent))
	if err != nil {
		msg := "Could not open the protected file. Check the password and try again."
		if sessionbackup.IsNoSpaceError(err) {
			msg = "There isn't enough free space on this drive to open the protected file. Free up some room and try again."
		}
		return ProtectedFileRestoreResult{OK: false, Error: msg}
	}
	return ProtectedFileRestoreResult{
		OK:        true,
		OutputDir: outDir,
		Files:     files,
		Target:    meta.Metadata.Name,
		SavedAt:   meta.SavedAt,
		Message:   fmt.Sprintf("Opened protected file into %s.", outDir),
	}
}

func (u *UI) defaultSaveProtectedFileDialog(defaultName string) (string, error) {
	if u == nil || u.app == nil || u.app.Dialog == nil {
		return "", errors.New("save dialog unavailable")
	}
	return u.app.Dialog.SaveFile().
		SetFilename(defaultName).
		AddFilter("a4sx protected saved file", "*.a4sx-backup").
		SetMessage("Save protected file").
		PromptForSingleSelection()
}

func sanitizeProtectedFileName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "chat-backup"
	}
	return s
}

func encryptProtectedFilePayload(plain []byte, password string) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, protectedFileIterations, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	env := protectedFileEnvelope{
		Format:        protectedFileFormatV1,
		KDF:           protectedFileKDF,
		Iterations:    protectedFileIterations,
		SaltB64:       base64.StdEncoding.EncodeToString(salt),
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
	}
	return json.MarshalIndent(env, "", "  ")
}

func (u *UI) currentSnapshot() status.Snapshot {
	if u == nil {
		return status.Snapshot{}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.snap != nil {
		return *u.snap
	}
	return status.Snapshot{}
}

func (u *UI) enumerateOwnedCellRequests(_ context.Context) ([]sessionbackup.CellSnapshotRequest, error) {
	snap := u.currentSnapshot()
	cells := extractLocalCells(snap.Cells)
	reqs := make([]sessionbackup.CellSnapshotRequest, 0, len(cells))
	for _, c := range cells {
		name := stringField(c, "name")
		if name == "" {
			continue
		}
		if req, ok := u.buildOwnedCellRequest(snap, name); ok {
			reqs = append(reqs, req)
		}
	}
	return reqs, nil
}

func (u *UI) buildOwnedCellRequest(snap status.Snapshot, cellName string) (sessionbackup.CellSnapshotRequest, bool) {
	var cellMap map[string]any
	for _, c := range extractLocalCells(snap.Cells) {
		if strings.EqualFold(stringField(c, "name"), cellName) {
			cellMap = c
			break
		}
	}
	if cellMap == nil {
		return sessionbackup.CellSnapshotRequest{}, false
	}

	ps := snap.Proxies[cellName]
	var attached *status.Session
	for i := range snap.Sessions {
		if strings.EqualFold(strings.TrimSpace(snap.Sessions[i].Cell), cellName) {
			attached = &snap.Sessions[i]
			break
		}
	}

	program := firstNonEmpty(ps.Harness, stringField(cellMap, "harness"))
	cwd := ""
	sid := ""
	if attached != nil {
		program = firstNonEmpty(program, attached.Harness, attached.Entrypoint)
		cwd = attached.Cwd
		sid = attached.SessionID
	}

	wakeMode := strings.TrimSpace(ps.WakeMode)
	autoWake := false
	if wp, ok := snap.WakePrompts[cellName]; ok {
		autoWake = strings.EqualFold(strings.TrimSpace(wp.AutoWakeState), "on")
	}
	autostart := strings.EqualFold(strings.TrimSpace(snap.RebootRecovery[cellName]), "yes")

	files := u.resolveConversationFiles(program, cellName, sid, cwd)

	ownedByMe := true
	if raw, exists := cellMap["owned_by_me"]; exists {
		if b, ok := raw.(bool); ok && !b {
			ownedByMe = false
		}
	}
	if !ownedByMe {
		return sessionbackup.CellSnapshotRequest{}, false
	}

	meID := extractCurrentUserID(snap.Me)
	ownerID := stringField(cellMap, "owner_id")
	if ownerID == "" {
		ownerID = meID
	}
	if meID != "" && ownerID != "" && !strings.EqualFold(ownerID, meID) {
		return sessionbackup.CellSnapshotRequest{}, false
	}

	return sessionbackup.CellSnapshotRequest{
		BackupRoot:        u.savedSessionsDir(),
		Catalog:           u.savedCatalogRef(),
		OwnedByMe:         ownedByMe,
		OwnerID:           ownerID,
		CurrentUserID:     meID,
		ConversationFiles: files,
		InlineHistory:     u.buildInlineCellSnapshotJSONL(cellName, attached),
		NowFn:             u.saveActionState().nowFn,
		Metadata: sessionbackup.Metadata{
			Name:      cellName,
			Program:   program,
			Computer:  snap.Host,
			CellName:  cellName,
			SessionID: sid,
			Mesh:      firstNonEmpty(stringField(cellMap, "mesh_name"), stringField(cellMap, "mesh_id")),
			Cwd:       cwd,
			WakeMode:  wakeMode,
			AutoWake:  autoWake,
			Autostart: autostart,
		},
	}, true
}

func (u *UI) saveClosedChatBySessionID(snap status.Snapshot, sid string) SaveActionResult {
	var matched *sessionbackup.SidebarChat
	scanOpts := sessionbackup.ScanLocalChatsOptions{}
	if u != nil && u.sidebarScanOptsFn != nil {
		scanOpts = u.sidebarScanOptsFn()
	}
	if sidebarScanLocalChatsFn != nil {
		if scanned, err := sidebarScanLocalChatsFn(scanOpts); err == nil {
			for i := range scanned {
				if strings.TrimSpace(scanned[i].ID) == sid {
					cp := scanned[i]
					matched = &cp
					break
				}
			}
		}
	}
	if matched == nil {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			Target:        sid,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         saveChatFailedMsg,
		}
	}

	program, _ := sidebarCanonicalProgram(matched.Program)
	files := u.resolveChatTranscriptFiles(program, "", sid, matched.FolderPath, matched.HistoryPath)
	return u.saveChatFiles(snap, sid, matched.Title, program, "", "", matched.FolderPath, files, nil)
}

func (u *UI) saveChatItemFromDisk(item SidebarChatItem) SaveActionResult {
	sid := strings.TrimSpace(item.SessionID)
	if sid == "" {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         sidebarUnmatchedChatMsg,
		}
	}
	snap := u.currentSnapshot()
	for i := range snap.Sessions {
		if strings.TrimSpace(snap.Sessions[i].SessionID) == sid {
			matched := &snap.Sessions[i]
			program := firstNonEmpty(matched.Harness, matched.Entrypoint, item.Program, item.Harness)
			files := u.resolveChatTranscriptFiles(program, matched.Cell, sid, firstNonEmpty(matched.Cwd, item.Folder), item.HistoryPath)
			return u.saveChatFiles(snap, sid, firstNonEmpty(matched.Name, item.Title), program, matched.Cell, matched.Mesh, firstNonEmpty(matched.Cwd, item.Folder), files, nil)
		}
	}
	program := firstNonEmpty(item.Program, item.Harness)
	files := u.resolveChatTranscriptFiles(program, item.CellName, sid, item.Folder, item.HistoryPath)
	if len(files) == 0 {
		return u.saveClosedChatBySessionID(snap, sid)
	}
	return u.saveChatFiles(snap, sid, item.Title, program, item.CellName, item.MeshID, item.Folder, files, nil)
}

func (u *UI) resolveChatTranscriptFiles(program, cellName, sessionID, cwd, hintHistoryPath string) []string {
	filterExisting := func(cands []string) []string {
		out := make([]string, 0, len(cands))
		seen := make(map[string]bool, len(cands))
		for _, p := range cands {
			p = strings.TrimSpace(p)
			if p == "" || seen[p] {
				continue
			}
			fi, err := os.Stat(p)
			if err != nil || fi.IsDir() {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
		return out
	}

	if hp := strings.TrimSpace(hintHistoryPath); hp != "" {
		if found := filterExisting([]string{hp}); len(found) > 0 {
			return found
		}
	}
	if found := filterExisting(u.resolveConversationFiles(program, cellName, sessionID, cwd)); len(found) > 0 {
		return found
	}
	// Resolve by exact SessionID using the same local chat scanner as closed chats.
	if sidebarScanLocalChatsFn != nil && strings.TrimSpace(sessionID) != "" {
		scanOpts := sessionbackup.ScanLocalChatsOptions{}
		if u != nil && u.sidebarScanOptsFn != nil {
			scanOpts = u.sidebarScanOptsFn()
		}
		if scanned, err := sidebarScanLocalChatsFn(scanOpts); err == nil {
			wantID := strings.TrimSpace(sessionID)
			for i := range scanned {
				if strings.TrimSpace(scanned[i].ID) == wantID {
					if hp := strings.TrimSpace(scanned[i].HistoryPath); hp != "" {
						if found := filterExisting([]string{hp}); len(found) > 0 {
							return found
						}
					}
					break
				}
			}
		}
	}
	return nil
}

// verifySavedChatSnapshot opens a finished copy once more the way "Bring back" does. The saver has already
// compared every message of a JSON Lines history while it wrote it (SavedFile.Turns); the original isn't read
// again, because an open chat goes on during saving.
func verifySavedChatSnapshot(res sessionbackup.SnapshotResult) error {
	sum, err := loadSnapshotSummaryFn(res.PrimaryHistoryPath)
	if err != nil {
		return fmt.Errorf("saved snapshot unreadable: %w", err)
	}
	if sum.Count == 0 {
		return errors.New("saved snapshot holds no messages")
	}
	for _, f := range res.Manifest.Files {
		if f.Turns > 0 && filepath.Join(res.Dir, filepath.FromSlash(f.RelPath)) == filepath.Clean(res.PrimaryHistoryPath) && f.Turns != sum.Count {
			return fmt.Errorf("message count mismatch: written=%d read=%d", f.Turns, sum.Count)
		}
	}
	return nil
}

func (u *UI) saveChatFiles(snap status.Snapshot, sid, rawName, program, cellName, mesh, cwd string, files []string, _ []byte) SaveActionResult {
	chatName := strings.TrimSpace(rawName)
	if chatName == "" {
		if len(sid) > 8 {
			chatName = sid[:8]
		} else {
			chatName = sid
		}
	}

	// Never save a stub when the real transcript file cannot be found on disk.
	var realFiles []string
	for _, fp := range files {
		fp = strings.TrimSpace(fp)
		if fp == "" {
			continue
		}
		fi, err := os.Stat(fp)
		if err != nil || fi.IsDir() {
			continue
		}
		realFiles = append(realFiles, fp)
	}
	if len(realFiles) == 0 {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			Target:        chatName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         saveChatFailedMsg,
		}
	}

	requiredBytes := sessionbackup.EstimateSnapshotBytes(realFiles, nil, nil)
	if err := sessionbackup.CheckFreeSpace(u.savedSessionsDir(), requiredBytes, u.saveActionState().spaceChecker); err != nil {
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			Target:        chatName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         sessionbackup.HumanMessage(err),
		}
	}

	u.emitSaveProgress(sessionbackup.SaveProgress{Phase: "preparing", BytesDone: 0, TotalBytes: int64(requiredBytes), Percent: 0})

	meID := extractCurrentUserID(snap.Me)
	res, err := sessionbackup.SaveChatSnapshot(sessionbackup.ChatSnapshotRequest{
		BackupRoot:        u.savedSessionsDir(),
		Catalog:           u.savedCatalogRef(),
		OwnedByMe:         true,
		OwnerID:           meID,
		CurrentUserID:     meID,
		ConversationFiles: realFiles,
		InlineHistory:     nil,
		NowFn:             u.saveActionState().nowFn,
		OnProgress:        u.emitSaveProgress,
		Metadata: sessionbackup.Metadata{
			Name:      chatName,
			Program:   program,
			Computer:  snap.Host,
			CellName:  cellName,
			SessionID: sid,
			Mesh:      mesh,
			Cwd:       cwd,
		},
	})
	if err != nil {
		errMsg := saveChatFailedMsg
		var fe *sessionbackup.FailureError
		if errors.As(err, &fe) || sessionbackup.IsNoSpaceError(err) {
			errMsg = sessionbackup.HumanMessage(err)
		}
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			Target:        chatName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         errMsg,
		}
	}

	u.emitSaveProgress(sessionbackup.SaveProgress{Phase: "verifying", BytesDone: res.Manifest.SizeBytes, TotalBytes: res.Manifest.SizeBytes, Percent: 95})

	if err := verifySavedChatSnapshot(res); err != nil {
		_ = u.savedCatalogRef().Delete(res.ID, true)
		_ = os.RemoveAll(res.Dir)
		return SaveActionResult{
			OK:            false,
			Kind:          sessionbackup.KindSession,
			Target:        chatName,
			PrivacyNotice: sessionbackup.PrivacyNotice,
			Error:         saveChatFailedMsg,
		}
	}

	u.emitSaveProgress(sessionbackup.SaveProgress{Phase: "done", BytesDone: res.Manifest.SizeBytes, TotalBytes: res.Manifest.SizeBytes, Percent: 100})

	return SaveActionResult{
		OK:            true,
		Kind:          sessionbackup.KindSession,
		Target:        chatName,
		SnapshotID:    res.ID,
		SavedAt:       res.Manifest.SavedAt,
		SizeBytes:     res.Manifest.SizeBytes,
		Message:       fmt.Sprintf("Saved %q privately on this computer.", chatName),
		PrivacyNotice: sessionbackup.PrivacyNotice,
	}
}

func (u *UI) resolveConversationFiles(program, cellName, sessionID, cwd string) []string {
	if fn := u.saveActionState().historyFilesFn; fn != nil {
		return fn(cellName, sessionID, cwd)
	}
	return sessionbackup.DiscoverConversationFiles(program, sessionID, cwd, nil)
}

func (u *UI) buildInlineChatMetadataJSONL(sess *status.Session) []byte {
	if sess == nil {
		return nil
	}
	rec := map[string]any{
		"type":       "chat_state",
		"session_id": sess.SessionID,
		"name":       sess.Name,
		"program":    firstNonEmpty(sess.Harness, sess.Entrypoint),
		"cell":       sess.Cell,
		"mesh":       sess.Mesh,
		"cwd":        sess.Cwd,
		"live":       sess.Live,
		"status":     sess.Status,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return nil
	}
	return append(b, '\n')
}

func (u *UI) buildInlineCellSnapshotJSONL(cellName string, sess *status.Session) []byte {
	rec := map[string]any{
		"type": "cell_state",
		"cell": cellName,
	}
	if sess != nil {
		rec["session_id"] = sess.SessionID
		rec["name"] = sess.Name
		rec["program"] = firstNonEmpty(sess.Harness, sess.Entrypoint)
		rec["cwd"] = sess.Cwd
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return nil
	}
	return append(b, '\n')
}

func extractLocalCells(raw any) []map[string]any {
	var list []any
	switch v := raw.(type) {
	case []any:
		list = v
	case map[string]any:
		if c, ok := v["cells"].([]any); ok {
			list = c
		}
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func extractCurrentUserID(me any) string {
	m, ok := me.(map[string]any)
	if !ok {
		return ""
	}
	for _, k := range []string{"account_id", "user_id", "id", "email"} {
		if s := stringField(m, k); s != "" {
			return s
		}
	}
	return ""
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
