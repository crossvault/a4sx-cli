package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	sidebarConsentFilename = "sidebar-cell-consent.json"
	sidebarHiddenFilename  = "sidebar-hidden.json"
	sidebarStateMaxBytes   = 64 * 1024

	// Plain-language copy for S4 sidebar launch, switch, open, and delete actions.
	SidebarFirstLaunchConsentTitle     = "Before starting your first cell"
	SidebarFirstLaunchConsentBody      = "A cell can receive messages from your mesh and reply on its own inside this folder. Your original chat stays untouched; you can stop the cell at any time."
	SidebarStopConfirmFmt              = "%s is currently running on %s. Only one copy of this cell can run at a time. Confirm to stop it before starting it in %s; your old chat stays untouched."
	SidebarStopFailedFmt               = "Could not stop %s on %s before switching (%v). No second copy has started, and your old chat stays untouched."
	SidebarMissingHistoryErr           = "No conversation history was found to carry over into this launch."
	SidebarLaunchFailedFmt             = "Could not start cell %q: %v. Your old chat stays untouched."
	SidebarOpenPlainFailedFmt          = "Could not open %s: %v. Your old chat stays untouched."
	SidebarOpenPlainNoProgramFmt       = "%s isn't installed on this computer."
	SidebarOpenPlainNoFolderErr        = "The folder for this chat wasn't found on this computer."
	SidebarOpenPlainAlreadyErr         = "This chat is already opening. Wait a moment and press Refresh."
	SidebarDeleteCellWhatGoes          = "The cell entry is removed from your sidebar and stopped if it is running."
	SidebarDeleteCellWhatStays         = "Your local chat history files, saved chats, and project folder stay untouched on this computer."
	SidebarDeleteCellWhatStaysNoBackup = "Your local chat history files and project folder stay untouched on this computer."
	SidebarDeleteChatWhatGoes          = "This chat is removed from your sidebar list."
	SidebarDeleteChatWhatStays         = "Your original chat history in the program, saved chats, and project folder stay untouched on this computer."
	SidebarDeleteChatWhatStaysNoBackup = "Your original chat history in the program and your project folder stay untouched on this computer."
	SidebarDeleteConfirmFmt            = "Remove %q from your sidebar? %s %s"
	SidebarDeleteMissingIDErr          = "Choose a chat before removing it from the sidebar."
	SidebarDeleteCellNotFoundErr       = "Couldn't find this cell any more, so nothing was stopped or removed."
	SidebarCellListUnreadErr           = "a4sx couldn't read which cells are running, so nothing was stopped or removed. Please try again in a moment."
	SidebarDeleteRemovedFmt            = "Removed %q from the sidebar."
	SidebarLauncherMissingFmt          = "%s cell launch requires the Python a4sx CLI (amdx.py)"
	SidebarAgyWinLauncherMissingFmt    = "%s cells on Windows need a4sx.exe, which wasn't found on this computer"
	SidebarAnyLauncherMissingErr       = "neither a native a4sx binary nor the Python a4sx CLI (amdx.py) was found on this computer"
	SidebarLaunchUnsupportedOSFmt      = "%s cells cannot be launched on %s yet"
	SidebarLaunchNoOwnCLIErr           = "a4sx is missing from the app or was changed, so no cell can be started: install the app again"
	SidebarLaunchAgyThereErr           = "a4sx can't start Antigravity cells from here. Open the chat in Antigravity instead."
	SidebarLaunchTwinErr               = "Another cell on this computer has the same name, and a4sx can't tell the two apart. Nothing was stopped or started."
	SidebarLaunchNoMeshFmt             = "%s needs a cell that is in a mesh, and this one isn't in one yet"
	SidebarLaunchStartingMsg           = "Starting…"
	SidebarLaunchNoFolderKnownFmt      = "a4sx can't find the folder %s last ran in. Run this in a terminal, in the folder you want: %s"
	SidebarLaunchNoFolderAllowFmt      = "a4sx can't find the folder %s last ran in. Choose \"Allow reduced isolation…\" for this cell, then try again: a4sx shows you the command to run."
	SidebarLaunchNotStartedErr         = "The cell hasn't started yet. Look in its window for the reason."

	defaultSidebarLaunchTimeout      = 30 * time.Second
	defaultSidebarLaunchPollInterval = 200 * time.Millisecond

	// allowNonClaudeCellLaunch gates launching Codex, Grok, and OpenCode as cells
	// on all OSes (windows, darwin, linux). Kept false for app-018 because the
	// 1.0.7 companion does not support non-Claude cell launches.
	allowNonClaudeCellLaunch = false
)

var errSidebarLaunchNotStarted = errors.New(SidebarLaunchNotStartedErr)

// SidebarCellExecRequest is passed to UI.launchCellFn (or the default `a4sx launch --cell` runner).
type SidebarCellExecRequest struct {
	CellName                  string   `json:"cell_name"`
	MeshID                    string   `json:"mesh_id,omitempty"`
	InstanceID                string   `json:"instance_id,omitempty"`
	Program                   string   `json:"program"`
	HarnessKey                string   `json:"harness_key"`
	SessionID                 string   `json:"session_id"`
	RestoredPath              string   `json:"restored_path"`
	WorkDir                   string   `json:"work_dir"`
	LaunchCommand             []string `json:"launch_command"`
	LocalLogin                bool     `json:"local_login,omitempty"`
	AcceptMacReducedIsolation bool     `json:"accept_mac_reduced_isolation,omitempty"`
}

// SidebarPlainExecRequest is passed to UI.openPlainFn (or the default plain program opener).
type SidebarPlainExecRequest struct {
	Program       string   `json:"program"`
	HarnessKey    string   `json:"harness_key"`
	SessionID     string   `json:"session_id"`
	RestoredPath  string   `json:"restored_path"`
	WorkDir       string   `json:"work_dir"`
	LaunchCommand []string `json:"launch_command"`
}

// SidebarLaunchResult is returned by UI.LaunchChatAsCell and UI.OpenChatPlain.
type SidebarLaunchResult struct {
	OK                              bool     `json:"ok"`
	Mode                            string   `json:"mode,omitempty"`
	Program                         string   `json:"program,omitempty"`
	HarnessKey                      string   `json:"harness_key,omitempty"`
	CellName                        string   `json:"cell_name,omitempty"`
	SessionID                       string   `json:"session_id,omitempty"`
	RestoredPath                    string   `json:"restored_path,omitempty"`
	CellSlotDir                     string   `json:"cell_slot_dir,omitempty"`
	TurnsRestored                   int      `json:"turns_restored,omitempty"`
	LaunchCommand                   []string `json:"launch_command,omitempty"`
	LimitationNote                  string   `json:"limitation_note,omitempty"`
	CrossProgram                    bool     `json:"cross_program,omitempty"`
	OldCellStopped                  bool     `json:"old_cell_stopped,omitempty"`
	OldChatPreserved                bool     `json:"old_chat_preserved"`
	NeedsFirstLaunchConsent         bool     `json:"needs_first_launch_consent,omitempty"`
	FirstLaunchConsentTitle         string   `json:"first_launch_consent_title,omitempty"`
	FirstLaunchConsentBody          string   `json:"first_launch_consent_body,omitempty"`
	NeedsMacReducedIsolationConsent bool     `json:"needs_mac_reduced_isolation_consent,omitempty"`
	MacReducedIsolationConsentTitle string   `json:"mac_reduced_isolation_consent_title,omitempty"`
	MacReducedIsolationConsentBody  string   `json:"mac_reduced_isolation_consent_body,omitempty"`
	NeedsStopConfirm                bool     `json:"needs_stop_confirm,omitempty"`
	RunningCellName                 string   `json:"running_cell_name,omitempty"`
	RunningHost                     string   `json:"running_host,omitempty"`
	Summary                         string   `json:"summary,omitempty"`
	Detail                          string   `json:"detail,omitempty"`
	Error                           string   `json:"error,omitempty"`
}

// SidebarDeleteResult is returned by UI.DeleteSidebarChat.
type SidebarDeleteResult struct {
	OK           bool   `json:"ok"`
	Deleted      bool   `json:"deleted,omitempty"`
	NeedsConfirm bool   `json:"needs_confirm,omitempty"`
	ChatID       string `json:"chat_id,omitempty"`
	Title        string `json:"title,omitempty"`
	IsCell       bool   `json:"is_cell,omitempty"`
	CellStopped  bool   `json:"cell_stopped,omitempty"`
	WhatGoes     string `json:"what_goes,omitempty"`
	WhatStays    string `json:"what_stays,omitempty"`
	ConfirmBody  string `json:"confirm_body,omitempty"`
	Summary      string `json:"summary,omitempty"`
	Error        string `json:"error,omitempty"`
}

type sidebarConsentState struct {
	Accepted   bool   `json:"accepted"`
	AcceptedAt string `json:"accepted_at,omitempty"`
}

type sidebarHiddenState struct {
	ChatIDs []string `json:"chat_ids"`
}

// HasCellLaunchConsent reports whether the user has already accepted the one-time
// explanation of what a cell may do.
func (u *UI) HasCellLaunchConsent() bool {
	if u == nil {
		return false
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	return readSidebarConsent(u.statePrefsDir()).Accepted
}

// AcceptCellLaunchConsent records that the user accepted the one-time cell launch consent.
func (u *UI) AcceptCellLaunchConsent() error {
	if u == nil {
		return errors.New("UI service unavailable")
	}
	u.sidebarConsentMu.Lock()
	defer u.sidebarConsentMu.Unlock()
	return writeSidebarConsent(u.statePrefsDir(), sidebarConsentState{
		Accepted:   true,
		AcceptedAt: u.savedNow().UTC().Format(time.RFC3339),
	})
}

func readSidebarConsent(dir string) sidebarConsentState {
	if strings.TrimSpace(dir) == "" {
		return sidebarConsentState{}
	}
	raw, err := readSmallRegularFile(filepath.Join(dir, sidebarConsentFilename), sidebarStateMaxBytes)
	if err != nil {
		return sidebarConsentState{}
	}
	var st sidebarConsentState
	if err := json.Unmarshal(raw, &st); err != nil {
		return sidebarConsentState{}
	}
	return st
}

func writeSidebarConsent(dir string, st sidebarConsentState) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("state directory is empty")
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writePrivateAtomicJSON(filepath.Join(dir, sidebarConsentFilename), b)
}

func readHiddenSidebarChats(dir string) map[string]bool {
	out := map[string]bool{}
	if strings.TrimSpace(dir) == "" {
		return out
	}
	raw, err := readSmallRegularFile(filepath.Join(dir, sidebarHiddenFilename), sidebarStateMaxBytes)
	if err != nil {
		return out
	}
	var st sidebarHiddenState
	if err := json.Unmarshal(raw, &st); err != nil {
		return out
	}
	for _, id := range st.ChatIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			out[trimmed] = true
		}
	}
	return out
}

func recordHiddenSidebarChat(dir, chatID string) error {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(chatID) == "" {
		return nil
	}
	path := filepath.Join(dir, sidebarHiddenFilename)
	var st sidebarHiddenState
	if raw, err := readSmallRegularFile(path, sidebarStateMaxBytes); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("Could not read hidden chats list (%s): %w", sidebarHiddenFilename, err)
		}
	} else if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("Could not parse hidden chats list (%s): %w", sidebarHiddenFilename, err)
	}
	for _, existing := range st.ChatIDs {
		if existing == chatID {
			return nil
		}
	}
	st.ChatIDs = append(st.ChatIDs, chatID)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writePrivateAtomicJSON(path, b)
}

func readSmallRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		return nil, os.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, os.ErrInvalid
	}
	return b, nil
}

func writePrivateAtomicJSON(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sidebar-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LaunchChatAsCell carries a sidebar chat's conversation turns into the target program as a cell.
//   - On the first cell launch, asks once for consent explaining what a cell may do.
//   - If the chat is already a running cell, requires ConfirmedStop == true and stops the old cell
//     via `a4sx mesh cell stop <name>` BEFORE launching in the target program.
//   - Always writes a fresh non-conflicting session ID via sessionbackup.RestoreSession so the
//     original running chat is never touched.
func (u *UI) LaunchChatAsCell(req SidebarLaunchRequest) SidebarLaunchResult {
	if u == nil {
		return SidebarLaunchResult{
			OK:               false,
			OldChatPreserved: true,
			Error:            "UI service unavailable",
		}
	}

	// 1. Validate target program.
	targetRaw := firstNonEmpty(req.TargetProgram, req.SourceProgram)
	targetProgram, err := sessionbackup.NormalizeProgram(targetRaw)
	if err != nil {
		return SidebarLaunchResult{
			OK:               false,
			OldChatPreserved: true,
			Error:            err.Error(),
		}
	}
	sourceProgram := ""
	if strings.TrimSpace(req.SourceProgram) != "" {
		if norm, normErr := sessionbackup.NormalizeProgram(req.SourceProgram); normErr == nil {
			sourceProgram = norm
		}
	}
	crossProgram := sourceProgram != "" && !strings.EqualFold(sourceProgram, targetProgram)

	// 1.5. Refuse disabled non-Claude cell launches on every OS before consent or hooks.
	if targetCap, capErr := sessionbackup.ProgramCapabilityFor(targetProgram); capErr == nil && !cellLaunchSupportedOnOS(targetCap.HarnessKey, u.currentGOOS()) {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeCell),
			Program:          targetProgram,
			HarnessKey:       targetCap.HarnessKey,
			CrossProgram:     crossProgram,
			OldChatPreserved: true,
			Error:            fmt.Sprintf(SidebarLaunchUnsupportedOSFmt, sidebarHarnessDisplayName(targetCap.HarnessKey), osDisplayName(u.currentGOOS())),
		}
	}

	// 2. First-time cell launch consent (asked once, persisted under statePrefsDir).
	if !u.HasCellLaunchConsent() {
		if !req.AcceptFirstLaunchConsent && !req.ConsentAccepted {
			return SidebarLaunchResult{
				OK:                      false,
				Mode:                    string(sessionbackup.RestoreModeCell),
				Program:                 targetProgram,
				CrossProgram:            crossProgram,
				OldChatPreserved:        true,
				NeedsFirstLaunchConsent: true,
				FirstLaunchConsentTitle: SidebarFirstLaunchConsentTitle,
				FirstLaunchConsentBody:  SidebarFirstLaunchConsentBody,
				Error:                   SidebarFirstLaunchConsentBody,
			}
		}
		if err := u.AcceptCellLaunchConsent(); err != nil {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				OldChatPreserved: true,
				Error:            err.Error(),
			}
		}
	}

	ctx := context.Background()
	cellName := firstNonEmpty(req.CellName, req.Title, req.ChatID)
	if strings.TrimSpace(req.CellName) == "" && status.ValidateCellName(cellName) != nil {
		cellName = slugifySidebarCellName(cellName, req.ChatID)
	}

	// 3. Already-a-cell switching programs: require explicit stop confirmation first.
	liveHost := strings.TrimSpace(req.RunningHost)
	if req.IsCell {
		if liveHost == "" {
			live := u.checkLiveCellStatus(ctx, sessionbackup.SavedItem{
				Name: cellName,
				Kind: sessionbackup.KindCell,
			})
			liveHost = firstNonEmpty(live.LiveHost, u.currentSnapshot().Host, "this computer")
		}
		if !req.ConfirmedStop && !req.StopExistingConfirmed {
			msg := fmt.Sprintf(SidebarStopConfirmFmt, cellName, liveHost, targetProgram)
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				CellName:         cellName,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				NeedsStopConfirm: true,
				RunningCellName:  cellName,
				RunningHost:      liveHost,
				Error:            msg,
			}
		}
	}

	// 4. Preflight conversation history BEFORE stopping any running cell.
	turns, historyPath, workDir, err := u.resolveSidebarTurns(req.ChatID, req.HistoryPath, req.WorkDir, req.Turns)
	if err != nil {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeCell),
			Program:          targetProgram,
			CellName:         cellName,
			CrossProgram:     crossProgram,
			OldChatPreserved: true,
			Error:            err.Error(),
		}
	}

	// 4.4. Know which cell to start again BEFORE stopping it: another one may have the same name in another mesh.
	snap := u.currentSnapshot()
	localCells := extractLocalCells(snap.Cells)
	launchMeshID := strings.TrimSpace(req.MeshID)
	if req.IsCell {
		mesh, ok := sidebarCellMesh(localCells, cellName, req.MeshID, req.InstanceID)
		if !ok {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				CellName:         cellName,
				RunningCellName:  cellName,
				RunningHost:      liveHost,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            SidebarLaunchTwinErr,
			}
		}
		launchMeshID = mesh
	}

	// 4.45. On macOS, mesh cells require explicit per-cell consent before passing --mesh-reduced-isolation.
	// Persist consent only after preflight, stop, restore, and launch all succeed.
	needMacConsent := isMacMeshCell(u.currentGOOS(), launchMeshID) && !u.HasMacReducedIsolationConsent(launchMeshID, cellName)
	if needMacConsent {
		if !req.AcceptMacReducedIsolation {
			return SidebarLaunchResult{
				OK:                              false,
				Mode:                            string(sessionbackup.RestoreModeCell),
				Program:                         targetProgram,
				CellName:                        cellName,
				RunningCellName:                 cellName,
				RunningHost:                     liveHost,
				CrossProgram:                    crossProgram,
				OldChatPreserved:                true,
				NeedsMacReducedIsolationConsent: true,
				MacReducedIsolationConsentTitle: MacReducedIsolationConsentTitle,
				MacReducedIsolationConsentBody:  MacReducedIsolationConsentBody,
				Error:                           MacReducedIsolationConsentBody,
			}
		}
		if _, err := macReducedIsolationCellKey(launchMeshID, cellName); err != nil {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				CellName:         cellName,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            err.Error(),
			}
		}
	}

	// 4.47. Never start without an existing folder on disk (refuse empty or missing folder BEFORE stopping).
	folderInst := ""
	if req.IsCell { // another cell's record says nothing about a chat that isn't a cell yet
		folderInst = sidebarCellInstanceID(localCells, cellName, launchMeshID, req.InstanceID)
	}
	folderHarness := targetProgram
	if targetCap, capErr := sessionbackup.ProgramCapabilityFor(targetProgram); capErr == nil {
		folderHarness = targetCap.HarnessKey
	}
	workDir, noFolder := u.cellStartFolder(folderHarness, workDir, cellName, launchMeshID, folderInst)
	if noFolder != "" {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeCell),
			Program:          targetProgram,
			CellName:         cellName,
			RunningCellName:  cellName,
			RunningHost:      liveHost,
			CrossProgram:     crossProgram,
			OldChatPreserved: true,
			Error:            noFolder,
		}
	}

	// 4.48. Read the cell's --local-login record BEFORE stopping it (only when targeting Claude Code).
	launchLocalLogin := false
	if req.IsCell {
		if targetCap, capErr := sessionbackup.ProgramCapabilityFor(targetProgram); capErr == nil &&
			normalizeSidebarHarnessKey(targetCap.HarnessKey) == "claude" {
			recordInstID := sidebarCellInstanceID(localCells, cellName, launchMeshID, req.InstanceID)
			launchLocalLogin = cellLastStartLocalLogin(cellName, launchMeshID, recordInstID)
		}
	}

	// 4.5. Verify a working launcher exists for the target program BEFORE stopping any running cell.
	if u.launchCellFn == nil {
		targetCap, capErr := sessionbackup.ProgramCapabilityFor(targetProgram)
		if capErr != nil {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				CellName:         cellName,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            fmt.Sprintf(SidebarLaunchFailedFmt, cellName, capErr),
			}
		}
		planReq := SidebarCellExecRequest{
			CellName:                  cellName,
			MeshID:                    launchMeshID,
			Program:                   targetProgram,
			HarnessKey:                targetCap.HarnessKey,
			LocalLogin:                launchLocalLogin,
			AcceptMacReducedIsolation: req.AcceptMacReducedIsolation,
		}
		plan, planErr := u.planSidebarCellLaunch(planReq)
		if planErr != nil {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				HarnessKey:       targetCap.HarnessKey,
				CellName:         cellName,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            fmt.Sprintf(SidebarLaunchFailedFmt, cellName, planErr),
			}
		}
		if checkErr := u.checkSidebarCellStart(ctx, plan, planReq); checkErr != nil {
			msg := strings.TrimPrefix(strings.TrimSpace(checkErr.Error()), "a4sx: ")
			if !strings.Contains(msg, "didn't start:") {
				msg = fmt.Sprintf(SidebarLaunchFailedFmt, cellName, checkErr)
			}
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				HarnessKey:       targetCap.HarnessKey,
				CellName:         cellName,
				RunningCellName:  cellName,
				RunningHost:      liveHost,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            msg,
			}
		}
	}

	// 5. Stop the old running cell BEFORE launching in the target program.
	oldMeshID := strings.TrimSpace(req.MeshID)
	oldInstID := strings.TrimSpace(req.InstanceID)
	oldCellStopped := false
	if req.IsCell && (req.ConfirmedStop || req.StopExistingConfirmed) {
		if !cellListRead(snap) {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				CellName:         cellName,
				RunningCellName:  cellName,
				RunningHost:      liveHost,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            SidebarCellListUnreadErr,
			}
		}
		cells := extractLocalCells(snap.Cells)
		matchedMesh, found, matchOK := matchSidebarCellForDelete(cells, SidebarChatItem{
			CellName:   cellName,
			MeshID:     oldMeshID,
			InstanceID: oldInstID,
		})
		if !matchOK {
			return SidebarLaunchResult{
				OK:               false,
				Mode:             string(sessionbackup.RestoreModeCell),
				Program:          targetProgram,
				CellName:         cellName,
				RunningCellName:  cellName,
				RunningHost:      liveHost,
				CrossProgram:     crossProgram,
				OldChatPreserved: true,
				Error:            SidebarDeleteCellNotFoundErr,
			}
		}
		if found {
			u.syncStdioSessionIDsFromCells(cells, u.currentSnapStartedSeq())
			if matchedMesh == "" && launchMeshID == launch.StandaloneMeshDir {
				matchedMesh = launchMeshID // by the name alone, a4sx may find a second one
			}
			if stopErr := u.stopSidebarCellInMesh(ctx, liveHost, cellName, matchedMesh, oldInstID); stopErr != nil {
				return SidebarLaunchResult{
					OK:               false,
					Mode:             string(sessionbackup.RestoreModeCell),
					Program:          targetProgram,
					CellName:         cellName,
					RunningCellName:  cellName,
					RunningHost:      liveHost,
					CrossProgram:     crossProgram,
					OldChatPreserved: true,
					Error:            fmt.Sprintf(SidebarStopFailedFmt, cellName, liveHost, stopErr),
				}
			}
			oldCellStopped = true
		} else if oldMeshID != "" && oldInstID != "" {
			if u.stopSidebarCodexStdioCell(cellName, oldMeshID, oldInstID) {
				oldCellStopped = true
			}
			if u.stopSidebarOpenCodeStdioCell(cellName, oldMeshID, oldInstID) {
				oldCellStopped = true
			}
			if u.stopSidebarGrokStdioCell(cellName, oldMeshID, oldInstID) {
				oldCellStopped = true
			}
		}
	}

	// 6. Carry conversation turns over via sessionbackup.RestoreSession(..., RestoreModeCell)
	// with a fresh non-conflicting session ID (OriginalSessionID + ActiveSessionIDs protect original).
	item := sessionbackup.SavedItem{
		ID:           strings.TrimSpace(req.ChatID),
		Name:         firstNonEmpty(req.Title, cellName, "Sidebar chat"),
		Kind:         sessionbackup.KindCell,
		Program:      firstNonEmpty(sourceProgram, targetProgram),
		SourcePath:   workDir,
		SnapshotPath: historyPath,
	}
	res, err := sessionbackup.RestoreSession(sessionbackup.RestoreRequest{
		Item:              item,
		TargetProgram:     targetProgram,
		Mode:              sessionbackup.RestoreModeCell,
		Turns:             turns,
		WorkDir:           workDir,
		CellName:          cellName,
		OriginalSessionID: strings.TrimSpace(req.ChatID),
		ActiveSessionIDs:  u.sidebarProtectedSessionIDs(req.ChatID),
		Paths:             u.restoreHarnessPaths(),
		Now:               u.savedNow,
	})
	if err != nil {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeCell),
			Program:          targetProgram,
			CellName:         cellName,
			CrossProgram:     crossProgram,
			OldCellStopped:   oldCellStopped,
			OldChatPreserved: true,
			Error:            err.Error(),
		}
	}

	// 7. Start the cell via injectable launchCellFn (production default runs real `a4sx launch --cell`).
	launchInstID := firstNonEmpty(strings.TrimSpace(req.InstanceID), oldInstID)
	if oldCellStopped {
		// The previous instance was just stopped; leave instance_id empty until
		// the new instance appears uniquely in snap.Cells.
		launchInstID = ""
	}
	execReq := SidebarCellExecRequest{
		CellName:                  cellName,
		MeshID:                    launchMeshID,
		InstanceID:                launchInstID,
		Program:                   res.Program,
		HarnessKey:                res.HarnessKey,
		SessionID:                 res.SessionID,
		RestoredPath:              res.RestoredPath,
		WorkDir:                   workDir,
		LaunchCommand:             res.LaunchCommand,
		LocalLogin:                launchLocalLogin && normalizeSidebarHarnessKey(res.HarnessKey) == "claude",
		AcceptMacReducedIsolation: req.AcceptMacReducedIsolation,
	}
	if err := u.execSidebarLaunchCell(ctx, execReq); err != nil {
		errMsg := fmt.Sprintf(SidebarLaunchFailedFmt, cellName, err)
		if errors.Is(err, errSidebarLaunchNotStarted) {
			errMsg = SidebarLaunchNotStartedErr
		}
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(res.Mode),
			Program:          res.Program,
			HarnessKey:       res.HarnessKey,
			CellName:         cellName,
			SessionID:        res.SessionID,
			RestoredPath:     res.RestoredPath,
			CellSlotDir:      res.CellSlotDir,
			TurnsRestored:    res.TurnsRestored,
			LaunchCommand:    res.LaunchCommand,
			LimitationNote:   res.LimitationNote,
			CrossProgram:     crossProgram,
			OldCellStopped:   oldCellStopped,
			OldChatPreserved: true,
			Error:            errMsg,
		}
	}

	if needMacConsent {
		_ = u.AcceptMacReducedIsolationConsent(launchMeshID, cellName)
	}

	if u.feed != nil || u.onUpdate != nil {
		u.refresh()
	}

	summary := fmt.Sprintf("Launched %q as a cell in %s", cellName, res.Program)
	detail := res.SafetyNotice
	if res.LimitationNote != "" {
		detail = res.LimitationNote + " " + res.SafetyNotice
	}
	return SidebarLaunchResult{
		OK:               true,
		Mode:             string(res.Mode),
		Program:          res.Program,
		HarnessKey:       res.HarnessKey,
		CellName:         cellName,
		SessionID:        res.SessionID,
		RestoredPath:     res.RestoredPath,
		CellSlotDir:      res.CellSlotDir,
		TurnsRestored:    res.TurnsRestored,
		LaunchCommand:    res.LaunchCommand,
		LimitationNote:   res.LimitationNote,
		CrossProgram:     crossProgram,
		OldCellStopped:   oldCellStopped,
		OldChatPreserved: true,
		Summary:          summary,
		Detail:           detail,
	}
}

// OpenChatPlain opens a sidebar chat plainly in targetProgram without starting a cell.
// It carries conversation turns over with a fresh non-conflicting session ID so the original
// chat is never modified.
func (u *UI) OpenChatPlain(chatID, historyPath, workDir, targetProgram string) SidebarLaunchResult {
	if u == nil {
		return SidebarLaunchResult{
			OK:               false,
			OldChatPreserved: true,
			Error:            "UI service unavailable",
		}
	}

	normProgram, err := sessionbackup.NormalizeProgram(targetProgram)
	if err != nil {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeProgram),
			OldChatPreserved: true,
			Error:            err.Error(),
		}
	}
	if nonClaudeOpenDisabled(normProgram) {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeProgram),
			Program:          normProgram,
			OldChatPreserved: true,
			Error:            "not available in this version",
		}
	}

	turns, resolvedHistory, resolvedWorkDir, err := u.resolveSidebarTurns(chatID, historyPath, workDir, nil)
	if err == nil && u.openPlainFn == nil { // before the chat is copied
		err = canOpenPlain(normProgram, resolvedWorkDir)
	}
	cooldownKey := "plain:" + normProgram + ":" + strings.TrimSpace(chatID)
	if err == nil && u.openPlainFn == nil && !reserveSidebarResumeCooldown(cooldownKey) {
		err = errors.New(SidebarOpenPlainAlreadyErr)
	}
	if err != nil {
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeProgram),
			Program:          normProgram,
			OldChatPreserved: true,
			Error:            err.Error(),
		}
	}

	item := sessionbackup.SavedItem{
		ID:           strings.TrimSpace(chatID),
		Name:         firstNonEmpty(chatID, "Sidebar chat"),
		Kind:         sessionbackup.KindSession,
		Program:      normProgram,
		SourcePath:   resolvedWorkDir,
		SnapshotPath: resolvedHistory,
	}
	res, err := sessionbackup.RestoreSession(sessionbackup.RestoreRequest{
		Item:              item,
		TargetProgram:     normProgram,
		Mode:              sessionbackup.RestoreModeProgram,
		Turns:             turns,
		WorkDir:           resolvedWorkDir,
		OriginalSessionID: strings.TrimSpace(chatID),
		ActiveSessionIDs:  u.sidebarProtectedSessionIDs(chatID),
		Paths:             u.restoreHarnessPaths(),
		Now:               u.savedNow,
	})
	if err != nil {
		releaseSidebarResumeCooldown(cooldownKey)
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(sessionbackup.RestoreModeProgram),
			Program:          normProgram,
			OldChatPreserved: true,
			Error:            err.Error(),
		}
	}

	execReq := SidebarPlainExecRequest{
		Program:       res.Program,
		HarnessKey:    res.HarnessKey,
		SessionID:     res.SessionID,
		RestoredPath:  res.RestoredPath,
		WorkDir:       resolvedWorkDir,
		LaunchCommand: res.LaunchCommand,
	}
	if err := u.execSidebarOpenPlain(context.Background(), execReq); err != nil {
		releaseSidebarResumeCooldown(cooldownKey)
		if res.HarnessKey == "claude" { // nobody has seen the copy, and the next try makes its own
			_ = os.Remove(res.RestoredPath)
			res.RestoredPath = ""
		}
		return SidebarLaunchResult{
			OK:               false,
			Mode:             string(res.Mode),
			Program:          res.Program,
			HarnessKey:       res.HarnessKey,
			SessionID:        res.SessionID,
			RestoredPath:     res.RestoredPath,
			TurnsRestored:    res.TurnsRestored,
			LaunchCommand:    res.LaunchCommand,
			LimitationNote:   res.LimitationNote,
			OldChatPreserved: true,
			Error:            fmt.Sprintf(SidebarOpenPlainFailedFmt, res.Program, err),
		}
	}

	detail := res.SafetyNotice
	if res.LimitationNote != "" {
		detail = res.LimitationNote + " " + res.SafetyNotice
	}
	return SidebarLaunchResult{
		OK:               true,
		Mode:             string(res.Mode),
		Program:          res.Program,
		HarnessKey:       res.HarnessKey,
		SessionID:        res.SessionID,
		RestoredPath:     res.RestoredPath,
		TurnsRestored:    res.TurnsRestored,
		LaunchCommand:    res.LaunchCommand,
		LimitationNote:   res.LimitationNote,
		OldChatPreserved: true,
		Summary:          fmt.Sprintf("Opened in %s", res.Program),
		Detail:           detail,
	}
}

// DeleteSidebarChat removes a chat or cell entry from the sidebar.
// It always refuses unless confirmed == true, explicitly naming what goes and what stays.
func (u *UI) DeleteSidebarChat(chatID, title string, isCell bool, confirmed bool) SidebarDeleteResult {
	return u.deleteSidebarChat(chatID, title, isCell, confirmed, "", false)
}

func (u *UI) deleteSidebarChat(chatID, title string, isCell bool, confirmed bool, shownInstanceID string, hasShownInstanceID bool) SidebarDeleteResult {
	displayTitle := firstNonEmpty(title, chatID, "this chat")
	whatGoes := SidebarDeleteChatWhatGoes
	whatStays := SidebarDeleteChatWhatStays
	if !SavedBackupUIEnabled {
		whatStays = SidebarDeleteChatWhatStaysNoBackup
	}
	if isCell {
		whatGoes = SidebarDeleteCellWhatGoes
		whatStays = SidebarDeleteCellWhatStays
		if !SavedBackupUIEnabled {
			whatStays = SidebarDeleteCellWhatStaysNoBackup
		}
	}
	confirmBody := fmt.Sprintf(SidebarDeleteConfirmFmt, displayTitle, whatGoes, whatStays)

	if !confirmed {
		return SidebarDeleteResult{
			OK:           false,
			NeedsConfirm: true,
			ChatID:       strings.TrimSpace(chatID),
			Title:        displayTitle,
			IsCell:       isCell,
			WhatGoes:     whatGoes,
			WhatStays:    whatStays,
			ConfirmBody:  confirmBody,
			Error:        confirmBody,
		}
	}

	cleanID := strings.TrimSpace(chatID)
	if cleanID == "" {
		return SidebarDeleteResult{
			OK:        false,
			Title:     displayTitle,
			IsCell:    isCell,
			WhatGoes:  whatGoes,
			WhatStays: whatStays,
			Error:     SidebarDeleteMissingIDErr,
		}
	}

	ctx := context.Background()
	cellStopped := false
	if u != nil && u.deleteSidebarChatFn != nil {
		if err := u.deleteSidebarChatFn(ctx, cleanID, isCell); err != nil {
			return SidebarDeleteResult{
				OK:        false,
				ChatID:    cleanID,
				Title:     displayTitle,
				IsCell:    isCell,
				WhatGoes:  whatGoes,
				WhatStays: whatStays,
				Error:     err.Error(),
			}
		}
		cellStopped = isCell
	} else if u != nil {
		if isCell {
			item, ok := u.findSidebarChat(cleanID)
			cellName := strings.TrimSpace(item.CellName)
			if !ok || cellName == "" {
				return SidebarDeleteResult{
					OK:        false,
					ChatID:    cleanID,
					Title:     displayTitle,
					IsCell:    isCell,
					WhatGoes:  whatGoes,
					WhatStays: whatStays,
					Error:     SidebarDeleteCellNotFoundErr,
				}
			}
			if hasShownInstanceID {
				item.InstanceID = strings.TrimSpace(shownInstanceID)
			}
			snap := u.currentSnapshot()
			if !cellListRead(snap) {
				return SidebarDeleteResult{
					OK:        false,
					ChatID:    cleanID,
					Title:     displayTitle,
					IsCell:    isCell,
					WhatGoes:  whatGoes,
					WhatStays: whatStays,
					Error:     SidebarCellListUnreadErr,
				}
			}
			cells := extractLocalCells(snap.Cells)
			matchedMesh, found, matchOK := matchSidebarCellForDelete(cells, item)
			if !matchOK {
				return SidebarDeleteResult{
					OK:        false,
					ChatID:    cleanID,
					Title:     displayTitle,
					IsCell:    isCell,
					WhatGoes:  whatGoes,
					WhatStays: whatStays,
					Error:     SidebarDeleteCellNotFoundErr,
				}
			}
			if found && sidebarCellIsStopped(&snap, cells, cellName, matchedMesh, item.InstanceID) {
				// It doesn't run: nothing to stop, and a4sx would refuse to stop it. If it was started a moment ago, the next
				// list shows it again (startedAgain).
			} else if found {
				meshID := matchedMesh
				instID := strings.TrimSpace(item.InstanceID)
				if u.stopLiveCellFn == nil && !u.amdx.OK() {
					if u.stopSidebarCodexStdioCell(cellName, meshID, instID) || u.stopSidebarOpenCodeStdioCell(cellName, meshID, instID) || u.stopSidebarGrokStdioCell(cellName, meshID, instID) {
						cellStopped = true
					} else {
						return SidebarDeleteResult{
							OK:        false,
							ChatID:    cleanID,
							Title:     displayTitle,
							IsCell:    isCell,
							WhatGoes:  whatGoes,
							WhatStays: whatStays,
							Error:     fmt.Sprintf(SidebarStopFailedFmt, cellName, "this computer", errors.New("a4sx is not available")),
						}
					}
				} else {
					if err := u.stopSidebarCellInMesh(ctx, "this computer", cellName, meshID, instID); err != nil {
						return SidebarDeleteResult{
							OK:        false,
							ChatID:    cleanID,
							Title:     displayTitle,
							IsCell:    isCell,
							WhatGoes:  whatGoes,
							WhatStays: whatStays,
							Error:     fmt.Sprintf(SidebarStopFailedFmt, cellName, "this computer", err),
						}
					}
					cellStopped = true
				}
			} else if len(cells) == 0 {
				// Cell list is empty: do not call StopCell / StopCellInMesh,
				// but still close any direct stdio session matching the exact non-empty (meshID, instanceID).
				meshID := strings.TrimSpace(item.MeshID)
				instID := strings.TrimSpace(item.InstanceID)
				if meshID != "" && instID != "" {
					if u.stopSidebarCodexStdioCell(cellName, meshID, instID) {
						cellStopped = true
					}
					if u.stopSidebarOpenCodeStdioCell(cellName, meshID, instID) {
						cellStopped = true
					}
					if u.stopSidebarGrokStdioCell(cellName, meshID, instID) {
						cellStopped = true
					}
				}
			}
		}
		if err := recordHiddenSidebarChat(u.statePrefsDir(), cleanID); err != nil {
			return SidebarDeleteResult{
				OK:        false,
				ChatID:    cleanID,
				Title:     displayTitle,
				IsCell:    isCell,
				WhatGoes:  whatGoes,
				WhatStays: whatStays,
				Error:     err.Error(),
			}
		}
		if isCell {
			seq := u.nextSnapSeq()
			u.mu.Lock()
			if u.cellsRemovedAt == nil {
				u.cellsRemovedAt = map[string]uint64{}
			}
			u.cellsRemovedAt[cleanID] = seq
			u.mu.Unlock()
		}
	}

	if u != nil && (u.feed != nil || u.onUpdate != nil) {
		u.refresh()
	}

	return SidebarDeleteResult{
		OK:          true,
		Deleted:     true,
		ChatID:      cleanID,
		Title:       displayTitle,
		IsCell:      isCell,
		CellStopped: cellStopped,
		WhatGoes:    whatGoes,
		WhatStays:   whatStays,
		Summary:     fmt.Sprintf(SidebarDeleteRemovedFmt, displayTitle),
	}
}

func (u *UI) resolveSidebarTurns(
	chatID, historyPath, workDir string,
	explicitTurns []sessionbackup.ConversationTurn,
) ([]sessionbackup.ConversationTurn, string, string, error) {
	resolvedHistory := strings.TrimSpace(historyPath)
	resolvedWorkDir := strings.TrimSpace(workDir)
	if len(explicitTurns) > 0 {
		return explicitTurns, resolvedHistory, resolvedWorkDir, nil
	}
	if resolvedHistory == "" && strings.TrimSpace(chatID) != "" {
		if item, err := u.savedCatalogRef().Get(strings.TrimSpace(chatID)); err == nil {
			resolvedHistory = strings.TrimSpace(item.SnapshotPath)
			if resolvedWorkDir == "" {
				resolvedWorkDir = strings.TrimSpace(item.SourcePath)
			}
		}
	}
	if resolvedHistory == "" {
		return nil, "", resolvedWorkDir, errors.New(SidebarMissingHistoryErr)
	}
	turns, err := sessionbackup.LoadTurnsFromSnapshot(resolvedHistory)
	if err != nil {
		return nil, resolvedHistory, resolvedWorkDir, err
	}
	return turns, resolvedHistory, resolvedWorkDir, nil
}

func (u *UI) sidebarProtectedSessionIDs(originalChatID string) []string {
	ids := append([]string(nil), u.activeRunningSessionIDs()...)
	if orig := strings.TrimSpace(originalChatID); orig != "" {
		ids = append(ids, orig)
	}
	return ids
}

// cellListRead reports whether snap holds a cell list that was really read. After a failed read, and before the first
// one, the list is empty too, but that doesn't mean that no cell is running.
func cellListRead(snap status.Snapshot) bool {
	if snap.Errors["cells"] != "" {
		return false
	}
	switch v := snap.Cells.(type) {
	case []any:
		return true
	case map[string]any:
		_, ok := v["cells"].([]any)
		return ok
	}
	return false
}

// startedAgain says whether a cell that was removed from the sidebar runs after all. A list of cells that was read before
// the removal still shows the cell running that the removal has just stopped.
func (u *UI) startedAgain(it SidebarChatItem) bool {
	if u == nil || !it.IsCell || !it.Live {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	removed, ok := u.cellsRemovedAt[it.ID]
	return !ok || u.snapStartedSeq > removed
}

// matchSidebarCellForDelete checks whether item matches a live cell in cells.
// It returns:
//   - ("", false, true) when cells is empty or no live cell shares item.CellName (entry is gone; remove without stopping)
//   - ("", false, false) when a live cell shares item.CellName but instance_id or mesh_id does not uniquely match (refuse)
//   - (meshID, true, true) when an exact live cell matches (stop that exact cell and remove)
func matchSidebarCellForDelete(cells []map[string]any, item SidebarChatItem) (string, bool, bool) {
	cellName := strings.TrimSpace(item.CellName)
	if cellName == "" {
		return "", false, false
	}
	if len(cells) == 0 {
		return "", false, true
	}

	var byName []map[string]any
	for _, c := range cells {
		if c == nil {
			continue
		}
		name, _ := c["name"].(string)
		if strings.EqualFold(strings.TrimSpace(name), cellName) {
			byName = append(byName, c)
		}
	}
	if len(byName) == 0 {
		return "", false, true
	}

	wantInst := strings.TrimSpace(item.InstanceID)
	wantMesh := strings.TrimSpace(item.MeshID)

	if wantInst == "" {
		if len(byName) > 1 {
			return "", false, false
		}
		inst, _ := byName[0]["instance_id"].(string)
		if strings.TrimSpace(inst) != "" {
			return "", false, false
		}
		mesh, _ := byName[0]["mesh_id"].(string)
		if wantMesh != "" && strings.TrimSpace(mesh) != "" && strings.TrimSpace(mesh) != wantMesh {
			return "", false, false
		}
		return firstNonEmpty(strings.TrimSpace(mesh), wantMesh), true, true
	}

	var matched []map[string]any
	for _, c := range byName {
		inst, _ := c["instance_id"].(string)
		mesh, _ := c["mesh_id"].(string)
		if strings.TrimSpace(inst) != wantInst {
			continue
		}
		if wantMesh != "" && strings.TrimSpace(mesh) != "" && strings.TrimSpace(mesh) != wantMesh {
			continue
		}
		matched = append(matched, c)
	}
	if len(matched) != 1 {
		return "", false, false
	}
	mesh, _ := matched[0]["mesh_id"].(string)
	return firstNonEmpty(strings.TrimSpace(mesh), wantMesh), true, true
}

// sidebarCellInstanceID returns an unambiguous local instance_id for cellName in mesh
// when the caller did not supply one.
func sidebarCellInstanceID(localCells []map[string]any, cellName, mesh, instanceID string) string {
	instID := strings.TrimSpace(instanceID)
	if instID != "" {
		return instID
	}
	name := strings.TrimSpace(cellName)
	for _, c := range localCells {
		if stringField(c, "name") != name {
			continue
		}
		where := stringField(c, "mesh_id")
		if alone, _ := c["standalone"].(bool); alone && where == "" {
			where = launch.StandaloneMeshDir
		}
		if mesh == "" || where == "" || where == mesh {
			if cand := stringField(c, "instance_id"); cand != "" {
				if instID != "" && instID != cand {
					return ""
				}
				instID = cand
			}
		}
	}
	return instID
}

// sidebarCellMesh is what `--mesh` has to say so that a4sx starts exactly this cell: its mesh id, `standalone` for a cell
// in no mesh, or "" when the list doesn't say it and the name alone is enough. ok is false when several cells have the
// name and a4sx couldn't tell this one from the others.
func sidebarCellMesh(cells []map[string]any, cellName, meshID, instanceID string) (mesh string, ok bool) {
	name, wantMesh, wantInst := strings.TrimSpace(cellName), strings.TrimSpace(meshID), strings.TrimSpace(instanceID)
	var named []string // the meshes of all cells with this name
	var own []string
	for _, c := range cells {
		if stringField(c, "name") != name {
			continue
		}
		where := stringField(c, "mesh_id")
		if alone, _ := c["standalone"].(bool); alone && where == "" {
			where = launch.StandaloneMeshDir
		}
		named = append(named, where)
		if (wantInst == "" || stringField(c, "instance_id") == wantInst) && (wantMesh == "" || where == "" || where == wantMesh) {
			own = append(own, where)
		}
	}
	if len(own) != 1 {
		return wantMesh, len(own) == 0 && (wantMesh != "" || len(named) < 2)
	}
	mesh = firstNonEmpty(own[0], wantMesh)
	if len(named) < 2 {
		return mesh, true
	}
	same := 0
	for _, where := range named {
		if where == "" || where == mesh {
			same++
		}
	}
	return mesh, mesh != "" && same == 1
}

// lookupUniqueSidebarCellIDs returns (meshID, instanceID, true) only when cells
// contains strictly one entry matching cellName (and any already-known mesh/instance IDs)
// with both mesh_id and instance_id non-empty. Never guesses on 0 or >1 matches.
func lookupUniqueSidebarCellIDs(cells []map[string]any, cellName, knownMesh, knownInst string) (meshID, instID string, ok bool) {
	wantName := strings.TrimSpace(cellName)
	if wantName == "" || len(cells) == 0 {
		return "", "", false
	}
	wm := strings.TrimSpace(knownMesh)
	wi := strings.TrimSpace(knownInst)
	var matched []map[string]any
	for _, c := range cells {
		if c == nil {
			continue
		}
		name, _ := c["name"].(string)
		if !strings.EqualFold(strings.TrimSpace(name), wantName) {
			continue
		}
		mid, _ := c["mesh_id"].(string)
		iid, _ := c["instance_id"].(string)
		mid = strings.TrimSpace(mid)
		iid = strings.TrimSpace(iid)
		if wm != "" && mid != wm {
			continue
		}
		if wi != "" && iid != wi {
			continue
		}
		matched = append(matched, c)
	}
	if len(matched) != 1 {
		return "", "", false
	}
	mid, _ := matched[0]["mesh_id"].(string)
	iid, _ := matched[0]["instance_id"].(string)
	mid = strings.TrimSpace(mid)
	iid = strings.TrimSpace(iid)
	if alone, _ := matched[0]["standalone"].(bool); iid == "" || (mid == "" && !alone) {
		return "", "", false
	}
	return mid, iid, true
}

// sidebarCellIsStopped says whether the list knows that exactly this cell doesn't run. Its own entry has to say so too: with
// a cell of the same name in no mesh, the look by name and mesh can find the other one.
func sidebarCellIsStopped(snap *status.Snapshot, cells []map[string]any, cellName, meshID, instanceID string) bool {
	if live, known := resolveSnapshotCellLive(snap, meshID, cellName); live || !known {
		return false
	}
	var own []string
	for _, c := range cells {
		if strings.EqualFold(stringField(c, "name"), strings.TrimSpace(cellName)) && stringField(c, "instance_id") == strings.TrimSpace(instanceID) &&
			(strings.TrimSpace(meshID) == "" || stringField(c, "mesh_id") == "" || stringField(c, "mesh_id") == meshID) {
			local, _ := c["local"].(map[string]any)
			own = append(own, stringField(local, "state"))
		}
	}
	return len(own) == 1 && own[0] != "" && !strings.EqualFold(own[0], "running")
}

// sidebarHides says whether the lists of removed chats name this one. The same chat has two ids: "chat:<program>:<session>"
// while it is open, and the session id alone once it is closed.
func sidebarHides(it SidebarChatItem, lists ...map[string]bool) bool {
	ids := []string{it.ID}
	if sid := strings.TrimSpace(it.SessionID); sid != "" && !it.IsCell {
		ids = append(ids, sid, "chat:"+it.Harness+":"+sid)
	}
	for _, list := range lists {
		for _, id := range ids {
			if list[id] {
				return true
			}
		}
	}
	return false
}

// syncStdioSessionIDsFromCells backfills missing meshID / instanceID on active
// direct stdio sessions only when:
//   - startedSeq is strictly greater than the session's createdAtSnapSeq (the
//     snapshot began strictly after the session was stored), and
//   - both the stdio entry and the matching cell in cells are uniquely attributable.
func (u *UI) syncStdioSessionIDsFromCells(cells []map[string]any, startedSeq uint64) {
	if u == nil || len(cells) == 0 {
		return
	}
	nameCounts := map[string]int{}

	type missingEntry struct {
		key  string
		mesh string
		inst string
	}
	var codexMissing, openCodeMissing, grokMissing []missingEntry

	u.codexSessionsMu.Lock()
	for k, e := range u.codexSessions {
		if e.session == nil {
			continue
		}
		nameCounts[strings.ToLower(strings.TrimSpace(k))]++
		if startedSeq > e.createdAtSnapSeq && (strings.TrimSpace(e.meshID) == "" || strings.TrimSpace(e.instanceID) == "") {
			codexMissing = append(codexMissing, missingEntry{key: k, mesh: e.meshID, inst: e.instanceID})
		}
	}
	u.codexSessionsMu.Unlock()

	u.openCodeSessionsMu.Lock()
	for k, e := range u.openCodeSessions {
		if e.session == nil {
			continue
		}
		nameCounts[strings.ToLower(strings.TrimSpace(k))]++
		if startedSeq > e.createdAtSnapSeq && (strings.TrimSpace(e.meshID) == "" || strings.TrimSpace(e.instanceID) == "") {
			openCodeMissing = append(openCodeMissing, missingEntry{key: k, mesh: e.meshID, inst: e.instanceID})
		}
	}
	u.openCodeSessionsMu.Unlock()

	u.grokSessionsMu.Lock()
	for k, e := range u.grokSessions {
		if e.session == nil {
			continue
		}
		nameCounts[strings.ToLower(strings.TrimSpace(k))]++
		if startedSeq > e.createdAtSnapSeq && (strings.TrimSpace(e.meshID) == "" || strings.TrimSpace(e.instanceID) == "") {
			grokMissing = append(grokMissing, missingEntry{key: k, mesh: e.meshID, inst: e.instanceID})
		}
	}
	u.grokSessionsMu.Unlock()

	if len(codexMissing) > 0 {
		u.codexSessionsMu.Lock()
		for _, m := range codexMissing {
			if nameCounts[strings.ToLower(strings.TrimSpace(m.key))] != 1 {
				continue
			}
			e, ok := u.codexSessions[m.key]
			if !ok || e.session == nil || startedSeq <= e.createdAtSnapSeq || (strings.TrimSpace(e.meshID) != "" && strings.TrimSpace(e.instanceID) != "") {
				continue
			}
			if mid, iid, uok := lookupUniqueSidebarCellIDs(cells, m.key, e.meshID, e.instanceID); uok {
				e.meshID = mid
				e.instanceID = iid
				u.codexSessions[m.key] = e
			}
		}
		u.codexSessionsMu.Unlock()
	}

	if len(openCodeMissing) > 0 {
		u.openCodeSessionsMu.Lock()
		for _, m := range openCodeMissing {
			if nameCounts[strings.ToLower(strings.TrimSpace(m.key))] != 1 {
				continue
			}
			e, ok := u.openCodeSessions[m.key]
			if !ok || e.session == nil || startedSeq <= e.createdAtSnapSeq || (strings.TrimSpace(e.meshID) != "" && strings.TrimSpace(e.instanceID) != "") {
				continue
			}
			if mid, iid, uok := lookupUniqueSidebarCellIDs(cells, m.key, e.meshID, e.instanceID); uok {
				e.meshID = mid
				e.instanceID = iid
				u.openCodeSessions[m.key] = e
			}
		}
		u.openCodeSessionsMu.Unlock()
	}

	if len(grokMissing) > 0 {
		u.grokSessionsMu.Lock()
		for _, m := range grokMissing {
			if nameCounts[strings.ToLower(strings.TrimSpace(m.key))] != 1 {
				continue
			}
			e, ok := u.grokSessions[m.key]
			if !ok || e.session == nil || startedSeq <= e.createdAtSnapSeq || (strings.TrimSpace(e.meshID) != "" && strings.TrimSpace(e.instanceID) != "") {
				continue
			}
			if mid, iid, uok := lookupUniqueSidebarCellIDs(cells, m.key, e.meshID, e.instanceID); uok {
				e.meshID = mid
				e.instanceID = iid
				u.grokSessions[m.key] = e
			}
		}
		u.grokSessionsMu.Unlock()
	}
}

func (u *UI) stopSidebarCell(ctx context.Context, liveHost, cellName string) error {
	return u.stopSidebarCellInMesh(ctx, liveHost, cellName, "")
}

func (u *UI) stopSidebarCellInMesh(ctx context.Context, liveHost, cellName, meshID string, instanceID ...string) error {
	if u.stopLiveCellFn != nil {
		return u.stopLiveCellFn(ctx, liveHost, cellName)
	}
	instID := ""
	if len(instanceID) > 0 {
		instID = strings.TrimSpace(instanceID[0])
	}
	if u.stopSidebarCodexStdioCell(cellName, meshID, instID) {
		return nil
	}
	if u.stopSidebarOpenCodeStdioCell(cellName, meshID, instID) {
		return nil
	}
	if u.stopSidebarGrokStdioCell(cellName, meshID, instID) {
		return nil
	}
	var res status.ActionResult
	if strings.TrimSpace(meshID) != "" {
		res = u.actionRunner().StopCellInMesh(ctx, cellName, strings.TrimSpace(meshID))
	} else {
		res = u.actionRunner().StopCell(ctx, cellName)
	}
	if !res.OK {
		msg := firstNonEmpty(res.Error, res.Summary, "stop failed")
		return errors.New(msg)
	}
	return nil
}

var sidebarCellSlugNonAlnumRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugifySidebarCellName(raw, fallback string) string {
	for _, cand := range []string{raw, fallback} {
		slug := strings.Trim(sidebarCellSlugNonAlnumRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(cand)), "-"), "-")
		if len(slug) > 48 {
			slug = strings.TrimRight(slug[:48], "-")
		}
		if slug != "" {
			return slug
		}
	}
	return "cell"
}

type sidebarCellExecPlan struct {
	CLI        status.Amdx
	Args       []string
	HarnessKey string
	Kind       string // "native" or "python"
}

// osDisplayName is how a system is called in a sentence for a person: Linux, not linux.
func osDisplayName(goos string) string {
	switch goos {
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	case "darwin":
		return "macOS"
	}
	return goos
}

func (u *UI) currentGOOS() string {
	if u != nil && u.goosFn != nil {
		if g := strings.TrimSpace(u.goosFn()); g != "" {
			return g
		}
	}
	return runtime.GOOS
}

func normalizeSidebarHarnessKey(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "claude", "claude-code":
		return "claude"
	case "codex":
		return "codex"
	case "opencode":
		return "opencode"
	case "grok", "grok-build":
		return "grok"
	case "antigravity", "agy":
		return "antigravity"
	default:
		return ""
	}
}

// cellLaunchSupportedOnOS reports whether a real cell launch for harnessKey is supported on goos
// by the native a4sx binary or cli/amdx.py (matching _codex_preflight_check, _grok_preflight,
// _opencode_platform_ok, and _agy_platform_ok in cli/amdx.py).
//
// Codex, OpenCode, and Grok are disabled on Windows because their Go direct stdio helpers
// (startSidebar*StdioCell) do not yet wire a real a4sx proxy or mesh connection.
func nonClaudeOpenDisabled(programOrHarness string) bool {
	if allowNonClaudeCellLaunch {
		return false
	}
	switch normalizeSidebarHarnessKey(programOrHarness) {
	case "codex", "grok", "opencode":
		return true
	default:
		return false
	}
}

func cellLaunchSupportedOnOS(harnessKey, goos string) bool {
	switch normalizeSidebarHarnessKey(harnessKey) {
	case "claude":
		return true
	case "codex":
		if !allowNonClaudeCellLaunch {
			return false
		}
		return goos == "linux" || goos == "darwin"
	case "grok":
		if !allowNonClaudeCellLaunch {
			return false
		}
		return goos == "linux" || goos == "darwin"
	case "opencode":
		if !allowNonClaudeCellLaunch {
			return false
		}
		return goos == "linux"
	case "antigravity":
		// Linux launches a supervised `agy acp` cell via cli/amdx.py; Windows attaches
		// an Antigravity session via the native Go `a4sx agy-plugin attach` command.
		return goos == "linux" || goos == "windows"
	default:
		return false
	}
}

func sidebarHarnessDisplayName(harnessKey string) string {
	switch normalizeSidebarHarnessKey(harnessKey) {
	case "claude":
		return sessionbackup.ProgramClaudeCode
	case "codex":
		return sessionbackup.ProgramCodex
	case "opencode":
		return sessionbackup.ProgramOpenCode
	case "grok":
		return sessionbackup.ProgramGrok
	case "antigravity":
		return sessionbackup.ProgramAntigravity
	default:
		return harnessKey
	}
}

func hasSidebarControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isInsideMacAppBundle(goos string) bool {
	if goos != "darwin" {
		return false
	}
	exe, err := install.InitialDesktopExecPath()
	if err != nil || strings.TrimSpace(exe) == "" {
		return false
	}
	if _, _, inBundle := status.AppBundleRoot(exe); inBundle {
		return true
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil && resolved != exe {
		if _, _, inBundle := status.AppBundleRoot(resolved); inBundle {
			return true
		}
	}
	return false
}

func resolveSidebarPythonExecutable(candidate, goos string) (string, bool) {
	cand := strings.TrimSpace(candidate)
	if cand == "" || hasSidebarControlRune(cand) {
		return "", false
	}
	resolved := cand
	if !filepath.IsAbs(cand) {
		if strings.ContainsAny(cand, `/\`) {
			return "", false
		}
		found, err := exec.LookPath(cand)
		if err != nil || strings.TrimSpace(found) == "" {
			return "", false
		}
		resolved = found
	}
	resolved = filepath.Clean(resolved)
	fi, err := os.Stat(resolved)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	if goos == "windows" {
		if !strings.EqualFold(filepath.Ext(resolved), ".exe") {
			return "", false
		}
	} else if fi.Mode()&0o111 == 0 {
		return "", false
	}
	return resolved, true
}

func validateSidebarPythonScript(script string) (string, bool) {
	s := strings.TrimSpace(script)
	if s == "" || hasSidebarControlRune(s) || !filepath.IsAbs(s) {
		return "", false
	}
	clean := filepath.Clean(s)
	if !strings.EqualFold(filepath.Ext(clean), ".py") {
		return "", false
	}
	lfi, err := os.Lstat(clean)
	if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return "", false
	}
	return clean, true
}

func (u *UI) resolveSidebarPythonCLI() (status.Amdx, bool) {
	if u == nil {
		return status.Amdx{}, false
	}
	goos := u.currentGOOS()
	// The app that people install runs only the a4sx it was built with, never an amdx.py that nobody has checked.
	if status.IsReleaseBuild(goos) {
		return status.Amdx{}, false
	}
	checkPy := resolveSidebarPythonExecutable
	if u.resolvePyExecFn != nil {
		checkPy = u.resolvePyExecFn
	}
	if pyExe, ok := checkPy(u.amdx.Python, goos); ok {
		if script, sok := validateSidebarPythonScript(u.amdx.Script); sok {
			return status.Amdx{Python: pyExe, Script: script, Origin: status.CLIOriginPython}, true
		}
	}
	// Fail closed inside a macOS .app bundle: never discover unpinned amdx.py from state dir.
	if isInsideMacAppBundle(goos) {
		return status.Amdx{}, false
	}
	py := status.FindPythonAmdx(u.statePrefsDir())
	pyExe, ok := checkPy(py.Python, goos)
	if !ok {
		return status.Amdx{}, false
	}
	script, ok := validateSidebarPythonScript(py.Script)
	if !ok {
		return status.Amdx{}, false
	}
	return status.Amdx{Python: pyExe, Script: script, Origin: status.CLIOriginPython}, true
}

func (u *UI) resolveSidebarCellLauncher(harnessKey string) (status.Amdx, string, error) {
	hk := normalizeSidebarHarnessKey(harnessKey)
	if hk == "" {
		return status.Amdx{}, "", fmt.Errorf("unsupported program %q", harnessKey)
	}
	goos := u.currentGOOS()
	if !cellLaunchSupportedOnOS(hk, goos) {
		return status.Amdx{}, "", fmt.Errorf(SidebarLaunchUnsupportedOSFmt, sidebarHarnessDisplayName(hk), osDisplayName(goos))
	}
	if hk == "claude" {
		if u != nil && u.amdx.IsNative() {
			return u.amdx, "native", nil
		}
		if py, ok := u.resolveSidebarPythonCLI(); ok {
			return py, "python", nil
		}
		if status.IsReleaseBuild(goos) {
			return status.Amdx{}, "", errors.New(SidebarLaunchNoOwnCLIErr)
		}
		return status.Amdx{}, "", errors.New(SidebarAnyLauncherMissingErr)
	}
	// An installed app can't start an Antigravity cell on any system: the native a4sx refuses `launch --harness agy`, and its
	// `agy-plugin attach` works only inside an Antigravity window. Said before a running cell is stopped for it.
	if hk == "antigravity" && status.IsReleaseBuild(goos) {
		return status.Amdx{}, "", errors.New(SidebarLaunchAgyThereErr)
	}
	if hk == "antigravity" && goos == "windows" {
		// On Windows, cli/amdx.py refuses `launch --harness agy` (Linux-only), while
		// the native Go `a4sx` binary implements `agy-plugin attach` with full Windows
		// DACL and reparse-point safety.
		if u != nil && u.amdx.IsNative() {
			return u.amdx, "native", nil
		}
		return status.Amdx{}, "", fmt.Errorf(SidebarAgyWinLauncherMissingFmt, sidebarHarnessDisplayName(hk))
	}
	// On Linux/macOS, non-Claude harnesses use cli/amdx.py. An installed app has none.
	if status.IsReleaseBuild(goos) {
		return status.Amdx{}, "", fmt.Errorf(SidebarLaunchUnsupportedOSFmt, sidebarHarnessDisplayName(hk), osDisplayName(goos))
	}
	if py, ok := u.resolveSidebarPythonCLI(); ok {
		return py, "python", nil
	}
	return status.Amdx{}, "", fmt.Errorf(SidebarLauncherMissingFmt, sidebarHarnessDisplayName(hk))
}

// canLaunchCellProgram reports whether harnessKey can genuinely be launched as a cell on this computer.
func (u *UI) canLaunchCellProgram(harnessKey string) bool {
	_, _, err := u.resolveSidebarCellLauncher(harnessKey)
	return err == nil
}

// cellLaunchDisabledReason returns "" so unsupported programs (Codex, OpenCode, Grok on
// Windows / 1.0.7 companion) are hidden rather than shown and then refused. A program that only this installed app can't
// start says why: hidden, it would count as not installed.
func (u *UI) cellLaunchDisabledReason(harnessKey string) string {
	goos := u.currentGOOS()
	if !status.IsReleaseBuild(goos) || !cellLaunchSupportedOnOS(harnessKey, goos) {
		return ""
	}
	if _, _, err := u.resolveSidebarCellLauncher(harnessKey); err != nil {
		return err.Error()
	}
	return ""
}

func (u *UI) planSidebarCellLaunch(req SidebarCellExecRequest) (sidebarCellExecPlan, error) {
	hk := normalizeSidebarHarnessKey(req.HarnessKey)
	if hk == "" && strings.TrimSpace(req.Program) != "" {
		if capInfo, err := sessionbackup.ProgramCapabilityFor(req.Program); err == nil {
			hk = normalizeSidebarHarnessKey(capInfo.HarnessKey)
		}
	}
	cli, kind, err := u.resolveSidebarCellLauncher(hk)
	if err != nil {
		return sidebarCellExecPlan{}, err
	}
	cellName := strings.TrimSpace(req.CellName)
	if err := status.ValidateCellName(cellName); err != nil {
		return sidebarCellExecPlan{}, err
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID != "" && (hasSidebarControlRune(sessionID) || strings.HasPrefix(sessionID, "-")) {
		return sidebarCellExecPlan{}, errors.New("invalid session id")
	}
	mesh := strings.TrimSpace(req.MeshID)
	if mesh != "" && mesh != launch.StandaloneMeshDir {
		if err := status.ValidateMeshID(mesh); err != nil {
			return sidebarCellExecPlan{}, err
		}
	}
	start := []string{"launch", "--cell", cellName}
	if mesh != "" {
		start = launch.OpenArgs(cellName, mesh)
	}
	if req.LocalLogin && hk == "claude" {
		start = append(start, "--local-login")
	}
	if isMacMeshCell(u.currentGOOS(), mesh) && (req.AcceptMacReducedIsolation || u.HasMacReducedIsolationConsent(mesh, cellName)) {
		start = append(start, macReducedIsolationFlag)
	}
	// Exact fixed argv for native a4sx (Claude Code) and cli/amdx.py (all 5 harnesses).
	// Non-Claude harnesses in cli/amdx.py refuse extra arguments after -- (passthrough),
	// and Antigravity cells require --harness agy (AGY_HARNESS in cli/amdx.py).
	var args []string
	switch hk {
	case "claude":
		args = start
		if sessionID != "" {
			args = append(args, "--", "--resume", sessionID)
		}
	case "codex":
		args = append(start, "--harness", "codex")
	case "opencode":
		args = append(start, "--harness", "opencode")
	case "grok":
		args = append(start, "--harness", "grok")
	case "antigravity":
		if kind == "native" {
			// Windows native attach via `a4sx agy-plugin attach` (no cli/amdx.py on Windows).
			args = []string{"agy-plugin", "attach", "--cell", cellName}
			if mesh == launch.StandaloneMeshDir { // attach takes only a mesh id
				return sidebarCellExecPlan{}, fmt.Errorf(SidebarLaunchNoMeshFmt, sidebarHarnessDisplayName(hk))
			}
			if mesh != "" {
				args = append(args, "--mesh", mesh)
			}
			if sessionID != "" {
				if !agyattach.ConvIDRe.MatchString(sessionID) {
					return sidebarCellExecPlan{}, errors.New("invalid conversation id")
				}
				args = append(args, "--conversation", sessionID)
			}
			args = append(args, "--json")
		} else {
			args = append(start, "--harness", "agy")
		}
	default:
		return sidebarCellExecPlan{}, fmt.Errorf("unsupported program %q", hk)
	}
	return sidebarCellExecPlan{CLI: cli, Args: args, HarnessKey: hk, Kind: kind}, nil
}

// checkSidebarCellStart verifies before stopping any running cell that the launcher
// is runnable and that `a4sx launch` will accept the start options on the current OS.
func (u *UI) checkSidebarCellStart(ctx context.Context, plan sidebarCellExecPlan, req SidebarCellExecRequest) error {
	if u != nil && u.checkCellStartFn != nil {
		return u.checkCellStartFn(ctx, plan, req)
	}
	if err := plan.CLI.VerifyBeforeRun(); err != nil {
		return err
	}
	if plan.HarnessKey == "claude" && len(plan.Args) > 0 && plan.Args[0] == "launch" {
		return launch.CheckStartAccepted(u.currentGOOS(), plan.Args[1:], req.CellName, req.MeshID)
	}
	return nil
}

// recordedCellFolder is the folder this cell last ran in, as recorded on this computer, also when it's gone since;
// "" when none is recorded. launch.LastFolder says "" for both.
func recordedCellFolder(cellName, meshID, instanceID string) string {
	name, mesh, inst := strings.TrimSpace(cellName), strings.TrimSpace(meshID), strings.TrimSpace(instanceID)
	if inst == "" || !cli.MeshCellNameRE.MatchString(name) {
		return ""
	}
	if mesh == launch.StandaloneMeshDir {
		mesh = ""
	}
	c := againCell{ID: inst, Name: name, MeshID: mesh}
	c.lastStart()
	for _, r := range []*launch.StartRecord{c.Last, c.Partly} {
		if r != nil && strings.TrimSpace(r.Folder) != "" {
			return r.Folder
		}
	}
	raw, err := cli.ReadRegularNoFollow(filepath.Join(launch.AgentStateDir(name), launch.CellLastSessionFile), 1<<20)
	type entry struct {
		Cwd string `json:"cwd"`
	}
	var top map[string]json.RawMessage
	if err != nil || json.Unmarshal([]byte(raw), &top) != nil {
		return ""
	}
	var cells map[string]json.RawMessage
	_ = json.Unmarshal(top["cells"], &cells)
	for _, m := range []map[string]json.RawMessage{cells, top} { // the second shape: what Go wrote alone up to 1.0.3
		var e entry
		if json.Unmarshal(m[inst], &e) == nil && e.Cwd != "" {
			return e.Cwd
		}
	}
	return ""
}

// cellStartFolder is the folder a start from the app runs in, or why there is none: the one the app knows, else the one
// the cell last ran in. It never takes another one instead. The chat page's row of a cell often has no folder.
func (u *UI) cellStartFolder(harness, folder, cellName, meshID, instanceID string) (dir, why string) {
	dir = strings.TrimSpace(folder)
	if dir == "" {
		dir = recordedCellFolder(cellName, meshID, instanceID)
	}
	if dir == "" {
		if startsWithoutFolder(harness, u.currentGOOS()) {
			return "", ""
		}
		return "", u.noFolderKnown(harness, cellName, meshID, instanceID)
	}
	if !filepath.IsAbs(dir) || !launch.FolderThere(dir) {
		return "", missingFolder(dir)
	}
	return dir, ""
}

// startsWithoutFolder: on Windows an Antigravity cell is connected by a short command that belongs to no folder.
func startsWithoutFolder(harness, goos string) bool {
	return goos == "windows" && normalizeSidebarHarnessKey(harness) == "antigravity"
}

// missingFolder says that the folder is gone, and which one.
func missingFolder(dir string) string {
	if dir = strings.TrimSpace(status.PlainText(cli.Tilde(strings.TrimSpace(dir)))); dir == "" {
		return status.TextOpenAgainNoFolder
	}
	return status.TextOpenAgainNoFolder + " (" + dir + ")"
}

// noFolderKnown is for a cell without a recorded folder: the person starts it in a terminal, in the folder they want.
func (u *UI) noFolderKnown(harness, cellName, meshID, instanceID string) string {
	name, mesh, inst := strings.TrimSpace(cellName), strings.TrimSpace(meshID), strings.TrimSpace(instanceID)
	if inst == "" || !cli.MeshCellNameRE.MatchString(name) || normalizeSidebarHarnessKey(harness) != "claude" { // the command starts Claude Code
		return status.TextOpenAgainNoFolder
	}
	if mesh == launch.StandaloneMeshDir {
		mesh = ""
	}
	goos, prefs := u.currentGOOS(), u.statePrefsDir()
	if isMacMeshCell(goos, mesh) && !hasMacReducedIsolationConsentInDir(prefs, mesh, name) {
		return fmt.Sprintf(SidebarLaunchNoFolderAllowFmt, name)
	}
	return fmt.Sprintf(SidebarLaunchNoFolderKnownFmt, name, launchCommandForOS(againCell{ID: inst, Name: name, MeshID: mesh}, true, goos, prefs))
}

func (u *UI) execSidebarLaunchCell(ctx context.Context, req SidebarCellExecRequest) error {
	harness := sidebarFirstNonEmpty(req.HarnessKey, req.Program)
	workDir, why := u.cellStartFolder(harness, req.WorkDir, req.CellName, req.MeshID, req.InstanceID)
	if why != "" {
		return errors.New(why)
	}
	req.WorkDir = workDir
	if u.launchCellFn != nil {
		return u.launchCellFn(ctx, req)
	}
	plan, err := u.planSidebarCellLaunch(req)
	if err != nil {
		return err
	}
	if plan.HarnessKey == "antigravity" && plan.Kind == "native" {
		// `a4sx agy-plugin attach --json` is a short one-shot command, not a long-lived cell process.
		_, err = plan.CLI.RunContextInDir(ctx, 30*time.Second, workDir, plan.Args...)
		return err
	}
	if plan.Kind == "native" && plan.HarnessKey != "claude" {
		return fmt.Errorf(SidebarLaunchUnsupportedOSFmt, sidebarHarnessDisplayName(plan.HarnessKey), osDisplayName(u.currentGOOS()))
	}
	if err := plan.CLI.VerifyBeforeRun(); err != nil {
		return err
	}
	var exe string
	var args []string
	if plan.CLI.IsNative() {
		exe = plan.CLI.Bin
		args = append([]string(nil), plan.Args...)
	} else {
		exe = plan.CLI.Python
		args = append([]string{"-I", plan.CLI.Script}, plan.Args...)
	}
	openTerm := status.OpenTerminal
	if u.openTerminalFn != nil {
		openTerm = u.openTerminalFn
	}
	preClickPIDs := status.CellLaunchPIDs(u.statePrefsDir(), req.CellName)
	clickedAt := time.Now()
	if err := openTerm(workDir, exe, args); err != nil {
		return err
	}
	timeout := u.launchWaitTimeout
	if timeout <= 0 {
		timeout = defaultSidebarLaunchTimeout
	}
	interval := u.launchPollInterval
	if interval <= 0 {
		interval = defaultSidebarLaunchPollInterval
	}
	pollFn := func(cellName string, after time.Time) bool {
		return status.CellStartedAfterExcluding(u.statePrefsDir(), cellName, after, preClickPIDs)
	}
	if u.pollCellRunningFn != nil {
		pollFn = u.pollCellRunningFn
	}
	deadline := clickedAt.Add(timeout)
	for {
		if pollFn(req.CellName, clickedAt) {
			return nil
		}
		if time.Now().After(deadline) {
			return errSidebarLaunchNotStarted
		}
		wait := interval
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		if wait <= 0 {
			return errSidebarLaunchNotStarted
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errSidebarLaunchNotStarted
		case <-timer.C:
		}
	}
}

func (u *UI) execSidebarOpenPlain(ctx context.Context, req SidebarPlainExecRequest) error {
	if u.openPlainFn != nil {
		return u.openPlainFn(ctx, req)
	}
	if len(req.LaunchCommand) == 0 {
		return errors.New("no launch command available")
	}
	if req.HarnessKey == "claude" { // it lives in a terminal; without one it ends at once, unseen
		return openInTerminal(req.WorkDir, sidebarProgramPath("claude"), req.LaunchCommand[1:])
	}
	cmd := exec.CommandContext(ctx, req.LaunchCommand[0], req.LaunchCommand[1:]...)
	cmd.Env = pf.NoCurrentDirPrograms(nil)
	if strings.TrimSpace(req.WorkDir) != "" {
		cmd.Dir = req.WorkDir
	}
	return cmd.Start()
}

// canOpenPlain is why a chat can't be opened in program in the folder dir.
func canOpenPlain(program, dir string) error {
	if program != sessionbackup.ProgramClaudeCode {
		return nil
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || !filepath.IsAbs(dir) {
		return errors.New(SidebarOpenPlainNoFolderErr)
	}
	if sidebarProgramPath("claude") == "" {
		return fmt.Errorf(SidebarOpenPlainNoProgramFmt, program)
	}
	return nil
}
