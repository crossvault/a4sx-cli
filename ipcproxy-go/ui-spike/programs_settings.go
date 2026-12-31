package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	// ProgramsInstallUpdateEnv gates Part 2 (in-app Install / Update buttons) strictly OFF by default.
	// Turning this on needs the review's yes on the final code.
	ProgramsInstallUpdateEnv = "A4SX_PROGRAMS_INSTALL_UPDATE"

	// ProgramStatusConnected indicates the program is installed and connected to a4sx.
	ProgramStatusConnected = "connected"
	// ProgramStatusNotConnected indicates the program is installed and has never been connected to a4sx.
	ProgramStatusNotConnected = "not_connected"
	// ProgramStatusConnectionLost indicates the program is installed, previously had a connection/cell, but a4sx is not connected / running in it.
	ProgramStatusConnectionLost = "connection_lost"
	// ProgramStatusNotInstalled indicates the program was not detected on this computer.
	ProgramStatusNotInstalled = "not_installed"

	// CursorRepairGuidance is the honest repair guidance for Cursor (G1 #6).
	CursorRepairGuidance = "In Cursor, open Settings \u2192 MCP and turn on a4sx, or run: a4sx cell attach --harness cursor"
	// CursorDisconnectGuidance is the honest disconnect guidance for Cursor.
	CursorDisconnectGuidance = "In Cursor, open Settings \u2192 MCP and remove or disable the a4sx entry."
)

// ProgramsInstallUpdateEnabled returns whether Part 2 (in-app Install/Update UI) is enabled.
// Default is false; opt in only with A4SX_PROGRAMS_INSTALL_UPDATE=1 (or true/yes/on).
func ProgramsInstallUpdateEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(ProgramsInstallUpdateEnv)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// InstalledProgramRow describes one row on the Settings -> Programs page.
type InstalledProgramRow struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Badge              string `json:"badge"`
	Icon               string `json:"icon"`
	Installed          bool   `json:"installed"`
	Version            string `json:"version,omitempty"`
	PluginInstalled    bool   `json:"plugin_installed"`
	Status             string `json:"status"`
	StatusLabel        string `json:"status_label"`
	CellCount          int    `json:"cell_count"`
	ChatCount          int    `json:"chat_count"`
	WaitingCells       int    `json:"waiting_cells"`
	Subtitle           string `json:"subtitle"`
	Hint               string `json:"hint,omitempty"`
	CanRepair          bool   `json:"can_repair"`
	CanConnect         bool   `json:"can_connect,omitempty"`
	SettingsPath       string `json:"settings_path,omitempty"`
	CustomFolder       string `json:"custom_folder,omitempty"`
	WakeMode           string `json:"wake_mode,omitempty"`
	AgentCLIFound      bool   `json:"agent_cli_found,omitempty"`
	InstallUpdateAvail bool   `json:"install_update_avail,omitempty"`
	CanInstall         bool   `json:"can_install,omitempty"`
	CanUpdate          bool   `json:"can_update,omitempty"`
	InstallMethod      string `json:"install_method,omitempty"`
	UpdateVersion      string `json:"update_version,omitempty"`
}

// InstalledProgramsResponse is returned by UI.GetInstalledPrograms.
type InstalledProgramsResponse struct {
	Programs             []InstalledProgramRow `json:"programs"`
	CheckedAt            string                `json:"checked_at,omitempty"`
	InstallUpdateEnabled bool                  `json:"install_update_enabled"`
}

// ProgramActionResult is returned by Programs page action methods.
type ProgramActionResult struct {
	OK        bool   `json:"ok"`
	ProgramID string `json:"program_id"`
	Action    string `json:"action"`
	Summary   string `json:"summary"`
	Detail    string `json:"detail,omitempty"`
	Path      string `json:"path,omitempty"`
}

type programDisplayMeta struct {
	order       int
	displayName string
	hint        string
}

var programsPageMeta = map[string]programDisplayMeta{
	"claude-code": {order: 1, displayName: "Claude Code", hint: "Connects automatically once installed"},
	"codex":       {order: 2, displayName: "ChatGPT & Codex", hint: "Reads mesh messages when asked"},
	"antigravity": {order: 3, displayName: "Antigravity", hint: "Attach a running Antigravity window"},
	"cursor":      {order: 4, displayName: "Cursor", hint: "Connect via Settings \u2192 MCP"},
	"opencode":    {order: 5, displayName: "OpenCode", hint: "Free models are included"},
	"grok":        {order: 6, displayName: "Grok Build", hint: "Needs an xAI account"},
}

type programFoldersState struct {
	mu      sync.Mutex
	folders map[string]string
}

var (
	programsInstallUpdateEnabledFn = ProgramsInstallUpdateEnabled
	openProgramOSFn                = defaultOpenProgramOS
)

// GetInstalledPrograms returns the Settings -> Programs list built from the single shared
// DefaultWizardPrograms() catalog, combined with harness detection and cell/chat counts.
// Never reads, copies, or returns sign-in, auth, or key files.
func (u *UI) GetInstalledPrograms(forceRefresh bool) InstalledProgramsResponse {
	installUpdateOn := programsInstallUpdateEnabledFn()
	checkedAt := time.Now().UTC().Format(time.RFC3339)

	catalog := DefaultWizardPrograms()
	var harnesses []status.HarnessInfo
	var cellCounts, knownCellCounts, chatCounts map[string]int
	var customFolders map[string]string

	if u != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		harnesses = u.detectHarnessesForPrograms(ctx, forceRefresh)
		cellCounts, knownCellCounts = u.countCellsByProgram()
		chatCounts = u.countChatsByProgram()
		customFolders = u.loadProgramCustomFolders()
	}

	byID := make(map[string]status.HarnessInfo, len(harnesses))
	for _, h := range harnesses {
		id := normalizeProgramID(h.ID)
		if id == "" {
			continue
		}
		if prev, exists := byID[id]; exists {
			// Prefer installed entry, then one with plugin or version info.
			if h.Installed && !prev.Installed {
				byID[id] = h
			} else if h.Installed == prev.Installed {
				if h.PluginInstalled && !prev.PluginInstalled {
					byID[id] = h
				} else if prev.Version == "" && h.Version != "" {
					byID[id] = h
				}
			}
			continue
		}
		byID[id] = h
	}

	// Merge chatgpt detection into codex ("ChatGPT & Codex") only for display stats if codex isn't installed.
	if cg, hasCG := byID["chatgpt"]; hasCG {
		cx, hasCX := byID["codex"]
		if !hasCX || (!cx.Installed && cg.Installed) {
			byID["codex"] = cg
		} else if cx.Version == "" && cg.Version != "" {
			cx.Version = cg.Version
			byID["codex"] = cx
		}
	}

	rows := make([]InstalledProgramRow, 0, len(catalog))
	for _, p := range catalog {
		meta := programsPageMeta[p.ID]
		name := p.Name
		if meta.displayName != "" {
			name = meta.displayName
		}
		info := byID[p.ID]
		cells := cellCounts[p.ID]
		hadPriorConnection := cells > 0 || knownCellCounts[p.ID] > 0
		chats := chatCounts[p.ID]
		customFolder := ""
		if customFolders != nil {
			customFolder = strings.TrimSpace(customFolders[p.ID])
		}
		installed := info.Installed || customFolder != ""
		pluginOK := info.PluginInstalled

		row := InstalledProgramRow{
			ID:              p.ID,
			Name:            name,
			Badge:           p.Badge,
			Icon:            p.Icon,
			Installed:       installed,
			Version:         strings.TrimSpace(info.Version),
			PluginInstalled: pluginOK,
			CellCount:       cells,
			ChatCount:       chats,
			Hint:            meta.hint,
			SettingsPath:    defaultProgramSettingsPath(p.ID),
			CustomFolder:    customFolder,
			WakeMode:        info.WakeMode,
			AgentCLIFound:   info.AgentCLIFound,
		}

		switch {
		case !installed:
			row.Status = ProgramStatusNotInstalled
			row.StatusLabel = "Not installed"
			row.Subtitle = meta.hint
			row.CanRepair = false
			row.CanConnect = false
		case pluginOK:
			row.Status = ProgramStatusConnected
			row.StatusLabel = "Up to date"
			row.Subtitle = formatConnectedSubtitle(cells, chats)
			row.CanRepair = false
			row.CanConnect = false
		case hadPriorConnection:
			row.Status = ProgramStatusConnectionLost
			row.StatusLabel = "Connection lost"
			row.CanRepair = true
			row.CanConnect = false
			if cells > 0 {
				row.WaitingCells = cells
				if p.ID == "cursor" {
					row.Subtitle = fmt.Sprintf("%s. Cursor is open, but a4sx isn't running in it.", pluralize(cells, "cell waits", "cells wait"))
				} else {
					row.Subtitle = fmt.Sprintf("%s. a4sx isn't connected to %s yet.", pluralize(cells, "cell waits", "cells wait"), name)
				}
			} else if p.ID == "cursor" {
				row.Subtitle = "Cursor is installed, but a4sx isn't turned on in Settings \u2192 MCP."
			} else {
				row.Subtitle = fmt.Sprintf("%s is installed, but a4sx isn't connected yet.", name)
			}
		default:
			row.Status = ProgramStatusNotConnected
			row.StatusLabel = "Not connected"
			row.CanRepair = false
			row.CanConnect = true
			if p.ID == "cursor" {
				row.Subtitle = "Cursor is installed, but a4sx isn't turned on in Settings \u2192 MCP."
			} else {
				row.Subtitle = fmt.Sprintf("%s is installed, but isn't connected to a4sx yet.", name)
			}
		}

		// Part 2 (in-app Install / Update buttons) stays strictly off unless opted in.
		if installUpdateOn {
			method, canInst, canUpd := programInstallUpdateCapabilities(p.ID, installed)
			row.InstallMethod = method
			row.CanInstall = canInst
			row.CanUpdate = canUpd
			row.InstallUpdateAvail = canInst || canUpd
		}

		rows = append(rows, row)
	}

	sort.SliceStable(rows, func(i, j int) bool {
		oi := programsPageMeta[rows[i].ID].order
		oj := programsPageMeta[rows[j].ID].order
		if oi == 0 {
			oi = 99
		}
		if oj == 0 {
			oj = 99
		}
		return oi < oj
	})

	return InstalledProgramsResponse{
		Programs:             rows,
		CheckedAt:            checkedAt,
		InstallUpdateEnabled: installUpdateOn,
	}
}

func (u *UI) detectHarnessesForPrograms(ctx context.Context, forceRefresh bool) []status.HarnessInfo {
	if u.detectHarnessesFn != nil {
		return u.detectHarnessesFn(ctx, forceRefresh)
	}
	if u.harnesses != nil {
		return u.harnesses.Get(ctx, forceRefresh)
	}
	return status.DetectHarnesses(ctx, forceRefresh)
}

func (u *UI) countCellsByProgram() (liveCounts, knownCounts map[string]int) {
	liveCounts = map[string]int{}
	knownCounts = map[string]int{}
	if u == nil {
		return liveCounts, knownCounts
	}
	u.mu.Lock()
	snap := u.snap
	u.mu.Unlock()
	if snap == nil {
		return liveCounts, knownCounts
	}
	for _, cell := range extractLocalCells(snap.Cells) {
		raw, _ := cell["harness"].(string)
		if strings.TrimSpace(raw) == "" {
			raw, _ = cell["program"].(string)
		}
		id := normalizeProgramID(raw)
		if id == "" {
			continue
		}
		knownCounts[id]++
		name := stringField(cell, "name")
		if name == "" {
			name = stringField(cell, "cell")
		}
		meshID := stringField(cell, "mesh_id")
		live, known := resolveSnapshotCellLive(snap, meshID, name)
		if !known || !live {
			continue
		}
		liveCounts[id]++
	}
	return liveCounts, knownCounts
}

func (u *UI) countChatsByProgram() map[string]int {
	counts := map[string]int{}
	if u == nil || (u.savedCatalog == nil && u.sidebarScanOptsFn == nil && u.takeFn == nil) {
		return counts
	}
	tree := u.GetSidebarTree()
	for _, g := range tree.Programs {
		id := normalizeProgramID(g.Key)
		if id == "" {
			id = normalizeProgramID(g.Name)
		}
		if id == "" {
			continue
		}
		n := g.Total
		if n <= 0 {
			for _, f := range g.Folders {
				n += len(f.Items)
			}
			n += len(g.NoFolder)
		}
		counts[id] += n
	}
	return counts
}

// RepairProgram attempts to repair a program's connection to a4sx.
// For Cursor, it always returns honest Settings -> MCP / CLI guidance instead of pretending to auto-inject.
func (u *UI) RepairProgram(programID string) ProgramActionResult {
	prog, ok := lookupWizardProgram(programID)
	if !ok {
		return ProgramActionResult{OK: false, ProgramID: programID, Action: "repair", Summary: "Unknown program."}
	}
	name := programDisplayName(prog)
	if prog.ID == "cursor" {
		return ProgramActionResult{
			OK:        true,
			ProgramID: prog.ID,
			Action:    "repair",
			Summary:   "Cursor needs one manual step to connect.",
			Detail:    CursorRepairGuidance,
		}
	}
	if u == nil {
		return ProgramActionResult{OK: false, ProgramID: prog.ID, Action: "repair", Summary: "App is not ready."}
	}
	res := u.InstallPlugin(prog.ID)
	if res.OK {
		return ProgramActionResult{
			OK:        true,
			ProgramID: prog.ID,
			Action:    "repair",
			Summary:   fmt.Sprintf("Reconnected %s to a4sx.", name),
			Detail:    strings.TrimSpace(res.Summary),
		}
	}
	detail := strings.TrimSpace(res.Summary)
	if detail == "" {
		detail = fmt.Sprintf("Run: a4sx plugin install %s", prog.ID)
	}
	return ProgramActionResult{
		OK:        false,
		ProgramID: prog.ID,
		Action:    "repair",
		Summary:   fmt.Sprintf("Could not reconnect %s automatically.", name),
		Detail:    detail,
	}
}

// CheckProgramConnection re-probes harness status and reports the current state for one program.
func (u *UI) CheckProgramConnection(programID string) ProgramActionResult {
	prog, ok := lookupWizardProgram(programID)
	if !ok {
		return ProgramActionResult{OK: false, ProgramID: programID, Action: "check", Summary: "Unknown program."}
	}
	resp := u.GetInstalledPrograms(true)
	for _, r := range resp.Programs {
		if r.ID == prog.ID {
			if !r.Installed {
				return ProgramActionResult{
					OK:        true,
					ProgramID: prog.ID,
					Action:    "check",
					Summary:   fmt.Sprintf("%s isn't installed on this computer.", r.Name),
					Detail:    r.Hint,
				}
			}
			if r.PluginInstalled {
				return ProgramActionResult{
					OK:        true,
					ProgramID: prog.ID,
					Action:    "check",
					Summary:   fmt.Sprintf("%s is connected to a4sx.", r.Name),
					Detail:    r.Subtitle,
				}
			}
			if r.Status == ProgramStatusNotConnected {
				return ProgramActionResult{
					OK:        true,
					ProgramID: prog.ID,
					Action:    "check",
					Summary:   fmt.Sprintf("%s isn't connected to a4sx yet.", r.Name),
					Detail:    r.Subtitle,
				}
			}
			detail := r.Subtitle
			if prog.ID == "cursor" {
				detail = CursorRepairGuidance
			}
			return ProgramActionResult{
				OK:        false,
				ProgramID: prog.ID,
				Action:    "check",
				Summary:   fmt.Sprintf("%s connection is lost.", r.Name),
				Detail:    detail,
			}
		}
	}
	return ProgramActionResult{OK: false, ProgramID: prog.ID, Action: "check", Summary: "Could not check program."}
}

// OpenProgram launches or brings the selected AI program to the front on this computer.
func (u *UI) OpenProgram(programID string) ProgramActionResult {
	if nonClaudeOpenDisabled(normalizeProgramID(programID)) {
		return ProgramActionResult{
			OK:        false,
			ProgramID: normalizeProgramID(programID),
			Action:    "open",
			Summary:   "not available in this version",
		}
	}
	prog, ok := lookupWizardProgram(programID)
	if !ok {
		return ProgramActionResult{OK: false, ProgramID: programID, Action: "open", Summary: "Unknown program."}
	}
	name := programDisplayName(prog)
	var customFolder string
	if u != nil {
		if folders := u.loadProgramCustomFolders(); folders != nil {
			customFolder = strings.TrimSpace(folders[prog.ID])
		}
	}
	if err := openProgramOSFn(prog.ID, customFolder); err != nil {
		return ProgramActionResult{
			OK:        false,
			ProgramID: prog.ID,
			Action:    "open",
			Summary:   fmt.Sprintf("Could not open %s.", name),
			Detail:    err.Error(),
		}
	}
	return ProgramActionResult{
		OK:        true,
		ProgramID: prog.ID,
		Action:    "open",
		Summary:   fmt.Sprintf("Opened %s.", name),
	}
}

// DisconnectProgram disconnects a4sx from the selected program.
func (u *UI) DisconnectProgram(programID string) ProgramActionResult {
	prog, ok := lookupWizardProgram(programID)
	if !ok {
		return ProgramActionResult{OK: false, ProgramID: programID, Action: "disconnect", Summary: "Unknown program."}
	}
	name := programDisplayName(prog)
	if prog.ID == "cursor" {
		return ProgramActionResult{
			OK:        true,
			ProgramID: prog.ID,
			Action:    "disconnect",
			Summary:   "Cursor must be disconnected in Cursor settings.",
			Detail:    CursorDisconnectGuidance,
		}
	}
	if u == nil {
		return ProgramActionResult{OK: false, ProgramID: prog.ID, Action: "disconnect", Summary: "App is not ready."}
	}
	res := u.UninstallPlugin(prog.ID)
	if res.OK {
		return ProgramActionResult{
			OK:        true,
			ProgramID: prog.ID,
			Action:    "disconnect",
			Summary:   fmt.Sprintf("Disconnected %s from a4sx.", name),
			Detail:    strings.TrimSpace(res.Summary),
		}
	}
	detail := strings.TrimSpace(res.Summary)
	if detail == "" {
		detail = fmt.Sprintf("Run: a4sx plugin uninstall %s", prog.ID)
	}
	return ProgramActionResult{
		OK:        false,
		ProgramID: prog.ID,
		Action:    "disconnect",
		Summary:   fmt.Sprintf("Could not disconnect %s automatically.", name),
		Detail:    detail,
	}
}

// SetProgramCustomFolder records a user-chosen install folder for a program.
// It only checks that the path is an existing directory; it never reads files inside it.
func (u *UI) SetProgramCustomFolder(programID, folder string) ProgramActionResult {
	prog, ok := lookupWizardProgram(programID)
	if !ok {
		return ProgramActionResult{OK: false, ProgramID: programID, Action: "set_folder", Summary: "Unknown program."}
	}
	name := programDisplayName(prog)
	cleaned := strings.TrimSpace(folder)
	if cleaned == "" {
		if u != nil {
			if err := u.saveProgramCustomFolder(prog.ID, ""); err != nil {
				return programFolderNotSaved(prog.ID, name, err)
			}
		}
		return ProgramActionResult{
			OK:        true,
			ProgramID: prog.ID,
			Action:    "set_folder",
			Summary:   fmt.Sprintf("Cleared custom folder for %s.", name),
		}
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return ProgramActionResult{OK: false, ProgramID: prog.ID, Action: "set_folder", Summary: "That folder path is not valid.", Detail: err.Error()}
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return ProgramActionResult{OK: false, ProgramID: prog.ID, Action: "set_folder", Summary: "That folder doesn't exist.", Detail: abs}
	}
	if u != nil {
		if err := u.saveProgramCustomFolder(prog.ID, abs); err != nil {
			return programFolderNotSaved(prog.ID, name, err)
		}
	}
	return ProgramActionResult{
		OK:        true,
		ProgramID: prog.ID,
		Action:    "set_folder",
		Summary:   fmt.Sprintf("Saved folder for %s.", name),
		Path:      abs,
	}
}

func programFolderNotSaved(id, name string, err error) ProgramActionResult {
	return ProgramActionResult{OK: false, ProgramID: id, Action: "set_folder", Summary: fmt.Sprintf("Couldn't save the folder for %s.", name), Detail: err.Error()}
}

// ShowProgramSettingsFile reveals the folder containing the program's settings file in the OS file manager.
// It never reads or returns the contents of the file.
func (u *UI) ShowProgramSettingsFile(programID string) ProgramActionResult {
	prog, ok := lookupWizardProgram(programID)
	if !ok {
		return ProgramActionResult{OK: false, ProgramID: programID, Action: "show_settings", Summary: "Unknown program."}
	}
	name := programDisplayName(prog)
	p := defaultProgramSettingsPath(prog.ID)
	if p == "" {
		return ProgramActionResult{OK: false, ProgramID: prog.ID, Action: "show_settings", Summary: fmt.Sprintf("No settings file path known for %s.", name)}
	}
	dir := filepath.Dir(p)
	if u != nil {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			res := u.actionRunner().OpenFolder(dir)
			if res.OK {
				return ProgramActionResult{
					OK:        true,
					ProgramID: prog.ID,
					Action:    "show_settings",
					Summary:   fmt.Sprintf("Opened settings folder for %s.", name),
					Path:      p,
				}
			}
		}
	}
	return ProgramActionResult{
		OK:        true,
		ProgramID: prog.ID,
		Action:    "show_settings",
		Summary:   fmt.Sprintf("Settings file for %s: %s", name, p),
		Path:      p,
	}
}

func lookupWizardProgram(id string) (WizardProgramOption, bool) {
	norm := normalizeProgramID(id)
	for _, p := range DefaultWizardPrograms() {
		if p.ID == norm {
			return p, true
		}
	}
	return WizardProgramOption{}, false
}

func programDisplayName(p WizardProgramOption) string {
	if meta, ok := programsPageMeta[p.ID]; ok && meta.displayName != "" {
		return meta.displayName
	}
	return p.Name
}

func normalizeProgramID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "claude", "claude-code", "claude code", "cc":
		return "claude-code"
	case "codex", "openai-codex":
		return "codex"
	case "chatgpt", "chatgpt & codex":
		return "chatgpt"
	case "antigravity", "agy", "agy-attach":
		return "antigravity"
	case "cursor", "cursor-ide":
		return "cursor"
	case "opencode", "open-code":
		return "opencode"
	case "grok", "grok-build", "grok build":
		return "grok"
	default:
		return s
	}
}

// defaultProgramSettingsPath returns only the well-known config file path (never reads it, never points to auth/key files).
func defaultProgramSettingsPath(programID string) string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	switch programID {
	case "claude-code":
		return filepath.Join(home, ".claude", "settings.json")
	case "codex":
		return filepath.Join(home, ".codex", "config.toml")
	case "antigravity":
		return filepath.Join(home, ".gemini", "antigravity", "mcp_config.json")
	case "cursor":
		return filepath.Join(home, ".cursor", "mcp.json")
	case "opencode":
		return filepath.Join(home, ".config", "opencode", "opencode.json")
	case "grok":
		return filepath.Join(home, ".grok", "settings.json")
	default:
		return ""
	}
}

func formatConnectedSubtitle(cells, chats int) string {
	return fmt.Sprintf("Connected to a4sx \u00b7 %s, %s", pluralize(cells, "cell", "cells"), pluralize(chats, "chat", "chats"))
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func (u *UI) programFoldersFilePath() string {
	if u == nil {
		return ""
	}
	dir := u.statePrefsDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "program_folders.json")
}

func (u *UI) loadProgramCustomFolders() map[string]string {
	u.programFolders.mu.Lock()
	defer u.programFolders.mu.Unlock()
	if u.programFolders.folders != nil {
		out := make(map[string]string, len(u.programFolders.folders))
		for k, v := range u.programFolders.folders {
			out[k] = v
		}
		return out
	}
	out := map[string]string{}
	p := u.programFoldersFilePath()
	if p != "" {
		if data, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(data, &out)
			if out == nil { // "null"
				out = map[string]string{}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return out // can't be read right now: not taken for "none are saved"
		}
	}
	u.programFolders.folders = out
	cp := make(map[string]string, len(out))
	for k, v := range out {
		cp[k] = v
	}
	return cp
}

func (u *UI) saveProgramCustomFolder(programID, absPath string) error {
	u.programFolders.mu.Lock()
	defer u.programFolders.mu.Unlock()
	p := u.programFoldersFilePath()
	next := map[string]string{}
	if u.programFolders.folders == nil && p != "" { // not loaded yet: the other programs' folders stand only in the file
		if data, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(data, &next)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if next == nil { // "null"
			next = map[string]string{}
		}
	}
	for k, v := range u.programFolders.folders {
		next[k] = v
	}
	if absPath == "" {
		delete(next, programID)
	} else {
		next[programID] = absPath
	}
	if p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		data, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(p), ".program-folders-*.tmp") // 0600; a cut off write leaves the old file
		if err != nil {
			return err
		}
		_, err = tmp.Write(data)
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = os.Rename(tmp.Name(), p)
		}
		if err != nil {
			_ = os.Remove(tmp.Name())
			return err
		}
	}
	u.programFolders.folders = next
	return nil
}

func defaultOpenProgramOS(programID, customFolder string) error {
	if customFolder != "" {
		if info, err := os.Stat(customFolder); err == nil && info.IsDir() {
			return openDirectoryOS(customFolder)
		}
	}
	var candidates []string
	switch programID {
	case "claude-code":
		candidates = []string{"claude"}
	case "codex":
		candidates = []string{"codex"}
	case "antigravity":
		candidates = []string{"antigravity", "agy"}
	case "cursor":
		candidates = []string{"cursor"}
	case "opencode":
		candidates = []string{"opencode"}
	case "grok":
		candidates = []string{"grok"}
	}
	for _, bin := range candidates {
		if path, err := exec.LookPath(bin); err == nil && path != "" {
			if runtime.GOOS == "windows" {
				if programID == "cursor" || programID == "antigravity" {
					return exec.Command(path).Start()
				}
				return exec.Command("cmd", "/c", "start", "", path).Start()
			}
			return exec.Command(path).Start()
		}
	}
	return fmt.Errorf("could not find %s on PATH; use Add by hand... to choose its folder", programID)
}

func openDirectoryOS(dir string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("explorer", dir).Start()
	case "darwin":
		return exec.Command("open", dir).Start()
	default:
		return exec.Command("xdg-open", dir).Start()
	}
}
