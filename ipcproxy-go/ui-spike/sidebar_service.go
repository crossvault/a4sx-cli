package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// SidebarChatItem is one chat row in the left sidebar tree (pinned, project folder, or no folder).
type SidebarChatItem struct {
	ID                           string            `json:"id"`
	Title                        string            `json:"title"`
	OriginalTitle                string            `json:"original_title,omitempty"`
	Program                      string            `json:"program"`
	Harness                      string            `json:"harness"`
	Folder                       string            `json:"folder,omitempty"`
	FolderKey                    string            `json:"folder_key,omitempty"`
	FolderPath                   string            `json:"folder_path,omitempty"`
	Section                      string            `json:"section,omitempty"`
	SessionID                    string            `json:"session_id,omitempty"`
	PID                          int               `json:"pid,omitempty"`
	IsCell                       bool              `json:"is_cell"`
	CellName                     string            `json:"cell_name,omitempty"`
	MeshID                       string            `json:"mesh_id,omitempty"`
	MeshName                     string            `json:"mesh_name,omitempty"`
	InstanceID                   string            `json:"instance_id,omitempty"`
	Host                         string            `json:"host,omitempty"`
	LocalConfirmed               bool              `json:"local_confirmed"`
	Live                         bool              `json:"live"`
	HasUnread                    bool              `json:"has_unread"`
	UnreadCount                  int               `json:"unread_count,omitempty"`
	Pinned                       bool              `json:"pinned"`
	Archived                     bool              `json:"archived"`
	IsAutomatic                  bool              `json:"is_automatic,omitempty"`
	AutoLabel                    string            `json:"auto_label,omitempty"`
	AutoWake                     string            `json:"auto_wake,omitempty"`
	WakeMode                     string            `json:"wake_mode,omitempty"`
	DailySave                    bool              `json:"daily_save"`
	MacReducedIsolationConsented bool              `json:"mac_reduced_isolation_consented,omitempty"`
	ParentID                     string            `json:"parent_id,omitempty"`
	Children                     []SidebarChatItem `json:"children,omitempty"`
	UpdatedAt                    string            `json:"updated_at,omitempty"`
	SavedID                      string            `json:"saved_id,omitempty"`
	HistoryPath                  string            `json:"history_path,omitempty"`
}

// SidebarFolderGroup is one collapsible project folder heading in the left sidebar.
type SidebarFolderGroup struct {
	Key        string            `json:"key"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	FolderPath string            `json:"folder_path,omitempty"`
	LatestAt   string            `json:"latest_at,omitempty"`
	Collapsed  bool              `json:"collapsed"`
	Items      []SidebarChatItem `json:"items"`
}

// SidebarProgramGroup is a top-level program group in the 3-level chat tree (Program -> Folder -> Chat).
type SidebarProgramGroup struct {
	Key       string               `json:"key"`
	Name      string               `json:"name"`
	Icon      string               `json:"icon"`
	MeshCount int                  `json:"mesh_count"`
	Total     int                  `json:"total"`
	Folders   []SidebarFolderGroup `json:"folders"`
	NoFolder  []SidebarChatItem    `json:"no_folder,omitempty"`
}

// SidebarTreeResponse is the complete left-sidebar chat tree returned to sidebar.js.
type SidebarTreeResponse struct {
	Pinned               []SidebarChatItem     `json:"pinned"`
	Folders              []SidebarFolderGroup  `json:"folders"`
	NoFolder             []SidebarChatItem     `json:"no_folder"`
	Programs             []SidebarProgramGroup `json:"programs"`
	Archived             []SidebarChatItem     `json:"archived,omitempty"`
	ArchivedCount        int                   `json:"archived_count"`
	Sections             []string              `json:"sections"`
	PinnedCollapsed      bool                  `json:"pinned_collapsed"`
	NoFolderCollapsed    bool                  `json:"no_folder_collapsed"`
	FirstLaunchConsented bool                  `json:"first_launch_consented"`
	TotalChats           int                   `json:"total_chats"`
	UpdatedAt            string                `json:"updated_at"`
}

// SidebarPreviewTurn is one tail conversation turn shown in the main-area local preview.
type SidebarPreviewTurn struct {
	Role      string `json:"role"`
	Speaker   string `json:"speaker"`
	Text      string `json:"text"`
	Timestamp string `json:"timestamp,omitempty"`
}

// SidebarChatPreviewResponse is returned by SidebarGetChatPreview for the main-area detail view.
type SidebarChatPreviewResponse struct {
	OK               bool                 `json:"ok"`
	ChatID           string               `json:"chat_id"`
	Title            string               `json:"title,omitempty"`
	Program          string               `json:"program,omitempty"`
	Section          string               `json:"section,omitempty"`
	Folder           string               `json:"folder,omitempty"`
	IsCell           bool                 `json:"is_cell"`
	Live             bool                 `json:"live"`
	MeshID           string               `json:"mesh_id,omitempty"`
	DailySave        bool                 `json:"daily_save"`
	LastSavedAt      string               `json:"last_saved_at,omitempty"`
	Turns            []SidebarPreviewTurn `json:"turns"`
	HasOlder         bool                 `json:"has_older"`
	NextBeforeOffset int64                `json:"next_before_offset"`
	AtStart          bool                 `json:"at_start"`
	IsBinary         bool                 `json:"is_binary,omitempty"`
	Notice           string               `json:"notice,omitempty"`
}

// SidebarProgramOption describes one installed program eligible in the Launch submenu.
type SidebarProgramOption struct {
	Program           string `json:"program"`
	Harness           string `json:"harness"`
	Installed         bool   `json:"installed"`
	Version           string `json:"version,omitempty"`
	IsOrigin          bool   `json:"is_origin"`
	CanCarryOver      bool   `json:"can_carry_over"`
	NativeImport      bool   `json:"native_import,omitempty"`
	CarryOverNote     string `json:"carry_over_note,omitempty"`
	CarryOverNoteCode string `json:"carry_over_note_code,omitempty"`
	Disabled          bool   `json:"disabled,omitempty"`
	DisabledReason    string `json:"disabled_reason,omitempty"`
}

// SidebarProgramsResponse is the fresh list of installed programs on this computer.
type SidebarProgramsResponse struct {
	ChatID        string                 `json:"chat_id"`
	OriginProgram string                 `json:"origin_program"`
	Programs      []SidebarProgramOption `json:"programs"`
	LoadingMore   bool                   `json:"loading_more,omitempty"`
	CheckedAt     string                 `json:"checked_at"`
}

// SidebarVersionEntry is one saved version shown in "Bring back a version >".
type SidebarVersionEntry struct {
	SavedID      string `json:"saved_id"`
	VersionID    string `json:"version_id"`
	SavedAt      string `json:"saved_at"`
	ComputerName string `json:"computer_name,omitempty"`
	SizeBytes    int64  `json:"size_bytes,omitempty"`
}

// SidebarVersionsResponse is returned for "Bring back a version >".
type SidebarVersionsResponse struct {
	ChatID      string                `json:"chat_id"`
	SavedID     string                `json:"saved_id,omitempty"`
	Versions    []SidebarVersionEntry `json:"versions"`
	HasAllSaved bool                  `json:"has_all_saved"`
	Message     string                `json:"message,omitempty"`
}

// SidebarLaunchRequest carries parameters for launching a chat as a cell.
type SidebarLaunchRequest struct {
	ChatID                    string                           `json:"chat_id"`
	Title                     string                           `json:"title,omitempty"`
	HistoryPath               string                           `json:"history_path,omitempty"`
	WorkDir                   string                           `json:"work_dir,omitempty"`
	SourceProgram             string                           `json:"source_program,omitempty"`
	TargetProgram             string                           `json:"target_program"`
	CellName                  string                           `json:"cell_name,omitempty"`
	MeshID                    string                           `json:"mesh_id,omitempty"`
	InstanceID                string                           `json:"instance_id,omitempty"`
	IsCell                    bool                             `json:"is_cell,omitempty"`
	RunningHost               string                           `json:"running_host,omitempty"`
	ConsentAccepted           bool                             `json:"consent_accepted"`
	AcceptFirstLaunchConsent  bool                             `json:"accept_first_launch_consent,omitempty"`
	AcceptMacReducedIsolation bool                             `json:"accept_mac_reduced_isolation,omitempty"`
	StopExistingConfirmed     bool                             `json:"stop_existing_confirmed"`
	ConfirmedStop             bool                             `json:"confirmed_stop,omitempty"`
	Turns                     []sessionbackup.ConversationTurn `json:"turns,omitempty"`
}

// SidebarActionResult is a structured status payload (prose rendered in sidebar.js).
type SidebarActionResult struct {
	OK                              bool   `json:"ok"`
	ChatID                          string `json:"chat_id,omitempty"`
	Code                            string `json:"code,omitempty"`
	NeedsConsent                    bool   `json:"needs_consent,omitempty"`
	NeedsMacReducedIsolationConsent bool   `json:"needs_mac_reduced_isolation_consent,omitempty"`
	MacReducedIsolationConsentTitle string `json:"mac_reduced_isolation_consent_title,omitempty"`
	MacReducedIsolationConsentBody  string `json:"mac_reduced_isolation_consent_body,omitempty"`
	NeedsStopConfirm                bool   `json:"needs_stop_confirm,omitempty"`
	CellName                        string `json:"cell_name,omitempty"`
	TargetProgram                   string `json:"target_program,omitempty"`
	SessionID                       string `json:"session_id,omitempty"`
	RestoredPath                    string `json:"restored_path,omitempty"`
	CrossProgram                    bool   `json:"cross_program,omitempty"`
	OldCellStopped                  bool   `json:"old_cell_stopped,omitempty"`
	WhatGoes                        string `json:"what_goes,omitempty"`
	WhatStays                       string `json:"what_stays,omitempty"`
	Detail                          string `json:"detail,omitempty"`
}

// SidebarSupportDetails holds secret-free diagnostic text for "Copy details for support".
type SidebarSupportDetails struct {
	OK     bool   `json:"ok"`
	ChatID string `json:"chat_id"`
	Text   string `json:"text"`
}

// sidebarPrefs is persisted privately in <prefsDir>/sidebar_prefs.json.
type sidebarPrefs struct {
	Pinned               map[string]bool   `json:"pinned,omitempty"`
	Renamed              map[string]string `json:"renamed,omitempty"`
	Sections             map[string]string `json:"sections,omitempty"`
	Archived             map[string]bool   `json:"archived,omitempty"`
	Deleted              map[string]bool   `json:"deleted,omitempty"`
	Collapsed            map[string]bool   `json:"collapsed,omitempty"`
	DailySaveChats       map[string]bool   `json:"daily_save_chats,omitempty"`
	FirstLaunchConsented bool              `json:"first_launch_consented,omitempty"`
}

const (
	sidebarPrefsFileName       = "sidebar_prefs.json"
	sidebarNoteNewChatMessages = "new_chat_earlier_messages"
	sidebarUnmatchedChatMsg    = "This chat can't be matched with certainty"
)

// Test and integration hooks for sidebar_service.go (keep zero-conflict with S1-S4).
var (
	sidebarDetectHarnessesFn = func(ctx context.Context, force bool) []status.HarnessInfo {
		return status.DetectHarnesses(ctx, force)
	}
	sidebarScanLocalChatsFn = sessionbackup.ScanLocalChats
	sidebarExtraChatsFn     func(u *UI) []SidebarChatItem
	sidebarLaunchFn         func(u *UI, item SidebarChatItem, targetHarness, targetProgram string) SidebarActionResult
	sidebarOpenPlainFn      func(u *UI, item SidebarChatItem) SidebarActionResult
	sidebarResumeInPlaceFn  func(u *UI, item SidebarChatItem) SidebarActionResult
	openTerminalScrubbedFn  = status.OpenTerminalScrubbed
	resumeLookPathFn        = exec.LookPath
	sidebarNowFn            = func() time.Time { return time.Now().UTC() }

	sidebarResumeSessionIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	sidebarResumeCooldown    = 15 * time.Second
	sidebarResumeNowFn       = time.Now
	sidebarResumeCooldownMu  sync.Mutex
	sidebarResumeCooldownMap = map[string]time.Time{}

	sidebarPrefsMu sync.Mutex
)

func reserveSidebarResumeCooldown(key string) bool {
	now := sidebarResumeNowFn()
	sidebarResumeCooldownMu.Lock()
	defer sidebarResumeCooldownMu.Unlock()
	if prev, ok := sidebarResumeCooldownMap[key]; ok && now.Sub(prev) < sidebarResumeCooldown {
		return false
	}
	sidebarResumeCooldownMap[key] = now
	return true
}

func releaseSidebarResumeCooldown(key string) {
	sidebarResumeCooldownMu.Lock()
	defer sidebarResumeCooldownMu.Unlock()
	delete(sidebarResumeCooldownMap, key)
}

func resetSidebarResumeCooldown() {
	sidebarResumeCooldownMu.Lock()
	defer sidebarResumeCooldownMu.Unlock()
	clear(sidebarResumeCooldownMap)
}

func (u *UI) sidebarStateDir() string {
	dir := ""
	if u != nil {
		dir = strings.TrimSpace(u.statePrefsDir())
	}
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "a4sx-sidebar")
	}
	return dir
}

func (u *UI) sidebarStateStore() *sessionbackup.SidebarStateStore {
	return sessionbackup.NewSidebarStateStore(u.sidebarStateDir())
}

func (u *UI) loadSidebarState() sessionbackup.SidebarState {
	st, err := u.sidebarStateStore().Load()
	if err != nil {
		return sessionbackup.NewSidebarState()
	}
	return st
}

func (u *UI) sidebarPrefsPath() string {
	return filepath.Join(u.sidebarStateDir(), sidebarPrefsFileName)
}

func (u *UI) loadSidebarPrefs() sidebarPrefs {
	sidebarPrefsMu.Lock()
	defer sidebarPrefsMu.Unlock()
	return readSidebarPrefsFile(u.sidebarPrefsPath())
}

func readSidebarPrefsFile(path string) sidebarPrefs {
	p := sidebarPrefs{
		Pinned:         map[string]bool{},
		Renamed:        map[string]string{},
		Sections:       map[string]string{},
		Archived:       map[string]bool{},
		Deleted:        map[string]bool{},
		Collapsed:      map[string]bool{},
		DailySaveChats: map[string]bool{},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return p
	}
	_ = json.Unmarshal(raw, &p)
	if p.Pinned == nil {
		p.Pinned = map[string]bool{}
	}
	if p.Renamed == nil {
		p.Renamed = map[string]string{}
	}
	if p.Sections == nil {
		p.Sections = map[string]string{}
	}
	if p.Archived == nil {
		p.Archived = map[string]bool{}
	}
	if p.Deleted == nil {
		p.Deleted = map[string]bool{}
	}
	if p.Collapsed == nil {
		p.Collapsed = map[string]bool{}
	}
	if p.DailySaveChats == nil {
		p.DailySaveChats = map[string]bool{}
	}
	return p
}

func (u *UI) updateSidebarPrefs(mutate func(*sidebarPrefs)) error {
	sidebarPrefsMu.Lock()
	defer sidebarPrefsMu.Unlock()
	path := u.sidebarPrefsPath()
	p := readSidebarPrefsFile(path)
	mutate(&p)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sidebarCanonicalProgram(raw string) (program string, harness string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "claude"):
		return sessionbackup.ProgramClaudeCode, "claude"
	case strings.Contains(s, "codex"), strings.Contains(s, "chatgpt"):
		return sessionbackup.ProgramCodex, "codex"
	case strings.Contains(s, "opencode"):
		return sessionbackup.ProgramOpenCode, "opencode"
	case strings.Contains(s, "grok"):
		return sessionbackup.ProgramGrok, "grok"
	case strings.Contains(s, "cursor"):
		return "Cursor", "cursor"
	case strings.Contains(s, "antigravity"), s == "agy", strings.HasPrefix(s, "agy-"), strings.HasSuffix(s, "-agy"):
		return sessionbackup.ProgramAntigravity, "antigravity"
	default:
		if norm, err := sessionbackup.NormalizeProgram(raw); err == nil {
			return sidebarCanonicalProgram(norm)
		}
		return strings.TrimSpace(raw), s
	}
}

func sidebarFolderBase(folder string) string {
	f := strings.TrimSpace(folder)
	if f == "" {
		return ""
	}
	f = strings.TrimRight(f, `/\`)
	if f == "" {
		return ""
	}
	base := filepath.Base(strings.ReplaceAll(f, `\`, "/"))
	if base == "." || base == "/" {
		return ""
	}
	return base
}

func sidebarNormalizeFolderKey(folder string) string {
	f := strings.TrimSpace(folder)
	if f == "" {
		return ""
	}
	norm := strings.ReplaceAll(f, `\`, "/")
	norm = strings.TrimRight(norm, "/")
	if norm == "" {
		return "/"
	}
	if len(norm) == 2 && norm[1] == ':' {
		return strings.ToLower(norm) + "/"
	}
	return strings.ToLower(norm)
}

func sidebarParentAndLeaf(folder string) (parent, leaf string) {
	f := strings.TrimSpace(folder)
	if f == "" {
		return "", ""
	}
	norm := strings.TrimRight(strings.ReplaceAll(f, `\`, "/"), "/")
	if norm == "" {
		return "", ""
	}
	parts := strings.Split(norm, "/")
	var nonEmpty []string
	for _, p := range parts {
		if p != "" && p != "." {
			nonEmpty = append(nonEmpty, p)
		}
	}
	if len(nonEmpty) == 0 {
		return "", ""
	}
	leaf = nonEmpty[len(nonEmpty)-1]
	if len(nonEmpty) >= 2 {
		parent = nonEmpty[len(nonEmpty)-2]
	}
	return parent, leaf
}

func sidebarProgramMeta(harness string) (name, icon string) {
	switch strings.ToLower(strings.TrimSpace(harness)) {
	case "claude":
		return "Claude Code", "claude-color.svg"
	case "codex":
		return "ChatGPT & Codex", "openai.svg"
	case "antigravity":
		return "Antigravity", "antigravity-color.svg"
	case "opencode":
		return "OpenCode", "opencode.svg"
	case "cursor":
		return "Cursor", "cursor.svg"
	case "grok":
		return "Grok", "grok.svg"
	default:
		if harness == "" || strings.EqualFold(strings.TrimSpace(harness), "other") {
			return "Unrecognized program", ""
		}
		return strings.ToUpper(harness[:1]) + harness[1:], ""
	}
}

func sidebarProgramOrder(harness string) int {
	switch strings.ToLower(strings.TrimSpace(harness)) {
	case "claude":
		return 1
	case "codex":
		return 2
	case "antigravity":
		return 3
	case "opencode":
		return 4
	case "cursor":
		return 5
	case "grok":
		return 6
	default:
		return 99
	}
}

// resolveFolderDisplayLabels computes human-friendly folder names as the real last
// folder name, adding the parent segment only when two distinct full paths share the same leaf name.
func resolveFolderDisplayLabels(keysToPaths map[string]string) map[string]string {
	leafCounts := map[string]int{}
	for _, p := range keysToPaths {
		_, leaf := sidebarParentAndLeaf(p)
		if leaf != "" {
			leafCounts[strings.ToLower(leaf)]++
		}
	}
	out := make(map[string]string, len(keysToPaths))
	for k, p := range keysToPaths {
		parent, leaf := sidebarParentAndLeaf(p)
		if leaf == "" {
			out[k] = sidebarFirstNonEmpty(p, k)
			continue
		}
		if leafCounts[strings.ToLower(leaf)] > 1 && parent != "" {
			out[k] = parent + "/" + leaf
		} else {
			out[k] = leaf
		}
	}
	return out
}

// resolveSnapshotCellLive derives a local cell's live state from the single authoritative snapshot rule
// matching app.js localCellState():
//
//	running = (cell.local.state == "running") || (proxy.reachable && proxy.mesh != "stopped")
//
// Cell names are matched case-insensitively. When no authoritative cell/proxy record exists, falls back
// to flow state only if explicitly "live", "online", or "running" (never "stale" or bare PID > 0).
// Unknown state fails closed to false.
func resolveSnapshotCellLive(snap *status.Snapshot, meshID, cellName string) (live bool, known bool) {
	if snap == nil {
		return false, false
	}
	wantName := strings.ToLower(strings.TrimSpace(cellName))
	if wantName == "" {
		return false, false
	}
	wantMesh := strings.TrimSpace(meshID)

	findProxyCI := func() (status.ProxyStatus, bool) {
		for k, ps := range snap.Proxies {
			if strings.ToLower(strings.TrimSpace(k)) == wantName {
				if wantMesh != "" && ps.MeshID != "" && !strings.EqualFold(ps.MeshID, wantMesh) {
					continue
				}
				return ps, true
			}
		}
		return status.ProxyStatus{}, false
	}

	// Flow.Mesh is the state of the link ("up", "stopped"), not a mesh id. A flow's mesh is the one of
	// the proxy with the same name: if that proxy is in another mesh, so is the flow.
	findFlowCI := func() (status.Flow, bool) {
		for k, fl := range snap.Flows {
			if strings.ToLower(strings.TrimSpace(k)) == wantName {
				if wantMesh != "" {
					if mid, _ := snapshotProxyIDs(snap, k); mid != "" && !strings.EqualFold(mid, wantMesh) {
						continue
					}
				}
				return fl, true
			}
		}
		return status.Flow{}, false
	}

	proxyOK := false
	if ps, ok := findProxyCI(); ok {
		proxyOK = ps.Reachable && !strings.EqualFold(strings.TrimSpace(ps.Mesh), "stopped")
		// Check if snap.Cells has an authoritative record for this cell.
		if cellsLive, cellsKnown := lookupSnapshotCellLocalState(snap.Cells, wantMesh, wantName); cellsKnown {
			return cellsLive || proxyOK, true
		}
		return proxyOK, true
	}

	if cellsLive, cellsKnown := lookupSnapshotCellLocalState(snap.Cells, wantMesh, wantName); cellsKnown {
		return cellsLive, true
	}

	if fl, ok := findFlowCI(); ok {
		st := strings.ToLower(strings.TrimSpace(fl.State))
		if st == "stale" {
			return false, true
		}
		return st == "live" || st == "online" || st == "running", true
	}

	return false, false
}

// snapshotProxyIDs returns the mesh id and instance id that the running proxy of a cell reports.
func snapshotProxyIDs(snap *status.Snapshot, cellName string) (meshID, instID string) {
	want := strings.TrimSpace(cellName)
	for k, ps := range snap.Proxies {
		if strings.EqualFold(strings.TrimSpace(k), want) || (ps.Cell != "" && strings.EqualFold(strings.TrimSpace(ps.Cell), want)) {
			return strings.TrimSpace(ps.MeshID), strings.TrimSpace(ps.InstanceID)
		}
	}
	return "", ""
}

// snapshotCellIDs finds the mesh id and instance id of a cell in the snapshot. mesh may be a mesh id or
// a mesh name (Session.Mesh is the name). If nothing on this computer matches exactly one
// cell, both stay as they were given.
func snapshotCellIDs(snap *status.Snapshot, cells []map[string]any, cellName, mesh, inst string) (meshID, instID string) {
	mesh, inst = strings.TrimSpace(mesh), strings.TrimSpace(inst)
	if inst != "" {
		if mid, iid, ok := lookupUniqueSidebarCellIDs(cells, cellName, "", inst); ok {
			return mid, iid
		}
	}
	if pm, pi := snapshotProxyIDs(snap, cellName); pm != "" && pi != "" && (inst == "" || inst == pi) {
		if inst == pi || mesh == "" || mesh == pm || snapshotMeshNamed(cells, cellName, pm, mesh) {
			return pm, pi
		}
	}
	if inst == "" {
		if mid, iid, ok := lookupUniqueSidebarCellIDs(cells, cellName, mesh, ""); ok {
			return mid, iid
		}
		var named []map[string]any
		for _, c := range cells {
			if mesh != "" && stringField(c, "mesh_name") == mesh {
				named = append(named, c)
			}
		}
		if mid, iid, ok := lookupUniqueSidebarCellIDs(named, cellName, "", ""); ok {
			return mid, iid
		}
	}
	return mesh, inst
}

// flowCells returns the mesh id and instance id of the cell a flow belongs to: a flow knows only a name. With several cells
// of that name on this computer it is the one that runs (a4sx runs only one of a name at a time). If none runs, nobody can
// tell, and each of them gets its own row: never one row that shows one cell and acts on another.
func flowCells(snap *status.Snapshot, cells []map[string]any, name string) [][2]string {
	if mesh, inst := snapshotCellIDs(snap, cells, name, "", ""); mesh != "" || inst != "" {
		return [][2]string{{mesh, inst}}
	}
	var all, running [][2]string
	for _, c := range cells {
		local, _ := c["local"].(map[string]any)
		inst := stringField(c, "instance_id")
		if local == nil || inst == "" || !strings.EqualFold(stringField(c, "name"), strings.TrimSpace(name)) {
			continue
		}
		ids := [2]string{stringField(c, "mesh_id"), inst}
		all = append(all, ids)
		if strings.EqualFold(stringField(local, "state"), "running") {
			running = append(running, ids)
		}
	}
	if len(running) == 1 {
		return running
	}
	if len(all) > 0 {
		return all
	}
	return [][2]string{{"", ""}}
}

// snapshotMeshNamed says whether the cell's stored entry in the mesh meshID carries the mesh name name.
func snapshotMeshNamed(cells []map[string]any, cellName, meshID, name string) bool {
	for _, c := range cells {
		if strings.EqualFold(stringField(c, "name"), strings.TrimSpace(cellName)) && stringField(c, "mesh_id") == meshID && stringField(c, "mesh_name") == name {
			return true
		}
	}
	return false
}

func lookupSnapshotCellLocalState(cellsRaw any, wantMesh, wantNameLower string) (running bool, found bool) {
	if cellsRaw == nil {
		return false, false
	}
	var list []any
	switch v := cellsRaw.(type) {
	case map[string]any:
		if arr, ok := v["cells"].([]any); ok {
			list = arr
		}
	case []any:
		list = v
	default:
		return false, false
	}
	for _, entry := range list {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if strings.ToLower(strings.TrimSpace(name)) != wantNameLower {
			continue
		}
		mid, _ := m["mesh_id"].(string)
		mid = strings.TrimSpace(mid)
		if wantMesh != "" && mid != "" && !strings.EqualFold(mid, wantMesh) {
			continue
		}
		locState := ""
		if loc, ok := m["local"].(map[string]any); ok {
			locState, _ = loc["state"].(string)
		}
		return strings.EqualFold(strings.TrimSpace(locState), "running"), true
	}
	return false, false
}

func (u *UI) collectSidebarChats(prefs sidebarPrefs) []SidebarChatItem {
	byID := map[string]SidebarChatItem{}
	bySession := map[string]string{}
	bySessionAnyHost := map[string][]string{}
	byInstance := map[string]string{}
	byCellBinding := map[string]string{}

	// Never join cells and chats by display name or bare cell name;
	// require host + session, instance ID, or confirmed host + mesh + cell binding.
	cellBindingKey := func(it SidebarChatItem) string {
		if it.Host == "" || it.MeshID == "" || it.CellName == "" {
			return ""
		}
		return strings.ToLower(it.Host) + "|" + it.MeshID + "|" + strings.ToLower(it.CellName)
	}

	findSessionMatch := func(it SidebarChatItem) (string, bool) {
		if it.SessionID == "" || it.Harness == "" {
			return "", false
		}
		hostLower := strings.ToLower(it.Host)
		sKey := hostLower + "|" + it.Harness + ":" + it.SessionID
		if existingID, ok := bySession[sKey]; ok && existingID != it.ID {
			return existingID, true
		}
		// Match across local sources where one side does not populate Host
		// (e.g. ScanLocalChats / discoverOpenChatsFn vs snap.Sessions),
		// while refusing to merge two different non-empty hosts.
		bareKey := it.Harness + ":" + it.SessionID
		for _, candidateID := range bySessionAnyHost[bareKey] {
			if candidateID == it.ID {
				continue
			}
			candHost := strings.ToLower(byID[candidateID].Host)
			if hostLower == "" || candHost == "" || hostLower == candHost {
				return candidateID, true
			}
		}
		return "", false
	}

	registerKeys := func(id string, it SidebarChatItem) {
		if it.InstanceID != "" {
			byInstance[strings.ToLower(it.Host)+"|"+it.InstanceID] = id
		}
		if it.SessionID != "" && it.Harness != "" {
			bySession[strings.ToLower(it.Host)+"|"+it.Harness+":"+it.SessionID] = id
			bareKey := it.Harness + ":" + it.SessionID
			found := false
			for _, existing := range bySessionAnyHost[bareKey] {
				if existing == id {
					found = true
					break
				}
			}
			if !found {
				bySessionAnyHost[bareKey] = append(bySessionAnyHost[bareKey], id)
			}
		}
		if bKey := cellBindingKey(it); bKey != "" {
			byCellBinding[bKey] = id
		}
	}

	addOrMerge := func(it SidebarChatItem) {
		it.ID = strings.TrimSpace(it.ID)
		if it.ID == "" {
			return
		}
		it.Title = sessionbackup.CleanDisplayText(it.Title)
		it.OriginalTitle = sessionbackup.CleanDisplayText(it.OriginalTitle)
		prog, harn := sidebarCanonicalProgram(sidebarFirstNonEmpty(it.Program, it.Harness))
		if prog != "" {
			it.Program = prog
		}
		if harn != "" {
			it.Harness = harn
		}
		if it.InstanceID != "" {
			iKey := strings.ToLower(it.Host) + "|" + it.InstanceID
			if existingID, ok := byInstance[iKey]; ok && existingID != it.ID {
				merged := mergeSidebarItems(byID[existingID], it)
				byID[existingID] = merged
				registerKeys(existingID, merged)
				return
			}
		}
		if existingID, ok := findSessionMatch(it); ok {
			merged := mergeSidebarItems(byID[existingID], it)
			byID[existingID] = merged
			registerKeys(existingID, merged)
			return
		}
		if bKey := cellBindingKey(it); bKey != "" {
			if existingID, ok := byCellBinding[bKey]; ok && existingID != it.ID {
				merged := mergeSidebarItems(byID[existingID], it)
				byID[existingID] = merged
				registerKeys(existingID, merged)
				return
			}
		}
		if ex, ok := byID[it.ID]; ok {
			merged := mergeSidebarItems(ex, it)
			byID[it.ID] = merged
			registerKeys(it.ID, merged)
			return
		}
		byID[it.ID] = it
		registerKeys(it.ID, it)
	}

	// 1. Live snapshot sessions & cells.
	var snap *status.Snapshot
	if u != nil {
		snap = u.Snapshot()
	}
	if snap != nil {
		snapCells := extractLocalCells(snap.Cells)
		cellsKnown := cellListRead(*snap)
		knownCellIIDs := map[string]bool{}
		knownCellNames := map[string]bool{}
		for _, c := range snapCells {
			if iid := strings.TrimSpace(stringField(c, "instance_id")); iid != "" {
				knownCellIIDs[iid] = true
			}
			if nm := strings.ToLower(strings.TrimSpace(stringField(c, "name"))); nm != "" {
				knownCellNames[nm] = true
			}
		}
		unreadByCell := map[string]bool{}
		for name, fl := range snap.Flows {
			if fl.Inbox {
				unreadByCell[strings.ToLower(name)] = true
			}
		}
		for _, sess := range snap.Sessions {
			prog, harn := sidebarCanonicalProgram(sidebarFirstNonEmpty(sess.Harness, sess.Entrypoint))
			if prog == "" {
				continue
			}
			isCell := strings.TrimSpace(sess.Cell) != ""
			// Drop stale dead bindings of cells that were forgotten/removed when the cell list was read cleanly.
			if isCell && !sess.Live && cellsKnown {
				iid := strings.TrimSpace(sess.InstanceID)
				nm := strings.ToLower(strings.TrimSpace(sess.Cell))
				if (iid == "" || !knownCellIIDs[iid]) && !knownCellNames[nm] {
					continue
				}
			}
			cellMesh := strings.TrimSpace(sess.Mesh)
			cellInst := strings.TrimSpace(sess.InstanceID)
			if isCell {
				cellMesh, cellInst = snapshotCellIDs(snap, snapCells, sess.Cell, cellMesh, cellInst)
			}
			id := ""
			if isCell {
				id = "cell:" + cellMesh + "/" + strings.TrimSpace(sess.Cell)
			} else if sess.SessionID != "" {
				id = "chat:" + harn + ":" + sess.SessionID
			} else if sess.PID > 0 {
				id = fmt.Sprintf("chat:%s:pid-%d", harn, sess.PID)
			} else {
				continue
			}
			title := sidebarFirstNonEmpty(sess.Name, sess.Cell, sidebarFolderBase(sess.Cwd), sess.SessionID, prog)
			hasUnread := unreadByCell[strings.ToLower(sess.Cell)]
			autoWake := ""
			if wp, ok := snap.WakePrompts[sess.Cell]; ok {
				autoWake = strings.TrimSpace(wp.AutoWakeState)
			}
			parentID := ""
			if sess.HostSessionID != "" && sess.HostSessionID != sess.SessionID {
				parentID = "chat:" + harn + ":" + sess.HostSessionID
			}
			addOrMerge(SidebarChatItem{
				ID:             id,
				Title:          title,
				OriginalTitle:  title,
				Program:        prog,
				Harness:        harn,
				Folder:         sess.Cwd,
				Section:        sidebarFolderBase(sess.Cwd),
				SessionID:      sess.SessionID,
				PID:            sess.PID,
				IsCell:         isCell,
				CellName:       sess.Cell,
				MeshID:         cellMesh,
				InstanceID:     cellInst,
				Host:           strings.TrimSpace(snap.Host),
				LocalConfirmed: strings.TrimSpace(snap.Host) != "",
				Live: func() bool {
					if isCell {
						live, _ := resolveSnapshotCellLive(snap, cellMesh, sess.Cell)
						return live
					}
					return sess.Live
				}(),
				HasUnread: hasUnread,
				AutoWake:  autoWake,
				WakeMode:  status.HarnessWakeMode(harn),
				ParentID:  parentID,
				UpdatedAt: sess.Since,
			})
		}
		for name, fl := range snap.Flows {
			host := strings.TrimSpace(snap.Host)
			// Not Flow.Mesh: that is the state of the link ("up"), not a mesh id.
			prog, harn := sidebarCanonicalProgram(fl.Harness)
			if prog == "" {
				prog = sessionbackup.ProgramClaudeCode
				harn = "claude"
			}
			autoWake := ""
			if wp, ok := snap.WakePrompts[name]; ok {
				autoWake = strings.TrimSpace(wp.AutoWakeState)
			}
			owners := flowCells(snap, snapCells, name)
			for _, own := range owners {
				cellMesh, cellInst := own[0], own[1]
				if host != "" && cellMesh != "" {
					if _, ok := byCellBinding[strings.ToLower(host)+"|"+cellMesh+"|"+strings.ToLower(name)]; ok {
						continue
					}
				}
				live, _ := resolveSnapshotCellLive(snap, cellMesh, name)
				addOrMerge(SidebarChatItem{
					ID:             "cell:" + cellMesh + "/" + name,
					Title:          name,
					OriginalTitle:  name,
					Program:        prog,
					Harness:        harn,
					IsCell:         true,
					CellName:       name,
					MeshID:         cellMesh,
					InstanceID:     cellInst,
					Host:           host,
					LocalConfirmed: host != "",
					Live:           live,
					HasUnread:      fl.Inbox && len(owners) == 1,
					AutoWake:       autoWake,
					WakeMode:       sidebarFirstNonEmpty(fl.WakeMode, status.HarnessWakeMode(harn)),
				})
			}
		}
	}

	// 1b. Open local unattached chats across all supported programs (canonical chat:<harn>:<sid> IDs
	// so subsequent disk scans merge into them instead of creating duplicate bare-UUID rows).
	if discoverOpenChatsFn != nil {
		openView := discoverOpenChatsFn()
		for _, ch := range openView.Chats {
			prog, harn := sidebarCanonicalProgram(sidebarFirstNonEmpty(ch.Program, ch.Harness))
			if prog == "" {
				continue
			}
			sid := strings.TrimSpace(ch.SessionID)
			id := ""
			if sid != "" {
				id = "chat:" + harn + ":" + sid
			} else if ch.PID > 0 {
				id = fmt.Sprintf("chat:%s:pid-%d", harn, ch.PID)
			} else {
				continue
			}
			title := sidebarFirstNonEmpty(ch.Title, ch.SuggestedName, ch.FolderBase, sid, prog)
			addOrMerge(SidebarChatItem{
				ID:            id,
				Title:         title,
				OriginalTitle: title,
				Program:       prog,
				Harness:       harn,
				Folder:        ch.Folder,
				Section:       sidebarFirstNonEmpty(ch.FolderBase, sidebarFolderBase(ch.Folder)),
				SessionID:     sid,
				PID:           ch.PID,
				Live:          true,
				WakeMode:      status.HarnessWakeMode(harn),
			})
		}
	}

	// 2. Read-only 5-program local chat scanner (S1 ScanLocalChats).
	if sidebarScanLocalChatsFn != nil {
		scanOpts := sessionbackup.ScanLocalChatsOptions{}
		if u != nil && u.sidebarScanOptsFn != nil {
			scanOpts = u.sidebarScanOptsFn()
		}
		if scanned, err := u.scanLocalChatsCached(scanOpts); err == nil {
			for _, sc := range scanned {
				prog, harn := sidebarCanonicalProgram(sc.Program)
				if prog == "" {
					continue
				}
				id := strings.TrimSpace(sc.ID)
				if id == "" {
					continue
				}
				sessionID := ""
				if !sc.IsCell && !strings.HasPrefix(id, "chat:") && !strings.HasPrefix(id, "cell:") && !strings.HasPrefix(id, "saved:") {
					sessionID = id
				}
				updated := ""
				if !sc.UpdatedAt.IsZero() {
					updated = sc.UpdatedAt.UTC().Format(time.RFC3339)
				}
				addOrMerge(SidebarChatItem{
					ID:            id,
					Title:         sidebarFirstNonEmpty(sc.Title, sc.CellName, sc.FolderName, prog),
					OriginalTitle: sidebarFirstNonEmpty(sc.Title, sc.CellName, sc.FolderName, prog),
					Program:       prog,
					Harness:       harn,
					Folder:        sc.FolderPath,
					FolderKey:     sidebarNormalizeFolderKey(sc.FolderPath),
					FolderPath:    sc.FolderPath,
					Section:       sidebarFirstNonEmpty(sc.FolderName, sidebarFolderBase(sc.FolderPath)),
					SessionID:     sessionID,
					HistoryPath:   sc.HistoryPath,
					IsCell:        sc.IsCell,
					CellName:      sc.CellName,
					HasUnread:     sc.HasUnread,
					IsAutomatic:   sc.IsAutomatic,
					AutoLabel:     sc.AutoLabel,
					ParentID:      sc.ParentID,
					UpdatedAt:     updated,
					WakeMode:      status.HarnessWakeMode(harn),
				})
			}
		}
	}

	// 3. Saved catalog entries (links saved versions by exact ID & surfaces historical chats).
	if u != nil {
		if items, err := u.savedCatalogRef().List(); err == nil {
			for _, sv := range items {
				prog, harn := sidebarCanonicalProgram(sv.Program)
				if prog == "" {
					continue
				}
				// Link onto existing chat rows strictly by exact SessionID + Harness (NEVER by title/name).
				linked := false
				if strings.TrimSpace(sv.SessionID) != "" {
					for exID, ex := range byID {
						if sidebarSavedMatchesChat(sv, ex) {
							if ex.SavedID == "" {
								ex.SavedID = sv.ID
								byID[exID] = ex
							}
							linked = true
						}
					}
				}
				if linked {
					continue
				}
				folder := ""
				if sv.SourcePath != "" {
					folder = filepath.Dir(sv.SourcePath)
				}
				id := "saved:" + sv.ID
				if ex, ok := byID[id]; ok {
					if ex.SavedID == "" {
						ex.SavedID = sv.ID
						byID[id] = ex
					}
					continue
				}
				addOrMerge(SidebarChatItem{
					ID:            id,
					Title:         sidebarFirstNonEmpty(sv.Name, prog),
					OriginalTitle: sidebarFirstNonEmpty(sv.Name, prog),
					Program:       prog,
					Harness:       harn,
					Folder:        folder,
					Section:       sidebarFolderBase(folder),
					SessionID:     strings.TrimSpace(sv.SessionID),
					SavedID:       sv.ID,
					HistoryPath:   sv.SnapshotPath,
					UpdatedAt:     sv.SavedAt.UTC().Format(time.RFC3339),
					WakeMode:      status.HarnessWakeMode(harn),
				})
			}
		}
	}

	// 4. Optional extra chats hook (S1/S2 integration & unit tests).
	if sidebarExtraChatsFn != nil {
		for _, extra := range sidebarExtraChatsFn(u) {
			addOrMerge(extra)
		}
	}

	hidden := readHiddenSidebarChats(u.sidebarStateDir())
	out := make([]SidebarChatItem, 0, len(byID))
	for _, it := range byID {
		if it.OriginalTitle == "" {
			it.OriginalTitle = it.Title
		}
		// Single authoritative source for every cell's Live state after all sources are merged:
		// never let an open chat session or stale flow PID latch a stopped/stale/unknown cell as Running.
		if it.IsCell && it.CellName != "" {
			live, _ := resolveSnapshotCellLive(snap, it.MeshID, it.CellName)
			it.Live = live
		}
		if sidebarHides(it, prefs.Deleted, hidden) && !u.startedAgain(it) {
			continue
		}
		it.DailySave = prefs.DailySaveChats[it.ID]
		out = append(out, it)
	}
	return out
}

func isBlankOrUUIDTitle(title string) bool {
	t := strings.TrimSpace(title)
	if t == "" {
		return true
	}
	return sessionbackup.IsUUIDLike(t)
}

func isHexIDPrefix(title string, ids ...string) bool {
	t := strings.ToLower(strings.TrimSpace(title))
	if len(t) < 8 {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	for _, id := range ids {
		idLower := strings.ToLower(strings.TrimSpace(id))
		if idLower != "" && strings.HasPrefix(idLower, t) {
			return true
		}
	}
	return false
}

func mergeSidebarItems(a, b SidebarChatItem) SidebarChatItem {
	out := a
	if (isBlankOrUUIDTitle(out.Title) || isHexIDPrefix(out.Title, out.ID, out.SessionID, b.ID, b.SessionID)) &&
		!isBlankOrUUIDTitle(b.Title) && !isHexIDPrefix(b.Title, out.ID, out.SessionID, b.ID, b.SessionID) {
		out.Title = strings.TrimSpace(b.Title)
	}
	if (isBlankOrUUIDTitle(out.OriginalTitle) || isHexIDPrefix(out.OriginalTitle, out.ID, out.SessionID, b.ID, b.SessionID)) &&
		!isBlankOrUUIDTitle(b.OriginalTitle) && !isHexIDPrefix(b.OriginalTitle, out.ID, out.SessionID, b.ID, b.SessionID) {
		out.OriginalTitle = strings.TrimSpace(b.OriginalTitle)
	}
	if b.IsCell {
		out.IsCell = true
		out.CellName = sidebarFirstNonEmpty(b.CellName, out.CellName)
		out.MeshID = sidebarFirstNonEmpty(b.MeshID, out.MeshID)
		out.MeshName = sidebarFirstNonEmpty(b.MeshName, out.MeshName)
		out.InstanceID = sidebarFirstNonEmpty(b.InstanceID, out.InstanceID)
	}
	if b.IsAutomatic {
		out.IsAutomatic = true
		out.AutoLabel = sidebarFirstNonEmpty(b.AutoLabel, out.AutoLabel)
	}
	if b.Host != "" && out.Host == "" {
		out.Host = b.Host
	}
	if b.LocalConfirmed {
		out.LocalConfirmed = true
	}
	if b.Live {
		out.Live = true
	}
	if b.PID > 0 && out.PID == 0 {
		out.PID = b.PID
	}
	if b.SessionID != "" && out.SessionID == "" {
		out.SessionID = b.SessionID
	}
	if b.Folder != "" && out.Folder == "" {
		out.Folder = b.Folder
	}
	if b.FolderPath != "" && out.FolderPath == "" {
		out.FolderPath = b.FolderPath
	}
	if b.FolderKey != "" && out.FolderKey == "" {
		out.FolderKey = b.FolderKey
	}
	if b.Section != "" && out.Section == "" {
		out.Section = b.Section
	}
	if b.HasUnread {
		out.HasUnread = true
		if b.UnreadCount > out.UnreadCount {
			out.UnreadCount = b.UnreadCount
		}
	}
	if b.AutoWake != "" && out.AutoWake == "" {
		out.AutoWake = b.AutoWake
	}
	if b.SavedID != "" && out.SavedID == "" {
		out.SavedID = b.SavedID
	}
	if b.HistoryPath != "" && out.HistoryPath == "" {
		out.HistoryPath = b.HistoryPath
	}
	if b.ParentID != "" && out.ParentID == "" {
		out.ParentID = b.ParentID
	}
	if sidebarUpdatedAfter(b.UpdatedAt, out.UpdatedAt) {
		out.UpdatedAt = b.UpdatedAt
	}
	return out
}

func sidebarFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func sidebarUpdatedAfter(a, b string) bool {
	ta := parseSidebarTime(a)
	tb := parseSidebarTime(b)
	if !ta.IsZero() && !tb.IsZero() {
		return ta.After(tb)
	}
	if !ta.IsZero() {
		return true
	}
	if !tb.IsZero() {
		return false
	}
	return a > b
}

func sortSidebarChats(items []SidebarChatItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].HasUnread != items[j].HasUnread {
			return items[i].HasUnread
		}
		if items[i].IsCell != items[j].IsCell {
			return items[i].IsCell
		}
		if items[i].UpdatedAt != items[j].UpdatedAt {
			return sidebarUpdatedAfter(items[i].UpdatedAt, items[j].UpdatedAt)
		}
		return strings.ToLower(items[i].Title) < strings.ToLower(items[j].Title)
	})
	for i := range items {
		if len(items[i].Children) > 0 {
			sortSidebarChats(items[i].Children)
		}
	}
}

func parseSidebarTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

func hydrateSidebarNode(node sessionbackup.SidebarNode, byID map[string]SidebarChatItem) SidebarChatItem {
	it := byID[node.ID]
	it.ID = node.ID
	it.Title = node.Title
	if node.OriginalTitle != "" {
		it.OriginalTitle = node.OriginalTitle
	}
	it.Pinned = node.Pinned
	it.Archived = node.Archived
	it.Section = node.ProjectFolder
	it.HasUnread = it.HasUnread || node.HasUnread
	it.IsCell = it.IsCell || node.IsCell
	if it.CellName == "" {
		it.CellName = node.CellName
	}
	if it.Program == "" {
		it.Program = node.Program
	}
	if len(node.Children) > 0 {
		kids := make([]SidebarChatItem, 0, len(node.Children))
		for _, ch := range node.Children {
			kids = append(kids, hydrateSidebarNode(ch, byID))
		}
		it.Children = kids
	} else {
		it.Children = nil
	}
	return it
}

// GetSidebarTree returns the complete left-sidebar chat tree: Pinned -> Project folders -> No folder.
// Uses S1 (ScanLocalChats) + S2 (SidebarStateStore + BuildSidebarTree).
func (u *UI) GetSidebarTree() SidebarTreeResponse {
	prefs := u.loadSidebarPrefs()
	st := u.loadSidebarState()
	all := u.collectSidebarChats(prefs)

	macConsents := u.macReducedIsolationConsentSet()
	byID := make(map[string]SidebarChatItem, len(all))
	folderPathsByKey := map[string]string{}
	for i := range all {
		it := &all[i]
		if it.IsCell && len(macConsents) > 0 && it.MeshID != "" && it.CellName != "" {
			it.MacReducedIsolationConsented = macConsents[strings.TrimSpace(it.MeshID)+"/"+strings.TrimSpace(it.CellName)]
		}
		if it.FolderPath == "" && it.Folder != "" {
			it.FolderPath = it.Folder
		}
		if it.FolderKey == "" && it.FolderPath != "" {
			it.FolderKey = sidebarNormalizeFolderKey(it.FolderPath)
		}
		if it.FolderKey != "" && it.FolderPath != "" {
			if _, ok := folderPathsByKey[it.FolderKey]; !ok {
				folderPathsByKey[it.FolderKey] = it.FolderPath
			}
		}
	}
	folderLabels := resolveFolderDisplayLabels(folderPathsByKey)
	labelCounts := map[string]int{}
	for _, lbl := range folderLabels {
		low := strings.ToLower(strings.TrimSpace(lbl))
		if low != "" {
			labelCounts[low]++
		}
	}
	uniqueLabelToFolderKey := map[string]string{}
	for fk, lbl := range folderLabels {
		low := strings.ToLower(strings.TrimSpace(lbl))
		if low != "" && labelCounts[low] == 1 {
			uniqueLabelToFolderKey[low] = fk
		}
	}
	treeState := st.Clone()
	for id, rawOverride := range treeState.SectionOverrides {
		low := strings.ToLower(strings.TrimSpace(rawOverride))
		if low == "" || strings.EqualFold(low, sessionbackup.SidebarOverrideNoFolder) || strings.EqualFold(low, sessionbackup.SidebarSectionTitleNoFolder) {
			continue
		}
		if fk, ok := uniqueLabelToFolderKey[low]; ok {
			treeState.SectionOverrides[id] = fk
		}
	}

	inputs := make([]sessionbackup.SidebarItemInput, 0, len(all))
	for _, it := range all {
		displayFolder := it.Section
		folderKey := it.FolderKey
		if folderKey != "" {
			if lbl, ok := folderLabels[folderKey]; ok && lbl != "" {
				displayFolder = lbl
			}
		} else {
			folderKey = it.Section
		}
		it.Section = displayFolder
		byID[it.ID] = it
		inputs = append(inputs, sessionbackup.SidebarItemInput{
			ID:            it.ID,
			Title:         sidebarFirstNonEmpty(it.OriginalTitle, it.Title),
			ProjectFolder: displayFolder,
			FolderKey:     folderKey,
			ParentID:      it.ParentID,
			UpdatedAt:     parseSidebarTime(it.UpdatedAt),
			HasUnread:     it.HasUnread,
			IsCell:        it.IsCell,
			CellName:      it.CellName,
			Program:       it.Program,
		})
	}

	built := sessionbackup.BuildSidebarTree(inputs, treeState, false)

	pinned := []SidebarChatItem{}
	folders := []SidebarFolderGroup{}
	noFolder := []SidebarChatItem{}
	sectionSet := map[string]bool{}

	for _, sec := range built.Sections {
		items := make([]SidebarChatItem, 0, len(sec.Items))
		for _, node := range sec.Items {
			items = append(items, hydrateSidebarNode(node, byID))
		}
		switch sec.Kind {
		case sessionbackup.SidebarSectionKindPinned:
			pinned = append(pinned, items...)
		case sessionbackup.SidebarSectionKindFolder:
			key := "folder:" + strings.ToLower(sec.Key)
			folderPath := ""
			if len(items) > 0 {
				folderPath = sidebarFirstNonEmpty(items[0].FolderPath, items[0].Folder)
			}
			title := sec.Title
			if lbl, ok := folderLabels[sec.Key]; ok && lbl != "" {
				title = lbl
			}
			lowTitle := strings.ToLower(strings.TrimSpace(title))
			collapsed := sec.Collapsed || st.CollapsedFolders[key] || st.CollapsedFolders[sec.Key] || st.CollapsedFolders[sec.Title] ||
				st.CollapsedFolders[title] || (labelCounts[lowTitle] == 1 && st.CollapsedFolders["folder:"+lowTitle])
			latestAt := ""
			if !sec.LatestAt.IsZero() {
				latestAt = sec.LatestAt.UTC().Format(time.RFC3339)
			}
			folders = append(folders, SidebarFolderGroup{
				Key:        key,
				Kind:       "folder",
				Name:       title,
				FolderPath: folderPath,
				LatestAt:   latestAt,
				Collapsed:  collapsed,
				Items:      items,
			})
			if title != "" {
				sectionSet[title] = true
			}
		case sessionbackup.SidebarSectionKindNoFolder:
			noFolder = append(noFolder, items...)
		}
	}

	// Build 3-level program tree: Program -> Folder -> Chat (only programs with chats shown).
	programs := buildSidebarProgramGroups(all, st)

	sections := make([]string, 0, len(sectionSet))
	for s := range sectionSet {
		sections = append(sections, s)
	}
	sort.Slice(sections, func(i, j int) bool {
		return strings.ToLower(sections[i]) < strings.ToLower(sections[j])
	})

	archived := []SidebarChatItem{}
	for _, it := range all {
		if st.Archived[it.ID] {
			cp := it
			cp.Archived = true
			if customTitle, ok := st.Renamed[it.ID]; ok && strings.TrimSpace(customTitle) != "" {
				cp.Title = strings.TrimSpace(customTitle)
			}
			archived = append(archived, cp)
		}
	}
	sortSidebarChats(archived)

	return SidebarTreeResponse{
		Pinned:               pinned,
		Folders:              folders,
		NoFolder:             noFolder,
		Programs:             programs,
		Archived:             archived,
		ArchivedCount:        built.ArchivedCount,
		Sections:             sections,
		PinnedCollapsed:      st.CollapsedFolders["pinned"],
		NoFolderCollapsed:    st.CollapsedFolders["no_folder"],
		FirstLaunchConsented: u.HasCellLaunchConsent(),
		TotalChats:           built.TotalItems,
		UpdatedAt:            sidebarNowFn().Format(time.RFC3339),
	}
}

func buildSidebarProgramGroups(all []SidebarChatItem, st sessionbackup.SidebarState) []SidebarProgramGroup {
	type progBucket struct {
		key      string
		name     string
		icon     string
		meshCnt  int
		total    int
		folders  map[string][]SidebarChatItem
		paths    map[string]string
		noFolder []SidebarChatItem
	}
	buckets := map[string]*progBucket{}

	for _, it := range all {
		if st.Archived[it.ID] {
			continue
		}
		cp := it
		if customTitle, ok := st.Renamed[cp.ID]; ok && strings.TrimSpace(customTitle) != "" {
			cp.Title = strings.TrimSpace(customTitle)
		}
		_, harn := sidebarCanonicalProgram(sidebarFirstNonEmpty(cp.Harness, cp.Program))
		if harn == "" && cp.HistoryPath != "" {
			hp := strings.ToLower(filepath.ToSlash(cp.HistoryPath))
			switch {
			case strings.Contains(hp, "/.claude/"):
				harn = "claude"
			case strings.Contains(hp, "/.codex/"):
				harn = "codex"
			case strings.Contains(hp, "/.gemini/antigravity/") || strings.Contains(hp, "/antigravity/"):
				harn = "antigravity"
			case strings.Contains(hp, "/.opencode/") || strings.Contains(hp, "/opencode/"):
				harn = "opencode"
			case strings.Contains(hp, "/.cursor/") || strings.Contains(hp, "/cursor/"):
				harn = "cursor"
			case strings.Contains(hp, "/.grok/") || strings.Contains(hp, "/grok/"):
				harn = "grok"
			}
		}
		if harn == "" {
			harn = "other"
		}
		b, ok := buckets[harn]
		if !ok {
			name, icon := sidebarProgramMeta(harn)
			b = &progBucket{
				key:     harn,
				name:    name,
				icon:    icon,
				folders: map[string][]SidebarChatItem{},
				paths:   map[string]string{},
			}
			buckets[harn] = b
		}
		b.total++
		if cp.IsCell {
			b.meshCnt++
		}
		if override, ok := st.SectionOverrides[cp.ID]; ok && strings.TrimSpace(override) != "" {
			if strings.EqualFold(override, sessionbackup.SidebarOverrideNoFolder) || strings.EqualFold(override, sessionbackup.SidebarSectionTitleNoFolder) {
				b.noFolder = append(b.noFolder, cp)
				continue
			}
			fk := sidebarNormalizeFolderKey(override)
			b.folders[fk] = append(b.folders[fk], cp)
			if _, exists := b.paths[fk]; !exists {
				b.paths[fk] = override
			}
			continue
		}
		fp := sidebarFirstNonEmpty(cp.FolderPath, cp.Folder)
		fk := sidebarFirstNonEmpty(cp.FolderKey, sidebarNormalizeFolderKey(fp))
		if fk == "" {
			b.noFolder = append(b.noFolder, cp)
			continue
		}
		b.folders[fk] = append(b.folders[fk], cp)
		if _, exists := b.paths[fk]; !exists {
			b.paths[fk] = fp
		}
	}

	sortProgramChats := func(list []SidebarChatItem) {
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].IsCell != list[j].IsCell {
				return list[i].IsCell
			}
			if list[i].IsCell && list[j].IsCell && list[i].Live != list[j].Live {
				return list[i].Live
			}
			if list[i].IsAutomatic != list[j].IsAutomatic {
				return !list[i].IsAutomatic
			}
			if list[i].UpdatedAt != list[j].UpdatedAt {
				return sidebarUpdatedAfter(list[i].UpdatedAt, list[j].UpdatedAt)
			}
			return strings.ToLower(list[i].Title) < strings.ToLower(list[j].Title)
		})
	}

	out := make([]SidebarProgramGroup, 0, len(buckets))
	for _, b := range buckets {
		if b.total == 0 {
			continue
		}
		labels := resolveFolderDisplayLabels(b.paths)
		fGroups := make([]SidebarFolderGroup, 0, len(b.folders))
		for fk, items := range b.folders {
			sortProgramChats(items)
			latest := time.Time{}
			for _, it := range items {
				if t := parseSidebarTime(it.UpdatedAt); t.After(latest) {
					latest = t
				}
			}
			latestStr := ""
			if !latest.IsZero() {
				latestStr = latest.UTC().Format(time.RFC3339)
			}
			name := labels[fk]
			if name == "" {
				name = fk
			}
			key := "prog:" + b.key + ":folder:" + fk
			fGroups = append(fGroups, SidebarFolderGroup{
				Key:        key,
				Kind:       "folder",
				Name:       name,
				FolderPath: b.paths[fk],
				LatestAt:   latestStr,
				Collapsed:  st.CollapsedFolders[key],
				Items:      items,
			})
		}
		sort.Slice(fGroups, func(i, j int) bool {
			if fGroups[i].LatestAt != fGroups[j].LatestAt {
				return sidebarUpdatedAfter(fGroups[i].LatestAt, fGroups[j].LatestAt)
			}
			return strings.ToLower(fGroups[i].Name) < strings.ToLower(fGroups[j].Name)
		})
		sortProgramChats(b.noFolder)
		out = append(out, SidebarProgramGroup{
			Key:       b.key,
			Name:      b.name,
			Icon:      b.icon,
			MeshCount: b.meshCnt,
			Total:     b.total,
			Folders:   fGroups,
			NoFolder:  b.noFolder,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if (out[i].MeshCount > 0) != (out[j].MeshCount > 0) {
			return out[i].MeshCount > 0
		}
		oi := sidebarProgramOrder(out[i].Key)
		oj := sidebarProgramOrder(out[j].Key)
		if oi != oj {
			return oi < oj
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (u *UI) findSidebarChat(chatID string) (SidebarChatItem, bool) {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarChatItem{}, false
	}
	prefs := u.loadSidebarPrefs()
	st := u.loadSidebarState()
	chats := u.collectSidebarChats(prefs)
	applyState := func(it SidebarChatItem) SidebarChatItem {
		key := it.ID
		if customTitle, ok := st.Renamed[key]; ok && strings.TrimSpace(customTitle) != "" {
			it.Title = strings.TrimSpace(customTitle)
		}
		if customSec, ok := st.SectionOverrides[key]; ok {
			if strings.EqualFold(customSec, sessionbackup.SidebarOverrideNoFolder) {
				it.Section = ""
			} else {
				it.Section = strings.TrimSpace(customSec)
			}
		}
		for _, pid := range st.Pinned {
			if pid == key {
				it.Pinned = true
				break
			}
		}
		it.Archived = st.Archived[key]
		return it
	}
	for _, it := range chats {
		if it.ID == id {
			return applyState(it), true
		}
	}
	// Exact chat:<harness>:<sid> fallback when the disk-only chat keeps its bare sc.ID.
	if strings.HasPrefix(id, "chat:") {
		parts := strings.SplitN(strings.TrimPrefix(id, "chat:"), ":", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			wantHarn := strings.ToLower(strings.TrimSpace(parts[0]))
			wantSID := strings.TrimSpace(parts[1])
			for _, it := range chats {
				if strings.ToLower(it.Harness) == wantHarn && strings.TrimSpace(it.SessionID) == wantSID {
					return applyState(it), true
				}
			}
		}
	}
	return SidebarChatItem{}, false
}

// SidebarGetPrograms checks installed programs on this computer fresh each time the menu opens
// via S3's ListLaunchProgramsForChat. Returns ONLY installed programs, with the chat's origin
// program first and a 1-line grey carry-over note for alternate programs.
func (u *UI) SidebarGetPrograms(chatID string) SidebarProgramsResponse {
	originProgram := ""
	if item, ok := u.findSidebarChat(chatID); ok {
		originProgram, _ = sidebarCanonicalProgram(sidebarFirstNonEmpty(item.Program, item.Harness))
	}

	list := u.ListLaunchProgramsForChat(originProgram)
	out := make([]SidebarProgramOption, 0, len(list.Programs))
	for _, opt := range list.Programs {
		noteCode := ""
		if !opt.IsOrigin && !opt.Disabled && opt.CarryOverNote != "" {
			noteCode = sidebarNoteNewChatMessages
		}
		out = append(out, SidebarProgramOption{
			Program:           opt.Program,
			Harness:           opt.HarnessKey,
			Installed:         true,
			Version:           opt.Version,
			IsOrigin:          opt.IsOrigin,
			CanCarryOver:      opt.CanCarryOver,
			NativeImport:      opt.NativeImport,
			CarryOverNote:     opt.CarryOverNote,
			CarryOverNoteCode: noteCode,
			Disabled:          opt.Disabled,
			DisabledReason:    opt.DisabledReason,
		})
	}

	checkedAt := list.CheckedAt
	if checkedAt == "" {
		checkedAt = sidebarNowFn().Format(time.RFC3339)
	}
	return SidebarProgramsResponse{
		ChatID:        strings.TrimSpace(chatID),
		OriginProgram: sidebarFirstNonEmpty(list.OriginProgram, originProgram),
		Programs:      out,
		LoadingMore:   list.Refreshing,
		CheckedAt:     checkedAt,
	}
}

func isSidebarSupportedProgram(prog string) bool {
	for _, p := range sessionbackup.SupportedPrograms {
		if strings.EqualFold(p, prog) {
			return true
		}
	}
	return false
}

// SidebarChatPin pins or unpins a chat in the left sidebar via S2 SidebarStateStore.
func (u *UI) SidebarChatPin(chatID string, pinned bool) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	var err error
	if pinned {
		_, err = u.sidebarStateStore().Pin(id)
	} else {
		_, err = u.sidebarStateStore().Unpin(id)
	}
	if err != nil {
		return SidebarActionResult{OK: false, ChatID: id, Code: "save_failed", Detail: err.Error()}
	}
	u.invalidateSidebarScanCache()
	return SidebarActionResult{OK: true, ChatID: id, Code: "ok"}
}

// SidebarChatRename renames a chat's display title in the sidebar via S2 SidebarStateStore.
func (u *UI) SidebarChatRename(chatID, newTitle string) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	title := strings.TrimSpace(newTitle)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	if title == "" {
		return SidebarActionResult{OK: false, ChatID: id, Code: "invalid_title"}
	}
	if _, err := u.sidebarStateStore().Rename(id, title); err != nil {
		return SidebarActionResult{OK: false, ChatID: id, Code: "save_failed", Detail: err.Error()}
	}
	u.invalidateSidebarScanCache()
	return SidebarActionResult{OK: true, ChatID: id, Code: "ok"}
}

// SidebarChatMove moves a chat to a named project folder section, or "" for No folder, via S2 SidebarStateStore.
func (u *UI) SidebarChatMove(chatID, section string) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	sec := strings.TrimSpace(section)
	if sec == "" {
		sec = sessionbackup.SidebarOverrideNoFolder
	}
	if _, err := u.sidebarStateStore().MoveToSection(id, sec); err != nil {
		return SidebarActionResult{OK: false, ChatID: id, Code: "save_failed", Detail: err.Error()}
	}
	u.invalidateSidebarScanCache()
	return SidebarActionResult{OK: true, ChatID: id, Code: "ok"}
}

// SidebarChatArchive archives or unarchives a chat in the sidebar via S2 SidebarStateStore.
func (u *UI) SidebarChatArchive(chatID string, archived bool) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	if _, err := u.sidebarStateStore().Update(func(s *sessionbackup.SidebarState) {
		if archived {
			s.Archive(id)
			s.Unpin(id)
		} else {
			s.Unarchive(id)
		}
	}); err != nil {
		return SidebarActionResult{OK: false, ChatID: id, Code: "save_failed", Detail: err.Error()}
	}
	u.invalidateSidebarScanCache()
	return SidebarActionResult{OK: true, ChatID: id, Code: "ok"}
}

// SidebarChatDelete removes a chat from the sidebar list after explicit confirmation via S4 DeleteSidebarChat.
// shownInstanceID is the instance_id shown on the sidebar row when the user clicked Delete.
func (u *UI) SidebarChatDelete(chatID string, confirmed bool, shownInstanceID string) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	title := id
	isCell := false
	if item, ok := u.findSidebarChat(id); ok {
		title = sidebarFirstNonEmpty(item.CellName, item.Title, id)
		isCell = item.IsCell
	}
	delRes := u.deleteSidebarChat(id, title, isCell, confirmed, shownInstanceID, true)
	if delRes.NeedsConfirm {
		return SidebarActionResult{
			OK:        false,
			ChatID:    id,
			Code:      "confirm_required",
			WhatGoes:  delRes.WhatGoes,
			WhatStays: delRes.WhatStays,
			Detail:    delRes.ConfirmBody,
		}
	}
	if !delRes.OK {
		return SidebarActionResult{
			OK:        false,
			ChatID:    id,
			Code:      "save_failed",
			WhatGoes:  delRes.WhatGoes,
			WhatStays: delRes.WhatStays,
			Detail:    delRes.Error,
		}
	}
	_, _ = u.sidebarStateStore().Update(func(s *sessionbackup.SidebarState) {
		s.Unpin(id)
		s.Unarchive(id)
	})
	u.invalidateSidebarScanCache()
	return SidebarActionResult{
		OK:             true,
		ChatID:         id,
		Code:           "ok",
		OldCellStopped: delRes.CellStopped,
		WhatGoes:       delRes.WhatGoes,
		WhatStays:      delRes.WhatStays,
		Detail:         delRes.Summary,
	}
}

// SidebarToggleFolder persists fold/unfold state for a sidebar section or project folder via S2 SidebarStateStore.
func (u *UI) SidebarToggleFolder(folderKey string, collapsed bool) SidebarActionResult {
	key := strings.TrimSpace(folderKey)
	if key == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	if _, err := u.sidebarStateStore().Update(func(s *sessionbackup.SidebarState) {
		if collapsed {
			s.CollapsedFolders[key] = true
		} else {
			delete(s.CollapsedFolders, key)
		}
	}); err != nil {
		return SidebarActionResult{OK: false, Code: "save_failed", Detail: err.Error()}
	}
	return SidebarActionResult{OK: true, Code: "ok"}
}

// SidebarLaunchAsCell launches a chat as a cell in target_program via S4's LaunchChatAsCell.
// Enforces installed-only check, first-time consent, stop-confirmation when already a cell,
// and cross-program carry-over via sessionbackup.RestoreSession.
func (u *UI) SidebarLaunchAsCell(req SidebarLaunchRequest) SidebarActionResult {
	id := strings.TrimSpace(req.ChatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	item, ok := u.findSidebarChat(id)
	if !ok {
		return SidebarActionResult{OK: false, ChatID: id, Code: "not_found"}
	}
	targetProg, targetHarn := sidebarCanonicalProgram(sidebarFirstNonEmpty(req.TargetProgram, item.Program, item.Harness))
	if targetProg == "" || targetHarn == "" {
		return SidebarActionResult{OK: false, ChatID: id, Code: "program_not_installed"}
	}

	// Verify target program is actually installed on this computer.
	progs := u.SidebarGetPrograms(id)
	foundInstalled := false
	for _, p := range progs.Programs {
		if p.Harness == targetHarn && p.Installed {
			foundInstalled = true
			break
		}
	}
	if !foundInstalled {
		return SidebarActionResult{OK: false, ChatID: id, Code: "program_not_installed", TargetProgram: targetProg}
	}

	consentAccepted := req.ConsentAccepted || req.AcceptFirstLaunchConsent
	stopConfirmed := req.StopExistingConfirmed || req.ConfirmedStop

	// Legacy test hook path (used by unit tests that stub sidebarLaunchFn).
	if sidebarLaunchFn != nil {
		if !u.HasCellLaunchConsent() {
			if !consentAccepted {
				return SidebarActionResult{
					OK:            false,
					ChatID:        id,
					Code:          "needs_consent",
					NeedsConsent:  true,
					TargetProgram: targetProg,
					Detail:        SidebarFirstLaunchConsentBody,
				}
			}
			_ = u.AcceptCellLaunchConsent()
		}
		if item.IsCell && !stopConfirmed {
			return SidebarActionResult{
				OK:               false,
				ChatID:           id,
				Code:             "needs_stop_confirm",
				NeedsStopConfirm: true,
				CellName:         item.CellName,
				TargetProgram:    targetProg,
			}
		}
		res := sidebarLaunchFn(u, item, targetHarn, targetProg)
		if res.OK {
			u.invalidateSidebarScanCache()
		}
		return res
	}

	// A cell that isn't running starts again as itself: there is nothing to stop and no conversation to carry over.
	if item.IsCell && !item.Live && strings.TrimSpace(item.CellName) != "" && targetHarn == item.Harness {
		return u.startStoppedSidebarCellWithOptions(item, targetHarn, targetProg, consentAccepted, req.AcceptMacReducedIsolation)
	}

	// `a4sx launch --cell NAME` starts stored cells only. A chat that isn't a cell yet becomes one in the window "Add a
	// chat": the person picks the mesh and approves it in the browser.
	if !item.IsCell && u.launchCellFn == nil {
		return SidebarActionResult{ChatID: id, Code: "needs_new_cell", TargetProgram: targetProg, SessionID: item.SessionID}
	}

	// Delegate to S4's LaunchChatAsCell with resolved item metadata.
	launchReq := req
	launchReq.ChatID = id
	launchReq.Title = sidebarFirstNonEmpty(req.Title, item.Title)
	launchReq.HistoryPath = sidebarFirstNonEmpty(req.HistoryPath, item.HistoryPath)
	launchReq.WorkDir = sidebarFirstNonEmpty(req.WorkDir, item.Folder)
	launchReq.SourceProgram = sidebarFirstNonEmpty(req.SourceProgram, item.Program)
	launchReq.TargetProgram = targetProg
	launchReq.CellName = sidebarFirstNonEmpty(req.CellName, item.CellName, item.Title)
	// Preserve the exact shown mesh_id and instance_id; never overwrite them with a refreshed row.
	launchReq.MeshID = strings.TrimSpace(req.MeshID)
	launchReq.InstanceID = strings.TrimSpace(req.InstanceID)
	launchReq.IsCell = req.IsCell || item.IsCell
	launchReq.ConsentAccepted = consentAccepted
	launchReq.AcceptFirstLaunchConsent = consentAccepted
	launchReq.StopExistingConfirmed = stopConfirmed
	launchReq.ConfirmedStop = stopConfirmed

	launchRes := u.LaunchChatAsCell(launchReq)
	if launchRes.NeedsFirstLaunchConsent {
		return SidebarActionResult{
			OK:            false,
			ChatID:        id,
			Code:          "needs_consent",
			NeedsConsent:  true,
			TargetProgram: targetProg,
			Detail:        launchRes.FirstLaunchConsentBody,
		}
	}
	if launchRes.NeedsMacReducedIsolationConsent {
		return SidebarActionResult{
			OK:                              false,
			ChatID:                          id,
			Code:                            "needs_mac_reduced_isolation_consent",
			NeedsMacReducedIsolationConsent: true,
			MacReducedIsolationConsentTitle: launchRes.MacReducedIsolationConsentTitle,
			MacReducedIsolationConsentBody:  launchRes.MacReducedIsolationConsentBody,
			CellName:                        launchRes.CellName,
			TargetProgram:                   targetProg,
			Detail:                          launchRes.MacReducedIsolationConsentBody,
		}
	}
	if launchRes.NeedsStopConfirm {
		return SidebarActionResult{
			OK:               false,
			ChatID:           id,
			Code:             "needs_stop_confirm",
			NeedsStopConfirm: true,
			CellName:         launchRes.RunningCellName,
			TargetProgram:    targetProg,
			Detail:           launchRes.Error,
		}
	}
	if !launchRes.OK {
		// Live unattached same-program session without a local history file: fall back to AddOpenChat.
		if launchRes.Error == SidebarMissingHistoryErr && !item.IsCell && targetHarn == item.Harness && (item.PID > 0 || item.SessionID != "") {
			pidStr := ""
			if item.PID > 0 {
				pidStr = strconv.Itoa(item.PID)
			}
			addRes := u.AddOpenChat(pidStr, item.SessionID, targetHarn, item.MeshID, item.Title)
			if addRes.OK {
				u.invalidateSidebarScanCache()
				return SidebarActionResult{
					OK:            true,
					ChatID:        id,
					Code:          "ok",
					CellName:      addRes.CellName,
					TargetProgram: targetProg,
				}
			}
		}
		code := "launch_failed"
		if strings.Contains(strings.ToLower(launchRes.Error), "could not stop") {
			code = "stop_failed"
		}
		return SidebarActionResult{
			OK:             false,
			ChatID:         id,
			Code:           code,
			CellName:       launchRes.CellName,
			TargetProgram:  targetProg,
			CrossProgram:   launchRes.CrossProgram,
			OldCellStopped: launchRes.OldCellStopped,
			Detail:         launchRes.Error,
		}
	}
	u.invalidateSidebarScanCache()
	return SidebarActionResult{
		OK:             true,
		ChatID:         id,
		Code:           "ok",
		CellName:       launchRes.CellName,
		TargetProgram:  launchRes.Program,
		SessionID:      launchRes.SessionID,
		RestoredPath:   launchRes.RestoredPath,
		CrossProgram:   launchRes.CrossProgram,
		OldCellStopped: launchRes.OldCellStopped,
		Detail:         launchRes.Detail,
	}
}

// startStoppedSidebarCell runs `a4sx launch --cell NAME` for a stored cell, with its last conversation when that lies in
// the cell's own folder. a4sx itself refuses if the cell runs after all.
func (u *UI) startStoppedSidebarCell(item SidebarChatItem, harness, program string, consentAccepted bool) SidebarActionResult {
	return u.startStoppedSidebarCellWithOptions(item, harness, program, consentAccepted, false)
}

func (u *UI) startStoppedSidebarCellWithOptions(item SidebarChatItem, harness, program string, consentAccepted, acceptMacReducedIsolation bool) SidebarActionResult {
	out := SidebarActionResult{ChatID: item.ID, CellName: item.CellName, TargetProgram: program}
	if !item.LocalConfirmed {
		out.Code, out.Detail = "not_local", "Couldn't confirm that this cell is on this computer, so nothing was started. Try again. If it's on another computer, start it there."
		return out
	}
	localCells := extractLocalCells(u.currentSnapshot().Cells)
	mesh, ok := sidebarCellMesh(localCells, item.CellName, item.MeshID, item.InstanceID)
	if !ok {
		out.Code, out.Detail = "launch_failed", SidebarLaunchTwinErr
		return out
	}
	instID := sidebarCellInstanceID(localCells, item.CellName, mesh, item.InstanceID)
	workDir, noFolder := u.cellStartFolder(harness, item.Folder, item.CellName, mesh, instID)
	if noFolder != "" { // said before any question: a yes wouldn't start it either
		out.Code, out.Detail = errAgainNoFolder.Error(), noFolder
		return out
	}
	if !u.HasCellLaunchConsent() {
		if !consentAccepted {
			out.Code, out.NeedsConsent, out.Detail = "needs_consent", true, SidebarFirstLaunchConsentBody
			return out
		}
		if err := u.AcceptCellLaunchConsent(); err != nil {
			out.Code, out.Detail = "launch_failed", err.Error()
			return out
		}
	}
	needMacConsent := isMacMeshCell(u.currentGOOS(), mesh) && !u.HasMacReducedIsolationConsent(mesh, item.CellName)
	if needMacConsent {
		if !acceptMacReducedIsolation {
			out.Code = "needs_mac_reduced_isolation_consent"
			out.NeedsMacReducedIsolationConsent = true
			out.MacReducedIsolationConsentTitle = MacReducedIsolationConsentTitle
			out.MacReducedIsolationConsentBody = MacReducedIsolationConsentBody
			out.Detail = MacReducedIsolationConsentBody
			return out
		}
		if _, err := macReducedIsolationCellKey(mesh, item.CellName); err != nil {
			out.Code, out.Detail = "launch_failed", err.Error()
			return out
		}
	}
	req := SidebarCellExecRequest{
		CellName: item.CellName, MeshID: mesh, InstanceID: instID,
		Program: program, HarnessKey: harness, WorkDir: workDir,
		LocalLogin:                normalizeSidebarHarnessKey(harness) == "claude" && cellLastStartLocalLogin(item.CellName, mesh, instID),
		AcceptMacReducedIsolation: acceptMacReducedIsolation,
	}
	own := "/harness/" + strings.ToLower(item.CellName) + "/claude/projects/"
	if harness == "claude" && strings.Contains(strings.ToLower(strings.ReplaceAll(item.HistoryPath, `\`, "/")), own) {
		req.SessionID = item.SessionID
	}
	if err := u.execSidebarLaunchCell(context.Background(), req); err != nil {
		out.Code, out.Detail = "launch_failed", err.Error()
		if errors.Is(err, errSidebarLaunchNotStarted) {
			out.Detail = SidebarLaunchNotStartedErr
		}
		return out
	}
	if needMacConsent {
		_ = u.AcceptMacReducedIsolationConsent(mesh, item.CellName)
	}
	if u.feed != nil || u.onUpdate != nil {
		u.refresh()
	}
	u.invalidateSidebarScanCache()
	out.OK, out.Code, out.SessionID = true, "ok", req.SessionID
	return out
}

// SidebarOpenPlain opens a chat plainly in its program without starting a cell via S4's OpenChatPlain.
func (u *UI) SidebarOpenPlain(chatID string) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	item, ok := u.findSidebarChat(id)
	if !ok {
		return SidebarActionResult{OK: false, ChatID: id, Code: "not_found"}
	}
	if nonClaudeOpenDisabled(sidebarFirstNonEmpty(item.Harness, item.Program)) {
		return SidebarActionResult{
			OK:            false,
			ChatID:        id,
			Code:          "unavailable",
			TargetProgram: item.Program,
			Detail:        "not available in this version",
		}
	}
	if sidebarOpenPlainFn != nil {
		return sidebarOpenPlainFn(u, item)
	}
	if item.HistoryPath != "" || item.SavedID != "" || u.openPlainFn != nil {
		plainRes := u.OpenChatPlain(sidebarFirstNonEmpty(item.SavedID, item.ID), item.HistoryPath, item.Folder, item.Program)
		if plainRes.OK {
			return SidebarActionResult{
				OK:            true,
				ChatID:        id,
				Code:          "ok",
				TargetProgram: plainRes.Program,
				SessionID:     plainRes.SessionID,
				RestoredPath:  plainRes.RestoredPath,
				Detail:        plainRes.Detail,
			}
		}
		if plainRes.Error == SidebarOpenPlainAlreadyErr {
			return SidebarActionResult{ChatID: id, Code: "already_opening", TargetProgram: item.Program, Detail: plainRes.Error}
		}
		if plainRes.Error != SidebarMissingHistoryErr || (item.PID == 0 && item.CellName == "") {
			return SidebarActionResult{
				OK:            false,
				ChatID:        id,
				Code:          "open_failed",
				TargetProgram: item.Program,
				Detail:        plainRes.Error,
			}
		}
	}
	res := u.FocusSession(item.PID, item.CellName, item.Harness, item.Folder)
	if !res.OK {
		return SidebarActionResult{OK: false, ChatID: id, Code: "open_failed", Detail: res.Summary}
	}
	return SidebarActionResult{OK: true, ChatID: id, Code: "ok", TargetProgram: item.Program}
}

// sidebarProgramPath finds a program that runs in a terminal, or "".
func sidebarProgramPath(binName string) string {
	if p, err := resumeLookPathFn(binName); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	if runtime.GOOS != "windows" || binName != "claude" {
		return ""
	}
	var fallbacks []string
	if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
		fallbacks = append(fallbacks, filepath.Join(up, ".local", "bin", "claude.exe"))
	}
	if la := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); la != "" {
		fallbacks = append(fallbacks, filepath.Join(la, "Programs", "claude", "claude.exe"))
	}
	for _, fb := range fallbacks {
		if isRegularFile(fb) {
			return fb
		}
	}
	return ""
}

// openInTerminal runs the program binPath in a new terminal window in the folder dir. A .cmd file needs cmd.exe.
func openInTerminal(dir, binPath string, args []string) error {
	if runtime.GOOS != "windows" || !strings.EqualFold(filepath.Ext(binPath), ".cmd") {
		return openTerminalScrubbedFn(dir, binPath, args)
	}
	if strings.ContainsAny(binPath, `,;=&|<>^%"`) {
		return errors.New("The program path contains unsupported characters.")
	}
	cmdExe := filepath.Join(defaultWindowsSystem32Dir(), "cmd.exe")
	return openTerminalScrubbedFn(dir, cmdExe, append([]string{"/d", "/k", "call", binPath}, args...))
}

// SidebarResumeChatInPlace reopens a chat in place using its exact existing session ID
// in its original working folder. It never copies history or creates a new session ID.
func (u *UI) SidebarResumeChatInPlace(chatID string) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	item, ok := u.findSidebarChat(id)
	if !ok {
		return SidebarActionResult{OK: false, ChatID: id, Code: "not_found"}
	}
	if nonClaudeOpenDisabled(sidebarFirstNonEmpty(item.Harness, item.Program)) {
		return SidebarActionResult{
			OK:            false,
			ChatID:        id,
			Code:          "unavailable",
			TargetProgram: item.Program,
			Detail:        "not available in this version",
		}
	}
	if sidebarResumeInPlaceFn != nil {
		return sidebarResumeInPlaceFn(u, item)
	}
	// The same session open twice has two writers, and its history splits.
	if item.Live {
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "already_open",
			Detail: "This chat is already open. Press Refresh.",
		}
	}
	sid := strings.TrimSpace(item.SessionID)
	if sid == "" || strings.HasPrefix(sid, "-") || !sidebarResumeSessionIDRe.MatchString(sid) {
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "invalid_session",
			Detail: "This chat doesn't have a valid session ID to reopen.",
		}
	}
	dir := strings.TrimSpace(item.Folder)
	if dir == "" {
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "missing_folder",
			Detail: "The folder for this chat wasn't found on this computer.",
		}
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "missing_folder",
			Detail: "The folder for this chat wasn't found on this computer.",
		}
	}

	_, harn := sidebarCanonicalProgram(sidebarFirstNonEmpty(item.Program, item.Harness))
	progName := sidebarFirstNonEmpty(item.Program, harn, "its program")

	var binName string
	var args []string

	switch harn {
	case "claude", "claude-code":
		binName = "claude"
		args = []string{"--resume", sid}
	case "codex":
		binName = "codex"
		args = []string{"resume", sid}
	case "opencode":
		binName = "opencode"
		args = []string{"--session", sid}
	default:
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "manual_open",
			Detail: "Open this chat in " + progName + ", then press Refresh.",
		}
	}

	binPath := sidebarProgramPath(binName)
	if binPath == "" {
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "program_not_installed",
			Detail: progName + " isn't installed on this computer.",
		}
	}

	cooldownKey := harn + ":" + sid
	if !reserveSidebarResumeCooldown(cooldownKey) {
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "already_opening",
			Detail: "This chat is already opening. Wait a moment and press Refresh.",
		}
	}
	err := openInTerminal(dir, binPath, args)
	if err != nil {
		releaseSidebarResumeCooldown(cooldownKey)
		return SidebarActionResult{
			OK:     false,
			ChatID: id,
			Code:   "open_failed",
			Detail: err.Error(),
		}
	}
	return SidebarActionResult{
		OK:            true,
		Code:          "ok",
		ChatID:        id,
		SessionID:     sid,
		TargetProgram: progName,
	}
}

// sidebarSavedMatchesChat reports whether a saved catalog entry belongs to a
// sidebar chat row strictly by exact ID (Harness + SessionID).
// It NEVER matches by display title, name, or bare cell name.
func sidebarSavedMatchesChat(sv sessionbackup.SavedItem, it SidebarChatItem) bool {
	svSID := strings.TrimSpace(sv.SessionID)
	itSID := strings.TrimSpace(it.SessionID)
	if svSID == "" || itSID == "" || svSID != itSID {
		return false
	}
	_, svHarn := sidebarCanonicalProgram(sv.Program)
	_, itHarn := sidebarCanonicalProgram(sidebarFirstNonEmpty(it.Program, it.Harness))
	if svHarn == "" || itHarn == "" || svHarn != itHarn {
		return false
	}
	return true
}

// SidebarGetVersions returns dated saved versions for "Bring back a version >".
// Never matches by display title or cell name: requires exact SessionID+Harness,
// a certain SavedID, or explicit "saved:<id>".
func (u *UI) SidebarGetVersions(chatID string) SidebarVersionsResponse {
	item, ok := u.findSidebarChat(strings.TrimSpace(chatID))
	return u.sidebarVersionsForItem(chatID, item, ok)
}

func (u *UI) sidebarVersionsForItem(chatID string, item SidebarChatItem, ok bool) SidebarVersionsResponse {
	id := strings.TrimSpace(chatID)
	resp := SidebarVersionsResponse{
		ChatID:   id,
		Versions: []SidebarVersionEntry{},
	}
	if !SavedBackupUIEnabled {
		resp.Message = ErrMsgSavedBackupDisabled
		return resp
	}
	if id == "" || u == nil {
		resp.Message = sidebarUnmatchedChatMsg
		return resp
	}
	cat := u.savedCatalogRef()
	all, err := cat.List()
	if err != nil {
		resp.Message = sidebarUnmatchedChatMsg
		return resp
	}
	resp.HasAllSaved = len(all) > 0
	appendSaved := func(sv sessionbackup.SavedItem) {
		if resp.SavedID == "" {
			resp.SavedID = sv.ID
		}
		if len(sv.Versions) > 0 {
			for _, v := range sv.Versions {
				resp.Versions = append(resp.Versions, SidebarVersionEntry{
					SavedID:      sv.ID,
					VersionID:    v.VersionID,
					SavedAt:      v.SavedAt.UTC().Format(time.RFC3339),
					ComputerName: v.ComputerName,
					SizeBytes:    v.SizeBytes,
				})
			}
		} else {
			resp.Versions = append(resp.Versions, SidebarVersionEntry{
				SavedID:      sv.ID,
				VersionID:    sv.ID,
				SavedAt:      sv.SavedAt.UTC().Format(time.RFC3339),
				ComputerName: sv.ComputerName,
				SizeBytes:    sv.SizeBytes,
			})
		}
	}

	targetSavedID := ""
	if strings.HasPrefix(id, "saved:") {
		targetSavedID = strings.TrimSpace(strings.TrimPrefix(id, "saved:"))
	}

	matchedAny := false
	switch {
	case ok && strings.TrimSpace(item.SessionID) != "":
		for _, sv := range all {
			if sidebarSavedMatchesChat(sv, item) {
				matchedAny = true
				appendSaved(sv)
			}
		}
		// Fallback to explicit SavedID link when present (e.g. unit fixtures without sv.SessionID).
		if !matchedAny && strings.TrimSpace(item.SavedID) != "" {
			wantID := strings.TrimSpace(item.SavedID)
			for _, sv := range all {
				if sv.ID == wantID {
					matchedAny = true
					appendSaved(sv)
					break
				}
			}
		}
	case ok && strings.TrimSpace(item.SavedID) != "":
		wantID := strings.TrimSpace(item.SavedID)
		for _, sv := range all {
			if sv.ID == wantID {
				matchedAny = true
				appendSaved(sv)
				break
			}
		}
	case targetSavedID != "":
		for _, sv := range all {
			if sv.ID == targetSavedID {
				matchedAny = true
				appendSaved(sv)
				break
			}
		}
	default:
		resp.Message = sidebarUnmatchedChatMsg
		return resp
	}
	if !matchedAny {
		if len(all) == 0 {
			resp.Message = "No saved versions yet."
		} else {
			resp.Message = sidebarUnmatchedChatMsg
		}
	}
	return resp
}

// SidebarSaveNow saves the selected chat or cell privately right now,
// including closed / disk-only chats matched strictly by exact ID.
// Never falls back to display title when SessionID is missing.
func (u *UI) SidebarSaveNow(chatID string) SaveActionResult {
	if !SavedBackupUIEnabled {
		return SaveActionResult{OK: false, Error: ErrMsgSavedBackupDisabled}
	}
	item, ok := u.findSidebarChat(chatID)
	if !ok {
		return SaveActionResult{OK: false, Error: "not_found"}
	}
	if item.IsCell && item.CellName != "" {
		return u.SaveCell(item.CellName)
	}
	sid := strings.TrimSpace(item.SessionID)
	if sid == "" {
		return SaveActionResult{OK: false, Error: sidebarUnmatchedChatMsg}
	}
	return u.saveChatItemFromDisk(item)
}

// SidebarSetDailySave toggles per-chat daily auto-save preference and syncs global daily auto-save.
func (u *UI) SidebarSetDailySave(chatID string, enabled bool) SidebarActionResult {
	id := strings.TrimSpace(chatID)
	if !SavedBackupUIEnabled {
		return SidebarActionResult{OK: false, ChatID: id, Code: "disabled", Detail: ErrMsgSavedBackupDisabled}
	}
	if id == "" {
		return SidebarActionResult{OK: false, Code: "invalid_id"}
	}
	var prev bool
	if err := u.updateSidebarPrefs(func(p *sidebarPrefs) {
		prev = p.DailySaveChats[id]
		if enabled {
			p.DailySaveChats[id] = true
		} else {
			delete(p.DailySaveChats, id)
		}
	}); err != nil {
		return SidebarActionResult{OK: false, ChatID: id, Code: "save_failed", Detail: err.Error()}
	}
	if enabled && u != nil {
		if _, err := u.dailyAutoSaver().SetEnabled(true); err != nil {
			_ = u.updateSidebarPrefs(func(p *sidebarPrefs) {
				if prev {
					p.DailySaveChats[id] = true
				} else {
					delete(p.DailySaveChats, id)
				}
			})
			return SidebarActionResult{OK: false, ChatID: id, Code: "save_failed", Detail: sessionbackup.PlainAutoSaveError(err)}
		}
	}
	return SidebarActionResult{OK: true, ChatID: id, Code: "ok"}
}

// SidebarSetAutoWake updates "Wake by itself" mode for a cell chat.
func (u *UI) SidebarSetAutoWake(chatID, mode string) SidebarActionResult {
	if !status.CellWakingUIEnabled {
		return SidebarActionResult{OK: false, ChatID: chatID, Code: "unavailable", Detail: "not available in this version"}
	}
	item, ok := u.findSidebarChat(chatID)
	if !ok || !item.IsCell || item.CellName == "" {
		return SidebarActionResult{OK: false, ChatID: chatID, Code: "not_found"}
	}
	res := u.SetCellAutoWake(item.CellName, item.MeshID, strings.TrimSpace(mode))
	if !res.OK {
		return SidebarActionResult{OK: false, ChatID: chatID, Code: "save_failed", Detail: res.Summary}
	}
	return SidebarActionResult{OK: true, ChatID: chatID, Code: "ok", CellName: item.CellName}
}

// SidebarStopCell stops a running cell from the sidebar. shownInstanceID is the cell the page showed and asked about: when
// the row belongs to another one by now, nothing is stopped.
func (u *UI) SidebarStopCell(chatID, shownInstanceID string) SidebarActionResult {
	item, ok := u.findSidebarChat(chatID)
	shown := strings.TrimSpace(shownInstanceID)
	if !ok || !item.IsCell || item.CellName == "" || (shown != "" && item.InstanceID != "" && shown != item.InstanceID) {
		return SidebarActionResult{OK: false, ChatID: chatID, Code: "not_found"}
	}
	mesh, known := sidebarCellMesh(extractLocalCells(u.currentSnapshot().Cells), item.CellName, item.MeshID, item.InstanceID)
	if !known {
		return SidebarActionResult{OK: false, ChatID: chatID, Code: "stop_failed", Detail: SidebarLaunchTwinErr}
	}
	res := u.StopCellInMesh(item.CellName, mesh)
	if !res.OK {
		return SidebarActionResult{OK: false, ChatID: chatID, Code: "stop_failed", Detail: res.Summary}
	}
	u.invalidateSidebarScanCache()
	return SidebarActionResult{OK: true, ChatID: chatID, Code: "ok", CellName: item.CellName}
}

// SidebarCopySupportDetails returns secret-free metadata for "Copy details for support".
func (u *UI) SidebarCopySupportDetails(chatID string) SidebarSupportDetails {
	id := strings.TrimSpace(chatID)
	item, ok := u.findSidebarChat(id)
	if !ok {
		return SidebarSupportDetails{OK: false, ChatID: id}
	}
	lines := []string{
		"chat_id: " + item.ID,
		"program: " + item.Program,
		"harness: " + item.Harness,
		"is_cell: " + strconv.FormatBool(item.IsCell),
		"live: " + strconv.FormatBool(item.Live),
	}
	if item.CellName != "" {
		lines = append(lines, "cell: "+item.CellName)
	}
	if item.MeshID != "" {
		lines = append(lines, "mesh: "+item.MeshID)
	}
	if item.Section != "" {
		lines = append(lines, "section: "+item.Section)
	}
	return SidebarSupportDetails{
		OK:     true,
		ChatID: id,
		Text:   strings.Join(lines, "\n"),
	}
}

// SidebarGetChatPreview reads a bounded tail window of a local chat safely via
// sessionbackup.ReadChatPreviewTail (never reading the full file).
func (u *UI) SidebarGetChatPreview(chatID string) SidebarChatPreviewResponse {
	return u.SidebarGetChatPreviewPage(chatID, 0)
}

// SidebarGetChatPreviewPage reads a bounded tail window ending at beforeOffset (or EOF when <= 0).
func (u *UI) SidebarGetChatPreviewPage(chatID string, beforeOffset int64) SidebarChatPreviewResponse {
	id := strings.TrimSpace(chatID)
	resp := SidebarChatPreviewResponse{
		OK:      false,
		ChatID:  id,
		Turns:   []SidebarPreviewTurn{},
		AtStart: true,
	}
	if id == "" || u == nil {
		return resp
	}
	item, ok := u.findSidebarChat(id)
	if !ok {
		return resp
	}
	resp.OK = true
	resp.Title = item.Title
	resp.Program = item.Program
	resp.Section = item.Section
	resp.Folder = item.Folder
	resp.IsCell = item.IsCell
	resp.Live = item.Live
	resp.MeshID = item.MeshID
	resp.DailySave = item.DailySave

	if vers := u.sidebarVersionsForItem(id, item, ok); len(vers.Versions) > 0 {
		resp.LastSavedAt = vers.Versions[0].SavedAt
	}

	resolvedHistory := strings.TrimSpace(item.HistoryPath)
	if resolvedHistory == "" {
		lookupID := sidebarFirstNonEmpty(item.SavedID, item.ID)
		if lookupID != "" {
			if saved, err := u.savedCatalogRef().Get(lookupID); err == nil {
				resolvedHistory = strings.TrimSpace(saved.SnapshotPath)
			}
		}
	}
	if resolvedHistory == "" {
		return resp
	}

	const previewTailBytes int64 = 256 * 1024
	const maxPreviewTurns = 40
	const maxPreviewRunes = 400
	tail, err := sessionbackup.ReadChatPreviewTail(resolvedHistory, previewTailBytes, maxPreviewTurns, beforeOffset)
	if err != nil {
		if errors.Is(err, sessionbackup.ErrBinaryChatFormat) {
			resp.IsBinary = true
			resp.Notice = binaryChatNotice(item.Program)
			resp.HasOlder = false
			resp.NextBeforeOffset = 0
			resp.AtStart = true
		}
		return resp
	}
	if tail.IsBinary {
		resp.IsBinary = true
		resp.Notice = binaryChatNotice(item.Program)
		resp.HasOlder = false
		resp.NextBeforeOffset = 0
		resp.AtStart = true
		return resp
	}
	resp.HasOlder = tail.HasOlder
	resp.NextBeforeOffset = tail.NextBeforeOffset
	resp.AtStart = tail.AtStart

	filtered := make([]SidebarPreviewTurn, 0, len(tail.Turns))
	for _, t := range tail.Turns {
		txt := strings.TrimSpace(sessionbackup.CleanDisplayText(t.Text))
		if txt == "" {
			continue
		}
		runes := []rune(txt)
		if len(runes) > maxPreviewRunes {
			txt = strings.TrimSpace(string(runes[:maxPreviewRunes])) + "…"
		}
		role := strings.ToLower(strings.TrimSpace(t.Role))
		speaker := sidebarFirstNonEmpty(item.Program, "Assistant")
		if role == "user" || role == "human" {
			role = "user"
			speaker = "You"
		} else {
			role = "assistant"
		}
		filtered = append(filtered, SidebarPreviewTurn{
			Role:      role,
			Speaker:   speaker,
			Text:      txt,
			Timestamp: strings.TrimSpace(t.Timestamp),
		})
	}
	resp.Turns = filtered
	return resp
}

const sidebarScanCacheTTL = 2 * time.Second

func sidebarScanCacheKey(opts sessionbackup.ScanLocalChatsOptions) string {
	envFlag := "0"
	if opts.Env != nil {
		envFlag = "1"
	}
	return strings.Join([]string{
		envFlag,
		opts.ClaudeDir,
		opts.CodexHome,
		opts.GrokHome,
		opts.AntigravityBrainDir,
		strings.Join(opts.OpenCodeDataDirs, "\x00"),
		strings.Join(opts.AntigravityRoots, "\x00"),
		strings.Join(opts.CursorDirs, "\x00"),
		strings.Join(opts.Programs, "\x00"),
		fmt.Sprintf("%d:%d:%d", opts.MaxChats, opts.MaxReadBytesPerFile, opts.MaxFilesPerProgram),
	}, "\x1f")
}

func binaryChatNotice(program string) string {
	prog := sidebarFirstNonEmpty(strings.TrimSpace(program), "its program")
	return fmt.Sprintf("This chat can't be shown here. Open it in %s to read it.", prog)
}

func cloneSidebarChats(src []sessionbackup.SidebarChat) []sessionbackup.SidebarChat {
	if src == nil {
		return nil
	}
	dst := make([]sessionbackup.SidebarChat, len(src))
	copy(dst, src)
	return dst
}

// scanLocalChatsCached caches ScanLocalChats results for a short TTL (2s) and serializes
// concurrent callers so rapid sidebar lookups/previews do not repeatedly walk thousands of files.
// Always returns a fresh copy so callers cannot mutate the cached slice.
func (u *UI) scanLocalChatsCached(opts sessionbackup.ScanLocalChatsOptions) ([]sessionbackup.SidebarChat, error) {
	if u == nil {
		return sidebarScanLocalChatsFn(opts)
	}
	key := sidebarScanCacheKey(opts)
	u.sidebarScanCacheMu.Lock()
	defer u.sidebarScanCacheMu.Unlock()
	if u.sidebarScanCacheItems != nil && u.sidebarScanCacheKey == key && time.Since(u.sidebarScanCacheAt) < sidebarScanCacheTTL {
		return cloneSidebarChats(u.sidebarScanCacheItems), nil
	}
	items, err := sidebarScanLocalChatsFn(opts)
	if err != nil {
		return nil, err
	}
	u.sidebarScanCacheKey = key
	u.sidebarScanCacheAt = time.Now()
	u.sidebarScanCacheItems = cloneSidebarChats(items)
	return cloneSidebarChats(u.sidebarScanCacheItems), nil
}

func (u *UI) invalidateSidebarScanCache() {
	if u == nil {
		return
	}
	u.sidebarScanCacheMu.Lock()
	u.sidebarScanCacheKey = ""
	u.sidebarScanCacheAt = time.Time{}
	u.sidebarScanCacheItems = nil
	u.sidebarScanCacheMu.Unlock()
}
