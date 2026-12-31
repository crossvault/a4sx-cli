package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"github.com/wailsapp/wails/v3/pkg/application"
)

var (
	selfRepairEnabledFn  = status.SelfRepairEnabled
	checkFolderPrivacyFn = status.CheckFolderPrivacy
	diskFreeMBFn         = status.DiskFreeMB
	scanProxyLogsFn      = supportbundle.ScanProxyLogs
	repairCardsNowFn     = func() time.Time { return time.Now().UTC() }
)

// UI is the Go side the window calls (Call.ByName("main.UI.<Method>") from plain JS; no generated bindings).
type UI struct {
	app                     *application.App
	amdx                    status.Amdx
	actions                 *status.ActionRunner
	desktopUpdater          *status.DesktopUpdater
	updates                 *status.UpdateChecker
	updateMu                sync.Mutex
	updating                bool
	accounts                *status.AccountDetector
	harnesses               *status.HarnessDetector
	watchdog                *status.WatchdogManager
	relauncher              *Relauncher
	feed                    *status.Feed
	releaseWebView          bool
	prefsDir                string
	mu                      sync.Mutex
	snap                    *status.Snapshot
	snapSeq                 uint64
	snapStartedSeq          uint64
	busy                    bool
	pending                 bool
	onUpdate                func(status.Snapshot)
	takeFn                  func(status.Amdx) status.Snapshot
	loginMu                 sync.Mutex
	loginState              status.LoginState
	loginCancel             context.CancelFunc
	loginSeq                uint64
	actionMu                sync.Mutex
	actionCancel            context.CancelFunc
	actionSeq               uint64
	noticeMu                sync.Mutex
	pendingNotice           *status.ActionResult
	pendingNavMu            sync.Mutex
	pendingNav              *status.AttentionNav
	winMu                   sync.Mutex
	winMinimize             func() bool
	winToggleMax            func() bool
	winClose                func() bool
	winIsMaximized          func() bool
	autostartStatusFn       func() (application.AutostartStatus, error)
	autostartEnableFn       func(application.AutostartOptions) error
	autostartDisableFn      func() error
	installAutostartReadFn  func() (enabled bool, path string, supported bool, err error)
	desktopInstaller        *status.DesktopInstaller
	installManifestDir      string
	disableAutostartFn      func(install.DisableAutostartOptions) (*install.DisableAutostartResult, error)
	appDirFn                func() string
	goosFn                  func() string
	resolvePyExecFn         func(candidate, goos string) (string, bool)
	again                   *againUI
	cellChatEnabled         bool
	supportMu               sync.Mutex
	supportPreview          *storedSupportPreview
	notifier                *cellNotifyHook
	reconnect               *reconnectWatcher
	reconnectCellFn         func(status.CellTarget) status.ActionResult
	stopCellInMeshFn        func(cellName, meshID string) status.ActionResult
	restartWaitTimeout      time.Duration
	restartPollInterval     time.Duration
	saveAction              *uiSaveAction
	savedCatalog            *sessionbackup.Catalog
	savedNowFn              func() time.Time
	bringBackFn             func(context.Context, sessionbackup.SavedItem, SavedBringBackRequest) SavedBringBackResult
	marketplaceBaseURL      string
	marketplaceSkillsDir    string
	marketplaceHTTPClient   *http.Client
	restorePathsFn          func() sessionbackup.HarnessPaths
	activeSessionsFn        func() []string
	versionPolicyFn         func() sessionbackup.VersionPolicy
	liveCellStatusFn        func(context.Context, sessionbackup.SavedItem) LiveCellStatus
	stopLiveCellFn          func(context.Context, string, string) error
	detachUnreachableCellFn func(context.Context, string, string) error
	restoreOwnershipFn      func(context.Context, sessionbackup.SavedItem) error
	programAvailableFn      func(string) (bool, string)
	sidebarPrograms         sidebarProgramsState
	programFolders          programFoldersState
	programPlans            programActionPlanStore
	detectHarnessesFn       func(context.Context, bool) []status.HarnessInfo
	sidebarScanOptsFn       func() sessionbackup.ScanLocalChatsOptions
	sidebarScanCacheMu      sync.Mutex
	sidebarScanCacheKey     string
	sidebarScanCacheAt      time.Time
	sidebarScanCacheItems   []sessionbackup.SidebarChat
	launchCellFn            func(context.Context, SidebarCellExecRequest) error
	openTerminalFn          func(dir, exe string, args []string) error
	checkCellStartFn        func(ctx context.Context, plan sidebarCellExecPlan, req SidebarCellExecRequest) error
	pollCellRunningFn       func(cellName string, after time.Time) bool
	launchWaitTimeout       time.Duration
	launchPollInterval      time.Duration
	openPlainFn             func(context.Context, SidebarPlainExecRequest) error
	deleteSidebarChatFn     func(context.Context, string, bool) error
	cellsRemovedAt          map[string]uint64 // sidebar id -> snapSeq at its removal
	sidebarConsentMu        sync.Mutex
	codexBinaryFn           func() (string, error)
	codexApprovalFn         func(method string, params map[string]any) (any, map[string]any)
	startCodexStdioFn       func(context.Context, harness.CodexStdioConfig) (codexStdioStarterSession, error)
	codexStderr             io.Writer
	codexSessionsMu         sync.Mutex
	codexSessions           map[string]codexStdioSessionEntry
	openCodeBinaryFn        func() (string, error)
	openCodeApprovalFn      func(method string, params map[string]any) (any, map[string]any)
	startOpenCodeStdioFn    func(context.Context, harness.OpenCodeStdioConfig) (openCodeStdioStarterSession, error)
	openCodeStderr          io.Writer
	openCodeSessionsMu      sync.Mutex
	openCodeSessions        map[string]openCodeStdioSessionEntry
	grokBinaryFn            func() (string, error)
	grokApprovalFn          func(method string, params map[string]any) (any, map[string]any)
	startGrokStdioFn        func(context.Context, harness.GrokStdioConfig) (grokStdioStarterSession, error)
	grokStderr              io.Writer
	grokSessionsMu          sync.Mutex
	grokSessions            map[string]grokStdioSessionEntry
	cellsBack               func() []CellBack // tests
	clicks                  *openCells        // nil: switched off
	open                    *cellsOpen        // nil: it can't be known here, or a test
	programsLiveScannerFn   func() *ProgramsLiveScanner
	programsStuck           programsStuckLooks
	programsLiveCellsFn     func(context.Context) ([]ProgramLiveCell, bool)
	launchedCellPIDsMu      sync.Mutex
	launchedCellPIDs        map[int]OwnedClaudeCell
	openAgainLauncher       func(context.Context, ProgramUpdateCellRecord) error
	programsRestartMu       sync.Mutex
	programsRestartState    *programsRestartController
	programsRestartEnvFn    func() ProgramsRestartEnv
	programsUpdateMu        sync.Mutex
	programsUpdateState     *programsUpdateController
	programsUpdateEnvFn     func() ProgramsUpdateEnv
}

func newUI(cli status.Amdx, feed *status.Feed, releaseWebView bool) *UI {
	actions := status.NewActionRunner(cli)
	desktopUpdater := status.NewDesktopUpdater(resolvedAppVersion, actions)
	ui := &UI{
		amdx:           cli,
		actions:        actions,
		desktopUpdater: desktopUpdater,
		updates:        status.NewDesktopUpdateChecker(desktopUpdater),
		accounts:       status.NewAccountDetector(cli),
		harnesses:      status.NewHarnessDetector(),
		watchdog:       status.NewWatchdogManager(cli),
		feed:           feed,
		releaseWebView: releaseWebView,
		takeFn:         status.Take,
	}
	ui.bringBackFn = ui.defaultBringBackHandler
	desktopUpdater.ChannelFn = func() string {
		if loadUIPrefs(ui.statePrefsDir()).ExperimentalUpdates {
			return "experimental"
		}
		return "stable"
	}
	actions.ApproveOriginFn = func() string {
		if env := strings.TrimSpace(os.Getenv("AGENT_MDX_URL")); env != "" {
			if _, ok := status.MatchingLoopbackApproveOrigin(env); ok {
				return env
			}
		}
		return status.SnapshotWebBaseURL(ui.Snapshot())
	}
	return ui
}

func (u *UI) nextSnapSeq() uint64 {
	if u == nil {
		return 0
	}
	u.mu.Lock()
	u.snapSeq++
	seq := u.snapSeq
	u.mu.Unlock()
	return seq
}

func (u *UI) currentSnapStartedSeq() uint64 {
	if u == nil {
		return 0
	}
	u.mu.Lock()
	seq := u.snapStartedSeq
	u.mu.Unlock()
	return seq
}

// refresh takes a new snapshot in the background (one at a time, coalescing follow-up requests) and tells onUpdate.
func (u *UI) refresh() {
	u.mu.Lock()
	if u.busy {
		u.pending = true
		u.mu.Unlock()
		return
	}
	u.busy = true
	u.pending = false
	take := u.takeFn
	if take == nil {
		take = status.Take
	}
	u.mu.Unlock()
	go func() {
		for {
			startedSeq := u.nextSnapSeq()
			s := take(u.amdx)
			if s.UpdatedNotice == nil {
				s.UpdatedNotice = status.ReadUpdatedNotice(u.statePrefsDir(), resolvedAppVersion())
			}
			u.mu.Lock()
			u.snap = &s
			u.snapStartedSeq = startedSeq
			cb := u.onUpdate
			again := u.pending
			u.pending = false
			if !again {
				u.busy = false
			}
			u.mu.Unlock()
			u.syncStdioSessionIDsFromCells(extractLocalCells(s.Cells), startedSeq)
			if cb != nil {
				cb(s)
			}
			if !again {
				return
			}
		}
	}()
}

func (u *UI) actionRunner() *status.ActionRunner {
	if u.actions != nil {
		if u.actions.CellNamesInMeshCheckedFn == nil && u.actions.CellNamesInMeshFn == nil {
			u.actions.CellNamesInMeshCheckedFn = u.cellNamesInMeshChecked
		}
		return u.actions
	}
	r := status.NewActionRunner(u.amdx)
	r.CellNamesInMeshCheckedFn = u.cellNamesInMeshChecked
	return r
}

func (u *UI) beginActionCtx() (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	u.actionMu.Lock()
	prev := u.actionCancel
	u.actionSeq++
	seq := u.actionSeq
	u.actionCancel = cancel
	u.actionMu.Unlock()
	if prev != nil {
		prev()
	}
	done := func() {
		cancel()
		u.actionMu.Lock()
		if u.actionSeq == seq {
			u.actionCancel = nil
		}
		u.actionMu.Unlock()
	}
	return ctx, done
}

// CancelPendingAction aborts any in-flight modal action (CreateCell, AttachSessionToMesh, AttachToMesh, CreateMesh).
func (u *UI) CancelPendingAction() bool {
	u.actionMu.Lock()
	cancel := u.actionCancel
	u.actionCancel = nil
	u.actionMu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

func (u *UI) accountDetector() *status.AccountDetector {
	if u.accounts != nil {
		return u.accounts
	}
	return status.NewAccountDetector(u.amdx)
}

// Accounts returns cached subscription/router account metadata & usage (5-minute TTL).
func (u *UI) Accounts() status.AccountsSnapshot {
	return u.accountDetector().Get(context.Background(), u.Snapshot(), false)
}

// RefreshAccounts forces an immediate refresh of detected accounts & usage, bypassing the 5-minute TTL cache.
func (u *UI) RefreshAccounts() status.AccountsSnapshot {
	return u.accountDetector().Get(context.Background(), u.Snapshot(), true)
}

// StopCell stops a local cell via `a4sx mesh cell stop <cellName>` and triggers an immediate snapshot refresh.
func (u *UI) StopCell(cellName string) status.ActionResult {
	res := u.actionRunner().StopCell(context.Background(), cellName)
	if res.OK || (res.Cell != "" && !res.Unavailable) {
		u.refresh()
	}
	return res
}

// StopCellInMesh stops a local cell scoped by meshID (or "standalone") and refreshes the snapshot.
func (u *UI) StopCellInMesh(cellName, meshID string) status.ActionResult {
	if u.stopCellInMeshFn != nil {
		return u.stopCellInMeshFn(cellName, meshID)
	}
	res := u.actionRunner().StopCellInMesh(context.Background(), cellName, meshID)
	if res.OK || (res.Cell != "" && !res.Unavailable) {
		u.refresh()
	}
	return res
}

// StartCells starts selected local cells sequentially and refreshes the snapshot when any succeeded or awaits approval.
func (u *UI) StartCells(targets []status.CellTarget) status.BulkActionResult {
	if !status.CellsLifecycleEnabled() {
		return status.BulkActionResult{
			Action:  "bulk-start",
			OK:      false,
			Summary: "Bulk cell actions are turned off (A4SX_CELLS_LIFECYCLE_UI=0).",
		}
	}
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().StartCells(ctx, u.startable(targets))
	if res.Succeeded > 0 || res.NeedsUser > 0 {
		u.refresh()
	}
	return res
}

// StopCells stops selected local cells sequentially via StopCellInMesh and refreshes the snapshot when any succeeded.
func (u *UI) StopCells(targets []status.CellTarget) status.BulkActionResult {
	if !status.CellsLifecycleEnabled() {
		return status.BulkActionResult{
			Action:  "bulk-stop",
			OK:      false,
			Summary: "Bulk cell actions are turned off (A4SX_CELLS_LIFECYCLE_UI=0).",
		}
	}
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().StopCells(ctx, targets)
	if res.Succeeded > 0 {
		u.refresh()
	}
	return res
}

// DetachCell detaches a stopped local cell (keeping its stored key) and refreshes the snapshot.
func (u *UI) DetachCell(cellName, meshID string) status.ActionResult {
	res := u.actionRunner().DetachCell(context.Background(), cellName, meshID)
	if res.OK {
		u.refresh()
	}
	return res
}

// ListMeshPeers returns sanitized peers for meshID (including other people's cells), optionally scoped to cellRef.
func (u *UI) ListMeshPeers(meshID, cellRef string) status.ActionResult {
	return u.actionRunner().ListMeshPeers(context.Background(), meshID, cellRef)
}

// AttachToMesh attaches or converts a session/cell into meshID via `a4sx cell attach --mesh <meshID> [--as <cellName>] --json`.
func (u *UI) AttachToMesh(meshID, cellName string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().AttachToMesh(ctx, meshID, cellName)
	if res.OK {
		u.refresh()
	}
	return res
}

// AttachSessionToMesh converts a running local Antigravity or Claude Code session into a mesh cell in 1 click.
func (u *UI) AttachSessionToMesh(pid, sessionID, harness, meshID, cellName string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().AttachChat(ctx, pid, sessionID, harness, meshID, cellName)
	if res.OK {
		u.refresh()
	}
	return res
}

// OpenFolder opens a validated existing local folder in the OS file manager (Explorer / Finder / xdg-open).
func (u *UI) OpenFolder(dirPath string) status.ActionResult {
	return u.actionRunner().OpenFolder(dirPath)
}

// OpenCellStateFolder opens <state>/a4sx/agents/<cellName>/state (proxy.log folder) in the OS file manager.
func (u *UI) OpenCellStateFolder(cellName string) status.ActionResult {
	return u.actionRunner().OpenCellStateFolder(cellName)
}

// OpenURL opens a strictly validated https:// URL in the default browser.
func (u *UI) OpenURL(rawURL string) status.ActionResult {
	return u.actionRunner().OpenURL(rawURL)
}

// FocusSession brings the visible top-level window owning pid (or matching cellName/harness/folder) to the front on Windows.
func (u *UI) FocusSession(pid int, cellName, harness, folder string) status.ActionResult {
	return u.actionRunner().FocusSession(pid, cellName, harness, folder)
}

// rememberCreatedMesh seeds the newly created mesh into the cached snapshot immediately so the sidebar
// shows its real name instead of a raw msh_... ID while the background refresh is still running.
func (u *UI) rememberCreatedMesh(data map[string]any, fallbackName, policy string) {
	if u == nil || data == nil {
		return
	}
	mid, _ := data["mesh_id"].(string)
	if strings.TrimSpace(mid) == "" {
		mid, _ = data["id"].(string)
	}
	mid = strings.TrimSpace(mid)
	if mid == "" {
		return
	}
	name, _ := data["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(fallbackName)
	}
	if name == "" {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.snap == nil {
		return
	}
	// Others read the last snapshot without a lock: it is never changed, a copy takes its place.
	mMap := map[string]any{}
	if old, ok := u.snap.Meshes.(map[string]any); ok {
		for k, v := range old {
			mMap[k] = v
		}
	}
	oldList, _ := mMap["meshes"].([]any)
	rawList := append(make([]any, 0, len(oldList)+1), oldList...)
	put := func(list []any) {
		mMap["meshes"] = list
		next := *u.snap
		next.Meshes = mMap
		u.snap = &next
	}
	for i, it := range rawList {
		if m, ok := it.(map[string]any); ok && strings.TrimSpace(fmt.Sprint(m["mesh_id"])) == mid {
			if existing, _ := m["name"].(string); strings.TrimSpace(existing) == "" {
				named := map[string]any{}
				for k, v := range m {
					named[k] = v
				}
				named["name"] = name
				rawList[i] = named
				put(rawList)
			}
			return
		}
	}
	entry := map[string]any{
		"mesh_id":      mid,
		"name":         name,
		"member_count": 1,
		"role":         "owner",
	}
	if strings.TrimSpace(policy) != "" {
		entry["traffic_policy"] = strings.TrimSpace(policy)
	}
	put(append(rawList, entry))
}

// CreateMesh creates a new mesh and refreshes the snapshot on success.
func (u *UI) CreateMesh(name, description, policy string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().CreateMesh(ctx, name, description, policy)
	if res.OK {
		u.rememberCreatedMesh(res.Data, name, policy)
		u.refresh()
	}
	return res
}

// CreateCell creates a new cell in meshID and refreshes the snapshot on success.
func (u *UI) CreateCell(meshID, cellName string) status.ActionResult {
	return u.CreateCellWithTTL(meshID, cellName, 0)
}

// CreateCellWithTTL creates a new cell in meshID with optional code lifetime (5..60 minutes, 0 = default).
func (u *UI) CreateCellWithTTL(meshID, cellName string, ttlMinutes int) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().CreateCellWithTTL(ctx, meshID, cellName, ttlMinutes)
	if res.OK {
		u.refresh()
	}
	return res
}

// RenameCell renames a cell and refreshes the snapshot on success.
func (u *UI) RenameCell(oldName, newName, meshID string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().RenameCell(ctx, oldName, newName, meshID)
	if res.OK {
		u.refresh()
	}
	return res
}

// ForgetCell forgets a cell and refreshes the snapshot on success.
func (u *UI) ForgetCell(cellName, meshID string) status.ActionResult {
	res := u.actionRunner().ForgetCell(context.Background(), cellName, meshID)
	if res.OK {
		u.refresh()
	}
	return res
}

// GetMeshPolicy returns sanitized mesh policy + effective policy JSON.
func (u *UI) GetMeshPolicy(meshID string) status.ActionResult {
	return u.actionRunner().GetMeshPolicy(context.Background(), meshID)
}

// SetMeshPolicyPreset applies an open/own/closed preset and refreshes the snapshot on success.
func (u *UI) SetMeshPolicyPreset(meshID, preset string) status.ActionResult {
	res := u.actionRunner().SetMeshPolicyPreset(context.Background(), meshID, preset)
	if res.OK {
		u.refresh()
	}
	return res
}

// SetMeshTrafficRule updates a mesh permit/block/remove rule and refreshes the snapshot on success.
func (u *UI) SetMeshTrafficRule(meshID, from, to, mode string) status.ActionResult {
	return u.SetMeshTrafficRuleNoReplies(meshID, from, to, mode, false)
}

// SetMeshTrafficRuleNoReplies updates a mesh permit/block/remove rule, optionally omitting replies (--no-replies).
func (u *UI) SetMeshTrafficRuleNoReplies(meshID, from, to, mode string, noReplies bool) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().SetMeshTrafficRuleNoReplies(ctx, meshID, from, to, mode, noReplies)
	if res.OK {
		u.refresh()
	}
	return res
}

// ExplainMeshTraffic explains effective traffic rules between two non-wildcard endpoints.
func (u *UI) ExplainMeshTraffic(meshID, from, to string) status.ActionResult {
	return u.ExplainMeshTrafficWithCap(meshID, from, to, "")
}

// ExplainMeshTrafficWithCap explains effective traffic rules between two non-wildcard endpoints for an optional capability (message|reply).
func (u *UI) ExplainMeshTrafficWithCap(meshID, from, to, capName string) status.ActionResult {
	return u.actionRunner().ExplainMeshTrafficWithCap(context.Background(), meshID, from, to, capName)
}

// ListMeshInvites returns sanitized mesh invites JSON.
func (u *UI) ListMeshInvites(meshID string) status.ActionResult {
	return u.actionRunner().ListMeshInvites(context.Background(), meshID)
}

// CreateMeshInvite creates a mesh invite (with browser confirmation).
func (u *UI) CreateMeshInvite(meshID, role, email string, maxUses int, expires, note string, isPublic bool) status.ActionResult {
	return u.actionRunner().CreateMeshInvite(context.Background(), meshID, role, email, maxUses, expires, note, isPublic)
}

// RevokeMeshInvite revokes a mesh invite by invite ID.
func (u *UI) RevokeMeshInvite(meshID, inviteID string) status.ActionResult {
	return u.actionRunner().RevokeMeshInvite(context.Background(), meshID, inviteID)
}

// GetMeshSettings returns sanitized mesh delivery settings JSON.
func (u *UI) GetMeshSettings(meshID string) status.ActionResult {
	return u.actionRunner().GetMeshSettings(context.Background(), meshID)
}

// SetMeshSettings updates mesh delivery TTL / offline mode settings.
func (u *UI) SetMeshSettings(meshID, deliveryTTL, offlineMode string) status.ActionResult {
	res := u.actionRunner().SetMeshSettings(context.Background(), meshID, deliveryTTL, offlineMode)
	if res.OK {
		u.refresh()
	}
	return res
}

// ListMeshRequests lists pending join requests for meshID.
func (u *UI) ListMeshRequests(meshID string) status.ActionResult {
	return u.actionRunner().ListMeshRequests(context.Background(), meshID)
}

// ListMeshRequestsWithStatus lists join requests for meshID filtered by statusFilter.
func (u *UI) ListMeshRequestsWithStatus(meshID, statusFilter string) status.ActionResult {
	return u.actionRunner().ListMeshRequestsWithStatus(context.Background(), meshID, statusFilter)
}

// WithdrawMeshRequest withdraws a pending join request and refreshes the snapshot on success.
func (u *UI) WithdrawMeshRequest(meshID, requestID string) status.ActionResult {
	res := u.actionRunner().WithdrawMeshRequest(context.Background(), meshID, requestID)
	if res.OK {
		u.refresh()
	}
	return res
}

// GetMeshShow returns sanitized full mesh details JSON from `a4sx mesh show <meshID> --json`.
func (u *UI) GetMeshShow(meshID string) status.ActionResult {
	return u.actionRunner().GetMeshShow(context.Background(), meshID)
}

// ListMeshMembers lists members of meshID (optionally filtered by status).
func (u *UI) ListMeshMembers(meshID, statusFilter string) status.ActionResult {
	return u.actionRunner().ListMeshMembers(context.Background(), meshID, statusFilter)
}

// PreviewMeshInvite checks an invite code or URL before joining (secret passed on stdin).
func (u *UI) PreviewMeshInvite(target string) status.ActionResult {
	return u.actionRunner().PreviewMeshInvite(context.Background(), target)
}

// JoinMeshByInvite joins a mesh using an invite code or URL (secret passed on stdin) and refreshes the snapshot on success.
func (u *UI) JoinMeshByInvite(target string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().JoinMeshByInvite(ctx, target)
	if res.OK {
		u.refresh()
	}
	return res
}

// RequestJoinMesh sends a request to join a mesh by ID or name and refreshes the snapshot on success.
func (u *UI) RequestJoinMesh(meshRef, message string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().RequestJoinMesh(ctx, meshRef, message)
	if res.OK {
		u.refresh()
	}
	return res
}

// ApproveMeshRequest approves a pending join request and refreshes the snapshot on success.
func (u *UI) ApproveMeshRequest(meshID, requestID string) status.ActionResult {
	res := u.actionRunner().ApproveMeshRequest(context.Background(), meshID, requestID)
	if res.OK {
		u.refresh()
	}
	return res
}

// DenyMeshRequest denies a pending join request and refreshes the snapshot on success.
func (u *UI) DenyMeshRequest(meshID, requestID, reason string) status.ActionResult {
	res := u.actionRunner().DenyMeshRequest(context.Background(), meshID, requestID, reason)
	if res.OK {
		u.refresh()
	}
	return res
}

// ApproveMeshCell approves a waiting cell in meshID and refreshes the snapshot on success.
func (u *UI) ApproveMeshCell(meshID, cellRef string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().ApproveMeshCell(ctx, meshID, cellRef)
	if res.OK {
		u.refresh()
	}
	return res
}

// DenyMeshCell denies a waiting cell in meshID and refreshes the snapshot on success.
func (u *UI) DenyMeshCell(meshID, cellRef string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().DenyMeshCell(ctx, meshID, cellRef)
	if res.OK {
		u.refresh()
	}
	return res
}

// RevokeMeshCell revokes a cell from meshID and refreshes the snapshot on success.
func (u *UI) RevokeMeshCell(meshID, cellRef string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().RevokeMeshCell(ctx, meshID, cellRef)
	if res.OK {
		u.refresh()
	}
	return res
}

// DiagnoseCell runs read-only diagnostics via `a4sx cell diagnose --cell <cellName>`.
func (u *UI) DiagnoseCell(cellName string) status.ActionResult {
	return u.actionRunner().DiagnoseCell(context.Background(), cellName)
}

// HostStatus queries the local orchestrator via `a4sx host-status --json`.
func (u *UI) HostStatus() status.ActionResult {
	return u.actionRunner().HostStatus(context.Background())
}

func (u *UI) harnessDetector() *status.HarnessDetector {
	if u.harnesses != nil {
		return u.harnesses
	}
	return status.NewHarnessDetector()
}

func (u *UI) watchdogManager() *status.WatchdogManager {
	if u.watchdog != nil {
		return u.watchdog
	}
	return status.NewWatchdogManager(u.amdx)
}

// HostSetup returns installed harnesses (60s cached) and current host watchdog status.
func (u *UI) HostSetup() status.HostSetup {
	ctx := context.Background()
	return status.HostSetup{
		Harnesses: u.harnessDetector().Get(ctx, false),
		Watchdog:  u.watchdogManager().Status(ctx),
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// RefreshHostSetup forces an immediate re-probe of installed harnesses (bypassing the 60s cache) and watchdog status.
func (u *UI) RefreshHostSetup() status.HostSetup {
	ctx := context.Background()
	status.InvalidateWatchdogCache()
	return status.HostSetup{
		Harnesses: u.harnessDetector().Get(ctx, true),
		Watchdog:  u.watchdogManager().Status(ctx),
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// SetWatchdog turns the host watchdog (cells reboot recovery) on or off via the manifest-verified CLI
// (`a4sx install --autostart --yes` / `a4sx install --no-autostart --yes`) and triggers a snapshot refresh.
//
// Where the app can install a4sx (Windows), this is the same setting as the start at sign-in, so it behaves the same:
// it offers the installation when nothing is installed, and it can always be switched off.
func (u *UI) SetWatchdog(on bool) status.WatchdogStatus {
	if u.canOfferInstall() {
		return u.SetLoginAutostart(on)
	}
	mgr := u.watchdogManager()
	if cur := mgr.Status(context.Background()); !cur.Supported {
		return cur
	}
	st := mgr.Set(context.Background(), on)
	u.refresh()
	return st
}

// SetLoginAutostart turns sign-in autostart on or off via the single canonical manifest-verified CLI verb
// (`a4sx install --autostart --yes` / `a4sx install --no-autostart --yes`), never bypassing the CLI.
// When turning on and a4sx or the app isn't installed (not corrupt/tampered, see DesktopInstallNeeded), it returns
// NeedsInstall: true so the UI can offer the "Install a4sx" dialog. When turning off and no usable CLI is installed
// (the betas 0.1.0-0.1.2 registered the unzipped app itself), there is no CLI to ask, so the sign-in entries are
// removed directly.
//
// On a Mac without such an installation the app is just copied to a folder, and its own login item is what Autostart()
// shows. The switch changes that same login item: there is no installed CLI to ask.
func (u *UI) SetLoginAutostart(on bool) status.WatchdogStatus {
	if goos := u.goos(); (goos == "darwin" || goos == "linux") && !u.canOfferInstall() {
		return u.setOwnLoginItem(on)
	}
	if u.canOfferInstall() {
		dir := u.manifestDir()
		if on && status.DesktopInstallNeeded(dir, u.appDir()) {
			return status.WatchdogStatus{
				Enabled:      false,
				Supported:    true,
				NeedsInstall: true,
			}
		}
		if _, ok, missing := status.CheckInstalledNativeCLI(dir); !on && !ok && missing {
			return u.disableAutostartWithoutCLI(dir)
		}
	}
	st := u.watchdogManager().Set(context.Background(), on)
	// The installed CLI may be 1.0.1 or 1.0.2, which reports success but leaves the old beta's own entry in place:
	// the switch would jump back to "on", or the app be started twice.
	if u.canOfferInstall() && (!on || st.Error == "") {
		if err := removeLegacyAutostart(nil, on); err != nil && st.Error == "" {
			st.Error = status.SanitizeOutputWithLimit(err.Error(), 256)
			st.ErrorMessage = status.TextCouldntChangeSignInSetting
			st.ErrorDetail = status.SanitizeOutputWithLimit(err.Error(), 256)
		}
		status.InvalidateWatchdogCache()
	}
	if u.canOfferInstall() && !on {
		st = u.checkSwitchedOff(st)
	}
	u.refresh()
	return st
}

// setOwnLoginItem: on macOS and Linux the app starts itself at sign-in; there is no entry of the installed a4sx to change.
func (u *UI) setOwnLoginItem(on bool) status.WatchdogStatus {
	r := u.SetAutostart(on)
	st := status.WatchdogStatus{Supported: true}
	st.Enabled, _ = r["enabled"].(bool)
	if msg, _ := r["error"].(string); msg != "" {
		st.Error = status.SanitizeOutputWithLimit(msg, 256)
	}
	if em, _ := r["error_message"].(string); em != "" {
		st.ErrorMessage = em
	}
	if ed, _ := r["error_detail"].(string); ed != "" {
		st.ErrorDetail = ed
	}
	u.refresh()
	return st
}

func (u *UI) goos() string {
	if u.goosFn != nil {
		return u.goosFn()
	}
	return runtime.GOOS
}

// The tests replace these, because they edit or read the real sign-in entries.
var (
	disableAutostartDirect = install.DisableAutostart
	removeLegacyAutostart  = install.RemoveLegacyAutostart
	readInstalledAutostart = status.ReadInstalledAutostartStatus
)

func (u *UI) disableAutostartWithoutCLI(dir string) status.WatchdogStatus {
	disable := u.disableAutostartFn
	if disable == nil {
		disable = disableAutostartDirect
	}
	_, err := disable(install.DisableAutostartOptions{InstallDir: dir})
	status.InvalidateWatchdogCache()
	st := u.watchdogManager().Status(context.Background())
	if err != nil {
		st.Error = status.SanitizeOutputWithLimit(err.Error(), 256)
		st.ErrorMessage = status.TextCouldntChangeSignInSetting
		st.ErrorDetail = status.SanitizeOutputWithLimit(err.Error(), 256)
	}
	st = u.checkSwitchedOff(st)
	u.refresh()
	return st
}

// checkSwitchedOff looks again after switching off: what is still there would start a4sx at the next sign-in, so the
// switch must not show "off" without an error.
func (u *UI) checkSwitchedOff(st status.WatchdogStatus) status.WatchdogStatus {
	if st.Error != "" {
		return st
	}
	if st.Enabled {
		st.Error = "scheduled_task_still_on"
		st.ErrorMessage = status.TextScheduledTaskStillOn
		return st
	}
	read := u.installAutostartReadFn
	if read == nil {
		read = readInstalledAutostart
	}
	if on, _, supported, err := read(); supported && err == nil && on {
		st.Error = "sign_in_entry_still_on"
		st.ErrorMessage = status.TextSignInEntryStillOn
	}
	return st
}

// appDir is the folder the running app was started from ("" when unknown).
func (u *UI) appDir() string {
	if u.appDirFn != nil {
		return u.appDirFn()
	}
	exe, err := install.InitialDesktopExecPath()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}

func (u *UI) manifestDir() string {
	if u.installManifestDir == "" && u.watchdog != nil {
		return u.watchdog.ManifestDir
	}
	return u.installManifestDir
}

func (u *UI) canOfferInstall() bool {
	return u.goos() == "windows" || u.desktopInstaller != nil || u.installManifestDir != ""
}

func (u *UI) desktopInstallerOrDefault() *status.DesktopInstaller {
	if u.desktopInstaller != nil {
		return u.desktopInstaller
	}
	return &status.DesktopInstaller{
		SourceAppVersionFn: resolvedAppVersion,
	}
}

// InstallAndEnableAutostart installs all four verified desktop binaries into the user's
// private install directory (%LOCALAPPDATA%\Programs\a4sx\native\ on Windows), writes
// install-manifest.json, and turns automatic start on.
func (u *UI) InstallAndEnableAutostart() status.InstallDesktopResult {
	res := u.desktopInstallerOrDefault().InstallAndEnableAutostartWithOptions(context.Background(), false)
	if res.OK {
		status.InvalidateWatchdogCache()
		u.refresh()
		return res
	}
	if res.AlreadyNewer && u.BackToLastGood() {
		res.CanInstallOlder = true
		res.InstallOlderLabel = TextDesktopInstallOlderButton
	}
	return res
}

// InstallAndEnableAutostartAllowDowngrade retries desktop installation with AllowDowngrade=true
// ONLY when back_to_last_good is enabled in ui-prefs.json (read dynamically on every call).
func (u *UI) InstallAndEnableAutostartAllowDowngrade() status.InstallDesktopResult {
	allow := u.BackToLastGood()
	res := u.desktopInstallerOrDefault().InstallAndEnableAutostartWithOptions(context.Background(), allow)
	if res.OK {
		status.InvalidateWatchdogCache()
		u.refresh()
		return res
	}
	if res.AlreadyNewer && allow {
		res.CanInstallOlder = true
		res.InstallOlderLabel = TextDesktopInstallOlderButton
	}
	return res
}

// DismissRollbackNotice persists dismissal of the rolled-back notice for (targetVersion, rolledBackAt)
// and clears it from the cached snapshot immediately.
func (u *UI) DismissRollbackNotice(targetVersion, rolledBackAt string) bool {
	if err := status.DismissRollbackNotice(u.statePrefsDir(), targetVersion, rolledBackAt); err != nil {
		return false
	}
	u.mu.Lock()
	if u.snap != nil && u.snap.RollbackNotice != nil &&
		u.snap.RollbackNotice.TargetVersion == targetVersion &&
		u.snap.RollbackNotice.RolledBackAt == rolledBackAt {
		cp := *u.snap
		cp.RollbackNotice = nil
		u.snap = &cp
	}
	u.mu.Unlock()
	u.refresh()
	return true
}

// DismissUpdatedNotice persists dismissal of the post-update confirmation banner for
// (version, prevVersion) and clears it from the cached snapshot immediately.
func (u *UI) DismissUpdatedNotice(version, prevVersion string) bool {
	if err := status.DismissUpdatedNotice(u.statePrefsDir(), version, prevVersion); err != nil {
		return false
	}
	u.mu.Lock()
	if u.snap != nil && u.snap.UpdatedNotice != nil &&
		u.snap.UpdatedNotice.Version == version &&
		u.snap.UpdatedNotice.PrevVersion == prevVersion {
		cp := *u.snap
		cp.UpdatedNotice = nil
		u.snap = &cp
	}
	u.mu.Unlock()
	u.refresh()
	return true
}

// RollbackToPrevious performs a verified, SHA-256-checked rollback to the previous version
// recorded in the update journal (never bypassing journal lock, hash, or ReleaseFloor checks),
// then restarts a4sx Mesh.
func (u *UI) RollbackToPrevious() status.ActionResult {
	u.updateMu.Lock()
	if u.updating {
		u.updateMu.Unlock()
		return status.ActionResult{
			OK:      false,
			Action:  "rollback",
			Status:  status.ActionStatusPending,
			Summary: TextUpdateAlreadyInProgress,
		}
	}
	u.updating = true
	u.updateMu.Unlock()
	defer func() {
		u.updateMu.Lock()
		u.updating = false
		u.updateMu.Unlock()
	}()

	jPath := status.DesktopJournalPath(u.statePrefsDir())
	rb, err := updatejournal.ExecuteRollback(jPath, "user_rollback")
	if err != nil {
		detail := status.SanitizeOutputWithLimit(err.Error(), 240)
		if cur := strings.TrimSpace(resolvedAppVersion()); cur != "" {
			detail = fmt.Sprintf("Still running %s. %s", cur, detail)
		}
		return status.ActionResult{
			OK:      false,
			Action:  "rollback",
			Status:  status.ActionStatusError,
			Summary: TextRollbackFailedSummary,
			Error:   detail,
		}
	}
	u.updateChecker().Invalidate()
	rRes := u.RestartApp()
	if !rRes.OK {
		return status.ActionResult{
			OK:      false,
			Action:  "rollback",
			Status:  status.ActionStatusError,
			Summary: TextRollbackRestartFailedSummary,
			Error:   rRes.Error,
			Data:    map[string]any{"restart_failed": true, "prev_version": rb.PrevVersion},
		}
	}
	return status.ActionResult{
		OK:      true,
		Action:  "rollback",
		Status:  status.ActionStatusOK,
		Summary: "Going back to " + rb.PrevVersion + " — restarting a4sx Mesh…",
		Data:    map[string]any{"prev_version": rb.PrevVersion},
	}
}

// UpdateProgress returns the live phase and download byte progress of an active update.
func (u *UI) UpdateProgress() status.UpdateProgress {
	return u.desktopUpdaterOrDefault().Progress()
}

// RunUpdate runs `a4sx update` and refreshes the snapshot if an update was applied.
func (u *UI) RunUpdate() status.ActionResult {
	res := u.actionRunner().RunUpdate(context.Background())
	if res.OK && res.Status == status.ActionStatusOK {
		u.updateChecker().Invalidate()
		u.refresh()
	}
	return res
}

func (u *UI) desktopUpdaterOrDefault() *status.DesktopUpdater {
	if u.desktopUpdater != nil {
		return u.desktopUpdater
	}
	return status.NewDesktopUpdater(resolvedAppVersion, u.actionRunner())
}

func (u *UI) updateChecker() *status.UpdateChecker {
	if u.updates != nil {
		return u.updates
	}
	return status.NewDesktopUpdateChecker(u.desktopUpdaterOrDefault())
}

func (u *UI) applyCLIInfoToUpdateState(st *status.UpdateState) {
	if u == nil || st == nil {
		return
	}
	res := u.amdx.ResolutionInfo()
	if st.CLIOrigin == "" {
		st.CLIOrigin = res.Source
	}
	if st.CLIPath == "" {
		st.CLIPath = res.Path
	}
	if st.CLISiblingWarning == "" {
		st.CLISiblingWarning = res.Warning
		st.CLISiblingWarnURL = res.WarningURL
	}
	if st.CLISiblingNote == "" {
		st.CLISiblingNote = res.Note
	}
}

// UpdateStatus returns cached update availability and running versions (15-minute in-memory TTL).
func (u *UI) UpdateStatus() status.UpdateState {
	st := u.updateChecker().Get(context.Background(), false)
	st.AppVersion = resolvedAppVersion()
	u.applyCLIInfoToUpdateState(&st)
	return st
}

// CheckForUpdates forces a fresh update and version check (bypassing the 15-minute cache).
func (u *UI) CheckForUpdates() status.UpdateState {
	st := u.updateChecker().Get(context.Background(), true)
	st.AppVersion = resolvedAppVersion()
	u.applyCLIInfoToUpdateState(&st)
	return st
}

// RestartApp cleanly relaunches a4sx Mesh (preserving CLI/WebView flags) and exits this instance.
func (u *UI) RestartApp() status.ActionResult {
	if u.relauncher == nil {
		return status.ActionResult{
			OK:      false,
			Action:  "restart",
			Status:  status.ActionStatusError,
			Summary: TextCouldntRestartA4sxMesh,
			Error:   status.InternalError("relauncher is not configured"),
		}
	}
	if err := u.relauncher.Restart(); err != nil {
		if errors.Is(err, ErrRestartInProgress) {
			return status.ActionResult{
				OK:      false,
				Action:  "restart",
				Status:  status.ActionStatusPending,
				Summary: "Restarting a4sx Mesh…",
			}
		}
		return status.ActionResult{
			OK:      false,
			Action:  "restart",
			Status:  status.ActionStatusError,
			Summary: TextCouldntRestartA4sxMesh,
			Error:   status.SanitizeOutputWithLimit(err.Error(), 512),
		}
	}
	return status.ActionResult{
		OK:      true,
		Action:  "restart",
		Status:  status.ActionStatusOK,
		Summary: "Restarting a4sx Mesh…",
	}
}

// UpdateAndRestart runs the signed desktop v2 updater (with single-flight protection so
// concurrent UI + tray clicks cannot overlap) and, only if a newer verified release was
// applied, invalidates the update cache and relaunches through RestartApp().
func (u *UI) UpdateAndRestart() status.ActionResult {
	u.updateMu.Lock()
	if u.updating {
		u.updateMu.Unlock()
		return status.ActionResult{
			OK:      false,
			Action:  "update",
			Status:  status.ActionStatusPending,
			Summary: TextUpdateAlreadyInProgress,
		}
	}
	u.updating = true
	u.updateMu.Unlock()
	defer func() {
		u.updateMu.Lock()
		u.updating = false
		u.updateMu.Unlock()
	}()

	updater := u.desktopUpdaterOrDefault()
	res := updater.Apply(context.Background())
	if res.OK && res.Status == status.ActionStatusOK {
		updater.SetProgressPhase("restarting", "Restarting a4sx Mesh…")
		u.updateChecker().Invalidate()
		rRes := u.RestartApp()
		updater.SetProgressPhase("", "")
		if !rRes.OK {
			res.OK = false
			res.Status = status.ActionStatusError
			res.Summary = TextUpdatedRestartByHand
			res.Error = rRes.Error
			if res.Data == nil {
				res.Data = map[string]any{}
			}
			res.Data["restart_failed"] = true
			if u.relauncher != nil && u.relauncher.ShowUI != nil {
				u.relauncher.ShowUI()
			}
			return res
		}
		res.Summary = TextUpdatedRestartingA4sxMesh
		return res
	}
	if res.Data != nil {
		if changed, _ := res.Data["manifest_changed"].(bool); changed {
			u.updateChecker().Invalidate()
		}
	}
	if u.relauncher != nil && u.relauncher.ShowUI != nil {
		u.relauncher.ShowUI()
	}
	return res
}

// UpdateAndRestartFromTray runs UpdateAndRestart from the system tray menu; if no restart occurs,
// it queues the sanitized result for the WebView so the user sees it when the window comes forward.
func (u *UI) UpdateAndRestartFromTray() {
	res := u.UpdateAndRestart()
	if !(res.OK && res.Status == status.ActionStatusOK) {
		cp := res
		u.noticeMu.Lock()
		u.pendingNotice = &cp
		u.noticeMu.Unlock()
	}
}

// PopNotice returns and clears any pending tray-initiated action notice for the WebView.
func (u *UI) PopNotice() *status.ActionResult {
	u.noticeMu.Lock()
	defer u.noticeMu.Unlock()
	n := u.pendingNotice
	u.pendingNotice = nil
	return n
}

// SetPendingNav queues a one-click navigation target from the system tray for the WebView.
func (u *UI) SetPendingNav(nav status.AttentionNav) {
	cp := nav
	u.pendingNavMu.Lock()
	u.pendingNav = &cp
	u.pendingNavMu.Unlock()
}

// PopPendingNav returns and clears any pending tray-initiated navigation target for the WebView.
func (u *UI) PopPendingNav() *status.AttentionNav {
	u.pendingNavMu.Lock()
	defer u.pendingNavMu.Unlock()
	n := u.pendingNav
	u.pendingNav = nil
	return n
}

// LoginStatus returns the live status of any in-flight or recently completed browser sign-in.
func (u *UI) LoginStatus() status.LoginState {
	u.loginMu.Lock()
	defer u.loginMu.Unlock()
	if u.loginState.Status == "" {
		return status.LoginState{Status: status.ActionStatusIdle}
	}
	return u.loginState
}

// StartLogin starts a cancelable `<a4sx> login` browser sign-in in the background, storing live
// progress (including any 8-char confirmation code) for LoginStatus() and refreshing the snapshot on success.
func (u *UI) StartLogin() status.LoginState {
	u.loginMu.Lock()
	if u.loginState.InProgress {
		st := u.loginState
		u.loginMu.Unlock()
		return st
	}
	ctx, cancel := context.WithCancel(context.Background())
	u.loginSeq++
	seq := u.loginSeq
	u.loginCancel = cancel
	u.loginState = status.LoginState{
		InProgress: true,
		Status:     status.ActionStatusPending,
		Summary:    TextWaitingForYouToApproveSign,
	}
	initial := u.loginState
	u.loginMu.Unlock()

	go func() {
		defer cancel()
		res := u.actionRunner().StartLogin(ctx, func(st status.LoginState) {
			u.loginMu.Lock()
			if u.loginSeq == seq && u.loginState.InProgress {
				u.loginState = st
			}
			u.loginMu.Unlock()
		})
		u.loginMu.Lock()
		if u.loginSeq == seq {
			code := u.loginState.PairingCode
			if c, ok := res.Data["pairing_code"].(string); ok && c != "" {
				code = c
			}
			u.loginState = status.LoginState{
				InProgress:  false,
				OK:          res.OK,
				Status:      res.Status,
				Summary:     res.Summary,
				PairingCode: code,
				Output:      res.Output,
				Error:       res.Error,
				Unavailable: res.Unavailable,
				TookMS:      res.TookMS,
			}
			u.loginCancel = nil
		}
		u.loginMu.Unlock()
		if res.OK {
			u.accountDetector().Invalidate()
			u.refresh()
		}
	}()

	return initial
}

// CancelLogin aborts an in-flight browser sign-in flow cleanly.
func (u *UI) CancelLogin() status.LoginState {
	u.loginMu.Lock()
	cancel := u.loginCancel
	wasActive := u.loginState.InProgress
	if wasActive {
		u.loginSeq++
		u.loginCancel = nil
		u.loginState = status.LoginState{
			InProgress: false,
			OK:         false,
			Status:     status.ActionStatusCancelled,
			Summary:    "Sign-in cancelled",
		}
	}
	st := u.loginState
	if st.Status == "" {
		st.Status = status.ActionStatusIdle
	}
	u.loginMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return st
}

// Logout signs out of a4sx on this computer via `a4sx logout` and refreshes the snapshot immediately.
func (u *UI) Logout() status.ActionResult {
	u.CancelLogin()
	res := u.actionRunner().Logout(context.Background())
	if res.OK {
		u.loginMu.Lock()
		if !u.loginState.InProgress {
			u.loginState = status.LoginState{Status: status.ActionStatusIdle}
		}
		u.loginMu.Unlock()
	}
	if !res.Unavailable {
		u.accountDetector().Invalidate()
		u.refresh()
	}
	return res
}

// LogoutAll signs out and removes saved credentials (session, API key / router token, legacy config copies)
// on this computer via `a4sx logout --all` (mesh keys are kept) and refreshes the snapshot immediately.
func (u *UI) LogoutAll() status.ActionResult {
	u.CancelLogin()
	res := u.actionRunner().LogoutAll(context.Background())
	if res.OK {
		u.loginMu.Lock()
		if !u.loginState.InProgress {
			u.loginState = status.LoginState{Status: status.ActionStatusIdle}
		}
		u.loginMu.Unlock()
	}
	if !res.Unavailable {
		u.accountDetector().Invalidate()
		u.refresh()
	}
	return res
}

// Snapshot returns the latest snapshot (nil until the first one is ready).
func (u *UI) Snapshot() *status.Snapshot {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.snap
}

// SnapshotAt returns the latest snapshot's timestamp as a decimal string without cloning
// or marshaling the full snapshot. Returns "" if u is nil or no snapshot is ready yet.
func (u *UI) SnapshotAt() string {
	if u == nil {
		return ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.snap == nil {
		return ""
	}
	return strconv.FormatInt(u.snap.At, 10)
}

// Refresh asks for a new snapshot now.
func (u *UI) Refresh() bool { u.refresh(); return true }

// Live is the traffic view's data, polled once a second.
func (u *UI) Live() status.Live {
	l := u.feed.View()
	u.pendingNavMu.Lock()
	l.HasPendingNav = u.pendingNav != nil
	u.pendingNavMu.Unlock()
	return l
}

func (u *UI) statePrefsDir() string {
	if u != nil && u.prefsDir != "" {
		return u.prefsDir
	}
	return status.A4SX()
}

// StartHidden reports the persisted start_hidden preference (Windows and Linux only, see shouldStartHidden).
func (u *UI) StartHidden() bool {
	return loadUIPrefs(u.statePrefsDir()).StartHidden
}

// ExperimentalUpdates reports the persisted experimental_updates opt-in preference (off by default).
func (u *UI) ExperimentalUpdates() bool {
	return loadUIPrefs(u.statePrefsDir()).ExperimentalUpdates
}

// ExperimentalUpdatesVisible reports whether the "Experimental versions" row should be shown
// in Settings: always true when the switch is already ON, otherwise only when the server
// currently serves a valid experimental manifest (probed at most once per hour).
func (u *UI) ExperimentalUpdatesVisible() bool {
	if u == nil {
		return false
	}
	if u.ExperimentalUpdates() {
		return true
	}
	if u.desktopUpdater == nil {
		return false
	}
	return u.desktopUpdater.ProbeExperimentalAvailable(context.Background())
}

// SetExperimentalUpdates persists the experimental_updates preference in <state>/a4sx/ui-prefs.json
// and clears cached update check state so the next check immediately uses the selected channel.
func (u *UI) SetExperimentalUpdates(on bool) map[string]any {
	prefs := loadUIPrefs(u.statePrefsDir())
	prefs.ExperimentalUpdates = on
	if err := saveUIPrefs(u.statePrefsDir(), prefs); err != nil {
		return map[string]any{
			"experimental_updates": loadUIPrefs(u.statePrefsDir()).ExperimentalUpdates,
			"error":                "Couldn't save experimental updates setting.",
			"error_message":        "Couldn't save experimental updates setting.",
			"error_detail":         status.SanitizeOutputWithLimit(err.Error(), 256),
		}
	}
	if u.desktopUpdater != nil {
		u.desktopUpdater.ResetLastChecked()
	}
	u.updateChecker().Invalidate()
	return map[string]any{"experimental_updates": on}
}

// BackToLastGood reports the effective back_to_last_good switch (off by default when
// A4SX_ROLLBACK_JOURNAL is unset, enabled by default when A4SX_ROLLBACK_JOURNAL=1 unless
// explicitly set false in ui-prefs.json; read dynamically on every call).
func (u *UI) BackToLastGood() bool {
	return status.BackToLastGoodEnabled(u.statePrefsDir())
}

// SetStartHidden persists the start_hidden preference in <state>/a4sx/ui-prefs.json.
func (u *UI) SetStartHidden(on bool) map[string]any {
	prefs := loadUIPrefs(u.statePrefsDir())
	prefs.StartHidden = on
	if err := saveUIPrefs(u.statePrefsDir(), prefs); err != nil {
		return map[string]any{
			"start_hidden":  loadUIPrefs(u.statePrefsDir()).StartHidden,
			"error":         status.TextCouldntSaveStartHidden,
			"error_message": status.TextCouldntSaveStartHidden,
			"error_detail":  status.SanitizeOutputWithLimit(err.Error(), 256),
		}
	}
	return map[string]any{"start_hidden": on}
}

// Autostart reports whether the app starts at sign-in, and how (registry Run value / LaunchAgent / SMAppService).
// On Windows it reads HKCU\...\Run directly (respecting StartupApproved\Run) so the switch always
// shows the truth no matter which folder the app was opened from.
func (u *UI) Autostart() map[string]any {
	r := u.readAutostart()
	r["needs_move"] = u.needsMove()
	return r
}

// needsMove: a Mac app opened straight from the .dmg. macOS remembers a login item by the app's identifier, not by its
// place: with the .dmg gone it starts nothing, or an older copy of the app that is still somewhere on the Mac.
func (u *UI) needsMove() bool {
	return u.goos() == "darwin" && status.RunsFromDiskImage(u.appDir())
}

func (u *UI) readAutostart() map[string]any {
	manifestDir := u.manifestDir()
	installDir := manifestDir
	if installDir == "" {
		if d, derr := status.DefaultInstallDir(); derr == nil {
			installDir = d
		}
	}
	needsInstall := u.canOfferInstall() && status.DesktopInstallNeeded(manifestDir, u.appDir())

	readInstalledFn := u.installAutostartReadFn
	if readInstalledFn == nil && u.autostartStatusFn == nil {
		readInstalledFn = status.ReadInstalledAutostartStatus
	}
	if readInstalledFn != nil {
		if enabled, path, supported, err := readInstalledFn(); supported {
			out := map[string]any{
				"enabled":              enabled,
				"strategy":             "registry",
				"path":                 path,
				"platform":             u.goos(),
				"start_hidden":         u.StartHidden(),
				"needs_install":        needsInstall,
				"install_dir":          installDir,
				"install_dialog_title": status.MsgInstallDialogTitle,
				"install_dialog_body":  status.FormatInstallDialogBody(installDir),
			}
			if err != nil {
				out["enabled"] = false
				msg := status.SanitizeOutputWithLimit(err.Error(), 256)
				if msg == "" {
					msg = "autostart status unavailable"
				}
				out["error"] = status.TextCouldntReadSignInSetting
				out["error_message"] = status.TextCouldntReadSignInSetting
				out["error_detail"] = msg
			}
			return out
		}
	}

	if u.goos() == "linux" && u.autostartStatusFn == nil {
		if appImg := install.AppImagePath(); appImg != "" {
			enabled, p, err := status.AppImageAutostartStatus()
			out := map[string]any{
				"enabled":              enabled,
				"strategy":             "xdg-autostart",
				"path":                 p,
				"platform":             u.goos(),
				"start_hidden":         u.StartHidden(),
				"needs_install":        needsInstall,
				"install_dir":          installDir,
				"install_dialog_title": status.MsgInstallDialogTitle,
				"install_dialog_body":  status.FormatInstallDialogBody(installDir),
			}
			if err != nil {
				msg := status.SanitizeOutputWithLimit(err.Error(), 256)
				if msg == "" {
					msg = "autostart status unavailable"
				}
				out["enabled"] = false
				out["error"] = status.TextCouldntReadSignInSetting
				out["error_message"] = status.TextCouldntReadSignInSetting
				out["error_detail"] = msg
			}
			return out
		}
	}

	statusFn := u.autostartStatusFn
	if statusFn == nil {
		if u.app == nil {
			return map[string]any{
				"enabled":       false,
				"platform":      u.goos(),
				"start_hidden":  u.StartHidden(),
				"needs_install": needsInstall,
				"error":         status.TextSignInStartupUnavailable,
				"error_message": status.TextSignInStartupUnavailable,
			}
		}
		statusFn = u.app.Autostart.Status
	}
	st, err := statusFn()
	if err != nil {
		msg := status.SanitizeOutputWithLimit(err.Error(), 256)
		if msg == "" {
			msg = "autostart status unavailable"
		}
		return map[string]any{
			"enabled":       false,
			"platform":      u.goos(),
			"start_hidden":  u.StartHidden(),
			"needs_install": needsInstall,
			"error":         status.TextCouldntReadSignInSetting,
			"error_message": status.TextCouldntReadSignInSetting,
			"error_detail":  msg,
		}
	}
	return map[string]any{
		"enabled":              st.Enabled,
		"strategy":             string(st.Strategy),
		"path":                 st.Path,
		"platform":             u.goos(),
		"start_hidden":         u.StartHidden(),
		"needs_install":        needsInstall,
		"install_dir":          installDir,
		"install_dialog_title": status.MsgInstallDialogTitle,
		"install_dialog_body":  status.FormatInstallDialogBody(installDir),
	}
}

// SetAutostart turns start-at-sign-in on (hidden in the tray) or off.
// On macOS 13+, SMAppService drops AutostartOptions.Arguments (such as "--hidden") when launching a .app bundle at
// login, so there the window opens at sign-in. The start_hidden preference stays as it is: it counts for every start,
// and the window would then be missing when somebody opens the app by hand.
func (u *UI) SetAutostart(on bool) map[string]any {
	if on && u.needsMove() {
		r := u.Autostart()
		r["error"] = "move_app_first"
		r["error_message"] = status.TextMoveAppFirst
		return r
	}
	var err error
	if u.goos() == "linux" && u.autostartEnableFn == nil && u.autostartDisableFn == nil {
		if appImg := install.AppImagePath(); appImg != "" {
			args := []string{"--hidden", install.SignInFlag}
			err = status.SetAppImageAutostart(appName, appImg, on, args)
			r := u.Autostart()
			if err != nil {
				msg := status.SanitizeOutputWithLimit(err.Error(), 256)
				if msg == "" {
					msg = "autostart operation failed"
				}
				r["error"] = msg
				r["error_message"] = status.TextCouldntChangeSignInSetting
				r["error_detail"] = msg
			}
			return r
		}
	}
	if on {
		args := []string{"--hidden"}
		if u.goos() == "windows" || u.goos() == "linux" {
			args = append(args, install.SignInFlag)
		}
		enableFn := u.autostartEnableFn
		if enableFn == nil {
			if u.app == nil {
				r := u.Autostart()
				r["error"] = status.TextSignInStartupUnavailable
				r["error_message"] = status.TextSignInStartupUnavailable
				return r
			}
			enableFn = u.app.Autostart.EnableWithOptions
		}
		err = enableFn(application.AutostartOptions{
			Identifier: autostartID,
			Arguments:  args,
		})
	} else {
		disableFn := u.autostartDisableFn
		if disableFn == nil {
			if u.app == nil {
				r := u.Autostart()
				r["error"] = status.TextSignInStartupUnavailable
				r["error_message"] = status.TextSignInStartupUnavailable
				return r
			}
			disableFn = u.app.Autostart.Disable
		}
		err = disableFn()
	}
	r := u.Autostart()
	if err != nil {
		msg := status.SanitizeOutputWithLimit(err.Error(), 256)
		if msg == "" {
			msg = "autostart operation failed"
		}
		r["error"] = msg
		r["error_message"] = status.TextCouldntChangeSignInSetting
		r["error_detail"] = msg
		return r
	}
	if u.goos() != "darwin" {
		return r
	}
	// macOS accepts the login item but keeps it off while the person has it turned off in System Settings, and
	// Autostart() then says "off" without an error. The switch must not jump back silently.
	if enabled, _ := r["enabled"].(bool); enabled != on {
		if msg, _ := r["error"].(string); msg == "" {
			r["error"] = "sign_in_entry_still_on"
			r["error_message"] = status.TextSignInEntryStillOn
			if on {
				r["error"] = "sign_in_entry_still_off"
				r["error_message"] = status.TextSignInEntryStillOff
			}
		}
		return r
	}
	return r
}

// Info reports the active CLI backend, app version, and WebView lifecycle mode for the Settings view.
func (u *UI) Info() map[string]any {
	res := u.amdx.ResolutionInfo()
	return map[string]any{
		"app_version":                resolvedAppVersion(),
		"cli_source":                 u.amdx.Source(),
		"cli_native":                 u.amdx.IsNative(),
		"cli_origin":                 res.Source,
		"cli_path":                   res.Path,
		"cli_sibling_warning":        res.Warning,
		"cli_sibling_warning_url":    res.WarningURL,
		"cli_sibling_note":           res.Note,
		"release_webview":            u.releaseWebView,
		"start_hidden":               u.StartHidden(),
		"test_build":                 status.IsTestBuild(),
		"add_cell_wizard_enabled":    AddCellWizardEnabled(),
		"cells_lifecycle_enabled":    status.CellsLifecycleEnabled(),
		"uninstall_enabled":          uiUninstallEnabledFn(),
		"cell_autostart_enabled":     uiCellAutostartEnabledFn(),
		"plugin_mutators_enabled":    uiPluginMutatorsEnabledFn(),
		"help_me_bundle_enabled":     helpMeBundleEnabledFn(),
		"self_repair_enabled":        selfRepairEnabledFn(),
		"layout4":                    layout4Enabled(),
		"old_layout":                 u.OldLayout(),
		"programs_live":              programsLiveEnabled(),
		"programs_restart":           programsLiveEnabled() && programsRestartEnabled(),
		"programs_update":            programsLiveEnabled() && programsUpdateEnabled(),
		"opencode_auto_wake_warning": cli.OpenCodeAutoWakeWarningText,
		"os":                         runtime.GOOS,
	}
}

// RepairCards returns typed H7 self-repair and honest-guidance cards for the current host state.
// Gated behind A4SX_SELF_REPAIR (returns nil when disabled).
func (u *UI) RepairCards() []status.RepairCard {
	if !selfRepairEnabledFn() {
		return nil
	}
	snap := u.Snapshot()
	stateDir := u.statePrefsDir()
	ctx := status.FaultContext{
		PluginMutatorsEnabled:      uiPluginMutatorsEnabledFn(),
		HelpMeBundleEnabled:        helpMeBundleEnabledFn(),
		SpaceOrNonASCIIWindowsUser: runtime.GOOS == "windows" && hasNonASCIIOrSpace(stateDir),
	}
	summary := &supportbundle.Summary{
		ErrorsSummary: supportbundle.ErrorsSummary{
			SnapshotErrorSources: map[string]supportbundle.ErrorClass{},
			RecentErrorCodes:     map[supportbundle.ErrorClass]int{},
		},
		HostServices: supportbundle.HostServicesInfo{
			FolderPrivacy: checkFolderPrivacyFn(stateDir, cli.CfgDir()),
		},
	}

	// Read-only check for corrupt cells.json (never modifies anything or follows links).
	if cellsStatus := status.DetectCellsJSONStatus(stateDir); cellsStatus != "" {
		summary.CellsSummary.CellsJSONStatus = cellsStatus
		if cellsStatus == "corrupt" {
			ctx.CorruptCellsJSON = true
		}
	}

	// Read-only check for low disk space (Fault #12).
	if freeMB, ok := diskFreeMBFn(stateDir); ok {
		summary.Environment.DiskFreeMBRounded = (freeMB / 100) * 100
		if freeMB < status.LowDiskThresholdMB {
			summary.Environment.DiskLow = true
		}
	}

	// Read-only bounded tail scan of proxy logs for clock skew (#14), disk full (#12),
	// port conflicts (#9), and crash loops (#18). Never retains raw log lines.
	if logPaths := discoverProxyLogPaths(stateDir); len(logPaths) > 0 {
		hist := scanProxyLogsFn(logPaths, repairCardsNowFn())
		if hist.Events["mesh_clock_skew"].Count > 0 || hist.ErrorReasonCodes[supportbundle.ErrClockSkew] > 0 {
			summary.ErrorsSummary.ClockSkewDetected = true
		}
		if hist.ErrorReasonCodes[supportbundle.ErrDiskFull] > 0 {
			summary.Environment.DiskLow = true
		}
		if hist.ErrorReasonCodes[supportbundle.ErrPortInUse] > 0 {
			summary.ErrorsSummary.PortConflictDetected = true
		}
		if status.DetectCrashLoopFromHistogram(hist) {
			ctx.CrashLoop = true
		}
	}

	if snap != nil {
		ctx.RollbackNotice = snap.RollbackNotice
		summary.HostServices.RollbackNoticePresent = snap.RollbackNotice != nil
		ctx.MissingCLINotice = snap.MissingCLINotice
		for _, v := range snap.Errors {
			cls := supportbundle.MapErrorClass(v)
			summary.ErrorsSummary.RecentErrorCodes[cls]++
			if cls == supportbundle.ErrAuthExpired {
				ctx.AuthExpired = true
			}
			if cls == supportbundle.ErrClockSkew {
				summary.ErrorsSummary.ClockSkewDetected = true
			}
			if cls == supportbundle.ErrDiskFull {
				summary.Environment.DiskLow = true
			}
		}
		for name, ps := range snap.Proxies {
			if ps.PushEnvMissing && ctx.PushEnvMissingCell == "" {
				ctx.PushEnvMissingCell = name
			}
			if ps.WakeBrake != nil && ps.WakeBrake.State == "slowed" {
				ctx.WakeBrakeActive = true
				pairs := len(ps.WakeBrake.SlowedPeers)
				if pairs == 0 {
					pairs = 1
				}
				summary.CellsSummary.WakeBrakeActivePairs += pairs
			}
		}
		if snap.HostSetup != nil {
			wd := snap.HostSetup.Watchdog
			summary.HostServices.Watchdog.Supported = wd.Supported
			summary.HostServices.Watchdog.Enabled = wd.Enabled
			if wd.Supported && !wd.Enabled {
				ctx.WatchdogOff = true
			}
			for _, h := range snap.HostSetup.Harnesses {
				if strings.EqualFold(h.ID, "opencode") && h.Installed {
					if !h.PluginInstalled {
						ctx.OpenCodePluginMissing = true
					}
					if status.IsOpenCodeVersionOutdated(h.Version) {
						ctx.OpenCodeOutdated = true
					}
				}
			}
		}
	}

	installDir := u.installManifestDir
	if installDir == "" {
		installDir, _ = status.DefaultInstallDir()
	}
	if installDir != "" {
		if _, manifestStatus := status.DetectManifestStatus(installDir); manifestStatus == "corrupt" {
			ctx.CorruptManifest = true
			summary.CellsSummary.ManifestStatus = "corrupt"
		}
		if entry, err := status.ReadSignInEntry(installDir); err == nil && entry == status.SignInOther {
			ctx.AutostartOtherOrOff = true
		}
	}

	return status.ClassifyFaults(summary, ctx)
}

// ResetCorruptCellsJSON backs up a corrupt cells.json and replaces it with "{}\n".
// Gated behind A4SX_SELF_REPAIR.
func (u *UI) ResetCorruptCellsJSON() status.ActionResult {
	if !selfRepairEnabledFn() {
		return status.ActionResult{
			Action:      "reset-corrupt-cells",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "Self-repair actions are turned off in this build.",
		}
	}
	res := status.ResetCorruptCellsJSON(u.statePrefsDir())
	if res.OK {
		u.refresh()
	}
	return res
}

// FixFolderPermissions tightens privacy permissions on the user's owned state and config trees.
// Gated behind A4SX_SELF_REPAIR.
func (u *UI) FixFolderPermissions() status.ActionResult {
	if !selfRepairEnabledFn() {
		return status.ActionResult{
			Action:      "fix-folder-permissions",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "Self-repair actions are turned off in this build.",
		}
	}
	return status.FixFolderPermissions(u.statePrefsDir(), cli.CfgDir())
}

// OpenStateFolder opens the user's a4sx state folder in the OS file manager.
// Gated behind A4SX_SELF_REPAIR.
func (u *UI) OpenStateFolder() status.ActionResult {
	if !selfRepairEnabledFn() {
		return status.ActionResult{
			Action:      "open-state-folder",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "Self-repair actions are turned off in this build.",
		}
	}
	return u.OpenFolder(u.statePrefsDir())
}

// OpenOSSettings opens one of the 3 allowlisted OS settings panels ("network-proxy", "storage", "date-time").
// Gated behind A4SX_SELF_REPAIR.
func (u *UI) OpenOSSettings(target string) status.ActionResult {
	if !selfRepairEnabledFn() {
		return status.ActionResult{
			Action:      "open-os-settings",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "Self-repair actions are turned off in this build.",
		}
	}
	return status.OpenOSSettings(target)
}

func (u *UI) setWindowControls(minimize, toggleMax, closeFn, isMax func() bool) {
	u.winMu.Lock()
	u.winMinimize = minimize
	u.winToggleMax = toggleMax
	u.winClose = closeFn
	u.winIsMaximized = isMax
	u.winMu.Unlock()
}

// WindowMinimize minimizes the active desktop window.
func (u *UI) WindowMinimize() bool {
	u.winMu.Lock()
	fn := u.winMinimize
	u.winMu.Unlock()
	if fn == nil {
		return false
	}
	return fn()
}

// WindowToggleMaximize toggles the window maximized state and returns the new maximized status.
func (u *UI) WindowToggleMaximize() bool {
	u.winMu.Lock()
	fn := u.winToggleMax
	u.winMu.Unlock()
	if fn == nil {
		return false
	}
	return fn()
}

// WindowClose hides the window to the tray (or closes it when release_webview is enabled).
func (u *UI) WindowClose() bool {
	u.winMu.Lock()
	fn := u.winClose
	u.winMu.Unlock()
	if fn == nil {
		return false
	}
	return fn()
}

// WindowChrome reports whether the window uses a custom frameless titlebar, the OS platform, and maximized state.
func (u *UI) WindowChrome() map[string]any {
	u.winMu.Lock()
	fn := u.winIsMaximized
	u.winMu.Unlock()
	isMax := false
	if fn != nil {
		isMax = fn()
	}
	goos := u.goos()
	return map[string]any{
		"frameless":       goos == "windows",
		"platform":        goos,
		"maximized":       isMax,
		"focus_supported": status.FocusSessionSupported(),
	}
}
