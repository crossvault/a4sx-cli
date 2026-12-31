package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// EnvAddCellWizard controls the guided 4-step "Add a cell" wizard.
// It is ON by default; set to "0", "false", "off", or "no" to turn it off.
const EnvAddCellWizard = "A4SX_ADD_CELL_WIZARD"

// WizardStep identifies the current step of the "Add a cell" wizard.
type WizardStep string

const (
	WizardStepProgramChat WizardStep = "program_chat"
	WizardStepMesh        WizardStep = "mesh"
	WizardStepApproveWait WizardStep = "approve_wait"
	WizardStepConnected   WizardStep = "connected"
)

// WizardWaitKind describes exactly what Step 3 or Step 4 is waiting for (or why it paused).
type WizardWaitKind string

const (
	WizardWaitNone            WizardWaitKind = ""
	WizardWaitBrowserApproval WizardWaitKind = "waiting_browser_approval"
	WizardWaitProgramReady    WizardWaitKind = "waiting_program_ready"
	WizardWaitFirstAnswer     WizardWaitKind = "waiting_first_answer"
	WizardWaitApprovalTimeout WizardWaitKind = "approval_timed_out"
	WizardWaitApprovalDenied  WizardWaitKind = "approval_declined"
	WizardWaitBrowserFailed   WizardWaitKind = "browser_open_failed"
	WizardWaitConnectFailed   WizardWaitKind = "connect_failed"
	WizardWaitStartFailed     WizardWaitKind = "start_failed"
)

// WizardChatMode distinguishes picking an open chat window from starting a brand-new chat.
type WizardChatMode string

const (
	WizardChatModeOpen WizardChatMode = "open"
	WizardChatModeNew  WizardChatMode = "new"
)

// WizardProgramOption is a program shown in Step 1.
type WizardProgramOption struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Badge           string `json:"badge"`
	Icon            string `json:"icon"`
	SupportsNewChat bool   `json:"supports_new_chat"`
	PullOnly        bool   `json:"pull_only,omitempty"`
	ModeHint        string `json:"mode_hint,omitempty"`
}

// WizardMeshOption is an existing mesh selectable in Step 2.
type WizardMeshOption struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PeerCount int    `json:"peer_count,omitempty"`
}

// DefaultWizardPrograms returns the supported programs in canonical order.
// OpenCode, Codex, and Grok Build are hidden for 1.0.7 companion compatibility
// because 1.0.7 refuses `a4sx launch --harness codex|grok|opencode` without Python.
func DefaultWizardPrograms() []WizardProgramOption {
	return []WizardProgramOption{
		{ID: "claude-code", Name: "Claude Code", Badge: "CC", Icon: "claude-color.svg", SupportsNewChat: false, ModeHint: "Attach an open chat"},
		{
			ID:              "antigravity",
			Name:            "Antigravity",
			Badge:           "AG",
			Icon:            "antigravity-color.svg",
			SupportsNewChat: false,
			ModeHint:        "Attach a running window",
		},
		{
			ID:              "cursor",
			Name:            "Cursor",
			Badge:           "CU",
			Icon:            "cursor.svg",
			SupportsNewChat: false,
			PullOnly:        true,
			ModeHint:        "Pull-only (reads when asked)",
		},
	}
}

// WizardPeer is a mesh peer shown in Step 4 after connection succeeds.
type WizardPeer struct {
	Name   string `json:"name"`
	Online bool   `json:"online"`
	Self   bool   `json:"self,omitempty"`
}

// WizardActions tells the UI which buttons are active so no step can ever become a dead end.
type WizardActions struct {
	CanBack             bool `json:"can_back"`
	CanNext             bool `json:"can_next"`
	CanOpenBrowserAgain bool `json:"can_open_browser_again,omitempty"`
	CanRetry            bool `json:"can_retry"`
	CanCancel           bool `json:"can_cancel"`
	CanDone             bool `json:"can_done"`
}

// AddCellWizardState is the full serializable state of the 4-step wizard.
type AddCellWizardState struct {
	Enabled             bool       `json:"enabled"`
	Open                bool       `json:"open"`
	LaunchedFromSidebar bool       `json:"launched_from_sidebar,omitempty"`
	Step                WizardStep `json:"step"`
	Index               int        `json:"step_index"` // 1..4

	// Step 1: Program & chat
	ProgramID   string         `json:"program_id,omitempty"`
	ProgramName string         `json:"program_name,omitempty"`
	ChatMode    WizardChatMode `json:"chat_mode,omitempty"`
	ChatID      string         `json:"chat_id,omitempty"`
	ChatTitle   string         `json:"chat_title,omitempty"`
	SessionID   string         `json:"session_id,omitempty"`
	PID         string         `json:"pid,omitempty"`

	// Step 2: Mesh
	AvailableMeshes    []WizardMeshOption `json:"available_meshes,omitempty"`
	MeshID             string             `json:"mesh_id,omitempty"`
	MeshName           string             `json:"mesh_name,omitempty"`
	MeshNameInput      string             `json:"mesh_name_input,omitempty"`
	MeshNameNormalized bool               `json:"mesh_name_normalized,omitempty"`
	CreateNewMesh      bool               `json:"create_new_mesh,omitempty"`
	CellName           string             `json:"cell_name,omitempty"`
	PermissionSummary  []string           `json:"permission_summary,omitempty"`
	PermissionNote     string             `json:"permission_note,omitempty"`

	// Step 3: Approve & wait
	WaitKind          WizardWaitKind `json:"wait_kind,omitempty"`
	WaitMessage       string         `json:"wait_message,omitempty"`
	WaitDetail        string         `json:"wait_detail,omitempty"`
	BrowserOpenCount  int            `json:"browser_open_count"`
	ApprovalOpen      bool           `json:"approval_open,omitempty"`
	ApprovalCode      string         `json:"approval_code,omitempty"`
	PendingRequestID  string         `json:"pending_request_id,omitempty"`
	VerifyURL         string         `json:"verify_url,omitempty"`
	LastStateChangeAt string         `json:"last_state_change_at,omitempty"`
	Error             string         `json:"error,omitempty"`

	// Step 4: Connected — asked in this chat
	Connected               bool         `json:"connected"`
	OnlineChecked           bool         `json:"online_checked,omitempty"`
	StartFailed             bool         `json:"start_failed,omitempty"`
	StartError              string       `json:"start_error,omitempty"`
	AutoSendKnown           bool         `json:"auto_send_known,omitempty"`
	AutoSend                bool         `json:"auto_send,omitempty"`
	PullOnlyHarness         bool         `json:"pull_only_harness,omitempty"`
	PullOnlyNotice          string       `json:"pull_only_notice,omitempty"`
	Peers                   []WizardPeer `json:"peers,omitempty"`
	AskLabel                string       `json:"ask_label,omitempty"`
	DefaultFirstQuestion    string       `json:"default_first_question,omitempty"`
	ToolCalled              bool         `json:"tool_called,omitempty"`
	ToolName                string       `json:"tool_name,omitempty"`
	FirstCellAlone          bool         `json:"first_cell_alone,omitempty"`
	HelloTargetPeer         string       `json:"hello_target_peer,omitempty"`
	MessageRoute            string       `json:"message_route,omitempty"`
	MeshMessageID           string       `json:"mesh_message_id,omitempty"`
	MessageError            string       `json:"message_error,omitempty"`
	FirstMessage            string       `json:"first_message,omitempty"`
	FirstMessageSentAt      string       `json:"first_message_sent_at,omitempty"`
	FirstMessageDelivered   bool         `json:"first_message_delivered,omitempty"`
	FirstMessageDeliveredAt string       `json:"first_message_delivered_at,omitempty"`
	FirstAnswer             string       `json:"first_answer,omitempty"`
	FirstAnswerReceived     bool         `json:"first_answer_received,omitempty"`
	FirstAnswerAt           string       `json:"first_answer_at,omitempty"`

	Actions WizardActions `json:"actions"`
}

// WizardApproveDisplayURL returns a compact verification address (host + path) without long query strings.
func WizardApproveDisplayURL(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "/meshes/claim"
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		if idx := strings.IndexAny(s, "?#"); idx >= 0 {
			return s[:idx]
		}
		return s
	}
	path := u.Path
	if path == "" {
		path = "/meshes/claim"
	}
	return u.Host + path
}

// WizardApproveOpenURL attaches user_code as a query parameter when present so the browser opens with the code in view.
func WizardApproveOpenURL(rawURL, userCode string) string {
	s := strings.TrimSpace(rawURL)
	code := strings.TrimSpace(userCode)
	if s == "" || code == "" {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	q := u.Query()
	if q.Get("user_code") == "" {
		q.Set("user_code", code)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// WizardMeshMessageResult holds the receipt returned by a real mesh send.
type WizardMeshMessageResult struct {
	MessageID   string
	Delivered   bool
	DeliveredAt string
	Reply       string
	ReplyAt     string
}

var (
	// sendWizardMeshMessageFn is an optional test hook for Step 4's first-message route.
	// In production the window never sends mesh messages directly — it asks the chat itself to send.
	sendWizardMeshMessageFn func(ctx context.Context, runner *status.ActionRunner, meshID, fromCell, toCell, text string) (WizardMeshMessageResult, error)

	// startWizardCellFn starts a real cell through the UI backend after approval.
	startWizardCellFn = func(u *UI, meshID, cellName string) status.ActionResult {
		if u == nil {
			return status.ActionResult{OK: false, Status: status.ActionStatusError, Summary: "desktop backend is not ready"}
		}
		return u.AttachToMesh(meshID, cellName)
	}
)

// AddCellWizardEnabled returns true unless A4SX_ADD_CELL_WIZARD is explicitly set to 0/false/off/no.
func AddCellWizardEnabled() bool {
	return !isSwitchOff(os.Getenv(EnvAddCellWizard))
}

func isSwitchOff(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "false", "off", "no":
		return true
	default:
		return false
	}
}

// WithdrawFunc withdraws an open browser approval request when the user backs out or cancels.
type WithdrawFunc func(code string)

// NormalizeWizardMeshName trims surrounding whitespace and lowercases a mesh name.
// It never rejects capitalized names; changed is true when lowercasing altered the trimmed input.
func NormalizeWizardMeshName(raw string) (normalized string, changed bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	return lower, lower != trimmed
}

// AddCellWizard is a concurrency-safe state machine for the guided "Add a cell" flow.
type AddCellWizard struct {
	mu         sync.Mutex
	enabled    bool
	nowFn      func() time.Time
	withdrawFn WithdrawFunc
	ui         *UI
	meshes     []WizardMeshOption
	state      AddCellWizardState
}

// NewAddCellWizard constructs a wizard with the given feature-switch state.
func NewAddCellWizard(enabled bool) *AddCellWizard {
	w := &AddCellWizard{
		enabled: enabled,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
	w.resetLocked()
	return w
}

// NewWiredAddCellWizard constructs a wizard wired directly to the real UI backend methods
// (OpenChats, CreateMesh, AddOpenChat, WithdrawMeshRequest).
func NewWiredAddCellWizard(u *UI, enabled bool) *AddCellWizard {
	w := NewAddCellWizard(enabled)
	w.AttachUI(u)
	return w
}

// AttachUI wires the wizard to the existing UI methods so no duplicate claim implementation exists.
func (w *AddCellWizard) AttachUI(u *UI) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ui = u
}

// SetWithdrawFunc registers a hook called once whenever an open approval request is withdrawn
// by Back or Cancel.
func (w *AddCellWizard) SetWithdrawFunc(fn WithdrawFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.withdrawFn = fn
}

// SetChatTarget records the real PID and session ID for the selected chat so ClaimWithUI can
// delegate directly to UI.AddOpenChat.
func (w *AddCellWizard) SetChatTarget(pid, sessionID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.PID = strings.TrimSpace(pid)
	w.state.SessionID = strings.TrimSpace(sessionID)
}

// PreviewMeshName lowercases a typed mesh name and records both the original input and normalized
// result so Step 2 visibly shows the lowercase name before the user continues.
func (w *AddCellWizard) PreviewMeshName(raw string) AddCellWizardState {
	w.mu.Lock()
	defer w.mu.Unlock()
	trimmed := strings.TrimSpace(raw)
	norm, changed := NormalizeWizardMeshName(trimmed)
	w.state.MeshNameInput = trimmed
	w.state.MeshName = norm
	w.state.MeshNameNormalized = changed
	w.state.CreateNewMesh = norm != ""
	if norm != "" {
		w.state.MeshID = ""
		w.state.PermissionSummary = defaultPlainPermissions(norm)
		w.state.Actions.CanNext = true
	}
	w.state.Error = ""
	w.touchLocked()
	return cloneWizardState(w.state)
}

// SetMeshes configures the existing meshes available in Step 2.
// When exactly one mesh exists, Step 2 pre-selects it automatically.
func (w *AddCellWizard) SetMeshes(meshes []WizardMeshOption) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.meshes = append([]WizardMeshOption(nil), meshes...)
	w.state.AvailableMeshes = append([]WizardMeshOption(nil), meshes...)
	if w.state.Step == WizardStepMesh && w.state.MeshID == "" && !w.state.CreateNewMesh {
		w.maybeAutoSelectSingleMeshLocked()
	}
}

func (w *AddCellWizard) resetLocked() {
	w.state = AddCellWizardState{
		Enabled:         w.enabled,
		Open:            false,
		Step:            WizardStepProgramChat,
		Index:           1,
		AvailableMeshes: append([]WizardMeshOption(nil), w.meshes...),
		Actions:         WizardActions{CanCancel: true},
	}
}

// State returns a snapshot copy of the current wizard state.
func (w *AddCellWizard) State() AddCellWizardState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return cloneWizardState(w.state)
}

func cloneWizardState(s AddCellWizardState) AddCellWizardState {
	if s.AvailableMeshes != nil {
		s.AvailableMeshes = append([]WizardMeshOption(nil), s.AvailableMeshes...)
	}
	if s.PermissionSummary != nil {
		s.PermissionSummary = append([]string(nil), s.PermissionSummary...)
	}
	if s.Peers != nil {
		s.Peers = append([]WizardPeer(nil), s.Peers...)
	}
	return s
}

func (w *AddCellWizard) touchLocked() {
	w.state.LastStateChangeAt = w.nowFn().Format(time.RFC3339)
}

func (w *AddCellWizard) requireEnabledLocked() error {
	if !w.enabled {
		return errors.New("add-a-cell wizard is turned off")
	}
	return nil
}

// takePendingWithdrawalLocked atomically clears ApprovalOpen and returns the withdraw callback + code
// so the caller invokes it outside w.mu (avoiding deadlocks) and strictly once per open request.
// When wired to *UI and no custom withdrawFn is set, it invokes UI.WithdrawMeshRequest directly.
func (w *AddCellWizard) takePendingWithdrawalLocked() (WithdrawFunc, string) {
	if !w.state.ApprovalOpen {
		return nil, ""
	}
	code := strings.TrimSpace(w.state.ApprovalCode)
	reqID := strings.TrimSpace(w.state.PendingRequestID)
	meshID := strings.TrimSpace(w.state.MeshID)
	w.state.ApprovalOpen = false
	if w.withdrawFn != nil {
		return w.withdrawFn, code
	}
	// Only a join request (jrq_…) can be withdrawn, not the sign-in code.
	if w.ui != nil && meshID != "" && strings.HasPrefix(reqID, "jrq_") {
		u := w.ui
		return func(_ string) {
			_ = u.WithdrawMeshRequest(meshID, reqID)
		}, reqID
	}
	return nil, ""
}

func (w *AddCellWizard) maybeAutoSelectSingleMeshLocked() {
	if len(w.meshes) != 1 {
		w.state.PermissionNote = defaultPermissionNote(w.state.ProgramName)
		return
	}
	m := w.meshes[0]
	w.state.MeshID = m.ID
	w.state.MeshName = m.Name
	w.state.CreateNewMesh = false
	if strings.TrimSpace(w.state.CellName) == "" && w.state.ProgramID != "" {
		w.state.CellName = w.state.ProgramID + "-cell"
	}
	w.state.PermissionSummary = defaultPlainPermissions(m.Name)
	w.state.PermissionNote = defaultPermissionNote(w.state.ProgramName)
	w.state.Actions.CanNext = true
}

// Start opens the wizard at Step 1 (Choose program & chat).
func (w *AddCellWizard) Start() (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	w.resetLocked()
	w.state.Open = true
	w.state.Step = WizardStepProgramChat
	w.state.Index = 1
	w.state.Actions = WizardActions{CanCancel: true}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// StartFromSidebar opens the wizard directly at Step 2 with the sidebar program and chat pre-filled.
// If only one mesh exists, it is also auto-selected so the user can review and continue immediately.
func (w *AddCellWizard) StartFromSidebar(programID, chatID, chatTitle string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	opt, ok := findWizardProgram(programID)
	if !ok {
		return cloneWizardState(w.state), errors.New("please choose one of the supported programs")
	}
	if strings.TrimSpace(chatID) == "" {
		return cloneWizardState(w.state), errors.New("please choose an open chat to attach")
	}
	w.resetLocked()
	w.state.Open = true
	w.state.LaunchedFromSidebar = true
	w.state.ProgramID = opt.ID
	w.state.ProgramName = opt.Name
	w.state.ChatMode = WizardChatModeOpen
	w.state.PullOnlyHarness = opt.PullOnly
	w.state.PullOnlyNotice = pullOnlyNotice(opt.ID, WizardChatModeOpen)
	w.state.ChatID = strings.TrimSpace(chatID)
	w.state.ChatTitle = strings.TrimSpace(chatTitle)
	w.state.Step = WizardStepMesh
	w.state.Index = 2
	w.state.Actions = WizardActions{CanBack: true, CanNext: false, CanCancel: true}
	w.state.PermissionNote = defaultPermissionNote(opt.Name)
	w.maybeAutoSelectSingleMeshLocked()
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// Cancel closes and resets the wizard from any step without leaving partial state.
// If an approval request is open, it is withdrawn exactly once.
func (w *AddCellWizard) Cancel() AddCellWizardState {
	w.mu.Lock()
	fn, code := w.takePendingWithdrawalLocked()
	w.resetLocked()
	w.touchLocked()
	st := cloneWizardState(w.state)
	w.mu.Unlock()

	if fn != nil {
		fn(code)
	}
	return st
}

// SelectProgramChat completes Step 1 and advances to Step 2.
// If only one mesh exists, it is auto-selected on Step 2.
func (w *AddCellWizard) SelectProgramChat(programID string, mode WizardChatMode, chatID, chatTitle string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	if !w.state.Open {
		w.state.Open = true
	}
	opt, ok := findWizardProgram(programID)
	if !ok {
		return cloneWizardState(w.state), errors.New("please choose one of the supported programs")
	}
	if mode == "" {
		mode = WizardChatModeOpen
	}
	if !opt.SupportsNewChat && mode == WizardChatModeNew {
		if opt.PullOnly {
			return cloneWizardState(w.state), errors.New(opt.Name + " is pull-only and reads messages when you ask. Attach an open " + opt.Name + " chat instead.")
		}
		return cloneWizardState(w.state), errors.New(opt.Name + " works by attaching a running window")
	}
	if mode == WizardChatModeOpen && strings.TrimSpace(chatID) == "" {
		return cloneWizardState(w.state), errors.New("please choose an open chat to attach")
	}
	w.state.ProgramID = opt.ID
	w.state.ProgramName = opt.Name
	w.state.ChatMode = mode
	w.state.PullOnlyHarness = opt.PullOnly
	w.state.PullOnlyNotice = pullOnlyNotice(opt.ID, mode)
	w.state.ChatID = strings.TrimSpace(chatID)
	if mode == WizardChatModeNew && strings.TrimSpace(chatTitle) == "" {
		chatTitle = "New chat in " + opt.Name
	}
	w.state.ChatTitle = strings.TrimSpace(chatTitle)
	w.state.Step = WizardStepMesh
	w.state.Index = 2
	w.state.WaitKind = WizardWaitNone
	w.state.WaitMessage = ""
	w.state.WaitDetail = ""
	w.state.PermissionNote = defaultPermissionNote(opt.Name)
	w.state.Actions = WizardActions{CanBack: true, CanNext: false, CanCancel: true}
	w.maybeAutoSelectSingleMeshLocked()
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// SelectMesh completes Step 2, normalizes capitalized mesh names to lowercase visibly,
// validates the cell name, sets plain-language permissions, and prepares Step 3.
func (w *AddCellWizard) SelectMesh(meshID, meshName string, createNew bool, cellName string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	if !w.state.Open || w.state.ProgramID == "" {
		return cloneWizardState(w.state), errors.New("choose a program and chat first")
	}
	rawName := strings.TrimSpace(meshName)
	name, changed := NormalizeWizardMeshName(rawName)
	if name == "" {
		if createNew {
			return cloneWizardState(w.state), errors.New("give your new mesh a short name")
		}
		return cloneWizardState(w.state), errors.New("choose a mesh to join")
	}
	cName := strings.ToLower(strings.TrimSpace(cellName))
	var existingCells []string
	if !createNew && w.ui != nil {
		var err error
		existingCells, err = w.ui.cellNamesInMeshChecked(strings.TrimSpace(meshID))
		if err != nil {
			w.state.Error = status.TextCouldntCheckCellsRetry
			return cloneWizardState(w.state), errors.New(w.state.Error)
		}
	}
	if cName == "" {
		cName = status.NextFreeCellName(existingCells, w.state.ProgramID+"-cell")
	}
	if err := status.ValidateNewCellName(cName); err != nil {
		w.state.Error = err.Error()
		return cloneWizardState(w.state), errors.New(w.state.Error)
	}
	if !createNew && status.CellNameExistsInList(existingCells, cName) {
		w.state.Error = status.TextCellNameTakenDetail
		return cloneWizardState(w.state), errors.New(w.state.Error)
	}
	w.state.MeshID = strings.TrimSpace(meshID)
	if createNew {
		w.state.MeshID = ""
	}
	w.state.MeshNameInput = rawName
	w.state.MeshName = name
	w.state.MeshNameNormalized = changed
	w.state.CreateNewMesh = createNew
	w.state.CellName = cName
	w.state.Error = ""
	w.state.PermissionSummary = defaultPlainPermissions(name)
	w.state.PermissionNote = defaultPermissionNote(w.state.ProgramName)
	w.state.Step = WizardStepApproveWait
	w.state.Index = 3
	w.state.BrowserOpenCount = 0
	w.state.WaitKind = WizardWaitBrowserApproval
	w.state.WaitMessage = "Waiting for you to approve this cell in your browser."
	w.state.WaitDetail = "Type this code in your browser to confirm joining \"" + name + "\"."
	w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: true, CanRetry: false, CanCancel: true}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// ClaimWithUI executes the real "+ Add a chat" backend flow via the attached *UI:
//   - If CreateNewMesh is true and MeshID is empty, calls UI.CreateMesh(normalizedMeshName, "", "").
//   - Calls UI.AddOpenChat(pid, sessionID, harness, meshID, cellName).
//   - Moves to Step 3 (browser approval) when PendingApproval/approve_in_browser, or Step 4 when Added.
func (w *AddCellWizard) ClaimWithUI() (status.AddChatResult, AddCellWizardState, error) {
	w.mu.Lock()
	if err := w.requireEnabledLocked(); err != nil {
		st := cloneWizardState(w.state)
		w.mu.Unlock()
		return status.AddChatResult{}, st, err
	}
	u := w.ui
	meshID := w.state.MeshID
	meshName := w.state.MeshName
	createNew := w.state.CreateNewMesh
	cellName := w.state.CellName
	harness := w.state.ProgramID
	pid := w.state.PID
	sessionID := w.state.SessionID
	if sessionID == "" {
		sessionID = w.state.ChatID
	}
	w.mu.Unlock()

	if u == nil {
		return status.AddChatResult{}, w.State(), errors.New("wizard is not connected to the desktop backend")
	}

	if createNew && meshID == "" {
		normName, _ := NormalizeWizardMeshName(meshName)
		cm := u.CreateMesh(normName, "", "")
		if !cm.OK {
			msg := strings.TrimSpace(cm.Summary)
			if msg == "" {
				msg = strings.TrimSpace(cm.Error)
			}
			if msg == "" {
				msg = "could not create mesh"
			}
			st, _ := w.MarkWaitState(WizardWaitConnectFailed)
			return status.AddChatResult{OK: false, Error: msg, Summary: msg}, st, errors.New(msg)
		}
		if cm.Data != nil {
			if id, ok := cm.Data["mesh_id"].(string); ok && strings.TrimSpace(id) != "" {
				meshID = strings.TrimSpace(id)
			}
			if id, ok := cm.Data["id"].(string); ok && meshID == "" && strings.TrimSpace(id) != "" {
				meshID = strings.TrimSpace(id)
			}
		}
		if meshID == "" {
			meshID = normName
		}
		w.mu.Lock()
		w.state.MeshID = meshID
		w.state.MeshName = normName
		w.mu.Unlock()
	}

	res := u.AddOpenChat(pid, sessionID, harness, meshID, cellName)
	if res.PendingApproval || res.Status == status.ActionStatusApproveInBrowser {
		code := strings.TrimSpace(res.UserCode)
		if code == "" {
			code = strings.TrimSpace(res.ConfirmationCode)
		}
		w.mu.Lock()
		if strings.TrimSpace(res.ConfirmationCode) != "" {
			w.state.PendingRequestID = strings.TrimSpace(res.ConfirmationCode)
		}
		if strings.TrimSpace(res.CellName) != "" {
			w.state.CellName = strings.TrimSpace(res.CellName)
		}
		w.state.Step = WizardStepApproveWait
		w.state.Index = 3
		w.mu.Unlock()
		_, st, err := w.BeginBrowserApproval(code, res.VerifyURL)
		return res, st, err
	}
	if res.OK && res.Added {
		cName := strings.TrimSpace(res.CellName)
		if cName == "" {
			cName = cellName
		}
		w.mu.Lock()
		w.state.CellName = cName
		w.mu.Unlock()
		online, checkErr := u.currentCellOnline(cName, meshID, "")
		if !online && checkErr == "" {
			_ = startWizardCellFn(u, meshID, cName)
			online, checkErr = u.currentCellOnline(cName, meshID, "")
		}
		if !online {
			msg := "Could not confirm " + cName + " is online."
			if checkErr != "" {
				msg = checkErr
			}
			st, _ := w.MarkStartFailed(msg)
			return res, st, errors.New(msg)
		}
		st, err := w.MarkConnectedChecked(online, []WizardPeer{{Name: cName, Online: true, Self: true}})
		return res, st, err
	}
	msg := strings.TrimSpace(res.Summary)
	if msg == "" {
		msg = strings.TrimSpace(res.Error)
	}
	if msg == "" {
		msg = "could not connect cell"
	}
	w.mu.Lock()
	w.state.Error = msg
	w.mu.Unlock()
	st, _ := w.MarkWaitState(WizardWaitConnectFailed)
	return res, st, errors.New(msg)
}

// BeginBrowserApproval opens the browser approval page once for the current attempt.
// Subsequent calls during the same waiting attempt do not increment BrowserOpenCount.
func (w *AddCellWizard) BeginBrowserApproval(code, verifyURL string) (openedNow bool, state AddCellWizardState, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return false, cloneWizardState(w.state), err
	}
	if w.state.Step != WizardStepApproveWait {
		return false, cloneWizardState(w.state), errors.New("choose a mesh before approving")
	}
	if code != "" {
		w.state.ApprovalCode = strings.TrimSpace(code)
	}
	if verifyURL != "" {
		w.state.VerifyURL = strings.TrimSpace(verifyURL)
	}
	w.state.ApprovalOpen = true
	w.state.WaitKind = WizardWaitBrowserApproval
	w.state.WaitMessage = "Waiting for you to approve this cell in your browser."
	w.state.WaitDetail = "Type this code in your browser. This screen updates automatically once you approve."
	w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: true, CanRetry: false, CanCancel: true}
	if w.state.BrowserOpenCount == 0 {
		w.state.BrowserOpenCount = 1
		openedNow = true
	}
	w.touchLocked()
	return openedNow, cloneWizardState(w.state), nil
}

// MarkWaitState updates Step 3 (or Step 4 reply wait) with a clear plain-language status and recovery buttons.
func (w *AddCellWizard) MarkWaitState(kind WizardWaitKind) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	prog := w.state.ProgramName
	if prog == "" {
		prog = "your program"
	}
	cell := w.state.CellName
	if cell == "" {
		cell = "your new cell"
	}
	switch kind {
	case WizardWaitBrowserApproval:
		w.state.WaitKind = kind
		w.state.WaitMessage = "Waiting for you to approve this cell in your browser."
		w.state.WaitDetail = "Type this code in your browser. This screen updates automatically once you approve."
		w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: true, CanRetry: false, CanCancel: true}
	case WizardWaitProgramReady:
		w.state.ApprovalOpen = false
		w.state.WaitKind = kind
		w.state.WaitMessage = "Approved! Waiting for " + prog + " to finish connecting."
		w.state.WaitDetail = "This usually takes a few seconds. You can cancel anytime."
		w.state.Actions = WizardActions{CanBack: false, CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true}
	case WizardWaitApprovalTimeout:
		w.state.ApprovalOpen = false
		w.state.WaitKind = kind
		w.state.WaitMessage = "The approval request expired before you finished."
		w.state.WaitDetail = "Nothing was added yet. Choose Try again to open a fresh approval page."
		w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true}
	case WizardWaitApprovalDenied:
		w.state.ApprovalOpen = false
		w.state.WaitKind = kind
		w.state.WaitMessage = "Approval was declined. Nothing was added."
		w.state.WaitDetail = "You can try again or go back to pick a different mesh."
		w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true}
	case WizardWaitBrowserFailed:
		w.state.WaitKind = kind
		w.state.WaitMessage = "Could not open your browser automatically."
		w.state.WaitDetail = "Use the approval link shown here, or choose Try again."
		w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true}
	case WizardWaitConnectFailed, WizardWaitStartFailed:
		w.state.ApprovalOpen = false
		w.state.WaitKind = kind
		w.state.WaitMessage = "Could not finish connecting " + prog + "."
		w.state.WaitDetail = "Check that the chat is still open, then choose Start again or pick another chat."
		w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true}
	case WizardWaitFirstAnswer:
		w.state.WaitKind = kind
		w.state.WaitMessage = "Message sent — waiting for " + cell + " to reply."
		w.state.WaitDetail = "The answer will appear right here as soon as it arrives."
		w.state.Actions = WizardActions{CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true, CanDone: true}
	default:
		return cloneWizardState(w.state), errors.New("unknown waiting state")
	}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// Retry resets the current failed/timed-out approval attempt so the browser can be opened again once.
func (w *AddCellWizard) Retry() (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	switch w.state.Step {
	case WizardStepApproveWait:
		w.state.BrowserOpenCount = 0
		w.state.ApprovalOpen = false
		w.state.WaitKind = WizardWaitBrowserApproval
		w.state.WaitMessage = "Waiting for you to approve this cell in your browser."
		w.state.WaitDetail = "Type this code in your browser to confirm joining \"" + w.state.MeshName + "\"."
		w.state.Actions = WizardActions{CanBack: true, CanOpenBrowserAgain: true, CanRetry: false, CanCancel: true}
		w.touchLocked()
		return cloneWizardState(w.state), nil
	case WizardStepConnected:
		if w.state.FirstMessage != "" && !w.state.FirstAnswerReceived {
			w.state.WaitKind = WizardWaitFirstAnswer
			w.state.WaitMessage = "Message sent — waiting for " + w.state.CellName + " to reply."
			w.state.WaitDetail = "The answer will appear right here as soon as it arrives."
			w.state.Actions = WizardActions{CanOpenBrowserAgain: false, CanRetry: true, CanCancel: true, CanDone: true}
			w.touchLocked()
			return cloneWizardState(w.state), nil
		}
		return cloneWizardState(w.state), nil
	default:
		return cloneWizardState(w.state), errors.New("nothing to retry on this step")
	}
}

// Back moves one step backward when allowed.
// If leaving Step 3 with an open approval request, it withdraws the request exactly once.
func (w *AddCellWizard) Back() (AddCellWizardState, error) {
	w.mu.Lock()
	if err := w.requireEnabledLocked(); err != nil {
		st := cloneWizardState(w.state)
		w.mu.Unlock()
		return st, err
	}
	var fn WithdrawFunc
	var code string
	switch w.state.Step {
	case WizardStepMesh:
		w.state.Step = WizardStepProgramChat
		w.state.Index = 1
		w.state.Actions = WizardActions{CanCancel: true}
	case WizardStepApproveWait:
		fn, code = w.takePendingWithdrawalLocked()
		w.state.Step = WizardStepMesh
		w.state.Index = 2
		w.state.BrowserOpenCount = 0
		w.state.WaitKind = WizardWaitNone
		w.state.WaitMessage = ""
		w.state.WaitDetail = ""
		w.state.Actions = WizardActions{CanBack: true, CanNext: w.state.MeshName != "", CanCancel: true}
	default:
		st := cloneWizardState(w.state)
		w.mu.Unlock()
		return st, errors.New("cannot go back from this step")
	}
	w.touchLocked()
	st := cloneWizardState(w.state)
	w.mu.Unlock()

	if fn != nil {
		fn(code)
	}
	return st, nil
}

// MarkConnected advances from Step 3 to Step 4 with the connected peer list.
func (w *AddCellWizard) MarkConnected(peers []WizardPeer) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	w.state.Step = WizardStepConnected
	w.state.Index = 4
	w.state.Connected = true
	w.state.StartFailed = false
	w.state.StartError = ""
	w.state.ApprovalOpen = false
	w.state.WaitKind = WizardWaitNone
	w.state.WaitMessage = ""
	w.state.WaitDetail = ""
	w.state.Peers = append([]WizardPeer(nil), peers...)
	w.state.PullOnlyHarness = isWizardProgramPullOnly(w.state.ProgramID)
	w.state.PullOnlyNotice = pullOnlyNotice(w.state.ProgramID, w.state.ChatMode)
	w.state.AskLabel = defaultAskLabel
	w.state.DefaultFirstQuestion = defaultFirstQuestion(w.state.MeshName)
	w.state.MessageRoute = defaultAskLabel
	w.state.HelloTargetPeer = firstOtherOnlinePeer(w.state.CellName, peers)
	w.state.FirstCellAlone = isFirstCellAlone(w.state.CellName, peers, w.state.FirstAnswer)
	w.state.Actions = WizardActions{CanCancel: false, CanDone: true}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// MarkConnectedChecked only marks Step 4 as connected when cellOnline is strictly true
// (matching the left-tree green dot online check). Otherwise it records an honest start failure.
func (w *AddCellWizard) MarkConnectedChecked(cellOnline bool, peers []WizardPeer) (AddCellWizardState, error) {
	if !cellOnline {
		return w.MarkStartFailed("The cell did not come online yet. Click Start again to try once more.")
	}
	st, err := w.MarkConnected(peers)
	if err != nil {
		return st, err
	}
	w.mu.Lock()
	w.state.OnlineChecked = true
	st = cloneWizardState(w.state)
	w.mu.Unlock()
	return st, nil
}

// MarkStartFailed puts Step 4 into an honest failure state with a Start again button — never a green connected box.
func (w *AddCellWizard) MarkStartFailed(reason string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = "Could not start this cell."
	}
	w.state.Step = WizardStepConnected
	w.state.Index = 4
	w.state.Connected = false
	w.state.OnlineChecked = true
	w.state.StartFailed = true
	w.state.StartError = msg
	w.state.ApprovalOpen = false
	w.state.WaitKind = WizardWaitStartFailed
	w.state.WaitMessage = msg
	w.state.WaitDetail = "Click Start again to try starting this cell."
	w.state.Peers = nil
	w.state.Actions = WizardActions{CanRetry: true, CanCancel: true, CanDone: false}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// StartCellWithUI starts the cell via the attached *UI and checks online status with the same
// left-tree green-dot check (UI.currentCellOnline). Never reports Connected unless online is true.
func (w *AddCellWizard) StartCellWithUI() (AddCellWizardState, error) {
	w.mu.Lock()
	if err := w.requireEnabledLocked(); err != nil {
		st := cloneWizardState(w.state)
		w.mu.Unlock()
		return st, err
	}
	u := w.ui
	meshID := w.state.MeshID
	cellName := w.state.CellName
	w.mu.Unlock()

	if u == nil {
		return w.MarkStartFailed("Desktop backend is not ready.")
	}
	if strings.TrimSpace(cellName) == "" {
		return w.MarkStartFailed("No cell name to start.")
	}
	online, checkErr := u.currentCellOnline(cellName, meshID, "")
	if online {
		return w.MarkConnectedChecked(true, []WizardPeer{{Name: cellName, Online: true, Self: true}})
	}
	if checkErr != "" {
		return w.MarkStartFailed(checkErr)
	}
	res := startWizardCellFn(u, meshID, cellName)
	if !res.OK && res.Status != status.ActionStatusApproveInBrowser {
		msg := strings.TrimSpace(res.Summary)
		if msg == "" {
			msg = strings.TrimSpace(res.Error)
		}
		if msg == "" {
			msg = "Could not start " + cellName + "."
		}
		return w.MarkStartFailed(msg)
	}
	online, checkErr = u.currentCellOnline(cellName, meshID, "")
	if !online {
		msg := cellName + " started, but is not online yet."
		if checkErr != "" {
			msg = checkErr
		}
		return w.MarkStartFailed(msg)
	}
	return w.MarkConnectedChecked(true, []WizardPeer{{Name: cellName, Online: true, Self: true}})
}

// SendFirstMessageViaMesh records Step 4's first message asked in this chat.
// In production sendWizardMeshMessageFn is nil because the window never direct-sends;
// the chat itself sends through its real mesh proxy and receipts update state honestly.
func (w *AddCellWizard) SendFirstMessageViaMesh(text string) (AddCellWizardState, error) {
	st, err := w.SendFirstMessage(text)
	if err != nil {
		return st, err
	}
	if sendWizardMeshMessageFn == nil {
		return st, nil
	}
	w.mu.Lock()
	u := w.ui
	meshID := w.state.MeshID
	cellName := w.state.CellName
	w.mu.Unlock()

	var runner *status.ActionRunner
	if u != nil {
		runner = u.actionRunner()
	}
	res, sendErr := sendWizardMeshMessageFn(context.Background(), runner, meshID, "", cellName, st.FirstMessage)
	if sendErr != nil {
		w.mu.Lock()
		w.state.MessageError = sendErr.Error()
		w.state.WaitKind = WizardWaitNone
		w.state.WaitMessage = ""
		w.state.WaitDetail = ""
		w.state.Actions = WizardActions{CanRetry: true, CanDone: true}
		w.touchLocked()
		out := cloneWizardState(w.state)
		w.mu.Unlock()
		return out, sendErr
	}
	w.mu.Lock()
	w.state.MessageError = ""
	w.state.MeshMessageID = strings.TrimSpace(res.MessageID)
	if res.Delivered {
		w.state.FirstMessageDelivered = true
		if strings.TrimSpace(res.DeliveredAt) != "" {
			w.state.FirstMessageDeliveredAt = strings.TrimSpace(res.DeliveredAt)
		} else {
			w.state.FirstMessageDeliveredAt = w.nowFn().Format(time.RFC3339)
		}
	}
	if strings.TrimSpace(res.Reply) != "" {
		w.state.FirstAnswer = strings.TrimSpace(res.Reply)
		w.state.FirstAnswerReceived = true
		if strings.TrimSpace(res.ReplyAt) != "" {
			w.state.FirstAnswerAt = strings.TrimSpace(res.ReplyAt)
		} else {
			w.state.FirstAnswerAt = w.nowFn().Format(time.RFC3339)
		}
		w.state.WaitKind = WizardWaitNone
		w.state.WaitMessage = ""
		w.state.WaitDetail = ""
		w.state.Actions = WizardActions{CanDone: true}
	}
	w.touchLocked()
	out := cloneWizardState(w.state)
	w.mu.Unlock()
	return out, nil
}

// SendFirstMessage records the inline first message sent in Step 4 and enters waiting_first_answer.
// Delivery and answer remain distinct states with their own timestamps.
func (w *AddCellWizard) SendFirstMessage(text string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	if !w.state.Connected || w.state.Step != WizardStepConnected {
		return cloneWizardState(w.state), errors.New("wait until the cell is connected before sending a message")
	}
	msg := strings.TrimSpace(text)
	if msg == "" {
		return cloneWizardState(w.state), errors.New("type a short message first")
	}
	w.state.FirstMessage = msg
	w.state.FirstMessageSentAt = w.nowFn().Format(time.RFC3339)
	w.state.FirstMessageDelivered = false
	w.state.FirstMessageDeliveredAt = ""
	w.state.FirstAnswer = ""
	w.state.FirstAnswerReceived = false
	w.state.FirstAnswerAt = ""
	w.state.ToolCalled = false
	w.state.ToolName = ""
	w.state.AskLabel = defaultAskLabel
	w.state.DefaultFirstQuestion = defaultFirstQuestion(w.state.MeshName)
	w.state.MessageRoute = defaultAskLabel
	w.state.WaitKind = WizardWaitFirstAnswer
	w.state.WaitMessage = "Asked in this chat — waiting for " + w.state.CellName + " to answer."
	w.state.WaitDetail = "The answer will appear right here as soon as it arrives."
	w.state.Actions = WizardActions{CanRetry: true, CanDone: true}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// MarkFirstMessageDelivered records that the first message was delivered to the cell,
// distinct from receiving an answer.
func (w *AddCellWizard) MarkFirstMessageDelivered() (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	if !w.state.Connected || w.state.Step != WizardStepConnected || w.state.FirstMessage == "" {
		return cloneWizardState(w.state), errors.New("send a message first")
	}
	w.state.FirstMessageDelivered = true
	w.state.FirstMessageDeliveredAt = w.nowFn().Format(time.RFC3339)
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// MarkToolCalled records that the chat genuinely invoked an a4sx tool (e.g. a4sx_mesh_list_peers).
func (w *AddCellWizard) MarkToolCalled(toolName string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	if !w.state.Connected || w.state.Step != WizardStepConnected {
		return cloneWizardState(w.state), errors.New("cell is not connected yet")
	}
	name := strings.TrimSpace(toolName)
	if name == "" {
		name = "a4sx_mesh_list_peers"
	}
	w.state.ToolCalled = true
	w.state.ToolName = name
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

// ReceiveFirstAnswer displays the first reply inline inside Step 4.
// It records Answered as its own timestamped state separate from Delivered.
func (w *AddCellWizard) ReceiveFirstAnswer(reply string) (AddCellWizardState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.requireEnabledLocked(); err != nil {
		return cloneWizardState(w.state), err
	}
	if !w.state.Connected || w.state.Step != WizardStepConnected {
		return cloneWizardState(w.state), errors.New("not waiting for a reply right now")
	}
	w.state.FirstAnswer = strings.TrimSpace(reply)
	w.state.FirstAnswerReceived = true
	w.state.FirstAnswerAt = w.nowFn().Format(time.RFC3339)
	w.state.FirstCellAlone = isFirstCellAlone(w.state.CellName, w.state.Peers, w.state.FirstAnswer)
	w.state.WaitKind = WizardWaitNone
	w.state.WaitMessage = ""
	w.state.WaitDetail = ""
	w.state.Actions = WizardActions{CanDone: true}
	w.touchLocked()
	return cloneWizardState(w.state), nil
}

func findWizardProgram(id string) (WizardProgramOption, bool) {
	target := strings.ToLower(strings.TrimSpace(id))
	for _, p := range DefaultWizardPrograms() {
		if p.ID == target {
			return p, true
		}
	}
	return WizardProgramOption{}, false
}

func defaultPlainPermissions(meshName string) []string {
	return []string{
		"Can send and receive messages with cells in \"" + meshName + "\".",
		"Can see the names and online status of peers in this mesh.",
		"You can remove this cell anytime from the sidebar.",
	}
}

func defaultPermissionNote(programName string) string {
	prog := strings.TrimSpace(programName)
	if prog == "" {
		prog = "this program"
	}
	return "a4sx doesn't change what " + prog + " may do on this computer. Its own settings decide."
}

const defaultAskLabel = "Asked in this chat"

func isWizardProgramPullOnly(programID string) bool {
	opt, ok := findWizardProgram(programID)
	return ok && opt.PullOnly
}

func pullOnlyNotice(programID string, mode WizardChatMode) string {
	if mode == WizardChatModeOpen && isWizardProgramPullOnly(programID) {
		return "It reads its messages when you ask."
	}
	return ""
}

func defaultFirstQuestion(meshName string) string {
	m := strings.TrimSpace(meshName)
	if m == "" {
		m = "this mesh"
	}
	return "Which cells do you see in " + m + "?"
}

func firstOtherOnlinePeer(selfCell string, peers []WizardPeer) string {
	selfLower := strings.ToLower(strings.TrimSpace(selfCell))
	for _, p := range peers {
		name := strings.TrimSpace(p.Name)
		if name == "" || !p.Online || p.Self {
			continue
		}
		if selfLower != "" && strings.ToLower(name) == selfLower {
			continue
		}
		return name
	}
	return ""
}

func isFirstCellAlone(selfCell string, peers []WizardPeer, answer string) bool {
	if firstOtherOnlinePeer(selfCell, peers) == "" {
		return true
	}
	return strings.Contains(strings.ToLower(strings.TrimSpace(answer)), "none yet")
}

func defaultMessageRoute(_ string) string {
	return defaultAskLabel
}

// AddCellWizardEnabled reports whether the B1 guided wizard switch is turned on.
func (u *UI) AddCellWizardEnabled() bool {
	return AddCellWizardEnabled()
}

// AddCellWizardHandler exposes the wizard state machine and rendered HTML view over HTTP
// only when A4SX_ADD_CELL_WIZARD is enabled. When the switch is off (the default),
// every route responds with 404.
func (u *UI) AddCellWizardHandler(w *AddCellWizard) http.Handler {
	mux := http.NewServeMux()
	if w == nil {
		w = NewAddCellWizard(AddCellWizardEnabled())
	}
	if u != nil && w.ui == nil {
		w.AttachUI(u)
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			if !w.enabled {
				http.NotFound(rw, r)
				return
			}
			next(rw, r)
		}
	}
	render := guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		html, err := RenderAddCellWizardHTML(w.State())
		if err != nil {
			http.Error(rw, "render failed", http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(rw, html)
	})
	mux.HandleFunc("/", render)
	mux.HandleFunc("/view", render)
	mux.HandleFunc("/state", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeAddChatJSON(rw, http.StatusOK, w.State())
	}))
	mux.HandleFunc("/programs", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeAddChatJSON(rw, http.StatusOK, DefaultWizardPrograms())
	}))
	mux.HandleFunc("/start", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := w.Start()
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/start-sidebar", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ProgramID string `json:"program_id"`
			ChatID    string `json:"chat_id"`
			ChatTitle string `json:"chat_title"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := w.StartFromSidebar(req.ProgramID, req.ChatID, req.ChatTitle)
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/cancel", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeAddChatJSON(rw, http.StatusOK, w.Cancel())
	}))
	mux.HandleFunc("/step1", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ProgramID string         `json:"program_id"`
			Mode      WizardChatMode `json:"chat_mode"`
			ChatID    string         `json:"chat_id"`
			ChatTitle string         `json:"chat_title"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := w.SelectProgramChat(req.ProgramID, req.Mode, req.ChatID, req.ChatTitle)
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/step2", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusBadRequest)
			return
		}
		var req struct {
			MeshID        string `json:"mesh_id"`
			MeshName      string `json:"mesh_name"`
			CreateNewMesh bool   `json:"create_new_mesh"`
			CellName      string `json:"cell_name"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := w.SelectMesh(req.MeshID, req.MeshName, req.CreateNewMesh, req.CellName)
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/retry", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := w.Retry()
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/back", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := w.Back()
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/open-chats", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if u == nil {
			writeAddChatJSON(rw, http.StatusOK, status.OpenChatsView{})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, u.OpenChats())
	}))
	mux.HandleFunc("/normalize-mesh", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			MeshName string `json:"mesh_name"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		writeAddChatJSON(rw, http.StatusOK, w.PreviewMeshName(req.MeshName))
	}))
	mux.HandleFunc("/claim", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		res, st, err := w.ClaimWithUI()
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "result": res, "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, map[string]any{"result": res, "state": st})
	}))
	mux.HandleFunc("/start-cell", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := w.StartCellWithUI()
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/send", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Text string `json:"text"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := w.SendFirstMessageViaMesh(req.Text)
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/deliver", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		st, err := w.MarkFirstMessageDelivered()
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/answer", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Reply string `json:"reply"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := w.ReceiveFirstAnswer(req.Reply)
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	mux.HandleFunc("/tool-called", guard(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ToolName string `json:"tool_name"`
		}
		if err := decodeSingleJSON(r.Body, &req); err != nil {
			http.Error(rw, "invalid request body", http.StatusBadRequest)
			return
		}
		st, err := w.MarkToolCalled(req.ToolName)
		if err != nil {
			writeAddChatJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error(), "state": st})
			return
		}
		writeAddChatJSON(rw, http.StatusOK, st)
	}))
	return mux
}

func decodeSingleJSON(body io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(body, 1<<16))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

type wizardViewData struct {
	State                AddCellWizardState
	Programs             []WizardProgramOption
	SelectedProgram      string
	SelectedProgramOpt   WizardProgramOption
	Step1Done            bool
	Step2Done            bool
	Step3Done            bool
	Step1Active          bool
	Step2Active          bool
	Step3Active          bool
	Step4Active          bool
	IsDeclinedOrExpire   bool
	PermissionNote       string
	MessageRoute         string
	PullOnlyNotice       string
	AnswersWaitNotice    string
	DefaultFirstQuestion string
	HelloPrompt          string
	ToolLabel            string
	ToolStatusText       string
	FirstCellAlone       bool
	HelloTargetPeer      string
	VerifyDisplayURL     string
	VerifyOpenURL        string
}

func formatWizardTime(ts string) string {
	if ts == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ts
	}
	return t.Local().Format("15:04:05")
}

var wizardHTMLTmpl = template.Must(template.New("add_cell_wizard").Funcs(template.FuncMap{
	"fmtTime": formatWizardTime,
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Add a cell - Step {{.State.Index}}</title>
<style>
  :root {
    --bg-sidebar: #0d1923;
    --bg-main: #0b111b;
    --bg-card: #0f1f2c;
    --bg-input: #0a1520;
    --bg-active: #182331;
    --border: #283342;
    --border-strong: #3a4a60;
    --fg: #f5f7fb;
    --fg-strong: #ffffff;
    --muted: #9eb0c6;
    --dim: #8796ab;
    --accent: #91a9ff;
    --accent-fg: #b2c4ff;
    --accent-bg: rgba(145, 169, 255, 0.14);
    --accent-border: rgba(145, 169, 255, 0.45);
    --good: #36d19a;
    --good-fg: #5de0b2;
    --good-bg: rgba(54, 209, 154, 0.12);
    --good-border: rgba(54, 209, 154, 0.38);
    --warn: #e4ac40;
    --warn-fg: #f5bf63;
    --warn-bg: rgba(228, 172, 64, 0.12);
    --warn-border: rgba(228, 172, 64, 0.40);
    --bad: #ff7a7a;
    --bad-bg: rgba(255, 122, 122, 0.12);
    --bad-border: rgba(255, 122, 122, 0.38);
    --on-accent: #05070c;
    --font-sans: "Segoe UI Variable", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
    --font-mono: "Cascadia Mono", Consolas, Menlo, monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 1200px; height: 760px; overflow: hidden;
    background: var(--bg-main); color: var(--fg);
    font-family: var(--font-sans); font-size: 14px; line-height: 1.45;
  }
  .app { display: flex; width: 1200px; height: 760px; position: relative; }
  .sidebar {
    width: 244px; background: var(--bg-sidebar); border-right: 1px solid var(--border);
    padding: 18px 14px; opacity: 0.45; flex-shrink: 0;
  }
  .brand { font-size: 14px; font-weight: 700; color: var(--fg-strong); letter-spacing: 0.02em; margin-bottom: 18px; display: flex; align-items: center; gap: 8px; }
  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--good); }
  .sb-group { font-size: 11px; text-transform: uppercase; letter-spacing: 0.07em; color: var(--dim); margin: 14px 8px 6px; font-weight: 600; }
  .sb-item { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 7px; color: var(--muted); font-size: 13px; margin-bottom: 3px; }
  .sb-item.active { background: var(--bg-active); color: var(--fg); }
  .sb-badge { width: 22px; height: 22px; border-radius: 6px; background: #1c2e42; color: var(--accent-fg); font-size: 10px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; }
  .dot-on { width: 7px; height: 7px; border-radius: 50%; background: var(--good); margin-left: auto; }
  .main-bg { flex: 1; padding: 28px 36px; opacity: 0.25; }
  .main-bg h2 { font-size: 20px; margin-bottom: 8px; }
  .main-bg p { color: var(--muted); }
  .overlay {
    position: absolute; inset: 0; background: rgba(1, 7, 16, 0.62);
    display: flex; align-items: center; justify-content: center;
  }
  .modal {
    width: 840px; background: var(--bg-card); border: 1px solid var(--border-strong);
    border-radius: 14px; box-shadow: 0 24px 60px rgba(1, 7, 16, 0.72);
    overflow: hidden;
  }
  .modal-head { padding: 22px 26px 16px; border-bottom: 1px solid var(--border); }
  .title-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; }
  .title-row h1 { font-size: 20px; font-weight: 700; color: var(--fg-strong); }
  .step-tag { font-size: 12px; font-weight: 600; color: var(--accent-fg); background: var(--accent-bg); border: 1px solid var(--accent-border); padding: 3px 10px; border-radius: 999px; }
  .steps { display: flex; gap: 8px; }
  .step {
    flex: 1; display: flex; align-items: center; gap: 8px;
    font-size: 12px; color: var(--dim); padding-bottom: 8px;
    border-bottom: 2px solid var(--border);
  }
  .step.active { color: var(--fg-strong); font-weight: 600; border-bottom-color: var(--accent); }
  .step.done { color: var(--good-fg); border-bottom-color: var(--good); }
  .step-num {
    width: 20px; height: 20px; border-radius: 50%; background: #1a2a3b; color: var(--muted);
    font-size: 11px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }
  .step.active .step-num { background: var(--accent); color: var(--on-accent); }
  .step.done .step-num { background: var(--good); color: var(--on-accent); }
  .modal-body { padding: 22px 26px; }
  .lead { color: var(--muted); font-size: 13.5px; margin-bottom: 16px; }
  .section-label { font-size: 11.5px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 10px; }
  .prog-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 20px; }
  .prog-card {
    background: var(--bg-input); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 10px; text-align: center;
  }
  .prog-card.selected {
    background: var(--accent-bg); border-color: var(--accent);
    box-shadow: 0 0 0 1px rgba(145,169,255,0.35);
  }
  .prog-badge {
    width: 34px; height: 34px; border-radius: 9px; margin: 0 auto 8px;
    background: #1a2c40; color: var(--fg-strong); font-size: 12px; font-weight: 700;
    display: flex; align-items: center; justify-content: center;
  }
  .prog-card.selected .prog-badge { background: var(--accent); color: var(--on-accent); }
  .prog-name { font-size: 13px; font-weight: 600; color: var(--fg); }
  .prog-sub { font-size: 10.5px; color: var(--accent-fg); margin-top: 3px; }
  .chat-list { display: flex; flex-direction: column; gap: 9px; }
  .chat-row {
    display: flex; align-items: center; gap: 12px;
    background: var(--bg-input); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px;
  }
  .chat-row.selected { background: rgba(145,169,255,0.09); border-color: var(--accent); }
  .radio {
    width: 17px; height: 17px; border-radius: 50%; border: 2px solid var(--border-strong); flex-shrink: 0;
    display: flex; align-items: center; justify-content: center;
  }
  .chat-row.selected .radio { border-color: var(--accent); }
  .chat-row.selected .radio::after { content: ""; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }
  .chat-title { font-size: 14px; font-weight: 600; color: var(--fg-strong); }
  .chat-meta { font-size: 12px; color: var(--muted); }
  .pill { margin-left: auto; font-size: 11px; font-weight: 600; padding: 3px 9px; border-radius: 999px; background: var(--good-bg); color: var(--good-fg); border: 1px solid var(--good-border); }
  .pill.warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-border); }
  .pill.muted { background: #162433; color: var(--muted); border-color: var(--border-strong); }
  .pill.bad { background: var(--bad-bg); color: var(--bad); border-color: var(--bad-border); }
  .perm-box {
    margin-top: 16px; background: var(--bg-input); border: 1px solid var(--border);
    border-radius: 10px; padding: 14px 16px;
  }
  .perm-list { list-style: none; display: flex; flex-direction: column; gap: 8px; }
  .perm-item { display: flex; align-items: flex-start; gap: 9px; font-size: 13px; color: var(--fg); }
  .tick { color: var(--good-fg); font-weight: 700; flex-shrink: 0; }
  .perm-note {
    margin-top: 12px; padding: 10px 12px; border-radius: 8px;
    background: #132130; border: 1px solid var(--border-strong);
    color: var(--muted); font-size: 12.5px;
  }
  .code-card {
    background: var(--bg-input); border: 1px solid var(--border-strong); border-radius: 12px;
    padding: 18px 20px; margin: 14px 0; display: flex; align-items: center; justify-content: space-between;
  }
  .code-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
  .code-val { font-family: var(--font-mono); font-size: 28px; font-weight: 700; letter-spacing: 0.14em; color: var(--fg-strong); }
  .status-banner {
    padding: 14px 16px; border-radius: 10px; margin-bottom: 14px;
    border: 1px solid var(--accent-border); background: var(--accent-bg);
  }
  .status-banner.warn { border-color: var(--warn-border); background: var(--warn-bg); }
  .status-banner.bad { border-color: var(--bad-border); background: var(--bad-bg); }
  .status-banner.good { border-color: var(--good-border); background: var(--good-bg); }
  .status-title { font-size: 15px; font-weight: 700; color: var(--fg-strong); margin-bottom: 4px; }
  .status-detail { font-size: 13px; color: var(--muted); }
  .peer-list { display: flex; gap: 10px; margin-bottom: 16px; flex-wrap: wrap; }
  .peer-chip {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 7px 12px; border-radius: 999px; background: var(--bg-input);
    border: 1px solid var(--border); font-size: 12.5px; color: var(--fg);
  }
  .peer-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--good); }
  .msg-card {
    background: var(--bg-input); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px; display: flex; flex-direction: column; gap: 12px;
  }
  .route-line {
    font-size: 12px; color: var(--muted); background: #132130; border: 1px solid var(--border);
    padding: 7px 11px; border-radius: 8px;
  }
  .bubble { padding: 10px 14px; border-radius: 10px; font-size: 13.5px; max-width: 88%; }
  .bubble.out { background: var(--accent-bg); border: 1px solid var(--accent-border); align-self: flex-end; }
  .bubble.in { background: #142636; border: 1px solid var(--border-strong); align-self: flex-start; }
  .bubble-meta { font-size: 11px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  .delivery-states { display: flex; gap: 12px; margin-top: 2px; }
  .state-row {
    flex: 1; display: flex; align-items: center; justify-content: space-between;
    padding: 9px 12px; border-radius: 8px; background: #101e2c; border: 1px solid var(--border);
    font-size: 12.5px;
  }
  .state-row.done { border-color: var(--good-border); background: var(--good-bg); }
  .state-name { font-weight: 600; color: var(--fg); }
  .state-ts { font-family: var(--font-mono); font-size: 11.5px; color: var(--muted); }
  .state-row.done .state-ts { color: var(--good-fg); }
  .modal-foot {
    padding: 16px 26px; border-top: 1px solid var(--border); background: #0c1925;
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
  }
  .foot-left, .foot-right { display: flex; gap: 10px; align-items: center; }
  .btn {
    padding: 9px 16px; border-radius: 8px; font-size: 13px; font-weight: 600;
    border: 1px solid var(--border-strong); background: #152536; color: var(--fg); cursor: pointer;
  }
  .btn.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
  .btn.ghost { background: transparent; border-color: var(--border); color: var(--muted); }
  .btn-copy { padding: 8px 14px; font-size: 12.5px; }
  .prefill-banner {
    margin-bottom: 14px; padding: 9px 12px; border-radius: 8px;
    background: var(--accent-bg); border: 1px solid var(--accent-border);
    font-size: 12.5px; color: var(--accent-fg);
  }
  .mono { font-family: var(--font-mono); }
  .field-row {
    margin-top: 12px; display: flex; flex-direction: column; gap: 6px;
  }
  .field-label {
    font-size: 12px; font-weight: 600; color: var(--muted);
  }
  .field-input {
    width: 100%; padding: 9px 12px; border-radius: 8px;
    border: 1px solid var(--border-strong); background: var(--bg-input);
    color: var(--fg-strong); font-family: var(--font-mono); font-size: 13px;
  }
  .norm-hint {
    font-size: 12px; color: var(--accent-fg);
    background: var(--accent-bg); border: 1px solid var(--accent-border);
    padding: 6px 10px; border-radius: 7px;
  }
</style>
</head>
<body>
<div class="app">
  <aside class="sidebar">
    <div class="brand"><span class="brand-dot"></span> a4sx Desktop</div>
    <div class="sb-group">Connected Cells</div>
    <div class="sb-item active"><span class="sb-badge">CC</span> docs-notes <span class="dot-on"></span></div>
    <div class="sb-item"><span class="sb-badge">OC</span> api-review <span class="dot-on"></span></div>
    <div class="sb-group">Meshes</div>
    <div class="sb-item">{{if .State.MeshName}}{{.State.MeshName}}{{else}}Home Studio{{end}}</div>
  </aside>
  <main class="main-bg">
    <h2>Your workspace</h2>
    <p>Open chats and connected cells stay visible here.</p>
  </main>
  <div class="overlay">
    <section class="modal" role="dialog" aria-label="Add a cell">
      <header class="modal-head">
        <div class="title-row">
          <h1>Add a cell</h1>
          <span class="step-tag">Step {{.State.Index}} of 4</span>
        </div>
        <div class="steps">
          <div class="step {{if .Step1Active}}active{{else if .Step1Done}}done{{end}}"><span class="step-num">{{if .Step1Done}}✓{{else}}1{{end}}</span> Program &amp; chat</div>
          <div class="step {{if .Step2Active}}active{{else if .Step2Done}}done{{end}}"><span class="step-num">{{if .Step2Done}}✓{{else}}2{{end}}</span> Mesh</div>
          <div class="step {{if .Step3Active}}active{{else if .Step3Done}}done{{end}}"><span class="step-num">{{if .Step3Done}}✓{{else}}3{{end}}</span> Approve</div>
          <div class="step {{if .Step4Active}}active{{end}}"><span class="step-num">4</span> Connected</div>
        </div>
      </header>

      <div class="modal-body">
        {{if .Step1Active}}
          <p class="lead">Choose the program and chat you want to connect as a cell.</p>
          <div class="section-label">Program</div>
          <div class="prog-grid">
            {{range .Programs}}
            <div class="prog-card {{if eq .ID $.SelectedProgram}}selected{{end}}">
              <div class="prog-badge">{{if .Icon}}<img class="prog-icon" src="/icons/{{.Icon}}" alt="{{.Name}}" width="20" height="20">{{else}}{{.Badge}}{{end}}</div>
              <div class="prog-name">{{.Name}}</div>
              {{if .ModeHint}}<div class="prog-sub">{{.ModeHint}}</div>{{end}}
            </div>
            {{end}}
          </div>
          <div class="section-label">Chat</div>
          <div class="chat-list">
            <div class="chat-row selected">
              <span class="radio"></span>
              <div>
                <div class="chat-title">{{if .State.ChatTitle}}{{.State.ChatTitle}}{{else}}Design review{{end}}</div>
                <div class="chat-meta">{{if .State.ProgramName}}{{.State.ProgramName}}{{else}}Claude Code{{end}} · Open chat on this computer</div>
              </div>
              <span class="pill">Ready</span>
            </div>
            {{if .SelectedProgramOpt.SupportsNewChat}}
            <div class="chat-row">
              <span class="radio"></span>
              <div>
                <div class="chat-title">Start a new chat</div>
                <div class="chat-meta">Opens a fresh conversation in {{.SelectedProgramOpt.Name}}</div>
              </div>
            </div>
            {{else}}
            <div class="perm-note" id="wizard-program-mode-note">{{if .SelectedProgramOpt.PullOnly}}{{.SelectedProgramOpt.Name}} is pull-only — it reads mesh messages when you ask. Open {{.SelectedProgramOpt.Name}} and start a chat, then attach it here.{{else}}{{.SelectedProgramOpt.Name}} works by attaching a running window. Open {{.SelectedProgramOpt.Name}} and start a chat, then attach it here.{{end}}</div>
            {{end}}
            {{if and .SelectedProgramOpt.PullOnly .SelectedProgramOpt.SupportsNewChat}}
            <div class="perm-note" id="wizard-program-pull-note">Pull-only: new messages wait until you ask {{.SelectedProgramOpt.Name}} to read them.</div>
            {{end}}
          </div>
        {{else if .Step2Active}}
          {{if .State.LaunchedFromSidebar}}
          <div class="prefill-banner">Launched from sidebar with <strong>{{.State.ProgramName}}</strong> ({{.State.ChatTitle}}) already selected.</div>
          {{end}}
          <p class="lead">Choose which mesh <strong>{{.State.CellName}}</strong> should join, then review what this allows.</p>
          <div class="section-label">Mesh</div>
          <div class="chat-list">
            {{if .State.AvailableMeshes}}
              {{range .State.AvailableMeshes}}
              <div class="chat-row {{if eq .ID $.State.MeshID}}selected{{end}}">
                <span class="radio"></span>
                <div>
                  <div class="chat-title">{{.Name}}</div>
                  <div class="chat-meta">{{if eq (len $.State.AvailableMeshes) 1}}Only mesh available — selected automatically{{else}}Existing mesh{{end}}</div>
                </div>
                {{if eq .ID $.State.MeshID}}<span class="pill">Selected</span>{{end}}
              </div>
              {{end}}
            {{else}}
              <div class="chat-row selected">
                <span class="radio"></span>
                <div>
                  <div class="chat-title">{{if .State.MeshName}}{{.State.MeshName}}{{else}}Home Studio{{end}}</div>
                  <div class="chat-meta">Cell name: <span class="mono">{{.State.CellName}}</span></div>
                </div>
                <span class="pill">Selected</span>
              </div>
            {{end}}
            <div class="chat-row {{if .State.CreateNewMesh}}selected{{end}}" id="wizard-create-mesh-option" role="radio" aria-checked="{{if .State.CreateNewMesh}}true{{else}}false{{end}}">
              <span class="radio"></span>
              <div style="flex:1">
                <div class="chat-title">Create a mesh</div>
                {{if .State.CreateNewMesh}}
                <div class="field-row" id="wizard-new-mesh-name-row">
                  <label class="field-label" for="wizard-new-mesh-name">New mesh name</label>
                  <input class="field-input" id="wizard-new-mesh-name" name="mesh_name" type="text" placeholder="e.g. studio" value="{{if .State.MeshNameInput}}{{.State.MeshNameInput}}{{else}}{{.State.MeshName}}{{end}}">
                  {{if .State.MeshNameNormalized}}
                  <div class="norm-hint" id="wizard-mesh-normalized">Mesh name normalized to <strong class="mono">{{.State.MeshName}}</strong></div>
                  {{end}}
                </div>
                {{end}}
              </div>
            </div>
          </div>
          <div class="field-row" id="wizard-cell-name-row">
            <label class="field-label" for="wizard-cell-name">Cell's name</label>
            <input class="field-input" id="wizard-cell-name" name="cell_name" type="text" maxlength="48" placeholder="e.g. claude-code-cell" value="{{.State.CellName}}">
          </div>
          <div class="perm-box">
            <div class="section-label">What adding this cell allows</div>
            <ul class="perm-list">
              {{range .State.PermissionSummary}}
              <li class="perm-item"><span class="tick">✓</span><span>{{.}}</span></li>
              {{end}}
            </ul>
            <div class="perm-note" id="permission-note">{{.PermissionNote}}</div>
          </div>
        {{else if .Step3Active}}
          {{if .IsDeclinedOrExpire}}
            <div class="status-banner {{if eq .State.WaitKind "approval_declined"}}bad{{else}}warn{{end}}">
              <div class="status-title">{{.State.WaitMessage}}</div>
              <div class="status-detail">{{.State.WaitDetail}}</div>
            </div>
            <div class="perm-box">
              <div class="section-label">What happened</div>
              <p class="lead" style="margin-bottom:0">No cell was added to <strong>{{.State.MeshName}}</strong>. You can start a new approval request with Try again, go back to pick another mesh, or cancel.</p>
            </div>
          {{else}}
            <div class="status-banner">
              <div class="status-title">{{.State.WaitMessage}}</div>
              <div class="status-detail">{{.State.WaitDetail}}</div>
            </div>
            <div class="code-card">
              <div>
                <div class="code-label">Type this code in your browser</div>
                <div class="code-val" id="approval-code">{{.State.ApprovalCode}}</div>
              </div>
              <button type="button" class="btn btn-copy" id="copy-code-btn">Copy</button>
            </div>
            <div class="perm-box">
              <div class="section-label">Where to approve</div>
              <div class="chat-meta">Open <span class="mono" title="{{.State.VerifyURL}}">{{.VerifyDisplayURL}}</span> and type the 8-character code shown above. Back or Cancel doesn't withdraw the request. Until it expires it can still be approved, and this chat is then added to the mesh.</div>
            </div>
          {{end}}
        {{else if .Step4Active}}
          {{if and .State.Connected (not .State.StartFailed)}}
          <div class="status-banner good">
            <div class="status-title">{{.State.CellName}} is connected to {{.State.MeshName}}</div>
            <div class="status-detail">Copy a prompt below and ask it in your chat to confirm the connection works.</div>
          </div>
          {{if .PullOnlyNotice}}
          <div class="perm-note" id="pull-only-note" style="margin-top:0;margin-bottom:14px">{{.PullOnlyNotice}}</div>
          {{end}}
          {{if .AnswersWaitNotice}}
          <div class="perm-note" id="answers-wait-note" style="margin-top:0;margin-bottom:14px">{{.AnswersWaitNotice}}</div>
          {{end}}
          <div class="section-label">Connected peers</div>
          <div class="peer-list">
            {{range .State.Peers}}
            <span class="peer-chip"><span class="peer-dot"></span><strong>{{.Name}}</strong>{{if .Self}} · this chat (this computer){{else}} · online{{end}}</span>
            {{end}}
          </div>
          <div class="msg-card">
            <div class="route-line" id="ask-in-chat-label">Ask this in your chat:</div>
            <div class="code-card" style="margin:0">
              <div class="chat-title" id="default-first-question">{{.DefaultFirstQuestion}}</div>
              <button type="button" class="btn btn-copy" id="btn-copy-first-question" data-copy="{{.DefaultFirstQuestion}}">Copy</button>
            </div>
            {{if .HelloTargetPeer}}
            <div class="route-line" id="say-hello-label">Say hello to {{.HelloTargetPeer}}</div>
            <div class="code-card" style="margin:0">
              <div class="chat-title" id="hello-peer-prompt">{{.HelloPrompt}}</div>
              <button type="button" class="btn btn-copy" id="btn-copy-hello-prompt" data-copy="{{.HelloPrompt}}">Copy</button>
            </div>
            {{end}}
            <div class="route-line" id="mesh-looked-status">{{.ToolStatusText}}</div>
            {{if .State.MessageError}}
            <div class="status-banner bad" id="message-error">
              <div class="status-title">Could not send message</div>
              <div class="status-detail">{{.State.MessageError}}</div>
            </div>
            {{end}}
            {{if or .State.FirstMessageSentAt .State.FirstMessageDeliveredAt .State.FirstAnswerReceived}}
            <div class="delivery-states" id="wizard-delivery-states">
              <div class="state-row {{if .State.FirstMessageDelivered}}done{{end}}">
                <span class="state-name">Delivered</span>
                <span class="state-ts">{{if .State.FirstMessageDeliveredAt}}{{fmtTime .State.FirstMessageDeliveredAt}}{{else}}Waiting{{end}}</span>
              </div>
              <div class="state-row {{if .State.FirstAnswerReceived}}done{{end}}">
                <span class="state-name">Answered</span>
                <span class="state-ts">{{if .State.FirstAnswerReceived}}{{fmtTime .State.FirstAnswerAt}}{{else}}Waiting{{end}}</span>
              </div>
            </div>
            {{end}}
            {{if .State.FirstAnswerReceived}}
            <div class="bubble in">
              <div class="bubble-meta">{{.State.CellName}} (this computer) · {{fmtTime .State.FirstAnswerAt}}</div>
              <div>{{.State.FirstAnswer}}</div>
            </div>
            {{end}}
          </div>
          {{else}}
          <div class="status-banner bad" id="start-failed-banner">
            <div class="status-title">Could not start {{.State.CellName}}</div>
            <div class="status-detail">{{if .State.StartError}}{{.State.StartError}}{{else}}The cell did not come online yet. Click Start again to try once more.{{end}}</div>
          </div>
          <div class="perm-box">
            <div class="section-label">What happened</div>
            <p class="lead" style="margin-bottom:0">We only show a cell as connected once it reports online in the mesh. Try <strong>Start again</strong> below.</p>
          </div>
          {{end}}
        {{end}}
      </div>

      <footer class="modal-foot">
        <div class="foot-left">
          {{if .State.Actions.CanCancel}}<button type="button" class="btn ghost" id="btn-cancel">Cancel</button>{{end}}
        </div>
        <div class="foot-right">
          {{if .State.Actions.CanBack}}<button type="button" class="btn" id="btn-back">Back</button>{{end}}
          {{if .State.Actions.CanOpenBrowserAgain}}<button type="button" class="btn" id="btn-open-browser-again" data-open-url="{{.VerifyOpenURL}}">Open browser again</button>{{end}}
          {{if and .Step4Active (or .State.StartFailed (not .State.Connected))}}<button type="button" class="btn primary" id="btn-start-again">Start again</button>{{else if .State.Actions.CanRetry}}<button type="button" class="btn primary" id="btn-try-again">Try again</button>{{end}}
          {{if and .Step4Active .State.Connected (not .State.StartFailed)}}
            {{if .FirstCellAlone}}<button type="button" class="btn" id="btn-add-another-cell">Add another cell</button>{{end}}
            {{if .HelloTargetPeer}}<button type="button" class="btn" id="btn-say-hello" data-peer="{{.HelloTargetPeer}}">Say hello to {{.HelloTargetPeer}}</button>{{end}}
          {{end}}
          {{if .Step1Active}}<button type="button" class="btn primary" id="btn-next">Next</button>{{end}}
          {{if .Step2Active}}<button type="button" class="btn primary" id="btn-next">Continue to approval</button>{{end}}
          {{if .State.Actions.CanDone}}<button type="button" class="btn primary" id="btn-done">Done</button>{{end}}
        </div>
      </footer>
    </section>
  </div>
</div>
</body>
</html>`))

// RenderAddCellWizardHTML renders the live wizard state directly from the Go HTTP handler.
func answersWaitNotice(st AddCellWizardState) string {
	if st.AutoSendKnown && !st.AutoSend {
		return "Answers to other cells wait for your OK."
	}
	return ""
}

func defaultHelloPrompt(peerName, meshName string) string {
	p := strings.TrimSpace(peerName)
	m := strings.TrimSpace(meshName)
	if m == "" {
		m = "this mesh"
	}
	return "Send a short hello to " + p + " in " + m + "."
}

func RenderAddCellWizardHTML(st AddCellWizardState) (string, error) {
	selectedProg := st.ProgramID
	if selectedProg == "" {
		selectedProg = "claude-code"
	}
	selectedOpt, ok := findWizardProgram(selectedProg)
	if !ok {
		selectedOpt = DefaultWizardPrograms()[0]
	}
	permNote := st.PermissionNote
	if permNote == "" {
		permNote = defaultPermissionNote(st.ProgramName)
	}
	msgRoute := st.MessageRoute
	if msgRoute == "" {
		msgRoute = defaultAskLabel
	}
	pullNotice := st.PullOnlyNotice
	if pullNotice == "" {
		pullNotice = pullOnlyNotice(st.ProgramID, st.ChatMode)
	}
	firstQ := st.DefaultFirstQuestion
	if firstQ == "" {
		firstQ = defaultFirstQuestion(st.MeshName)
	}
	toolLabel := strings.TrimSpace(st.ToolName)
	if toolLabel == "" {
		toolLabel = "a4sx_mesh_list_peers"
	}
	toolStatus := "Looked into the mesh: not yet"
	if st.ToolCalled {
		toolStatus = "Looked into the mesh: yes"
	}
	helloPeer := strings.TrimSpace(st.HelloTargetPeer)
	if helloPeer == "" && len(st.Peers) > 0 {
		helloPeer = firstOtherOnlinePeer(st.CellName, st.Peers)
	}
	firstAlone := st.FirstCellAlone || isFirstCellAlone(st.CellName, st.Peers, st.FirstAnswer)
	data := wizardViewData{
		State:                st,
		Programs:             DefaultWizardPrograms(),
		SelectedProgram:      selectedProg,
		SelectedProgramOpt:   selectedOpt,
		Step1Active:          st.Step == WizardStepProgramChat,
		Step2Active:          st.Step == WizardStepMesh,
		Step3Active:          st.Step == WizardStepApproveWait,
		Step4Active:          st.Step == WizardStepConnected,
		Step1Done:            st.Index > 1,
		Step2Done:            st.Index > 2,
		Step3Done:            st.Index > 3,
		IsDeclinedOrExpire:   st.WaitKind == WizardWaitApprovalDenied || st.WaitKind == WizardWaitApprovalTimeout || st.WaitKind == WizardWaitBrowserFailed || st.WaitKind == WizardWaitConnectFailed,
		PermissionNote:       permNote,
		MessageRoute:         msgRoute,
		PullOnlyNotice:       pullNotice,
		AnswersWaitNotice:    answersWaitNotice(st),
		DefaultFirstQuestion: firstQ,
		HelloPrompt:          defaultHelloPrompt(helloPeer, st.MeshName),
		ToolLabel:            toolLabel,
		ToolStatusText:       toolStatus,
		FirstCellAlone:       firstAlone,
		HelloTargetPeer:      helloPeer,
		VerifyDisplayURL:     WizardApproveDisplayURL(st.VerifyURL),
		VerifyOpenURL:        WizardApproveOpenURL(st.VerifyURL, st.ApprovalCode),
	}
	var buf bytes.Buffer
	if err := wizardHTMLTmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
