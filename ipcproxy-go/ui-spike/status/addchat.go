package status

import (
	"context"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Structured reason and note codes returned by OpenChats / AddOpenChat and rendered into UI prose in assets/app.js.
const (
	AddChatReasonUnsupported  = "unsupported_program"
	AddChatReasonAgyIDMissing = "agy_id_not_ready"
	AddChatReasonPIDMissing   = "missing_pid"
	AddChatReasonCLITooOld    = "cli_too_old"

	AddChatNoteNeedsRestart       = "needs_restart"
	AddChatNotePluginNotInstalled = "plugin_not_installed"
	AddChatNoteAgyInbox           = "agy_inbox_mode"
	AddChatNotePullInbox          = "pull_inbox_mode"

	// Minimum a4sx CLI versions required for "+ Add a chat" harnesses.
	MinCLIVersionAgyAttach  = "1.0.6"
	MinCLIVersionPullAttach = "1.0.6"
)

// OpenChat is one live local chat that is not yet attached to a mesh.
type OpenChat struct {
	SessionID       string `json:"session_id"`
	PID             int    `json:"pid"`
	Harness         string `json:"harness"`
	Program         string `json:"program"`
	Badge           string `json:"badge"`
	Title           string `json:"title"`
	Folder          string `json:"folder,omitempty"`
	FolderBase      string `json:"folder_base,omitempty"`
	SuggestedName   string `json:"suggested_name"`
	PluginInstalled bool   `json:"plugin_installed"`
	PluginLoaded    bool   `json:"plugin_loaded"`
	NeedsRestart    bool   `json:"needs_restart,omitempty"`
	CanAttach       bool   `json:"can_attach"`
	ReasonCode      string `json:"reason_code,omitempty"`
	NoteCode        string `json:"note_code,omitempty"`
	codexRank       int    // >0 for ChatGPT/Codex session_index.jsonl entries; preserves updated_at desc order
}

// OpenChatsView is the payload rendered by the "+ Add a chat" modal.
type OpenChatsView struct {
	Chats  []OpenChat `json:"chats"`
	Notice string     `json:"notice,omitempty"`
}

// AddChatRequest identifies an open local chat to attach to a mesh.
type AddChatRequest struct {
	PID       string `json:"pid"`
	SessionID string `json:"session_id"`
	Harness   string `json:"harness"`
	MeshID    string `json:"mesh_id"`
	CellName  string `json:"cell_name"`
}

// AddChatResult is the structured result of one "+ Add a chat" click.
type AddChatResult struct {
	OK                 bool   `json:"ok"`
	Added              bool   `json:"added,omitempty"`
	PendingApproval    bool   `json:"pending_approval,omitempty"`
	Unsupported        bool   `json:"unsupported,omitempty"`
	ReasonCode         string `json:"reason_code,omitempty"`
	MinCLIVersion      string `json:"min_cli_version,omitempty"`
	NoteCode           string `json:"note_code,omitempty"`
	Status             string `json:"status,omitempty"`
	UserCode           string `json:"user_code,omitempty"`
	VerifyURL          string `json:"verify_url,omitempty"`
	BrowserOpenError   string `json:"browser_open_error,omitempty"`
	ExpiresIn          int    `json:"expires_in,omitempty"`
	CellName           string `json:"cell_name,omitempty"`
	MeshID             string `json:"mesh_id,omitempty"`
	Program            string `json:"program,omitempty"`
	Summary            string `json:"summary,omitempty"`
	Error              string `json:"error,omitempty"`
	NeedsFallback      bool   `json:"needs_fallback,omitempty"`
	PluginLoaded       *bool  `json:"plugin_loaded,omitempty"`
	MCPConfigInstalled *bool  `json:"mcp_config_installed,omitempty"`
	InboundHostState   string `json:"inbound_host_state,omitempty"`
	ConfirmationCode   string `json:"confirmation_code,omitempty"`
	Output             string `json:"output,omitempty"`
	// CanStop: CancelAddChat can still keep this waiting request from adding the chat.
	CanStop bool `json:"can_stop,omitempty"`
}

// ProgramDisplayName maps a normalized harness key to a human program label and 2-letter badge.
func ProgramDisplayName(harness string) (string, string) {
	h := strings.ToLower(strings.TrimSpace(harness))
	switch {
	case IsAgyHarness(h):
		return "Antigravity", "AG"
	case strings.EqualFold(h, "claude-desktop"):
		return "Claude Desktop", "CD"
	case h == "" || IsClaudeHarness(h):
		return "Claude Code", "CC"
	case h == "chatgpt-codex":
		return "ChatGPT or Codex", "CG"
	case IsCodexHarness(h):
		return "Codex", "CX"
	case IsOpenCodeHarness(h):
		return "OpenCode", "OC"
	case IsGrokHarness(h):
		return "Grok Build", "GK"
	case IsCursorHarness(h):
		return "Cursor", "CR"
	case IsChatGPTHarness(h):
		return "ChatGPT", "CG"
	default:
		return strings.TrimSpace(harness), "AI"
	}
}

// pullAttachCLIHarness maps a pull-only harness supported for one-click "+ Add a chat"
// (OpenCode, Codex, Grok Build, Cursor) to the canonical `--harness` flag value accepted
// by `a4sx cell attach --harness <h>` on Linux, macOS, and Windows.
func pullAttachCLIHarness(harness string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(harness))
	switch {
	case IsOpenCodeHarness(h):
		return "opencode", true
	case h == "chatgpt-codex":
		if ChatGPTAddChatEnabled() {
			return "codex", true
		}
		return "", false
	case h == "codex-cli":
		return "codex-cli", true
	case h == "codex-desktop":
		return "codex-desktop", true
	case IsCodexHarness(h):
		return "codex", true
	case h == "grok-build":
		return "grok-build", true
	case IsGrokHarness(h):
		return "grok", true
	case IsCursorHarness(h):
		return "cursor", true
	case IsChatGPTHarness(h) && ChatGPTAddChatEnabled():
		return "chatgpt", true
	default:
		return "", false
	}
}

// CanOneClickAttachHarness reports whether the desktop app supports one-click attach for harness.
func CanOneClickAttachHarness(harness string) bool {
	h := strings.TrimSpace(harness)
	if IsAgyHarness(h) {
		return true
	}
	if h == "" || (IsClaudeHarness(h) && !strings.EqualFold(h, "claude-desktop")) {
		return true
	}
	_, ok := pullAttachCLIHarness(h)
	return ok
}

// SuggestCellName builds a valid mesh cell name (a-z, 0-9, "-", max 48 chars) from folder, title, or session ID.
func SuggestCellName(folderBase, title, sessionID string) string {
	for _, cand := range []string{folderBase, title} {
		if slug := slugifyCellName(cand); slug != "" && ValidateCellName(slug) == nil {
			return slug
		}
	}
	short := slugifyCellName(sessionID)
	if len(short) > 8 {
		short = strings.TrimRight(short[:8], "-")
	}
	if short != "" {
		name := "chat-" + short
		if ValidateCellName(name) == nil {
			return name
		}
	}
	return "chat"
}

func slugifyCellName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastDash := false
	appendDash := func() {
		if b.Len() > 0 && !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	for _, r := range s {
		switch r {
		case 'ä', 'Ä':
			b.WriteString("ae")
			lastDash = false
		case 'ö', 'Ö':
			b.WriteString("oe")
			lastDash = false
		case 'ü', 'Ü':
			b.WriteString("ue")
			lastDash = false
		case 'ß':
			b.WriteString("ss")
			lastDash = false
		default:
			if r >= 'A' && r <= 'Z' {
				r = r - 'A' + 'a'
			}
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
				lastDash = false
			} else {
				appendDash()
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 48 {
		out = strings.TrimRight(out[:48], "-")
	}
	return out
}

func folderBaseName(cwd string) string {
	s := strings.TrimSpace(cwd)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return ""
	}
	base := path.Base(s)
	if base == "." || base == "/" {
		return ""
	}
	return base
}

func normalizeOpenChatHarness(s Session) string {
	h := strings.TrimSpace(s.Harness)
	if IsAgyHarness(h) {
		return "antigravity"
	}
	if h == "" || (IsClaudeHarness(h) && !strings.EqualFold(h, "claude-desktop")) {
		return "claude-code"
	}
	if IsOpenCodeHarness(h) {
		return "opencode"
	}
	if IsCodexHarness(h) {
		return "codex"
	}
	if IsGrokHarness(h) {
		return "grok"
	}
	if IsCursorHarness(h) {
		return "cursor"
	}
	return strings.ToLower(h)
}

// DiscoverOpenChats returns live local chats that are not yet attached to a mesh.
func DiscoverOpenChats() OpenChatsView {
	return DiscoverOpenChatsInDirs(A4SX(), ClaudeSessionsDir(), AntigravityBrainDir())
}

func isClaudeCodePluginInstalledInDir(a4sxDir, claudeSessionsDir string) bool {
	d := &HarnessDetector{}
	if cleanA4SX := strings.TrimSpace(a4sxDir); cleanA4SX != "" {
		cleanA4SX = filepath.Clean(cleanA4SX)
		if d.pluginDirExists(filepath.Join(cleanA4SX, "claude-code-plugin", "a4sx-mesh"), cleanA4SX) {
			return true
		}
	}
	if cleanSess := strings.TrimSpace(claudeSessionsDir); cleanSess != "" {
		cleanSess = filepath.Clean(cleanSess)
		if filepath.Base(cleanSess) == "sessions" {
			claudeCfg := filepath.Dir(cleanSess)
			for _, p := range []string{
				filepath.Join(claudeCfg, "plugins", "marketplaces", "a4sx"),
				filepath.Join(claudeCfg, "plugins", "cache", "a4sx", "a4sx-mesh"),
				filepath.Join(claudeCfg, "plugins", "marketplaces", "a4sx-mesh"),
				filepath.Join(claudeCfg, "plugins", "cache", "a4sx-mesh"),
			} {
				if d.pluginDirExists(p, claudeCfg) {
					return true
				}
			}
		}
	}
	return false
}

// DiscoverOpenChatsInDir reads open unattached chats from explicit state directories (used by tests).
func DiscoverOpenChatsInDir(a4sxDir, claudeSessionsDir string) OpenChatsView {
	return DiscoverOpenChatsInDirs(a4sxDir, claudeSessionsDir, "")
}

// DiscoverOpenChatsInDirs reads open unattached chats from explicit a4sx, Claude session, and Antigravity brain directories.
func DiscoverOpenChatsInDirs(a4sxDir, claudeSessionsDir, agyBrainDir string) OpenChatsView {
	sessions, boundFromFile := sessionsInDirsWithBound(a4sxDir, claudeSessionsDir, agyBrainDir)
	claudePluginInstalled := isClaudeCodePluginInstalledInDir(a4sxDir, claudeSessionsDir)
	if !claudePluginInstalled {
		for _, s := range sessions {
			if s.Live && normalizeOpenChatHarness(s) == "claude-code" && s.A4SX {
				claudePluginInstalled = true
				break
			}
		}
	}
	chats := make([]OpenChat, 0, len(sessions))
	for _, s := range sessions {
		if !s.Live || strings.TrimSpace(s.Cell) != "" {
			continue
		}
		h := normalizeOpenChatHarness(s)
		prog, badge := ProgramDisplayName(h)
		folder := s.CwdShown
		if folder == "" {
			folder = s.Cwd
		}
		fbase := folderBaseName(folder)
		title := strings.TrimSpace(s.Name)
		if title == "" {
			title = fbase
		}
		if title == "" && len(s.SessionID) >= 8 {
			title = s.SessionID[:8]
		}
		if title == "" {
			title = prog
		}

		canAttach := CanOneClickAttachHarness(h)
		reasonCode := ""
		noteCode := ""
		needsRestart := false

		if !canAttach {
			reasonCode = AddChatReasonUnsupported
		} else if h == "antigravity" {
			if ValidateSessionID(s.SessionID) != nil {
				canAttach = false
				reasonCode = AddChatReasonAgyIDMissing
			} else {
				noteCode = AddChatNoteAgyInbox
			}
		} else if _, ok := pullAttachCLIHarness(h); ok {
			noteCode = AddChatNotePullInbox
		} else { // claude-code
			if s.PID <= 0 {
				canAttach = false
				reasonCode = AddChatReasonPIDMissing
			} else if !s.A4SX {
				needsRestart = true
				if !claudePluginInstalled {
					noteCode = AddChatNotePluginNotInstalled
				} else {
					noteCode = AddChatNoteNeedsRestart
				}
			}
		}

		pluginInstalled := s.A4SX
		if h == "claude-code" {
			pluginInstalled = claudePluginInstalled
		}

		chats = append(chats, OpenChat{
			SessionID:       s.SessionID,
			PID:             s.PID,
			Harness:         h,
			Program:         prog,
			Badge:           badge,
			Title:           title,
			Folder:          folder,
			FolderBase:      fbase,
			SuggestedName:   SuggestCellName(fbase, title, s.SessionID),
			PluginInstalled: pluginInstalled,
			PluginLoaded:    s.A4SX,
			NeedsRestart:    needsRestart,
			CanAttach:       canAttach,
			ReasonCode:      reasonCode,
			NoteCode:        noteCode,
		})
	}

	var notice string
	if ChatGPTAddChatEnabled() {
		boundSIDs := make(map[string]bool, len(boundFromFile)+len(sessions))
		for sid := range boundFromFile {
			boundSIDs[sid] = true
		}
		for _, s := range sessions {
			if strings.TrimSpace(s.Cell) != "" && strings.TrimSpace(s.SessionID) != "" {
				boundSIDs[strings.TrimSpace(s.SessionID)] = true
			}
		}
		codexEntries, codexNotice := codexSessionsInDir(CodexHomeDir(), boundSIDs)
		notice = codexNotice
		prog, badge := ProgramDisplayName("chatgpt-codex")
		for idx, e := range codexEntries {
			title := strings.TrimSpace(e.ThreadName)
			if title == "" && len(e.ID) >= 8 {
				title = e.ID[:8]
			}
			if title == "" {
				title = prog
			}
			chats = append(chats, OpenChat{
				SessionID:     e.ID,
				Harness:       "chatgpt-codex",
				Program:       prog,
				Badge:         badge,
				Title:         title,
				SuggestedName: SuggestCellName("", title, e.ID),
				CanAttach:     true,
				NoteCode:      AddChatNotePullInbox,
				codexRank:     idx + 1,
			})
		}
	}

	sort.SliceStable(chats, func(i, j int) bool {
		a, b := chats[i], chats[j]
		if a.CanAttach != b.CanAttach {
			return a.CanAttach
		}
		if a.PluginLoaded != b.PluginLoaded {
			return a.PluginLoaded
		}
		if a.codexRank > 0 && b.codexRank > 0 {
			return a.codexRank < b.codexRank
		}
		if a.Title != b.Title {
			return strings.ToLower(a.Title) < strings.ToLower(b.Title)
		}
		return a.SessionID < b.SessionID
	})

	return OpenChatsView{Chats: chats, Notice: notice}
}

// AddOpenChat attaches an open supported chat (Claude Code, Antigravity, OpenCode, Codex, Grok Build, or Cursor) to a mesh in one click.
// Programs that do not support one-click attach yet return Unsupported=true without invoking the CLI.
func AddOpenChat(ctx context.Context, r *ActionRunner, req AddChatRequest) AddChatResult {
	prog, _ := ProgramDisplayName(req.Harness)
	if !CanOneClickAttachHarness(req.Harness) {
		return AddChatResult{
			OK:          false,
			Unsupported: true,
			ReasonCode:  AddChatReasonUnsupported,
			Status:      ActionStatusUnavailable,
			MeshID:      strings.TrimSpace(req.MeshID),
			Program:     prog,
			Summary:     TextCantAttachThisKindOfSession,
		}
	}

	sid := strings.TrimSpace(req.SessionID)
	ar := r.AttachChat(ctx, req.PID, req.SessionID, req.Harness, req.MeshID, req.CellName)
	cellName := strings.TrimSpace(req.CellName)
	if ar.Cell != "" {
		cellName = ar.Cell
	}
	if ar.Data != nil {
		if c, ok := ar.Data["cell"].(string); ok && strings.TrimSpace(c) != "" {
			cellName = strings.TrimSpace(c)
		}
	}
	code := ""
	userCode := ""
	verifyURL := ""
	browserOpenErr := ""
	expiresIn := 0
	reasonCode := ""
	minCLIVersion := ""
	var mcpConfigInstalled *bool
	if ar.Data != nil {
		if c, ok := ar.Data["confirmation_code"].(string); ok {
			code = strings.TrimSpace(c)
		}
		if u, ok := ar.Data["user_code"].(string); ok {
			userCode = strings.TrimSpace(u)
		}
		if v, ok := ar.Data["verification_url"].(string); ok {
			verifyURL = strings.TrimSpace(v)
		}
		if e, ok := ar.Data["browser_open_error"].(string); ok {
			browserOpenErr = strings.TrimSpace(e)
		}
		if exp, ok := ar.Data["expires_in"].(float64); ok && exp > 0 {
			expiresIn = int(exp)
		}
		if rc, ok := ar.Data["reason_code"].(string); ok {
			reasonCode = strings.TrimSpace(rc)
		}
		if mv, ok := ar.Data["min_cli_version"].(string); ok {
			minCLIVersion = strings.TrimSpace(mv)
		}
		if installed, ok := ar.Data["mcp_config_installed"].(bool); ok {
			v := installed
			mcpConfigInstalled = &v
		}
	}

	pendingApproval := ar.Status == ActionStatusApproveInBrowser
	noteCode := ""
	if ar.OK && ar.PluginLoaded != nil && !*ar.PluginLoaded && (strings.TrimSpace(req.Harness) == "" || IsClaudeHarness(req.Harness)) {
		a4sxDir := ""
		claudeDir := ""
		if r != nil && strings.TrimSpace(r.A4SXDir) != "" {
			a4sxDir = r.A4SXDir
		} else {
			a4sxDir = A4SX()
			claudeDir = ClaudeSessionsDir()
		}
		if !isClaudeCodePluginInstalledInDir(a4sxDir, claudeDir) {
			noteCode = AddChatNotePluginNotInstalled
		} else {
			noteCode = AddChatNoteNeedsRestart
		}
	} else if ar.OK {
		if _, ok := pullAttachCLIHarness(req.Harness); ok {
			noteCode = AddChatNotePullInbox
		}
	}

	return AddChatResult{
		OK:                 ar.OK,
		Added:              ar.OK && !pendingApproval,
		PendingApproval:    pendingApproval,
		ReasonCode:         reasonCode,
		MinCLIVersion:      minCLIVersion,
		NoteCode:           noteCode,
		Status:             ar.Status,
		UserCode:           userCode,
		VerifyURL:          verifyURL,
		BrowserOpenError:   browserOpenErr,
		ExpiresIn:          expiresIn,
		CellName:           cellName,
		MeshID:             strings.TrimSpace(req.MeshID),
		Program:            prog,
		Summary:            ar.Summary,
		Error:              ar.Error,
		NeedsFallback:      ar.NeedsFallback,
		PluginLoaded:       ar.PluginLoaded,
		MCPConfigInstalled: mcpConfigInstalled,
		InboundHostState:   ar.InboundHostState,
		ConfirmationCode:   code,
		Output:             ar.Output,
		CanStop: pendingApproval && addChatCanStop(req.Harness, sid) &&
			claimOfURL(verifyURL) != "" && waitingClaim(sid) == claimOfURL(verifyURL),
	}
}
