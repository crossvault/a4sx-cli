package harness

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// CodexMCPServerName is the exact MCP server name configured for a4sx inside Codex.
	CodexMCPServerName = "a4sx-mesh"
	// CodexReadToolName is the exact read-only MCP tool allowed during a woken Codex run.
	CodexReadToolName = "a4sx_mesh_read_message"
	// CodexSendToolName is NEVER granted to a woken Codex run (proxy sends final text itself).
	CodexSendToolName = "a4sx_mesh_send_message"

	// Exact verbatim approved status texts.
	CodexReadBlockedText  = "Codex isn't allowed to read mesh messages by its own settings."
	CodexNonGitFolderText = "Codex can't be woken in this folder, because it isn't a Git folder. Open the chat to read the message."
	CodexAPIKeyCreditNote = "This chat uses your API key, so waking it uses your credit there."

	// Exact stderr line emitted by `codex exec resume` (0.180.0) in a non-Git folder
	// when --skip-git-repo-check is omitted.
	CodexNonGitStderrNeedle = "Not inside a trusted directory and --skip-git-repo-check was not specified."

	CodexAuthModeUnknown = "unknown"
	CodexAuthModeChatGPT = "chatgpt"
	CodexAuthModeAPIKey  = "api_key"

	codexConfigTOMLMaxBytes = 1 << 20 // 1 MiB safety cap for reading config.toml
	codexConfigMaxWalkDepth = 32
)

// CodexSettingsBlockedErr indicates Codex's own effective settings (or unreadable settings)
// forbid waking with read permission on a4sx_mesh_read_message.
type CodexSettingsBlockedErr struct {
	Reason string
}

func (e *CodexSettingsBlockedErr) Error() string {
	return CodexReadBlockedText
}

// CodexNonGitDirErr indicates `codex exec resume` refused to run in a non-Git folder
// (since --skip-git-repo-check is never passed).
type CodexNonGitDirErr struct{}

func (e *CodexNonGitDirErr) Error() string {
	return CodexNonGitFolderText
}

// CodexProfileUnsupportedErr indicates --profile / CODEX_PROFILE / legacy profile config is in
// play during `codex exec resume`. Per design, a4sx has no custom profile-file parser and fails closed.
type CodexProfileUnsupportedErr struct{}

func (e *CodexProfileUnsupportedErr) Error() string {
	return CodexReadBlockedText
}

// CodexRulesCheck is the result of inspecting Codex's effective merged config, every active
// layer (disabledReason == null), and configRequirements/read before a wake.
type CodexRulesCheck struct {
	Checked      bool
	Allowed      bool
	Reason       string
	ServerConfig map[string]any
}

// CodexAPIKeySnapshot holds the pre-scrub startup env snapshot for strict single-variable API key
// passthrough. Values are unexported and redacted on String/GoString/MarshalJSON so they can never
// leak into logs, status, errors, notes, or support bundles.
type CodexAPIKeySnapshot struct {
	openaiAPIKey string
	codexAPIKey  string
}

func (s CodexAPIKeySnapshot) String() string   { return "CodexAPIKeySnapshot{redacted}" }
func (s CodexAPIKeySnapshot) GoString() string { return "CodexAPIKeySnapshot{redacted}" }
func (s CodexAPIKeySnapshot) MarshalJSON() ([]byte, error) {
	return []byte(`"redacted"`), nil
}

// HasAny reports whether any API key was captured from a4sx's own startup env.
func (s CodexAPIKeySnapshot) HasAny() bool {
	return s.openaiAPIKey != "" || s.codexAPIKey != ""
}

// CaptureCodexAPIKeySnapshot captures OPENAI_API_KEY and CODEX_API_KEY solely from a4sx's own
// startup environment (before ScrubCurrentProcessEnv). Never reads other processes or files.
func CaptureCodexAPIKeySnapshot(getenv func(string) string) CodexAPIKeySnapshot {
	if getenv == nil {
		return CodexAPIKeySnapshot{}
	}
	return CodexAPIKeySnapshot{
		openaiAPIKey: strings.TrimSpace(getenv("OPENAI_API_KEY")),
		codexAPIKey:  strings.TrimSpace(getenv("CODEX_API_KEY")),
	}
}

// NormalizeCodexAuthMode normalizes an explicit Codex auth mode declaration.
func NormalizeCodexAuthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "chatgpt", "chatgpt-signin", "chatgpt_signin", "signin", "login":
		return CodexAuthModeChatGPT
	case "api_key", "apikey", "api-key":
		return CodexAuthModeAPIKey
	default:
		return CodexAuthModeUnknown
	}
}

// ResolveCodexAPIKeyEnv selects AT MOST ONE env var (OPENAI_API_KEY OR CODEX_API_KEY, never both)
// ONLY when the chat really uses an API key (never ChatGPT sign-in; unknown stays stripped).
// Never returns key bytes in reason.
func ResolveCodexAPIKeyEnv(snap CodexAPIKeySnapshot, authMode, declaredEnvVar string) (envName, envVal, reason string) {
	switch NormalizeCodexAuthMode(authMode) {
	case CodexAuthModeChatGPT:
		return "", "", "chatgpt_signin"
	case CodexAuthModeAPIKey:
	default:
		return "", "", "auth_mode_unknown"
	}

	declared := strings.ToUpper(strings.TrimSpace(declaredEnvVar))
	switch declared {
	case "OPENAI_API_KEY":
		if snap.openaiAPIKey == "" {
			return "", "", "api_key_var_missing"
		}
		return "OPENAI_API_KEY", snap.openaiAPIKey, ""
	case "CODEX_API_KEY":
		if snap.codexAPIKey == "" {
			return "", "", "api_key_var_missing"
		}
		return "CODEX_API_KEY", snap.codexAPIKey, ""
	case "":
		switch {
		case snap.openaiAPIKey != "" && snap.codexAPIKey != "":
			return "", "", "ambiguous_api_key_env"
		case snap.codexAPIKey != "":
			return "CODEX_API_KEY", snap.codexAPIKey, ""
		case snap.openaiAPIKey != "":
			return "OPENAI_API_KEY", snap.openaiAPIKey, ""
		default:
			return "", "", "api_key_var_missing"
		}
	default:
		return "", "", "unsupported_api_key_env"
	}
}

// CodexReadOnlyOverrideConfig returns the strict per-chat/per-run config override granting ONLY
// a4sx_mesh_read_message. NEVER includes a4sx_mesh_send_message or default_tools_approval_mode.
func CodexReadOnlyOverrideConfig() map[string]any {
	return map[string]any{
		"mcp_servers": map[string]any{
			CodexMCPServerName: map[string]any{
				"tools": map[string]any{
					CodexReadToolName: map[string]any{
						"approval_mode": "approve",
					},
				},
			},
		},
	}
}

// CheckCodexEffectiveRules verifies both merged config, EVERY active layer (disabledReason == null),
// and configRequirements/read for any stricter rule on a4sx-mesh / a4sx_mesh_read_message.
// Fails closed on any missing, malformed, or unknown value.
func CheckCodexEffectiveRules(configReadRes, reqReadRes map[string]any) CodexRulesCheck {
	if configReadRes == nil || reqReadRes == nil {
		return CodexRulesCheck{Checked: false, Allowed: false, Reason: "config_unreadable"}
	}
	cfgObj, ok := configReadRes["config"].(map[string]any)
	if !ok || cfgObj == nil {
		return CodexRulesCheck{Checked: false, Allowed: false, Reason: "config_missing"}
	}
	layersRaw, hasLayers := configReadRes["layers"]
	if !hasLayers || layersRaw == nil {
		return CodexRulesCheck{Checked: false, Allowed: false, Reason: "layers_missing"}
	}
	layersSlice, ok := layersRaw.([]any)
	if !ok {
		return CodexRulesCheck{Checked: false, Allowed: false, Reason: "layers_invalid"}
	}

	// 1. Check merged effective config.
	if reason := checkCodexConfigMapStrict(cfgObj); reason != "" {
		return CodexRulesCheck{Checked: true, Allowed: false, Reason: reason}
	}

	// 2. Check EVERY active layer (disabledReason == null) to catch project array-replacement
	// gotchas (e.g. project disabled_tools replacing user disabled_tools in merged config).
	for _, lr := range layersSlice {
		layer, ok := lr.(map[string]any)
		if !ok || layer == nil {
			return CodexRulesCheck{Checked: false, Allowed: false, Reason: "layer_invalid"}
		}
		if dr, hasDR := layer["disabledReason"]; hasDR && dr != nil {
			if drs, ok := dr.(string); ok {
				if strings.TrimSpace(drs) != "" {
					// Layer is explicitly disabled (e.g. untrusted project folder).
					continue
				}
			} else {
				return CodexRulesCheck{Checked: false, Allowed: false, Reason: "layer_disabled_reason_invalid"}
			}
		}
		lcfg, hasLCfg := layer["config"]
		if !hasLCfg || lcfg == nil {
			continue
		}
		lcfgMap, ok := lcfg.(map[string]any)
		if !ok {
			return CodexRulesCheck{Checked: false, Allowed: false, Reason: "layer_config_invalid"}
		}
		if reason := checkCodexConfigMapStrict(lcfgMap); reason != "" {
			return CodexRulesCheck{Checked: true, Allowed: false, Reason: "layer:" + reason}
		}
	}

	// 3. Check managed/enterprise requirements from configRequirements/read.
	if reqRaw, hasReq := reqReadRes["requirements"]; hasReq && reqRaw != nil {
		reqMap, ok := reqRaw.(map[string]any)
		if !ok {
			return CodexRulesCheck{Checked: false, Allowed: false, Reason: "requirements_invalid"}
		}
		if reason := checkCodexRequirementsStrict(reqMap); reason != "" {
			return CodexRulesCheck{Checked: true, Allowed: false, Reason: "requirements:" + reason}
		}
	}

	var srvCfg map[string]any
	if servers, ok := cfgObj["mcp_servers"].(map[string]any); ok {
		if sc, ok := servers[CodexMCPServerName].(map[string]any); ok {
			srvCfg = sc
		}
	}
	return CodexRulesCheck{
		Checked:      true,
		Allowed:      true,
		ServerConfig: srvCfg,
	}
}

func checkCodexRequirementsStrict(req map[string]any) string {
	for _, k := range []string{"allowed_mcp_servers", "allowedMcpServers"} {
		if raw, has := req[k]; has && raw != nil {
			list, ok := toStringSliceStrict(raw)
			if !ok {
				return "bad_allowed_mcp_servers"
			}
			found := false
			for _, name := range list {
				if name == CodexMCPServerName {
					found = true
					break
				}
			}
			if !found {
				return "server_not_allowed"
			}
		}
	}
	for _, k := range []string{"disabled_mcp_servers", "disabledMcpServers"} {
		if raw, has := req[k]; has && raw != nil {
			list, ok := toStringSliceStrict(raw)
			if !ok {
				return "bad_disabled_mcp_servers"
			}
			for _, name := range list {
				if name == CodexMCPServerName {
					return "server_disabled"
				}
			}
		}
	}
	for _, k := range []string{"mcp_servers", "mcpServers"} {
		raw, has := req[k]
		if !has || raw == nil {
			continue
		}
		m, ok := raw.(map[string]any)
		if !ok {
			return "bad_mcp_servers"
		}
		if ds, hasDS := m["disabled_servers"]; hasDS && ds != nil {
			list, ok := toStringSliceStrict(ds)
			if !ok {
				return "bad_disabled_servers"
			}
			for _, name := range list {
				if name == CodexMCPServerName {
					return "server_disabled"
				}
			}
		}
		if as, hasAS := m["allowed_servers"]; hasAS && as != nil {
			list, ok := toStringSliceStrict(as)
			if !ok {
				return "bad_allowed_servers"
			}
			found := false
			for _, name := range list {
				if name == CodexMCPServerName {
					found = true
					break
				}
			}
			if !found {
				return "server_not_allowed"
			}
		}
		if srvRaw, hasSrv := m[CodexMCPServerName]; hasSrv && srvRaw != nil {
			if reason := checkCodexServerEntryStrict(srvRaw); reason != "" {
				return reason
			}
		}
	}
	return ""
}

func checkCodexConfigMapStrict(cfg map[string]any) string {
	// Check both nested mcp_servers.<server> and any flat dotted keys.
	if rawServers, has := cfg["mcp_servers"]; has && rawServers != nil {
		servers, ok := rawServers.(map[string]any)
		if !ok {
			return "bad_mcp_servers"
		}
		if srvRaw, hasSrv := servers[CodexMCPServerName]; hasSrv && srvRaw != nil {
			if reason := checkCodexServerEntryStrict(srvRaw); reason != "" {
				return reason
			}
		}
	}
	// Flat dotted keys if ever present in a layer map.
	prefix := "mcp_servers." + CodexMCPServerName
	for k, v := range cfg {
		if k == prefix {
			if reason := checkCodexServerEntryStrict(v); reason != "" {
				return reason
			}
			continue
		}
		if !strings.HasPrefix(k, prefix+".") {
			continue
		}
		sub := strings.TrimPrefix(k, prefix+".")
		switch sub {
		case "enabled":
			if b, ok := v.(bool); !ok || !b {
				return "server_disabled"
			}
		case "default_tools_approval_mode":
			if !isCodexApproveMode(v) {
				return "default_approval_stricter"
			}
		case "disabled_tools":
			if reason := checkDisabledToolsStrict(v); reason != "" {
				return reason
			}
		case "enabled_tools":
			if reason := checkEnabledToolsStrict(v); reason != "" {
				return reason
			}
		case "tools." + CodexReadToolName:
			if reason := checkReadToolEntryStrict(v); reason != "" {
				return reason
			}
		case "tools." + CodexReadToolName + ".approval_mode":
			if !isCodexApproveMode(v) {
				return "read_tool_approval_stricter"
			}
		case "tools." + CodexReadToolName + ".enabled":
			if b, ok := v.(bool); !ok || !b {
				return "read_tool_disabled"
			}
		case "tools." + CodexReadToolName + ".disabled":
			if b, ok := v.(bool); !ok || b {
				return "read_tool_disabled"
			}
		}
	}
	return ""
}

func checkCodexServerEntryStrict(raw any) string {
	srv, ok := raw.(map[string]any)
	if !ok {
		return "bad_server_entry"
	}
	if en, has := srv["enabled"]; has && en != nil {
		b, ok := en.(bool)
		if !ok || !b {
			return "server_disabled"
		}
	}
	if mode, has := srv["default_tools_approval_mode"]; has && mode != nil {
		if !isCodexApproveMode(mode) {
			return "default_approval_stricter"
		}
	}
	if dt, has := srv["disabled_tools"]; has && dt != nil {
		if reason := checkDisabledToolsStrict(dt); reason != "" {
			return reason
		}
	}
	if et, has := srv["enabled_tools"]; has && et != nil {
		if reason := checkEnabledToolsStrict(et); reason != "" {
			return reason
		}
	}
	if toolsRaw, has := srv["tools"]; has && toolsRaw != nil {
		toolsMap, ok := toolsRaw.(map[string]any)
		if !ok {
			return "bad_tools_map"
		}
		if rtRaw, hasRT := toolsMap[CodexReadToolName]; hasRT && rtRaw != nil {
			if reason := checkReadToolEntryStrict(rtRaw); reason != "" {
				return reason
			}
		}
	}
	return ""
}

func checkReadToolEntryStrict(raw any) string {
	rt, ok := raw.(map[string]any)
	if !ok {
		return "bad_read_tool_entry"
	}
	if en, has := rt["enabled"]; has && en != nil {
		b, ok := en.(bool)
		if !ok || !b {
			return "read_tool_disabled"
		}
	}
	if dis, has := rt["disabled"]; has && dis != nil {
		b, ok := dis.(bool)
		if !ok || b {
			return "read_tool_disabled"
		}
	}
	if mode, has := rt["approval_mode"]; has && mode != nil {
		if !isCodexApproveMode(mode) {
			return "read_tool_approval_stricter"
		}
	}
	return ""
}

func isCodexApproveMode(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) == "approve"
}

func checkDisabledToolsStrict(raw any) string {
	list, ok := toStringSliceStrict(raw)
	if !ok {
		return "bad_disabled_tools"
	}
	for _, t := range list {
		if t == CodexReadToolName || t == "*" {
			return "read_tool_in_disabled_tools"
		}
	}
	return ""
}

func checkEnabledToolsStrict(raw any) string {
	list, ok := toStringSliceStrict(raw)
	if !ok {
		return "bad_enabled_tools"
	}
	for _, t := range list {
		if t == CodexReadToolName {
			return ""
		}
	}
	return "read_tool_not_in_enabled_tools"
}

func toStringSliceStrict(raw any) ([]string, bool) {
	switch xs := raw.(type) {
	case []string:
		return xs, true
	case []any:
		out := make([]string, len(xs))
		for i, v := range xs {
			s, ok := v.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	default:
		return nil, false
	}
}

// VerifyCodexA4SXServerConfig verifies that config's mcp_servers["a4sx-mesh"] entry is a stdio
// server whose command and args strictly match our own launched server command + args (NOT just name!).
func VerifyCodexA4SXServerConfig(serverCfg map[string]any, expectedCmd string, expectedArgs []string) bool {
	if serverCfg == nil || strings.TrimSpace(expectedCmd) == "" || len(expectedArgs) == 0 {
		return false
	}
	// Never trust a remote/URL MCP server masquerading as a4sx-mesh.
	for _, urlKey := range []string{"url", "server_url", "serverUrl"} {
		if _, has := serverCfg[urlKey]; has {
			return false
		}
	}
	cmdRaw, ok := serverCfg["command"].(string)
	if !ok || strings.TrimSpace(cmdRaw) == "" {
		return false
	}
	gotCmd := filepath.Clean(cmdRaw)
	wantCmd := filepath.Clean(expectedCmd)
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(gotCmd, wantCmd) {
			return false
		}
	} else {
		if gotCmd != wantCmd {
			return false
		}
	}
	argsRaw, hasArgs := serverCfg["args"]
	if !hasArgs || argsRaw == nil {
		return false
	}
	gotArgs, ok := toStringSliceStrict(argsRaw)
	if !ok || len(gotArgs) != len(expectedArgs) {
		return false
	}
	for i := range gotArgs {
		if gotArgs[i] != expectedArgs[i] {
			return false
		}
	}
	return true
}

// CodexElicitationGuard enforces ALL 6 conditions required to auto-accept an
// `mcpServer/elicitation/request` during a Codex wake run.
// Any missing or unknown field fails closed (decline).
type CodexElicitationGuard struct {
	WakeStarted    bool            // (1) this is a wake run a4sx started
	ThreadID       string          // (2a) exact bound threadId
	TurnID         string          // (2b) exact wake turnId
	ExpectedCmd    string          // (3a) our own launched a4sx-mesh server command
	ExpectedArgs   []string        // (3b) our own launched a4sx-mesh server args
	ServerConfig   map[string]any  // (3c) actual mcp_servers["a4sx-mesh"] from config/read
	AllowedMsgIDs  map[string]bool // (6a) ONLY this wake's msg_id / short ref
	EffectiveRules CodexRulesCheck // (6b) effective rules read & none stricter
}

// Check returns (true, "") ONLY when ALL 6 conditions hold. Otherwise returns (false, reason).
func (g CodexElicitationGuard) Check(method string, params map[string]any) (bool, string) {
	if method != "mcpServer/elicitation/request" {
		return false, "wrong_method"
	}
	// (1) This must be a wake run a4sx started.
	if !g.WakeStarted {
		return false, "not_wake_run"
	}
	if params == nil {
		return false, "missing_params"
	}
	// (2) Must match this exact threadId and turnId.
	tid, _ := params["threadId"].(string)
	if g.ThreadID == "" || tid != g.ThreadID {
		return false, "thread_mismatch"
	}
	turnID, _ := params["turnId"].(string)
	if g.TurnID == "" || turnID != g.TurnID {
		return false, "turn_mismatch"
	}
	// (3) serverName == "a4sx-mesh" verified against our own launched server command + args.
	srvName, _ := params["serverName"].(string)
	if srvName != CodexMCPServerName {
		return false, "server_name_mismatch"
	}
	if !VerifyCodexA4SXServerConfig(g.ServerConfig, g.ExpectedCmd, g.ExpectedArgs) {
		return false, "server_identity_unverified"
	}
	// (4) _meta.codex_approval_kind == "mcp_tool_call".
	meta, ok := params["_meta"].(map[string]any)
	if !ok || meta == nil {
		return false, "missing_meta"
	}
	kind, _ := meta["codex_approval_kind"].(string)
	if kind != "mcp_tool_call" {
		return false, "wrong_approval_kind"
	}
	// (5) _meta.tool_name == "a4sx_mesh_read_message" (NEVER send_message or unknown).
	toolName, _ := meta["tool_name"].(string)
	if toolName != CodexReadToolName {
		return false, "tool_not_allowed"
	}
	// (6a) Effective rules must have been read & none stricter.
	if !g.EffectiveRules.Checked || !g.EffectiveRules.Allowed || g.EffectiveRules.Reason != "" {
		return false, "effective_rules_not_allowed"
	}
	// (6b) Tool args must reference ONLY this wake's msg_id / ref.
	if len(g.AllowedMsgIDs) == 0 {
		return false, "no_allowed_msg_ids"
	}
	toolParams, ok := meta["tool_params"].(map[string]any)
	if !ok || len(toolParams) == 0 {
		return false, "missing_tool_params"
	}
	matched := 0
	for k, v := range toolParams {
		if k != "msg_id" && k != "ref" {
			return false, "unexpected_tool_param"
		}
		vs, ok := v.(string)
		if !ok || strings.TrimSpace(vs) == "" || !g.AllowedMsgIDs[vs] {
			return false, "msg_id_not_allowed"
		}
		matched++
	}
	if matched == 0 {
		return false, "no_allowed_msg_ids"
	}
	return true, ""
}

// codexExecHasProfileFlag reports whether extraArgs or env requests a Codex profile.
func codexExecHasProfileFlag(extraArgs []string, getenv func(string) string) bool {
	if getenv != nil && strings.TrimSpace(getenv("CODEX_PROFILE")) != "" {
		return true
	}
	for _, a := range extraArgs {
		t := strings.TrimSpace(a)
		if t == "--profile" || t == "-p" ||
			strings.HasPrefix(t, "--profile=") || strings.HasPrefix(t, "-p=") {
			return true
		}
	}
	return false
}

// CheckCodexExecConfigFiles performs the intentionally small fail-closed config check for the
// `codex exec resume` fallback (NO custom profile-file parser!). When codexHome is unset, resolves
// default `~/.codex`. A missing config.toml is treated as NO rule (allowed). Still rejects profiles,
// symlinks/non-regular/unreadable config.toml, unsupported TOML constructs on a4sx-mesh, and any
// stricter rule on a4sx-mesh / a4sx_mesh_read_message in user or ancestor .codex/config.toml.
func CheckCodexExecConfigFiles(codexHome, cwd string, extraArgs []string, getenv func(string) string) (CodexRulesCheck, error) {
	if codexExecHasProfileFlag(extraArgs, getenv) {
		return CodexRulesCheck{Checked: false, Allowed: false, Reason: "profile_unsupported"}, &CodexProfileUnsupportedErr{}
	}
	codexHome = strings.TrimSpace(codexHome)
	if codexHome == "" {
		homeDir := ""
		if getenv != nil {
			homeDir = strings.TrimSpace(getenv("HOME"))
			if homeDir == "" {
				homeDir = strings.TrimSpace(getenv("USERPROFILE"))
			}
		}
		if homeDir == "" {
			if hd, herr := os.UserHomeDir(); herr == nil {
				homeDir = strings.TrimSpace(hd)
			}
		}
		if homeDir != "" {
			codexHome = filepath.Join(homeDir, ".codex")
		}
	}
	if codexHome != "" {
		userCfgPath := filepath.Join(codexHome, "config.toml")
		if fi, lerr := os.Lstat(userCfgPath); lerr == nil {
			if !fi.Mode().IsRegular() {
				return CodexRulesCheck{Checked: false, Allowed: false, Reason: "config_unreadable"}, &CodexSettingsBlockedErr{Reason: "config_unreadable"}
			}
			raw, err := readCodexTOMLNoFollow(userCfgPath)
			if err != nil {
				return CodexRulesCheck{Checked: false, Allowed: false, Reason: "config_unreadable"}, &CodexSettingsBlockedErr{Reason: "config_unreadable"}
			}
			hasProf, reason := inspectCodexTOMLText(raw)
			if hasProf {
				return CodexRulesCheck{Checked: true, Allowed: false, Reason: "profile_unsupported"}, &CodexProfileUnsupportedErr{}
			}
			if reason != "" {
				return CodexRulesCheck{Checked: true, Allowed: false, Reason: reason}, &CodexSettingsBlockedErr{Reason: reason}
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return CodexRulesCheck{Checked: false, Allowed: false, Reason: "config_unreadable"}, &CodexSettingsBlockedErr{Reason: "config_unreadable"}
		}
	}

	// Check ancestor project .codex/config.toml files when cwd is supplied.
	cwd = strings.TrimSpace(cwd)
	if cwd != "" {
		dir := filepath.Clean(cwd)
		for i := 0; i < codexConfigMaxWalkDepth; i++ {
			projPath := filepath.Join(dir, ".codex", "config.toml")
			if fi, lerr := os.Lstat(projPath); lerr == nil {
				if !fi.Mode().IsRegular() {
					return CodexRulesCheck{Checked: false, Allowed: false, Reason: "project_config_unreadable"}, &CodexSettingsBlockedErr{Reason: "project_config_unreadable"}
				}
				praw, perr := readCodexTOMLNoFollow(projPath)
				if perr != nil {
					return CodexRulesCheck{Checked: false, Allowed: false, Reason: "project_config_unreadable"}, &CodexSettingsBlockedErr{Reason: "project_config_unreadable"}
				}
				pProf, pReason := inspectCodexTOMLText(praw)
				if pProf {
					return CodexRulesCheck{Checked: true, Allowed: false, Reason: "profile_unsupported"}, &CodexProfileUnsupportedErr{}
				}
				if pReason != "" {
					return CodexRulesCheck{Checked: true, Allowed: false, Reason: "project:" + pReason}, &CodexSettingsBlockedErr{Reason: "project:" + pReason}
				}
			} else if !errors.Is(lerr, os.ErrNotExist) {
				// Non-NotExist error (e.g. permission denied on .codex) fails closed.
				return CodexRulesCheck{Checked: false, Allowed: false, Reason: "project_config_unreadable"}, &CodexSettingsBlockedErr{Reason: "project_config_unreadable"}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	return CodexRulesCheck{Checked: true, Allowed: true}, nil
}

func readCodexTOMLNoFollow(path string) (string, error) {
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > codexConfigTOMLMaxBytes {
		return "", errors.New("codex_config: unreadable")
	}
	buf, err := io.ReadAll(io.LimitReader(f, codexConfigTOMLMaxBytes+1))
	if err != nil || len(buf) > codexConfigTOMLMaxBytes {
		return "", errors.New("codex_config: unreadable")
	}
	return string(buf), nil
}

// inspectCodexTOMLText inspects a Codex config.toml conservatively without implementing a full
// profile parser. Returns (hasProfile, blockReason).
func inspectCodexTOMLText(text string) (hasProfile bool, blockReason string) {
	// Strip UTF-8 BOM if present.
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	section := ""
	for _, rawLine := range lines {
		line := strings.TrimSpace(stripTOMLCommentSimple(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			isArr := strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]")
			var inner string
			if isArr {
				inner = strings.TrimSpace(line[2 : len(line)-2])
			} else if strings.HasSuffix(line, "]") {
				inner = strings.TrimSpace(line[1 : len(line)-1])
			} else {
				return false, "toml_parse_error"
			}
			norm := normalizeTOMLHeader(inner)
			if norm == "" {
				return false, "toml_parse_error"
			}
			if norm == "profiles" || strings.HasPrefix(norm, "profiles.") {
				return true, ""
			}
			section = norm
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			// Multiline array/table continuation outside simple lines: fail closed if inside our server section.
			if section == "mcp_servers."+CodexMCPServerName || strings.HasPrefix(section, "mcp_servers."+CodexMCPServerName+".") {
				return false, "toml_multiline_unsupported"
			}
			continue
		}
		key := normalizeTOMLHeader(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		fullKey := key
		if section != "" {
			fullKey = section + "." + key
		}
		if fullKey == "profile" {
			return true, ""
		}
		// Reject inline table / dotted complexity on mcp_servers.a4sx-mesh safely (fail closed).
		srvPrefix := "mcp_servers." + CodexMCPServerName
		if fullKey == "mcp_servers" && strings.Contains(val, CodexMCPServerName) {
			return false, "toml_inline_table_unsupported"
		}
		if fullKey == srvPrefix && strings.HasPrefix(val, "{") {
			return false, "toml_inline_table_unsupported"
		}
		if !strings.HasPrefix(fullKey, srvPrefix+".") {
			continue
		}
		sub := strings.TrimPrefix(fullKey, srvPrefix+".")
		switch sub {
		case "enabled":
			if val != "true" {
				return false, "server_disabled"
			}
		case "default_tools_approval_mode":
			s, ok := unquoteTOMLStr(val)
			if !ok || s != "approve" {
				return false, "default_approval_stricter"
			}
		case "disabled_tools":
			list, ok := parseSimpleTOMLStrArray(val)
			if !ok {
				return false, "bad_disabled_tools"
			}
			for _, t := range list {
				if t == CodexReadToolName || t == "*" {
					return false, "read_tool_in_disabled_tools"
				}
			}
		case "enabled_tools":
			list, ok := parseSimpleTOMLStrArray(val)
			if !ok {
				return false, "bad_enabled_tools"
			}
			found := false
			for _, t := range list {
				if t == CodexReadToolName {
					found = true
					break
				}
			}
			if !found {
				return false, "read_tool_not_in_enabled_tools"
			}
		case "tools." + CodexReadToolName:
			if strings.HasPrefix(val, "{") {
				return false, "toml_inline_table_unsupported"
			}
			return false, "bad_read_tool_entry"
		case "tools." + CodexReadToolName + ".approval_mode":
			s, ok := unquoteTOMLStr(val)
			if !ok || s != "approve" {
				return false, "read_tool_approval_stricter"
			}
		case "tools." + CodexReadToolName + ".enabled":
			if val != "true" {
				return false, "read_tool_disabled"
			}
		case "tools." + CodexReadToolName + ".disabled":
			if val != "false" {
				return false, "read_tool_disabled"
			}
		}
	}
	return false, ""
}

func stripTOMLCommentSimple(line string) string {
	inD, inS, esc := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if esc {
			esc = false
			continue
		}
		if inD {
			if c == '\\' {
				esc = true
			} else if c == '"' {
				inD = false
			}
			continue
		}
		if inS {
			if c == '\'' {
				inS = false
			}
			continue
		}
		switch c {
		case '"':
			inD = true
		case '\'':
			inS = true
		case '#':
			return line[:i]
		}
	}
	return line
}

func normalizeTOMLHeader(s string) string {
	var parts []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		switch s[i] {
		case '"':
			start := i
			i++
			esc := false
			for i < len(s) {
				if esc {
					esc = false
					i++
					continue
				}
				if s[i] == '\\' {
					esc = true
					i++
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				i++
			}
			u, err := strconv.Unquote(s[start:i])
			if err != nil {
				return ""
			}
			parts = append(parts, u)
		case '\'':
			i++
			start := i
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i >= len(s) {
				return ""
			}
			parts = append(parts, s[start:i])
			i++
		default:
			start := i
			for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '-') {
				i++
			}
			if i == start {
				return ""
			}
			parts = append(parts, s[start:i])
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i < len(s) {
			if s[i] != '.' {
				return ""
			}
			i++
		}
	}
	return strings.Join(parts, ".")
}

func unquoteTOMLStr(val string) (string, bool) {
	v := strings.TrimSpace(val)
	if len(v) < 2 {
		return "", false
	}
	if v[0] == '"' && v[len(v)-1] == '"' {
		u, err := strconv.Unquote(v)
		return u, err == nil
	}
	if v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], true
	}
	return "", false
}

func parseSimpleTOMLStrArray(val string) ([]string, bool) {
	v := strings.TrimSpace(val)
	if len(v) < 2 || v[0] != '[' || v[len(v)-1] != ']' {
		return nil, false
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return []string{}, true
	}
	var out []string
	i := 0
	for i < len(inner) {
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t' || inner[i] == ',') {
			i++
		}
		if i >= len(inner) {
			break
		}
		q := inner[i]
		if q != '"' && q != '\'' {
			return nil, false
		}
		start := i
		i++
		esc := false
		for i < len(inner) {
			if q == '"' && esc {
				esc = false
				i++
				continue
			}
			if q == '"' && inner[i] == '\\' {
				esc = true
				i++
				continue
			}
			if inner[i] == q {
				i++
				break
			}
			i++
		}
		s, ok := unquoteTOMLStr(inner[start:i])
		if !ok {
			return nil, false
		}
		out = append(out, s)
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t') {
			i++
		}
		if i < len(inner) {
			if inner[i] != ',' {
				return nil, false
			}
			i++
		}
	}
	return out, true
}

// MarshalJSONSafetyCheck ensures JSON marshaling never emits any secret value from snapshot.
var _ json.Marshaler = CodexAPIKeySnapshot{}
