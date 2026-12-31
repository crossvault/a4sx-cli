// Package cdplugin implements the Claude Desktop / pull-capable MCP server (`a4sx cd-plugin mcp`)
// per §41.K.3: 5 pull-first JSON-RPC 2.0 stdio tools reusing internal/meshmcp, single-flight
// proxyStarter respecting the `stopped` sentinel, and child-env credential scrubbing.
package cdplugin

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshmcp"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	MaxMCPLineBytes        = 256 * 1024
	MaxMCPHTTPBody         = 512 * 1024
	MaxOutboundText        = 32 * 1024
	MaxAttachFileSize      = 1 << 20
	defaultMCPVersion      = "0.1.0"
	proxyStartCooldown     = 10 * time.Second
	maxProxyStarterEntries = 64
	MCPAttachDirEnv        = "A4SX_ATTACH_DIR"
)

// MCPVersion is stamped from cmd/a4sx/cd_plugin.go to cli.Version.
var MCPVersion = defaultMCPVersion

// StartProxyFunc starts a down mcp-attach cell's ipc-proxy detached under attachDir using a
// credential-scrubbed child environment. Defaults to a no-op; wired by cmd/a4sx/cd_plugin.go.
var StartProxyFunc = func(attachDir, iid string, scrubbedEnv []string) {}

// mcpProcLive checks whether (pid, start) is a live process (overridable in tests).
var mcpProcLive = func(pid int, start string) bool {
	if pid <= 0 || start == "" {
		return false
	}
	cur, err := pf.ProcStart(pid)
	return err == nil && cur != "" && cur == start
}

var (
	mcpIIDRe    = regexp.MustCompile(`\Ains_[A-Za-z0-9]{1,64}\z`)
	mcpHex64Re  = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	mcpChatIDRe = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z`)
)

// ScrubChildEnv returns a copy of environ with host/LLM/git/mesh credentials stripped.
func ScrubChildEnv(environ []string) []string {
	return agyattach.ScrubProxyEnv(environ)
}

type proxyStarter struct {
	reviver *meshmcp.ProxyReviver
	revive  func(ctx context.Context, iid string) error
	now     func() time.Time
}

func newProxyStarter(cooldown time.Duration) *proxyStarter {
	return newProxyStarterWithRevive(cooldown, nil)
}

func newProxyStarterWithRevive(cooldown time.Duration, revive func(ctx context.Context, iid string) error) *proxyStarter {
	if cooldown <= 0 {
		cooldown = proxyStartCooldown
	}
	ps := &proxyStarter{
		revive: revive,
		now:    time.Now,
	}
	ps.reviver = &meshmcp.ProxyReviver{
		Cooldown:   cooldown,
		Timeout:    meshmcp.DefaultReviveTimeout,
		MaxEntries: maxProxyStarterEntries,
		Now:        func() time.Time { return ps.now() },
	}
	return ps
}

// ensure calls ReviveProxy or StartProxyFunc(attachDir, iid, scrubbedEnv) at most once
// concurrently per iid (single-flight) and at most once per cooldown window. It always
// respects the `stopped` sentinel so MCP startup/tool calls never fight `a4sx cell stop`.
func (ps *proxyStarter) ensure(attachDir, iid string) bool {
	return ps.ensureCtx(context.Background(), attachDir, iid)
}

func (ps *proxyStarter) ensureCtx(ctx context.Context, attachDir, iid string) bool {
	if ps == nil || ps.reviver == nil || attachDir == "" || !mcpIIDRe.MatchString(iid) {
		return false
	}
	if ccattach.StoppedInDir(attachDir, iid) {
		return false
	}
	var fn func(context.Context) error
	if ps.revive != nil {
		reviveFn := ps.revive
		fn = func(rctx context.Context) error {
			return reviveFn(rctx, iid)
		}
	} else if StartProxyFunc != nil {
		startFn := StartProxyFunc
		fn = func(context.Context) error {
			startFn(attachDir, iid, ScrubChildEnv(os.Environ()))
			return nil
		}
	} else {
		return false
	}
	attempted, _ := ps.reviver.ReviveFunc(ctx, iid, fn)
	return attempted
}

// MCPOpts configures the `a4sx cd-plugin mcp` stdio JSON-RPC 2.0 server (§41.K.3).
type MCPOpts struct {
	AttachDir   string
	CellIID     string
	Harness     string
	Version     string
	NoSend      bool
	HTTPClient  *http.Client
	ReviveProxy func(ctx context.Context, iid string) error // optional test/caller override for proxy revival
}

type cellEndpointState struct {
	InstanceID string
	Cell       string
	MeshID     string
	Token      string
	Harness    string
	Port       int
	MCPAttach  bool
}

// Run executes a `cd-plugin` subcommand (`cd-plugin mcp ...`) and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("attach-dir", "", "")
		cell := fs.String("cell", "", "")
		harnessFlag := fs.String("harness", "", "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return 2
		}
		if h := strings.TrimSpace(*harnessFlag); h != "" && !isAllowedMCPServeHarness(h) {
			return 2
		}
		if *dir == "" {
			*dir = DefaultAttachDir(mcpEnvMapFromOS())
		}
		if ServeMCP(stdin, stdout, MCPOpts{
			AttachDir: *dir,
			CellIID:   *cell,
			Harness:   strings.TrimSpace(*harnessFlag),
			Version:   MCPVersion,
		}) != nil {
			return 1
		}
		return 0
	}
	return 2
}

// DefaultAttachDir computes the default <state>/a4sx/attach path matching amdx._cca_root.
func DefaultAttachDir(env map[string]string) string {
	if v := strings.TrimSpace(env[MCPAttachDirEnv]); v != "" {
		return v
	}
	home := strings.TrimSpace(env["HOME"])
	if runtime.GOOS == "windows" {
		if up := strings.TrimSpace(env["USERPROFILE"]); up != "" {
			home = up
		}
	}
	k, rel := "XDG_STATE_HOME", filepath.Join(".local", "state")
	if runtime.GOOS == "windows" {
		k, rel = "LOCALAPPDATA", filepath.Join("AppData", "Local")
	}
	base := strings.TrimSpace(env[k])
	if base == "" && home != "" {
		base = filepath.Join(home, rel)
	}
	if base != "" {
		return filepath.Join(base, "a4sx", "attach")
	}
	return ""
}

func mcpEnvMapFromOS() map[string]string {
	m := map[string]string{}
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

func listMCPTools(harness string) []meshmcp.ToolDef {
	return listMCPToolsFiltered(harness, true)
}

func listMCPToolsFiltered(harness string, allowSend bool) []meshmcp.ToolDef {
	sp := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	bp := func(d string) map[string]any { return map[string]any{"type": "boolean", "description": d} }
	ip := func(d string) map[string]any { return map[string]any{"type": "integer", "description": d} }
	mt := func(name, desc string, props map[string]any, req ...string) meshmcp.ToolDef {
		if props == nil {
			props = map[string]any{}
		}
		sc := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(req) > 0 {
			sc["required"] = req
		}
		return meshmcp.ToolDef{Name: name, Description: desc, InputSchema: sc}
	}
	cellP := sp(MCPParamCellDesc)
	tools := []meshmcp.ToolDef{
		mt("a4sx_mesh_status",
			mcpHarnessText(MCPToolStatusDesc, harness),
			map[string]any{"cell": cellP}),
		mt("a4sx_mesh_list_peers",
			MCPToolListPeersDesc,
			map[string]any{"cell": cellP}),
	}
	if allowSend {
		tools = append(tools, mt("a4sx_mesh_send_message",
			MCPToolSendMsgDesc,
			map[string]any{
				"to":   sp(MCPParamToDesc),
				"text": sp(MCPParamTextDesc),
				"cell": cellP,
			}, "to", "text"))
	}
	tools = append(tools,
		mt("a4sx_mesh_read_inbox",
			MCPToolReadInboxDesc,
			map[string]any{
				"unread_only": bp(MCPParamUnreadOnlyDesc),
				"limit":       ip(MCPParamLimitDesc),
				"cell":        cellP,
			}),
		mt("a4sx_mesh_read_message",
			MCPToolReadMsgDesc,
			map[string]any{
				"msg_id": sp(MCPParamMsgIDDesc),
				"ack":    bp(MCPParamAckDesc),
				"cell":   cellP,
			}, "msg_id"),
	)
	return tools
}

func isGrokMCPServeHarness(h string) bool {
	return mcpHarnessFamily(h) == "grok"
}

func isCodexMCPServeHarness(h string) bool {
	return mcpHarnessFamily(h) == "codex-chatgpt"
}

func wakeInFlightFieldAt(cli *meshmcp.AttachClient, st *cellEndpointState, field string) bool {
	if cli == nil || st == nil {
		return false
	}
	ep := meshmcp.Endpoint{Port: st.Port, Token: st.Token, By: "a4sx"}
	code, ans, _, err := cli.DoOnce(ep, http.MethodGet, "/v1/status", nil, false, nil)
	if err != nil || code != 200 || ans == nil {
		return false
	}
	v, _ := ans[field].(bool)
	return v
}

func grokWakeInFlightAt(cli *meshmcp.AttachClient, st *cellEndpointState) bool {
	return wakeInFlightFieldAt(cli, st, "grok_wake_in_flight")
}

func codexWakeInFlightAt(cli *meshmcp.AttachClient, st *cellEndpointState) bool {
	return wakeInFlightFieldAt(cli, st, "codex_wake_in_flight")
}

func wakeSendBlockedAt(harness string, cli *meshmcp.AttachClient, st *cellEndpointState) bool {
	if isGrokMCPServeHarness(harness) && grokWakeInFlightAt(cli, st) {
		return true
	}
	if isCodexMCPServeHarness(harness) && codexWakeInFlightAt(cli, st) {
		return true
	}
	return false
}

func mcpSendAllowedForOpts(opts MCPOpts, cli *meshmcp.AttachClient) bool {
	if opts.NoSend {
		return false
	}
	if isGrokMCPServeHarness(opts.Harness) || isCodexMCPServeHarness(opts.Harness) {
		if st, resolveErr := resolveCellEndpoint(opts, ""); resolveErr == "" && st != nil {
			if wakeSendBlockedAt(opts.Harness, cli, st) {
				return false
			}
		}
	}
	return true
}

// ServeMCP serves newline-delimited JSON-RPC 2.0 MCP requests from r to w until EOF.
func ServeMCP(r io.Reader, w io.Writer, opts MCPOpts) error {
	if opts.Version == "" {
		opts.Version = defaultMCPVersion
	}
	cli := meshmcp.NewAttachClient(10 * time.Second)
	cli.MaxBodyBytes = MaxMCPHTTPBody
	if opts.HTTPClient != nil {
		cli.HTTPClient = opts.HTTPClient
	}
	starter := newProxyStarterWithRevive(proxyStartCooldown, opts.ReviveProxy)
	return meshmcp.ServeStdio(r, w, meshmcp.ServerConfig{
		Version:          opts.Version,
		MaxLineBytes:     MaxMCPLineBytes,
		UnknownMethodFmt: "Unknown method: %s",
		Tools:            listMCPToolsFiltered(opts.Harness, !opts.NoSend),
		ListTools: func() []meshmcp.ToolDef {
			return listMCPToolsFiltered(opts.Harness, mcpSendAllowedForOpts(opts, cli))
		},
		OnStart: func(ctx context.Context) {
			reviveBoundMCPProxyOnStart(ctx, opts, starter)
		},
		CallToolWithMeta: func(name string, args map[string]any, meta map[string]any) (string, bool) {
			return dispatchMCPTool(name, args, meta, opts, cli, starter)
		},
	})
}

// reviveBoundMCPProxyOnStart revives a dead recorded ipc-proxy for an unambiguous bound
// mcp-attach cell when the MCP server starts, so desktop apps reconnect without waiting
// for a chat to invoke an a4sx tool. Already-live, unbound, ambiguous, or stopped cells
// trigger zero spawns.
func reviveBoundMCPProxyOnStart(ctx context.Context, opts MCPOpts, starter *proxyStarter) {
	if opts.AttachDir == "" || starter == nil {
		return
	}
	if st, resolveErr := resolveCellEndpoint(opts, ""); st != nil || resolveErr != "" {
		return
	}
	iid := findBoundMCPCellIID(opts.AttachDir, opts.CellIID, opts.Harness, "")
	if iid == "" {
		return
	}
	starter.ensureCtx(ctx, opts.AttachDir, iid)
}

func mcpJSONText(v any) string { b, _ := json.Marshal(v); return string(b) }

func mcpStrField(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	s, _ := m[k].(string)
	return s
}

func mcpBoolField(m map[string]any, k string) bool {
	if m == nil {
		return false
	}
	b, _ := m[k].(bool)
	return b
}

func mcpErrText(code string, status int) string { return mcpErrTextMsg(code, status, "") }

func mcpErrTextMsg(code string, status int, msg string) string {
	obj := map[string]any{"ok": false, "error": code}
	if status > 0 {
		obj["status"] = status
	}
	if msg != "" {
		obj["message"] = msg
	}
	return mcpJSONText(obj)
}

func dispatchMCPTool(name string, args, meta map[string]any, opts MCPOpts, cli *meshmcp.AttachClient, starter *proxyStarter) (string, bool) {
	switch name {
	case "a4sx_mesh_status", "a4sx_mesh_list_peers", "a4sx_mesh_send_message", "a4sx_mesh_read_inbox", "a4sx_mesh_read_message":
	default:
		return mcpErrText("unknown_tool", 0), true
	}
	if name == "a4sx_mesh_send_message" && opts.NoSend {
		return mcpErrText("send_not_allowed", 403), true
	}

	wantCell := ""
	if rawCell, has := args["cell"]; has && rawCell != nil {
		cs, okStr := rawCell.(string)
		if !okStr {
			return mcpErrText("bad_arguments", 400), true
		}
		wantCell = strings.TrimSpace(cs)
	}

	chatID, badChatID := extractMetaChatID(meta)
	if badChatID {
		return mcpErrText("bad_chat_id", 400), true
	}

	var st *cellEndpointState
	var autoStartIID string
	matchedRule1 := false

	// Rule 1: If _meta carries a valid chatID bound in bindings.json (scoped to this harness family), use that cell.
	if opts.CellIID == "" && chatID != "" {
		if iid, bd, ok := lookupChatIDBinding(opts.AttachDir, chatID, opts.Harness); ok {
			matchedRule1 = true
			if wantCell != "" && wantCell != iid && wantCell != mcpStrField(bd, "cell") {
				return mcpErrText("cell_mismatch", 403), true
			}
			if loaded, ok2 := loadCellEndpoint(opts.AttachDir, iid); ok2 && loaded.MCPAttach {
				st = loaded
			} else {
				autoStartIID = iid
				if starter.ensure(opts.AttachDir, autoStartIID) {
					if st2, ok3 := loadCellEndpoint(opts.AttachDir, autoStartIID); ok3 && st2.MCPAttach {
						st = st2
					}
				}
			}
		}
	}

	// If this chatID was explicitly bound and later forgotten/removed, refuse immediately
	// with cell_forgotten — never silently fall back to an old-kind (<program>-ins_...) cell
	// and still report cell_forgotten even when it was the last chat-bound cell.
	if !matchedRule1 && opts.CellIID == "" && chatID != "" {
		if notice, forgotten := ccattach.LookupForgotten(opts.AttachDir, chatID); forgotten {
			return mcpErrTextMsg("cell_forgotten", 409, notice), true
		}
	}

	// Rule 2: If chatID is missing or not bound, use this program's old-kind cell (<program>-ins_... or non-chat-bound cell).
	if !matchedRule1 {
		var resolveErr string
		st, resolveErr = resolveCellEndpoint(opts, wantCell)
		if resolveErr == "cell_mismatch" {
			return mcpErrText("cell_mismatch", 403), true
		}
		if resolveErr == "ambiguous_cell" {
			return mcpErrTextMsg("ambiguous_cell", 409, MCPAmbiguousCellText), true
		}
		if st == nil {
			autoStartIID = findBoundMCPCellIID(opts.AttachDir, opts.CellIID, opts.Harness, wantCell)
			if autoStartIID != "" && starter.ensure(opts.AttachDir, autoStartIID) {
				if st2, ok2 := loadCellEndpoint(opts.AttachDir, autoStartIID); ok2 && st2.MCPAttach {
					st = st2
				}
			}
		}
	}

	// Rule 3: No Rule 1 match and no old-kind cell: if this program has chat-bound cells, fail closed with clear message.
	if !matchedRule1 && st == nil && autoStartIID == "" && opts.CellIID == "" && hasThreadKeyedMCPBinding(opts.AttachDir, opts.Harness) {
		if chatID == "" {
			return mcpErrTextMsg("missing_chat_id", 409, MCPMissingChatIDText), true
		}
		if name == "a4sx_mesh_status" {
			return mcpJSONText(map[string]any{
				"bound":      false,
				"mcp_attach": false,
				"message":    MCPChatUnboundText,
			}), false
		}
		return mcpErrTextMsg("unbound", 409, MCPChatUnboundText), true
	}

	if st == nil {
		if notice, ok := ccattach.LookupForgottenByCell(opts.AttachDir, opts.CellIID, wantCell); ok {
			return mcpErrTextMsg("cell_forgotten", 409, notice), true
		}
		if autoStartIID != "" && ccattach.StoppedInDir(opts.AttachDir, autoStartIID) {
			cellLabel := autoStartIID
			if m := mcpReadAttachJSON(filepath.Join(opts.AttachDir, "cells", autoStartIID+".json")); m != nil {
				if c := mcpStrField(m, "cell"); c != "" {
					cellLabel = c
				}
			}
			stoppedMsg := fmt.Sprintf(mcpHarnessText(MCPProxyStoppedText, opts.Harness), cellLabel, cellLabel)
			if name == "a4sx_mesh_status" {
				return mcpJSONText(map[string]any{
					"bound":       true,
					"mcp_attach":  true,
					"stopped":     true,
					"instance_id": autoStartIID,
					"message":     stoppedMsg,
				}), false
			}
			return mcpErrTextMsg("proxy_stopped", 409, stoppedMsg), true
		}
		if name == "a4sx_mesh_status" {
			return mcpJSONText(map[string]any{
				"bound":      false,
				"mcp_attach": false,
				"message":    mcpHarnessText(MCPStatusUnboundText, opts.Harness),
			}), false
		}
		return mcpErrTextMsg("unbound", 409, mcpHarnessText(MCPUnboundText, opts.Harness)), true
	}

	ep := meshmcp.Endpoint{Port: st.Port, Token: st.Token}
	restart := func() (meshmcp.Endpoint, bool) {
		if starter.ensure(opts.AttachDir, st.InstanceID) {
			if st2, ok2 := loadCellEndpoint(opts.AttachDir, st.InstanceID); ok2 && st2.MCPAttach {
				st = st2
				ep = meshmcp.Endpoint{Port: st2.Port, Token: st2.Token}
				return ep, true
			}
		}
		return ep, false
	}
	// reads, and an ack (a second one changes nothing), may run twice; a send goes through DoOnce itself, below
	doCall := func(method, path string, body map[string]any) (int, map[string]any, error) {
		code, ans, _, err := cli.DoOnce(ep, method, path, body, true, restart)
		return code, ans, err
	}

	handleResp := func(code int, ans map[string]any, err error, notFoundCode, notFoundMsg string) (string, bool) {
		if err != nil {
			if name == "a4sx_mesh_status" {
				meshLabel := st.MeshID
				if meshLabel == "" {
					meshLabel = "a4sx"
				}
				return mcpErrTextMsg("proxy_unreachable", 0, fmt.Sprintf(mcpHarnessText(MCPStatusDownText, opts.Harness), st.Cell, meshLabel, st.Cell)), true
			}
			return mcpErrTextMsg("proxy_unreachable", 0, fmt.Sprintf(mcpHarnessText(MCPProxyDownText, opts.Harness), st.Cell, st.Cell)), true
		}
		if code == 404 && notFoundCode != "" {
			return mcpErrTextMsg(notFoundCode, 404, notFoundMsg), true
		}
		if code != 200 {
			if ec := mcpStrField(ans, "error"); ec != "" {
				return mcpErrText(ec, code), true
			}
			return mcpErrText("failed", code), true
		}
		if name == "a4sx_mesh_status" {
			delete(ans, "link_list")
			delete(ans, "token")
		}
		if name == "a4sx_mesh_send_message" && ans["ok"] == false {
			return mcpJSONText(ans), true
		}
		return mcpJSONText(ans), false
	}

	switch name {
	case "a4sx_mesh_status":
		code, ans, err := doCall(http.MethodGet, "/v1/status", nil)
		return handleResp(code, ans, err, "", "")
	case "a4sx_mesh_list_peers":
		code, ans, err := doCall(http.MethodGet, "/v1/peers?detail=1", nil)
		return handleResp(code, ans, err, "", "")
	case "a4sx_mesh_send_message":
		if opts.NoSend || wakeSendBlockedAt(opts.Harness, cli, st) {
			return mcpErrText("send_not_allowed", 403), true
		}
		to, text := mcpStrField(args, "to"), mcpStrField(args, "text")
		if strings.TrimSpace(to) == "" || strings.TrimSpace(text) == "" {
			return mcpErrText("bad_arguments", 400), true
		}
		if len(text) > MaxOutboundText {
			return mcpErrText("too_large", 413), true
		}
		payload := map[string]any{"to": to, "text": text, "notices": true}
		if wantCell != "" {
			payload["cell"] = wantCell
		}
		code, ans, maybe, err := cli.DoOnce(ep, http.MethodPost, "/v1/send", payload, false, restart)
		if maybe {
			return mcpErrTextMsg("maybe_sent", code, strings.ReplaceAll(TextGrokMaybe, "{why}", meshmcp.MaybeWhy(code, err))), true
		}
		return handleResp(code, ans, err, "", "")
	case "a4sx_mesh_read_inbox":
		q := url.Values{}
		if mcpBoolField(args, "unread_only") {
			q.Set("unread", "1")
		}
		if rawLim, has := args["limit"]; has && rawLim != nil {
			var lim int64
			if n, ok := pyjson.Int(rawLim); ok {
				lim = n
			} else if f, ok := rawLim.(float64); ok && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= float64(math.MinInt64) && f < float64(math.MaxInt64) && math.Trunc(f) == f {
				lim = int64(f)
			} else if num, ok := rawLim.(json.Number); ok {
				if f, err := num.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= float64(math.MinInt64) && f < float64(math.MaxInt64) && math.Trunc(f) == f {
					lim = int64(f)
				}
			}
			if lim > 0 {
				q.Set("limit", strconv.FormatInt(lim, 10))
			}
		}
		path := "/v1/inbox"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		code, ans, err := doCall(http.MethodGet, path, nil)
		return handleResp(code, ans, err, "", "")
	case "a4sx_mesh_read_message":
		msgID := mcpStrField(args, "msg_id")
		if msgID == "" || strings.ContainsAny(msgID, `/\?#`+" \t\r\n") || strings.Contains(msgID, "..") {
			return mcpErrTextMsg("not_found", 404, MCPReadMsgGoneText), true
		}
		code, ans, err := doCall(http.MethodGet, "/v1/inbox/"+url.PathEscape(msgID), nil)
		if err == nil && (code == 409 || code == 404) && mcpStrField(ans, "error") == "ambiguous_ref" {
			return mcpErrTextMsg("ambiguous_ref", code, MCPReadMsgAmbiguousText), true
		}
		if err != nil || code != 200 {
			return handleResp(code, ans, err, "not_found", MCPReadMsgGoneText)
		}
		if mcpBoolField(args, "ack") {
			acode, _, aerr := doCall(http.MethodPost, "/v1/inbox/"+url.PathEscape(msgID)+"/ack", nil)
			if aerr == nil && acode == 200 {
				ans["acked"] = true
			}
		}
		return mcpJSONText(ans), false
	}
	return mcpErrText("unknown_tool", 0), true
}

func resolveCellEndpoint(opts MCPOpts, wantCell string) (*cellEndpointState, string) {
	if opts.AttachDir == "" {
		return nil, ""
	}
	if opts.CellIID != "" {
		st, ok := loadCellEndpoint(opts.AttachDir, opts.CellIID)
		if !ok || !st.MCPAttach {
			if wantCell != "" && wantCell != opts.CellIID {
				return nil, "cell_mismatch"
			}
			return nil, ""
		}
		if wantCell != "" && wantCell != st.InstanceID && wantCell != st.Cell {
			return nil, "cell_mismatch"
		}
		return st, ""
	}
	chatBoundIIDs := threadBoundMCPCellIIDs(opts.AttachDir)
	allowedCodexOld := oldKindCodexChatGPTCellIIDs(opts.AttachDir)
	entries, _ := os.ReadDir(filepath.Join(opts.AttachDir, "cells"))
	var found *cellEndpointState
	for _, ent := range entries {
		n := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".messages.json") {
			continue
		}
		iid := strings.TrimSuffix(n, ".json")
		if chatBoundIIDs[iid] {
			continue
		}
		st, ok := loadCellEndpoint(opts.AttachDir, iid)
		if !ok || !st.MCPAttach {
			continue
		}
		if !mcpHarnessMatches(st.Harness, opts.Harness) {
			continue
		}
		if (isCodexChatGPTHarness(st.Harness) || isCodexChatGPTHarness(opts.Harness)) && !allowedCodexOld[iid] {
			continue
		}
		if wantCell != "" && wantCell != st.InstanceID && wantCell != st.Cell {
			continue
		}
		if found != nil {
			return nil, "ambiguous_cell"
		}
		found = st
	}
	return found, ""
}

func findBoundMCPCellIID(attachDir, explicitIID, wantHarness, wantCell string) string {
	if attachDir == "" {
		return ""
	}
	if mcpIIDRe.MatchString(explicitIID) {
		if wantCell == "" || wantCell == explicitIID {
			return explicitIID
		}
		m := mcpReadAttachJSON(filepath.Join(attachDir, "cells", explicitIID+".json"))
		if m != nil && mcpStrField(m, "cell") == wantCell {
			return explicitIID
		}
		return ""
	}
	// Check bindings.json first for old-kind (<program>-ins_...) mcp-attach bindings only.
	// Chat-bound (thread_id-keyed) cells are NEVER resolved here.
	if b := mcpReadAttachJSON(filepath.Join(attachDir, "bindings.json")); b != nil {
		if sess, ok := b["sessions"].(map[string]any); ok {
			var found string
			for sid, v := range sess {
				bd, ok := v.(map[string]any)
				if !ok {
					continue
				}
				if !isMCPAttachBinding(bd) || !mcpHarnessMatches(mcpStrField(bd, "harness"), wantHarness) {
					continue
				}
				if !isSyntheticMCPBindingKey(sid) {
					continue
				}
				iid := mcpStrField(bd, "instance_id")
				if !mcpIIDRe.MatchString(iid) {
					continue
				}
				if wantCell != "" && wantCell != iid && wantCell != mcpStrField(bd, "cell") {
					continue
				}
				if found != "" && found != iid {
					return ""
				}
				found = iid
			}
			if found != "" {
				return found
			}
		}
	}
	// Fallback to cells/*.json with mcp_attach=true (excluding chat-bound cells;
	// Codex/ChatGPT cells require a positive <program>-ins_... entry in bindings.json).
	chatBoundIIDs := threadBoundMCPCellIIDs(attachDir)
	allowedCodexOld := oldKindCodexChatGPTCellIIDs(attachDir)
	entries, _ := os.ReadDir(filepath.Join(attachDir, "cells"))
	var found string
	for _, ent := range entries {
		n := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".messages.json") {
			continue
		}
		iid := strings.TrimSuffix(n, ".json")
		if !mcpIIDRe.MatchString(iid) || chatBoundIIDs[iid] {
			continue
		}
		m := mcpReadAttachJSON(filepath.Join(attachDir, "cells", n))
		if m == nil || m["instance_id"] != iid || m["mcp_attach"] != true {
			continue
		}
		if !mcpHarnessMatches(mcpStrField(m, "harness"), wantHarness) {
			continue
		}
		if (isCodexChatGPTHarness(mcpStrField(m, "harness")) || isCodexChatGPTHarness(wantHarness)) && !allowedCodexOld[iid] {
			continue
		}
		if wantCell != "" && wantCell != iid && wantCell != mcpStrField(m, "cell") {
			continue
		}
		if found != "" {
			return ""
		}
		found = iid
	}
	return found
}

// oldKindCodexChatGPTCellIIDs returns the positive allowlist of Codex/ChatGPT instance IDs
// bound in bindings.json under an old-kind (<program>-ins_...) key. If bindings.json is
// missing, unreadable, or lacks such a key for a Codex/ChatGPT cell, it returns an empty set
// (fail closed so a chat-bound cell is never treated as an old-kind cell).
func oldKindCodexChatGPTCellIIDs(attachDir string) map[string]bool {
	allowed := map[string]bool{}
	if attachDir == "" {
		return allowed
	}
	b := mcpReadAttachJSON(filepath.Join(attachDir, "bindings.json"))
	if b == nil {
		return allowed
	}
	sess, ok := b["sessions"].(map[string]any)
	if !ok {
		return allowed
	}
	for sid, v := range sess {
		if !isSyntheticMCPBindingKey(sid) {
			continue
		}
		bd, ok := v.(map[string]any)
		if !ok || !isMCPAttachBinding(bd) {
			continue
		}
		if !isCodexChatGPTHarness(mcpStrField(bd, "harness")) {
			continue
		}
		iid := mcpStrField(bd, "instance_id")
		if mcpIIDRe.MatchString(iid) {
			allowed[iid] = true
		}
	}
	return allowed
}

// threadBoundMCPCellIIDs returns the set of instance IDs bound strictly to a chat/thread ID
// (non-synthetic key) and NOT also bound via an old-kind (<program>-ins_...) key.
func threadBoundMCPCellIIDs(attachDir string) map[string]bool {
	chatOnly := map[string]bool{}
	if attachDir == "" {
		return chatOnly
	}
	b := mcpReadAttachJSON(filepath.Join(attachDir, "bindings.json"))
	if b == nil {
		return chatOnly
	}
	sess, ok := b["sessions"].(map[string]any)
	if !ok {
		return chatOnly
	}
	synthetic := map[string]bool{}
	for sid, v := range sess {
		bd, ok := v.(map[string]any)
		if !ok || !isMCPAttachBinding(bd) {
			continue
		}
		iid := mcpStrField(bd, "instance_id")
		if !mcpIIDRe.MatchString(iid) {
			continue
		}
		if isSyntheticMCPBindingKey(sid) {
			synthetic[iid] = true
		} else if mcpChatIDRe.MatchString(sid) {
			chatOnly[iid] = true
		}
	}
	for iid := range synthetic {
		delete(chatOnly, iid)
	}
	return chatOnly
}

func mcpHarnessDisplayName(h string) string {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "claude-desktop":
		return "Claude Desktop"
	case "claude-code":
		return "Claude Code"
	case "antigravity", "agy", "agy-attach":
		return "Antigravity"
	case "chatgpt", "chatgpt-desktop":
		return "ChatGPT"
	case "codex", "codex-cli", "codex-desktop":
		return "Codex"
	case "opencode", "open-code":
		return "OpenCode"
	case "cursor", "cursor-ide":
		return "Cursor"
	case "grok", "grok-cli", "grok-desktop", "grok-build":
		return "Grok"
	default:
		return ""
	}
}

func mcpHarnessAttachFlag(h string) string {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "claude-desktop":
		return "claude-desktop"
	case "claude-code":
		return "claude-code"
	case "antigravity", "agy", "agy-attach":
		return "antigravity"
	case "chatgpt", "chatgpt-desktop":
		return "chatgpt"
	case "codex", "codex-cli", "codex-desktop":
		return "codex"
	case "opencode", "open-code":
		return "opencode"
	case "cursor", "cursor-ide":
		return "cursor"
	case "grok", "grok-cli", "grok-desktop", "grok-build":
		return "grok"
	default:
		return ""
	}
}

func mcpHarnessText(base, harness string) string {
	trimmed := strings.TrimSpace(harness)
	if trimmed == "" || strings.EqualFold(trimmed, "claude-desktop") {
		return base
	}
	label := mcpHarnessDisplayName(trimmed)
	flagVal := mcpHarnessAttachFlag(trimmed)
	if label == "" {
		out := strings.Replace(base, "Claude Desktop session", "chat", 1)
		if strings.HasPrefix(out, "this chat") {
			out = "This chat" + strings.TrimPrefix(out, "this chat")
		}
		out = strings.ReplaceAll(out, "--harness claude-desktop ", "")
		out = strings.ReplaceAll(out, " --harness claude-desktop", "")
		return out
	}
	out := strings.Replace(base, "Claude Desktop", label, 1)
	if flagVal != "" {
		out = strings.ReplaceAll(out, "--harness claude-desktop", "--harness "+flagVal)
	}
	return out
}

func isAllowedMCPServeHarness(h string) bool {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "claude-desktop",
		"chatgpt", "chatgpt-desktop",
		"codex", "codex-cli", "codex-desktop",
		"opencode", "open-code",
		"cursor", "cursor-ide",
		"grok", "grok-cli", "grok-desktop", "grok-build":
		return true
	default:
		return false
	}
}

func isCodexChatGPTHarness(h string) bool {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "codex", "codex-cli", "codex-desktop", "chatgpt", "chatgpt-desktop":
		return true
	default:
		return false
	}
}

func mcpHarnessFamily(h string) string {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "codex", "codex-cli", "codex-desktop", "chatgpt", "chatgpt-desktop":
		return "codex-chatgpt"
	case "claude-desktop":
		return "claude-desktop"
	case "opencode", "open-code":
		return "opencode"
	case "cursor", "cursor-ide":
		return "cursor"
	case "grok", "grok-cli", "grok-desktop", "grok-build":
		return "grok"
	default:
		return ""
	}
}

func mcpHarnessMatches(have, want string) bool {
	wantFam := mcpHarnessFamily(want)
	if wantFam == "" {
		return true
	}
	haveFam := mcpHarnessFamily(have)
	if wantFam == "claude-desktop" && haveFam == "" {
		return true
	}
	return haveFam == wantFam
}

// IsSyntheticMCPBindingKey reports whether sid uses a synthetic old-kind
// (<harness>-ins_...) binding key prefix.
func IsSyntheticMCPBindingKey(sid string) bool {
	return isSyntheticMCPBindingKey(sid)
}

func isSyntheticMCPBindingKey(sid string) bool {
	low := strings.ToLower(strings.TrimSpace(sid))
	for _, p := range []string{
		"claude-desktop-ins_",
		"chatgpt-ins_",
		"chatgpt-desktop-ins_",
		"codex-ins_",
		"codex-cli-ins_",
		"codex-desktop-ins_",
		"opencode-ins_",
		"cursor-ins_",
		"grok-ins_",
		"grok-build-ins_",
	} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func extractMetaChatID(meta map[string]any) (string, bool) {
	if meta == nil {
		return "", false
	}
	var found string
	for _, k := range []string{"threadId", "thread_id", "sessionId", "session_id"} {
		raw, has := meta[k]
		if !has || raw == nil {
			continue
		}
		s, ok := raw.(string)
		if !ok {
			return "", true
		}
		s = strings.TrimSpace(s)
		if s == "" || !mcpChatIDRe.MatchString(s) || strings.Contains(s, "..") {
			return "", true
		}
		if found != "" && found != s {
			return "", true
		}
		found = s
	}
	return found, false
}

func hasThreadKeyedMCPBinding(attachDir, wantHarness string) bool {
	if attachDir == "" {
		return false
	}
	b := mcpReadAttachJSON(filepath.Join(attachDir, "bindings.json"))
	if b == nil {
		return false
	}
	sess, ok := b["sessions"].(map[string]any)
	if !ok {
		return false
	}
	for sid, v := range sess {
		bd, ok := v.(map[string]any)
		if !ok || !isMCPAttachBinding(bd) {
			continue
		}
		if !mcpHarnessMatches(mcpStrField(bd, "harness"), wantHarness) {
			continue
		}
		if !isSyntheticMCPBindingKey(sid) && mcpChatIDRe.MatchString(sid) {
			return true
		}
	}
	return false
}

func lookupChatIDBinding(attachDir, tid, wantHarness string) (string, map[string]any, bool) {
	if attachDir == "" || tid == "" || isSyntheticMCPBindingKey(tid) {
		return "", nil, false
	}
	b := mcpReadAttachJSON(filepath.Join(attachDir, "bindings.json"))
	if b == nil {
		return "", nil, false
	}
	sess, ok := b["sessions"].(map[string]any)
	if !ok {
		return "", nil, false
	}
	raw, exists := sess[tid]
	if !exists {
		return "", nil, false
	}
	bd, ok := raw.(map[string]any)
	if !ok || !isMCPAttachBinding(bd) {
		return "", nil, false
	}
	if !mcpHarnessMatches(mcpStrField(bd, "harness"), wantHarness) {
		return "", nil, false
	}
	iid := mcpStrField(bd, "instance_id")
	if !mcpIIDRe.MatchString(iid) {
		return "", nil, false
	}
	return iid, bd, true
}

func isMCPAttachBinding(bd map[string]any) bool {
	if pk := strings.TrimSpace(mcpStrField(bd, "proxy_kind")); pk != "" {
		return pk == "mcp-attach" || pk == "mcp_attach"
	}
	h := strings.TrimSpace(mcpStrField(bd, "harness"))
	return h == "mcp-attach" || h == "mcp_attach" || isAllowedMCPServeHarness(h)
}

func loadCellEndpoint(attachDir, iid string) (*cellEndpointState, bool) {
	if !mcpIIDRe.MatchString(iid) {
		return nil, false
	}
	m := mcpReadAttachJSON(filepath.Join(attachDir, "cells", iid+".json"))
	port, okPort := pyjson.Int(m["port"])
	pid, okPid := pyjson.Int(m["pid"])
	tok, start := mcpStrField(m, "token"), mcpStrField(m, "proc_start")
	if m == nil || m["instance_id"] != iid || !okPort || port <= 0 || port > 65535 || !okPid || !mcpHex64Re.MatchString(tok) || start == "" || !mcpProcLive(int(pid), start) {
		return nil, false
	}
	return &cellEndpointState{
		InstanceID: iid,
		Cell:       mcpStrField(m, "cell"),
		MeshID:     mcpStrField(m, "mesh_id"),
		Token:      tok,
		Harness:    mcpStrField(m, "harness"),
		Port:       int(port),
		MCPAttach:  m["mcp_attach"] == true,
	}, true
}

func mcpReadAttachJSON(path string) map[string]any {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxAttachFileSize+1))
	if err != nil || len(raw) > MaxAttachFileSize {
		return nil
	}
	m, ok := pyjson.LoadsObject(raw)
	if !ok {
		return nil
	}
	return m
}
