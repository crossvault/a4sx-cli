package agyplugin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	a4sxcli "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshmcp"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	MaxMCPLineBytes        = 256 * 1024
	MaxMCPHTTPBody         = 512 * 1024
	MaxOutboundText        = 32 * 1024
	defaultMCPVersion      = "0.1.0"
	proxyStartCooldown     = 10 * time.Second
	maxProxyStarterEntries = 64
)

// agyPushNoticeWindows gates the push_env_missing notice to Windows (where push
// exists); Linux/macOS disable push in agyattach/trust_unix.go.
var agyPushNoticeWindows = runtime.GOOS == "windows"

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

// ensure calls ReviveProxy or StartProxyFunc(attachDir, iid) at most once concurrently per
// iid (single-flight) and at most once per cooldown window so MCP startup/tool calls never
// spam proxy spawns or fight an explicit `a4sx cell stop`.
func (ps *proxyStarter) ensure(attachDir, iid string) bool {
	return ps.ensureCtx(context.Background(), attachDir, iid)
}

func (ps *proxyStarter) ensureCtx(ctx context.Context, attachDir, iid string) bool {
	if ps == nil || ps.reviver == nil || attachDir == "" || !iidRe.MatchString(iid) {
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
			startFn(attachDir, iid)
			return nil
		}
	} else {
		return false
	}
	attempted, _ := ps.reviver.ReviveFunc(ctx, iid, fn)
	return attempted
}

func (ps *proxyStarter) trackedEntries() int {
	if ps == nil || ps.reviver == nil {
		return 0
	}
	return ps.reviver.TrackedEntries()
}

var (
	iidRe   = regexp.MustCompile(`\Ains_[A-Za-z0-9]{1,64}\z`)
	hex64Re = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
)

// MCPOpts configures the stdio JSON-RPC 2.0 MCP server (§41.J.4).
type MCPOpts struct {
	AttachDir, CellIID, Version string
	Host                        HostIdentity
	Aliases                     bool
	HTTPClient                  *http.Client
	ReviveProxy                 func(ctx context.Context, iid string) error // optional test/caller override for proxy revival
}

type cellEndpointState struct {
	InstanceID, Cell, MeshID, Token string
	Port                            int
	AgyAttach                       bool
	PushEnvMissing                  bool
	EnvHostPID                      int
	EnvHostProcStart                string
}

func listTools(withAliases bool) []meshmcp.ToolDef {
	sp := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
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
	toP, txtP, cellP, convP := sp(ParamToDesc), sp(ParamTextDesc), sp(ParamCellDesc), sp(ParamConvIDDesc)
	tools := []meshmcp.ToolDef{
		mt("status", ToolStatusDesc, map[string]any{"conversation_id": convP}),
		mt("list_peers", ToolListPeersDesc, map[string]any{"conversation_id": convP}),
		mt("send_message", ToolSendMsgDesc, map[string]any{"to": toP, "text": txtP, "conversation_id": convP}, "to", "text"),
		mt("read_message", ToolReadMsgDesc, map[string]any{"msg_id": sp(ParamMsgIDDesc), "conversation_id": convP}, "msg_id"),
	}
	if withAliases {
		tools = append(tools,
			mt("a4sx_mesh_status", ToolStatusDesc, map[string]any{"cell": cellP, "conversation_id": convP}),
			mt("a4sx_mesh_list_peers", ToolListPeersDesc, map[string]any{"cell": cellP, "conversation_id": convP}),
			mt("a4sx_mesh_send_message", ToolSendMsgDesc, map[string]any{"to": toP, "text": txtP, "cell": cellP, "conversation_id": convP}, "to", "text"),
			mt("a4sx_mesh_bind_conversation", ToolBindConvDesc,
				map[string]any{"conversation_id": convP, "cell": cellP}),
		)
	}
	return tools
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
		Tools:            listTools(opts.Aliases),
		OnStart: func(ctx context.Context) {
			reviveBoundAgyProxyOnStart(ctx, opts, starter)
		},
		CallToolWithMeta: func(name string, args map[string]any, meta map[string]any) (string, bool) {
			return dispatchMCPTool(name, args, meta, opts, cli, starter)
		},
	})
}

// reviveBoundAgyProxyOnStart revives dead recorded ipc-proxies for all Antigravity cells bound
// or restored on this host when the MCP server starts on any OS (Windows, macOS, Linux). Unbound
// sessions, already-live proxies, and manually stopped cells trigger zero spawns.
func reviveBoundAgyProxyOnStart(ctx context.Context, opts MCPOpts, starter *proxyStarter) {
	if opts.AttachDir == "" || starter == nil {
		return
	}
	// After an Antigravity restart/reboot the new host has no registration yet: adopt all
	// remembered comes-back agy-attach bindings nobody holds as restored marks (push only; tools
	// stay unbound until each conversation's own SessionStart/PreInvocation or a manual attach).
	_, _ = AdoptOrphanedAgyBindings(opts.AttachDir, opts.Host)
	seen := map[string]bool{}
	var targetIIDs []string
	addIID := func(iid string) {
		if !iidRe.MatchString(iid) || seen[iid] {
			return
		}
		seen[iid] = true
		targetIIDs = append(targetIIDs, iid)
	}
	for _, hb := range resolveHostBindings(opts.AttachDir, opts.Host) {
		addIID(strField(hb.bd, "instance_id"))
	}
	for _, m := range RestoredBindingsForHost(opts.AttachDir, opts.Host) {
		addIID(m.IID)
	}
	for _, iid := range targetIIDs {
		if !cellProxyNeedsStart(opts.AttachDir, iid, opts.Host) {
			continue
		}
		starter.ensureCtx(ctx, opts.AttachDir, iid)
	}
}

func jsonText(v any) string { b, _ := json.Marshal(v); return string(b) }
func errText(code string, status int) string {
	return errTextMsg(code, status, "")
}

func errTextMsg(code string, status int, msg string) string {
	obj := map[string]any{"ok": false, "error": code}
	if status > 0 {
		obj["status"] = status
	}
	if msg != "" {
		obj["message"] = msg
	}
	return jsonText(obj)
}

// resolveMCPTarget resolves the calling conversation and its binding on opts.Host in strict priority:
//  1. args["conversation_id"] or params["_meta"]["conversationId"|"conversation_id"]
//  2. os.Getenv("ANTIGRAVITY_CONVERSATION_ID")
//  3. args["cell"] matched against live (opts.Host, sid) bindings
//  4. Fallback: all live bound regs on opts.Host — 1 -> use it; >= 2 -> fail closed 409 ambiguous_conversation.
func resolveMCPTarget(opts MCPOpts, args, meta map[string]any) (sid string, bd map[string]any, bound bool, errCode string, errStatus int) {
	var explicitSID string
	if rawCID, has := args["conversation_id"]; has && rawCID != nil {
		cid, okStr := rawCID.(string)
		if !okStr || (cid != "" && !agyattach.ConvIDRe.MatchString(cid)) {
			return "", nil, false, "bad_conversation_id", 400
		}
		explicitSID = cid
	}
	if explicitSID == "" && meta != nil {
		for _, k := range []string{"conversationId", "conversation_id"} {
			if cid := strField(meta, k); agyattach.ConvIDRe.MatchString(cid) {
				explicitSID = cid
				break
			}
		}
	}
	if explicitSID == "" {
		if cid := os.Getenv(EnvAgyConversationID); agyattach.ConvIDRe.MatchString(cid) && hostSessionReg(opts.AttachDir, opts.Host, cid) != nil {
			explicitSID = cid
		}
	}
	if explicitSID != "" {
		bd, bound = resolveSessionBinding(opts.AttachDir, opts.Host, explicitSID)
		return explicitSID, bd, bound, "", 0
	}
	bindings := resolveHostBindings(opts.AttachDir, opts.Host)
	if wantCell := strField(args, "cell"); wantCell != "" {
		var matches []hostBinding
		for _, hb := range bindings {
			if strField(hb.bd, "instance_id") == wantCell || strField(hb.bd, "cell") == wantCell {
				matches = append(matches, hb)
			}
		}
		if len(matches) == 1 {
			return matches[0].sid, matches[0].bd, true, "", 0
		}
		if len(matches) > 1 {
			return "", nil, false, "ambiguous_conversation", 409
		}
		return "", nil, false, "", 0
	}
	if len(bindings) == 1 {
		return bindings[0].sid, bindings[0].bd, true, "", 0
	}
	if len(bindings) >= 2 {
		return "", nil, false, "ambiguous_conversation", 409
	}
	return "", nil, false, "", 0
}

func dispatchMCPTool(name string, args, meta map[string]any, opts MCPOpts, cli *meshmcp.AttachClient, starter *proxyStarter) (string, bool) {
	canonical, isAlias := "", false
	switch name {
	case "status", "list_peers", "send_message", "read_message":
		canonical = name
	case "a4sx_mesh_status", "a4sx_mesh_list_peers", "a4sx_mesh_send_message", "a4sx_mesh_bind_conversation":
		if opts.Aliases {
			isAlias, canonical = true, strings.TrimPrefix(name, "a4sx_mesh_")
		}
	}
	if canonical == "" {
		return errText("unknown_tool", 0), true // read_inbox / a4sx_mesh_read_inbox refused
	}
	targetSID, bd, bound, errCode, errStatus := resolveMCPTarget(opts, args, meta)
	if errCode != "" {
		return errText(errCode, errStatus), true
	}
	if !bound && canonical != "bind_conversation" {
		checkSID := targetSID
		if checkSID == "" {
			if reg := newestHostReg(opts.AttachDir, opts.Host); reg != nil {
				checkSID = reg.sid
			}
		}
		if checkSID != "" {
			if notice, ok := ccattach.LookupForgotten(opts.AttachDir, checkSID); ok {
				return errTextMsg("cell_forgotten", 409, notice), true
			}
		}
	}
	boundIID := strField(bd, "instance_id")
	wantCell := ""
	if isAlias {
		wantCell = strField(args, "cell")
	}
	st, ok := resolveCellEndpoint(opts, boundIID, wantCell)
	if !ok {
		autoStartIID := resolveAutoStartIID(opts, canonical, args, bound, boundIID)
		if autoStartIID != "" && starter.ensure(opts.AttachDir, autoStartIID) {
			if boundIID != "" {
				st, ok = resolveCellEndpoint(opts, boundIID, "")
			} else if st2, ok2 := loadCellEndpoint(opts.AttachDir, autoStartIID); ok2 && st2.AgyAttach {
				st, ok = st2, true
			}
		}
	}
	if isAlias && args["cell"] != nil {
		if cs, okStr := args["cell"].(string); !okStr || (cs != "" && (!ok || (cs != st.InstanceID && cs != st.Cell))) {
			return errText("cell_mismatch", 403), true
		}
	}
	if !ok {
		nativeProg := a4sxcli.NativeCmd()
		if canonical == "status" {
			return jsonText(map[string]any{"bound": false, "agy_attach": false, "push_ready": false, "message": a4sxcli.ApplyNativeCmd(MCPStatusUnboundText, nativeProg)}), false
		}
		if canonical == "list_peers" {
			return errTextMsg("unbound", 409, a4sxcli.ApplyNativeCmd(MCPStatusUnboundText, nativeProg)), true
		}
		return errTextMsg("unbound", 409, a4sxcli.ApplyNativeCmd(MCPUnboundText, nativeProg)), true
	}
	meshLabel := strField(bd, "mesh_name")
	if meshLabel == "" {
		meshLabel = strField(bd, "mesh_id")
	}
	if meshLabel == "" && st != nil {
		meshLabel = st.MeshID
	}
	if meshLabel == "" {
		meshLabel = "a4sx"
	}
	makeEP := func(epState *cellEndpointState) meshmcp.Endpoint {
		ep := meshmcp.Endpoint{Port: epState.Port, Token: epState.Token}
		if opts.Host.Valid() {
			ep.Host = opts.Host.Header()
		}
		if targetSID != "" {
			ep.Session = targetSID
		}
		return ep
	}
	ep := makeEP(st)
	call := func(method, path string, body map[string]any, notFoundCode, notFoundMsg string) (string, bool) {
		// a send that was written is never written again; reads and a bind may run twice
		code, ans, maybe, err := cli.DoOnce(ep, method, path, body, path != "/v1/send", func() (meshmcp.Endpoint, bool) {
			retryIID := boundIID
			requireAgy := false
			if retryIID == "" && canonical == "bind_conversation" && newestHostReg(opts.AttachDir, opts.Host) != nil && st.AgyAttach {
				retryIID = st.InstanceID
				requireAgy = true
			}
			if retryIID != "" && starter.ensure(opts.AttachDir, retryIID) {
				if st2, ok2 := loadCellEndpoint(opts.AttachDir, retryIID); ok2 && (!requireAgy || st2.AgyAttach) {
					st = st2
					ep = makeEP(st2)
					return ep, true
				}
			}
			return ep, false
		})
		if maybe {
			return errTextMsg("maybe_sent", code, strings.ReplaceAll(TextGrokMaybe, "{why}", meshmcp.MaybeWhy(code, err))), true
		}
		if err != nil {
			if canonical == "status" {
				return errTextMsg("proxy_unreachable", 0, fmt.Sprintf(MCPStatusDownText, st.Cell, meshLabel)), true
			}
			return errTextMsg("proxy_unreachable", 0, a4sxcli.ApplyNativeCmd(fmt.Sprintf(MCPProxyDownText, st.Cell, st.Cell), a4sxcli.NativeCmd())), true
		}
		if code == 404 && notFoundCode != "" {
			return errTextMsg(notFoundCode, 404, notFoundMsg), true
		}
		if code != 200 {
			if ec := strField(ans, "error"); ec != "" {
				if code == 409 && ec == "unbound" {
					return errTextMsg(ec, code, a4sxcli.ApplyNativeCmd(MCPUnboundText, a4sxcli.NativeCmd())), true
				}
				return errText(ec, code), true
			}
			return errText("failed", code), true
		}
		if canonical == "status" {
			delete(ans, "link_list")
			if ans["bound"] == false && st.AgyAttach && ans["conversation_bound"] != true {
				cellName := strField(ans, "cell")
				if cellName == "" {
					cellName = st.Cell
				}
				if cellName == "" {
					cellName = st.InstanceID
				}
				if cellName != "" {
					tmpl := TextAgyMCPStatusUnregisteredGuidance
					if newestHostReg(opts.AttachDir, opts.Host) != nil {
						tmpl = TextAgyMCPStatusUnboundGuidance
					}
					ans["message"] = a4sxcli.ApplyNativeCmd(strings.ReplaceAll(tmpl, "{name}", cellName), a4sxcli.NativeCmd())
				}
			} else if agyPushNoticeWindows && ans["agy_attach"] == true && ans["push_env_missing"] == true && ans["push_ready"] != true {
				cellName := strField(ans, "cell")
				if cellName == "" {
					cellName = st.Cell
				}
				if cellName == "" {
					cellName = st.InstanceID
				}
				if cellName != "" {
					ans["message"] = a4sxcli.ApplyNativeCmd(strings.ReplaceAll(TextAgyPushEnvMissingCLI, "{name}", cellName), a4sxcli.NativeCmd())
				}
			}
		}
		if canonical == "send_message" && ans["ok"] == false {
			return jsonText(ans), true
		}
		return jsonText(ans), false
	}
	switch canonical {
	case "status":
		return call(http.MethodGet, "/v1/status", nil, "", "")
	case "list_peers":
		return call(http.MethodGet, "/v1/peers?detail=1", nil, "", "")
	case "send_message":
		to, text := strField(args, "to"), strField(args, "text")
		if strings.TrimSpace(to) == "" || strings.TrimSpace(text) == "" {
			return errText("bad_arguments", 400), true
		}
		if len(text) > MaxOutboundText {
			return errText("too_large", 413), true
		}
		payload := map[string]any{"to": to, "text": text, "notices": true}
		if cs := strField(args, "cell"); isAlias && cs != "" {
			payload["cell"] = cs
		}
		return call(http.MethodPost, "/v1/send", payload, "", "")
	case "read_message":
		msgID := strField(args, "msg_id")
		if msgID == "" || strings.ContainsAny(msgID, `/\?#`+" \t\r\n") || strings.Contains(msgID, "..") {
			return errTextMsg("no_longer_available", 404, ReadMsgGoneText), true
		}
		return call(http.MethodGet, "/v1/messages/"+url.PathEscape(msgID), nil, "no_longer_available", ReadMsgGoneText)
	case "bind_conversation":
		payload := map[string]any{}
		if rawCID := args["conversation_id"]; rawCID != nil {
			if cid, okStr := rawCID.(string); !okStr || (cid != "" && !agyattach.ConvIDRe.MatchString(cid)) {
				return errText("bad_conversation_id", 400), true
			} else if cid != "" {
				if newestHostReg(opts.AttachDir, opts.Host) != nil && hostSessionReg(opts.AttachDir, opts.Host, cid) == nil {
					return errText("conversation_mismatch", 403), true
				}
				payload["conversation_id"] = cid
				targetSID = cid
				ep = makeEP(st)
			}
		}
		if payload["conversation_id"] == nil {
			if targetSID != "" && agyattach.ConvIDRe.MatchString(targetSID) {
				payload["conversation_id"] = targetSID
			} else if reg := newestHostReg(opts.AttachDir, opts.Host); reg != nil && agyattach.ConvIDRe.MatchString(reg.sid) {
				payload["conversation_id"] = reg.sid
				targetSID = reg.sid
				ep = makeEP(st)
			}
		}
		if cs := strField(args, "cell"); cs != "" {
			payload["cell"] = cs
		}
		res, isErr := call(http.MethodPost, "/v1/bind", payload, "", "")
		if !isErr {
			if cid, okStr := payload["conversation_id"].(string); okStr && cid != "" {
				ccattach.ClearForgotten(opts.AttachDir, cid)
			}
		}
		return res, isErr
	}
	return errText("unknown_tool", 0), true
}

func resolveAutoStartIID(opts MCPOpts, canonical string, args map[string]any, bound bool, boundIID string) string {
	if opts.AttachDir == "" {
		return ""
	}
	if bound && iidRe.MatchString(boundIID) {
		return boundIID
	}
	if canonical != "bind_conversation" || newestHostReg(opts.AttachDir, opts.Host) == nil {
		return ""
	}
	if iidRe.MatchString(opts.CellIID) {
		return opts.CellIID
	}
	return findAgyCellIID(opts.AttachDir, strField(args, "cell"))
}

func findAgyCellIID(attachDir, wantCell string) string {
	entries, _ := os.ReadDir(filepath.Join(attachDir, "cells"))
	var found string
	for _, ent := range entries {
		n := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".messages.json") {
			continue
		}
		iid := strings.TrimSuffix(n, ".json")
		if !iidRe.MatchString(iid) {
			continue
		}
		m := readAttachJSON(filepath.Join(attachDir, "cells", n))
		if m == nil || m["instance_id"] != iid || m["agy_attach"] != true {
			continue
		}
		if wantCell != "" && wantCell != iid && wantCell != strField(m, "cell") {
			continue
		}
		if found != "" {
			return ""
		}
		found = iid
	}
	return found
}

func resolveCellEndpoint(opts MCPOpts, boundIID, wantCell string) (*cellEndpointState, bool) {
	if opts.AttachDir == "" {
		return nil, false
	}
	if boundIID != "" {
		return loadCellEndpoint(opts.AttachDir, boundIID)
	}
	if opts.CellIID != "" {
		return loadCellEndpoint(opts.AttachDir, opts.CellIID)
	}
	entries, _ := os.ReadDir(filepath.Join(opts.AttachDir, "cells"))
	var found *cellEndpointState
	for _, ent := range entries {
		if n := ent.Name(); !ent.IsDir() && strings.HasSuffix(n, ".json") && !strings.HasSuffix(n, ".messages.json") {
			if st, ok := loadCellEndpoint(opts.AttachDir, strings.TrimSuffix(n, ".json")); ok && st.AgyAttach {
				if wantCell != "" && wantCell != st.InstanceID && wantCell != st.Cell {
					continue
				}
				if found != nil {
					return nil, false
				}
				found = st
			}
		}
	}
	return found, found != nil
}

func loadCellEndpoint(attachDir, iid string) (*cellEndpointState, bool) {
	if !iidRe.MatchString(iid) {
		return nil, false
	}
	m := readAttachJSON(filepath.Join(attachDir, "cells", iid+".json"))
	port, okPort := pyjson.Int(m["port"])
	pid, okPid := pyjson.Int(m["pid"])
	tok, start := strField(m, "token"), strField(m, "proc_start")
	if m == nil || m["instance_id"] != iid || !okPort || port <= 0 || port > 65535 || !okPid || !hex64Re.MatchString(tok) || start == "" || !procLive(int(pid), start) {
		return nil, false
	}
	pushMissing, _ := m["push_env_missing"].(bool)
	var envHostPID int
	var envHostStart string
	if ep, okEP := pyjson.Int(m["env_host_pid"]); okEP && ep > 0 {
		if es := strField(m, "env_host_proc_start"); es != "" {
			envHostPID = int(ep)
			envHostStart = es
		}
	}
	return &cellEndpointState{
		InstanceID:       iid,
		Cell:             strField(m, "cell"),
		MeshID:           strField(m, "mesh_id"),
		Port:             int(port),
		Token:            tok,
		AgyAttach:        m["agy_attach"] == true,
		PushEnvMissing:   pushMissing,
		EnvHostPID:       envHostPID,
		EnvHostProcStart: envHostStart,
	}, true
}

// ProxyStateStale reports whether a live agy-attach proxy with the recorded host and push-env
// metadata is stale and should be replaced by the caller:
//  1. the Antigravity host whose env it copied (envHostPID/envHostStart) is gone, OR
//  2. it runs without push env (pushMissing) while this caller has the Antigravity push env
//     AND a verified Antigravity ancestor matching the proxy's live env host (when recorded).
//
// A state without the host fields and with push ready is kept (older proxies behave as before).
func ProxyStateStale(pushMissing bool, envHostPID int, envHostStart string, callerHasEnv bool, callerHost HostIdentity) bool {
	hasHost := envHostPID > 0 && envHostStart != ""
	if hasHost && !procLive(envHostPID, envHostStart) {
		return true
	}
	if !pushMissing || !callerHasEnv {
		return false
	}
	if !callerHost.Valid() {
		return false
	}
	if hasHost && (envHostPID != callerHost.PID || envHostStart != callerHost.Start) {
		return false
	}
	return true
}

// cellProxyNeedsStart reports whether iid has no live proxy or has a live agy-attach proxy
// that is stale for callerHost under the same conditions as attach (ProxyStateStale).
// Never returns true for another harness's live proxy (§41.J.1).
func cellProxyNeedsStart(attachDir, iid string, callerHost HostIdentity) bool {
	st, ok := loadCellEndpoint(attachDir, iid)
	if !ok {
		return true
	}
	if !st.AgyAttach {
		return false
	}
	return ProxyStateStale(st.PushEnvMissing, st.EnvHostPID, st.EnvHostProcStart, agyattach.HasPushEnv(os.Environ()), callerHost)
}
