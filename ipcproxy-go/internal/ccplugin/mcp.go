package ccplugin

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshmcp"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	maxOutboundTextBytes   = 32 * 1024
	proxyStartCooldown     = 10 * time.Second
	maxProxyStarterEntries = 64
)

type ccProxyStarter struct {
	reviver *meshmcp.ProxyReviver
	revive  func(ctx context.Context, iid string) error
	now     func() time.Time
}

func newCCProxyStarter(cooldown time.Duration, revive func(ctx context.Context, iid string) error) *ccProxyStarter {
	if cooldown <= 0 {
		cooldown = proxyStartCooldown
	}
	ps := &ccProxyStarter{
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

func (ps *ccProxyStarter) ensure(iid string) bool {
	return ps.ensureCtx(context.Background(), iid)
}

func (ps *ccProxyStarter) ensureCtx(ctx context.Context, iid string) bool {
	if ps == nil || ps.reviver == nil || !iidRe.MatchString(iid) {
		return false
	}
	if attachDir := AttachRoot(); attachDir != "" && ccattach.StoppedInDir(attachDir, iid) {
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
			startFn(iid)
			return nil
		}
	} else {
		return false
	}
	attempted, _ := ps.reviver.ReviveFunc(ctx, iid, fn)
	return attempted
}

// CoreTools returns the exact 4 MCP tools exposed by `cc-plugin mcp` (never `read_inbox`).
func CoreTools() []meshmcp.ToolDef {
	return []meshmcp.ToolDef{
		{
			Name:        "status",
			Description: TextMStatusDesc,
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			Name:        "list_peers",
			Description: TextToolListPeersDesc,
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			Name:        "send_message",
			Description: TextToolSendMsgDesc,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":   map[string]any{"type": "string", "description": TextParamToDesc},
					"text": map[string]any{"type": "string", "description": TextParamTextDesc},
				},
				"required":             []string{"to", "text"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "read_message",
			Description: TextReadDesc,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"msg_id": map[string]any{"type": "string"},
				},
				"required":             []string{"msg_id"},
				"additionalProperties": false,
			},
		},
	}
}

// RunMCP serves the `cc-plugin mcp` JSON-RPC 2.0 stdio MCP server.
func RunMCP(stdin io.Reader, stdout io.Writer) int {
	defer closeOwnSocket()
	return serveMCPWithRevive(stdin, stdout, nil)
}

func serveMCPWithRevive(stdin io.Reader, stdout io.Writer, revive func(ctx context.Context, iid string) error) int {
	starter := newCCProxyStarter(proxyStartCooldown, revive)
	err := meshmcp.ServeStdio(stdin, stdout, meshmcp.ServerConfig{
		Version:      PluginVersion,
		MaxLineBytes: meshmcp.DefaultMaxLineBytes,
		Tools:        CoreTools(),
		OnStart: func(ctx context.Context) {
			reviveBoundCCProxyOnStart(ctx, starter)
		},
		CallTool: func(name string, args map[string]any) (string, bool) {
			return callCCToolWithStarter(name, args, starter)
		},
		OnPanic: func(_ any) string {
			return fmtText(TextGrokFailed, "why", "RuntimeError")
		},
	})
	if err != nil {
		return 1
	}
	return 0
}

// reviveBoundCCProxyOnStart revives a dead recorded ipc-proxy for this host's bound
// Claude Code cell when the MCP server starts. Unbound sessions, already-live proxies,
// and manually stopped cells trigger zero spawns.
func reviveBoundCCProxyOnStart(ctx context.Context, starter *ccProxyStarter) {
	if starter == nil {
		return
	}
	host, hasHost := findHostFunc()
	if !hasHost {
		return
	}
	_, b, _ := resolveBinding(host)
	if b == nil {
		return
	}
	iid := strField(b, "instance_id")
	if !iidRe.MatchString(iid) {
		return
	}
	if _, ok := loadProxyState(iid); ok {
		return
	}
	starter.ensureCtx(ctx, iid)
}

func ensureCCProxyState(iid string, starter *ccProxyStarter) (*proxyState, bool) {
	st, ok := loadProxyState(iid)
	if !ok && starter != nil && starter.ensure(iid) {
		st, ok = loadProxyState(iid)
	}
	return st, ok
}

func checkSendArgs(args map[string]any) (string, string) {
	to, okTo := args["to"].(string)
	text, okText := args["text"].(string)
	if !okTo || !okText || to == "" || strings.TrimSpace(text) == "" {
		return fmtText(TextGrokBad, "why", TextSendNeedsToText), ""
	}
	if strings.EqualFold(strings.TrimSpace(to), "@me") {
		to = "me.person"
	}
	if len(text) > maxOutboundTextBytes {
		return fmtText(TextGrokBad, "why", fmtText(TextSendTooLong, "kib", formatInt(maxOutboundTextBytes/1024))), ""
	}
	if strings.Contains(text, "cross-session-message") {
		return fmtText(TextGrokBad, "why", TextSendNoTag), ""
	}
	return "", to
}

// noticePrefix is amdx's MESH_NOTICE_PREFIX: how the proxy's notices start in a file or an answer.
const noticePrefix = "[a4sx ipc-proxy notice] "

// noticeShown is _mesh_notice_shown: the proxy's notices about a send, as the tool says them: what happened first, a4sx's
// mark and the message's tag in the last line. to: the cell it was for, cleaned.
func noticeShown(text, to string) string {
	parts := strings.Split(text, "\n\n"+noticePrefix)
	for i, part := range parts {
		said := strings.TrimPrefix(part, noticePrefix)
		tag := ""
		if j := strings.LastIndexByte(said, '\n'); j >= 0 && strings.HasPrefix(said[j+1:], "[a4sx msg ") {
			said, tag = said[:j], said[j+1:]
		}
		if r := []rune(said); !strings.Contains(string(r[:min(len(r), 60)]), to) {
			said = "«" + to + "»: " + said
		}
		parts[i] = strings.TrimSpace(said + "\n" + noticePrefix + tag)
	}
	return strings.Join(parts, "\n\n")
}

func sendViaProxy(st *proxyState, host HostIdentity, prog, cell, to, text string) (string, bool) {
	return sendViaProxyWithStarter(st, host, prog, cell, to, text, nil)
}

func sendViaProxyWithStarter(st *proxyState, host HostIdentity, prog, cell, to, text string, starter *ccProxyStarter) (string, bool) {
	cli := meshmcp.NewAttachClient(10 * time.Second)
	cli.MaxBodyBytes = 256 * 1024
	iid := st.InstanceID
	restart := func() (meshmcp.Endpoint, bool) {
		if starter != nil && iid != "" && starter.ensure(iid) {
			if st2, ok2 := loadProxyState(iid); ok2 {
				st = st2
				return st2.endpoint(host), true
			}
		}
		return meshmcp.Endpoint{}, false
	}
	code, ans, maybe, err := cli.DoOnce(st.endpoint(host), http.MethodPost, "/v1/send", map[string]any{"to": to, "text": text, "notices": true}, false, restart)
	if err != nil {
		if !maybe && isConnRefused(err) {
			return fmtText(TextMProxyDown, "cell", cell, "prog", prog), true
		}
		why := pyErrClass(err)
		if maybe {
			return fmtText(TextGrokMaybe, "why", why), true
		}
		return fmtText(TextGrokFailed, "why", why), true
	}
	switch {
	case code == 200:
		if n, _ := ans["notice"].(map[string]any); n != nil { // refused at once, or queued: that, never "sent"
			if s, _ := n["text"].(string); strings.HasPrefix(s, noticePrefix) {
				failed, _ := n["failed"].(bool)
				return noticeShown(s, meshClean(to, 64)), failed
			}
		}
		switch s, _ := ans["state"].(string); s { // (an older proxy names none)
		case "delivered":
			return fmtText(TextGrokDelivered, "to", meshClean(to, 64)), false
		case "cant_confirm":
			return fmtText(TextGrokCantConfirm, "to", meshClean(to, 64)), false
		}
		return fmtText(TextGrokSent, "to", meshClean(to, 64)), false
	case code == 404:
		return fmtText(TextGrokNoPeer, "to", meshClean(to, 64)), true
	case code == 409:
		return fmtText(TextMUnsure, "prog", prog), true
	case code == 413:
		return fmtText(TextGrokBad, "why", fmtText(TextSendTooLong, "kib", formatInt(maxOutboundTextBytes/1024))), true
	case code >= 500:
		return fmtText(TextGrokMaybe, "why", fmt.Sprintf("HTTP %d", code)), true
	default:
		return fmtText(TextGrokFailed, "why", fmt.Sprintf("HTTP %d", code)), true
	}
}

func callCCTool(name string, args map[string]any) (string, bool) {
	return callCCToolWithStarter(name, args, nil)
}

func callCCToolWithStarter(name string, args map[string]any, starter *ccProxyStarter) (string, bool) {
	switch name {
	case "status", "list_peers", "send_message", "read_message":
	default:
		return "no tool " + meshClean(name, 40), true
	}

	prog := earlyProg()
	host, hasHost := findHostFunc()
	var b map[string]any
	var forgottenNotice string
	var isForgotten bool
	if hasHost {
		_, b, _ = resolveBinding(host)
	}
	if b == nil {
		if c := findLaunchCell(host); c != nil { // whatever cell the conversation once was: this session is that one
			return c.tool(name, args)
		}
		if sid := resolveSessionID(host); hasHost && sid != "" {
			forgottenNotice, isForgotten = ccattach.LookupForgotten(AttachRoot(), sid)
		}
	}

	unbound, statusUnbound := TextMUnbound, TextMStatusUnbound
	if b != nil || maybeCell(host) {
		unbound, statusUnbound = TextMUnsure, TextMStatusUnsure
	}

	if name == "send_message" {
		bad, to := checkSendArgs(args)
		if bad != "" {
			return bad, true
		}
		if b == nil {
			if isForgotten {
				return forgottenNotice, true
			}
			return fmtText(unbound, "prog", prog), true
		}
		cell := meshClean(b["cell"], 64)
		iid := strField(b, "instance_id")
		st, ok := ensureCCProxyState(iid, starter)
		if !ok {
			return fmtText(TextMProxyDown, "cell", cell, "prog", prog), true
		}
		return sendViaProxyWithStarter(st, host, prog, cell, to, strField(args, "text"), starter)
	}

	if name == "read_message" {
		if unbound == TextMUnsure {
			unbound = TextMReadUnsure
		}
		if b == nil {
			if isForgotten {
				return forgottenNotice, true
			}
			return fmtText(unbound, "prog", prog), true
		}
		cell := meshClean(b["cell"], 64)
		mesh := meshLabel(b)
		iid := strField(b, "instance_id")
		st, ok := ensureCCProxyState(iid, starter)
		if !ok {
			return fmtText(TextMStatusDown, "cell", cell, "mesh", mesh), true
		}
		mid, okMid := args["msg_id"].(string)
		if !okMid || !idRe.MatchString(mid) || mid == "." || mid == ".." {
			return TextReadGone, true
		}
		cli := meshmcp.NewAttachClient(5 * time.Second)
		cli.MaxBodyBytes = 256 * 1024
		code, raw, err := cli.ReadMessageRaw(st.endpoint(host), mid)
		if err != nil && starter != nil && starter.ensure(iid) {
			if st2, ok2 := loadProxyState(iid); ok2 {
				st = st2
				code, raw, err = cli.ReadMessageRaw(st.endpoint(host), mid)
			}
		}
		if err != nil {
			return fmtText(TextMStatusDown, "cell", cell, "mesh", mesh), true
		}
		if code == 200 {
			if v, err := pyjson.LoadsOrdered(raw); err == nil {
				if obj, okObj := v.(pyjson.Obj); okObj {
					if bv, hasBody := obj.Get("body"); hasBody {
						if _, okStr := bv.(string); okStr {
							// Python json.dumps(ans, ensure_ascii=False): ", " / ": " with preserved key order (S5)
							return formatOrderedJSON(obj, "", false), false
						}
					}
				}
			}
		}
		if code == 409 {
			return fmtText(unbound, "prog", prog), true
		}
		return TextReadGone, true
	}

	// status / list_peers
	if b == nil {
		if isForgotten {
			return forgottenNotice, true
		}
		return fmtText(statusUnbound, "prog", prog, "ver", PluginVersion, "path", cli.Tilde(resolveExePath(""))), name != "status"
	}
	cell := meshClean(b["cell"], 64)
	mesh := meshLabel(b)
	iid := strField(b, "instance_id")
	st, ok := ensureCCProxyState(iid, starter)
	var peers []string
	var peerDetails map[string]map[string]any
	havePeers := false
	if ok {
		cli := meshmcp.NewAttachClient(5 * time.Second)
		cli.MaxBodyBytes = 256 * 1024
		restart := func() (meshmcp.Endpoint, bool) {
			if starter != nil && starter.ensure(iid) {
				if st2, ok2 := loadProxyState(iid); ok2 {
					st = st2
					return st2.endpoint(host), true
				}
			}
			return meshmcp.Endpoint{}, false
		}
		code, ans, _, err := cli.DoOnce(st.endpoint(host), http.MethodGet, "/v1/peers?detail=1", nil, true, restart)
		if err == nil && code == 200 && ans != nil {
			if rawPeers, okList := ans["peers"].([]any); okList {
				havePeers = true
				for _, x := range rawPeers {
					if s, okStr := x.(string); okStr {
						peers = append(peers, meshClean(s, 64))
					}
				}
				sort.Strings(peers)
			}
			if rawDetails, okDet := ans["peer_details"].([]any); okDet {
				peerDetails = make(map[string]map[string]any, len(rawDetails))
				for _, x := range rawDetails {
					if m, okMap := x.(map[string]any); okMap {
						if n, okName := m["name"].(string); okName && n != "" {
							peerDetails[meshClean(n, 64)] = m
						}
					}
				}
			}
		}
	}
	if !havePeers {
		down := fmtText(TextMStatusDown, "cell", cell, "mesh", mesh)
		rawCell := strField(b, "cell")
		if name == "status" && cellNameRe.MatchString(rawCell) {
			down += " " + fmtText(TextMStatusRestart, "cell", rawCell)
		}
		return down, name != "status"
	}

	r := queryStatus(st, host, 2*time.Second)
	why := meshWhy(r)
	state := strField(r, "mesh")
	noOutRules, _ := r["no_out_rules"].(bool)

	if name == "status" {
		if removed := removedCellText(b, r, cellRemovedCheckHookS); removed != "" {
			return removed, true
		}
		if why != "" {
			return fmtText(TextMeshStopped, "cell", cell, "why", why), true
		}
		if state != "up" && state != "off" {
			return fmtText(TextZeroUnregistered, "mesh", mesh), false
		}
		text := fmtText(TextMStatusBound, "cell", cell, "mesh", mesh, "n", formatInt(len(peers)))
		if len(peers) == 0 && noOutRules {
			text += "\n" + fmtText(TextZeroNoRule, "cell", cell)
		}
		return text, false
	}

	if len(peers) > 0 {
		lines := make([]string, 0, len(peers))
		for _, p := range peers {
			lines = append(lines, formatPeerDetailLine(p, peerDetails[p]))
		}
		return strings.Join(lines, "\n"), false
	}
	if why != "" {
		return fmtText(TextZeroOff, "why", why), false
	}
	if state != "up" && state != "off" {
		return fmtText(TextZeroUnregistered, "mesh", mesh), false
	}
	if noOutRules {
		return fmtText(TextZeroNoRule, "cell", cell), false
	}
	return TextGrokNone, false
}

// formatPeerDetailLine renders a peer name with concise structured metadata from
// GET /v1/peers?detail=1. When d is nil (older proxy without peer_details), it
// returns the bare peer name for backward compatibility.
func formatPeerDetailLine(name string, d map[string]any) string {
	if d == nil {
		return name
	}
	var tags []string
	presence := meshClean(d["presence"], 24)
	if presence == "" {
		if online, ok := d["online"].(bool); ok {
			if online {
				presence = "online"
			} else {
				presence = "offline"
			}
		}
	}
	if presence != "" {
		tags = append(tags, presence)
	}
	if kind := meshClean(d["kind"], 24); kind != "" && kind != "agent" {
		tags = append(tags, kind)
	}
	if role := meshClean(d["role"], 24); role != "" {
		tags = append(tags, role)
	}
	if own, ok := d["own"].(bool); ok {
		if own {
			tags = append(tags, "own")
		} else {
			tags = append(tags, "other")
		}
	}
	if person := meshClean(d["person"], 64); person != "" {
		tags = append(tags, person)
	}
	if len(tags) == 0 {
		return name
	}
	return fmt.Sprintf("%s (%s)", name, strings.Join(tags, ", "))
}
