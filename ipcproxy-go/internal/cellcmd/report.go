package cellcmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/selfrepair"
)

// The dict texts of cli/amdx.py (CELL_TEXT_DIAG_*, MESH_DELIVERY_SHOW*), from the generated constants.
var (
	diagInbound = map[string]string{"accept": cli.DiagInboundAcceptText, "prompting": cli.DiagInboundPromptingText,
		"bypass": cli.DiagInboundBypassText, "hold": cli.DiagInboundHoldText}
	diagFix = map[string]string{"held": cli.DiagFixHeldText, "proxy": cli.DiagFixProxyText,
		"no_mesh": cli.DiagFixNoMeshText, "rules": cli.DiagFixRulesText, "refused": cli.DiagFixRefusedText,
		"off_mesh": cli.DiagFixOffMeshText, "clock_skew": cli.DiagFixClockSkewText,
		"auth_error": cli.DiagFixAuthErrorText, "update": cli.DiagFixUpdateText, "no_link": cli.DiagFixNoLinkText,
		"unknown_peer": cli.DiagFixUnknownPeerText, "unknown_peer_rotated": cli.DiagFixUnknownPeerRotatedText}
	diagKexText = map[string]string{"hybrid": cli.DiagKexHybridText, "hybrid_prepend": cli.DiagKexHybridPrependText,
		"pq": cli.DiagKexPqText, "classical_group": cli.DiagKexClassicalGroupText,
		"classical": cli.DiagKexClassicalText, "classical_group_policy": cli.DiagKexClassicalGroupPolicyText,
		"classical_policy": cli.DiagKexClassicalPolicyText, "likely_hybrid": cli.DiagKexLikelyHybridText,
		"unknown": cli.DiagKexUnknownText, "via": cli.DiagKexViaText}
	diagKexKind = map[string]string{"hybrid": cli.DiagKexKindHybridText, "pq": cli.DiagKexKindPqText,
		"classical_group": cli.DiagKexKindClassicalGroupText, "classical": cli.DiagKexKindClassicalText,
		"likely_hybrid": cli.DiagKexKindLikelyHybridText, "unknown": cli.DiagKexKindUnknownText}
	herdrRestore = map[string]string{"pending": cli.DiagHerdrRestorePendingText,
		"registered": cli.DiagHerdrRestoreRegisteredText, "not_supported": cli.DiagHerdrRestoreNotSupportedText,
		"not_taken": cli.DiagHerdrRestoreNotTakenText, "masked": cli.DiagHerdrRestoreMaskedText}
	deliveryShow = map[string]string{"sent": cli.DeliveryShowSentText, "queued": cli.DeliveryShowQueuedText,
		"unconfirmed": cli.DeliveryShowUnconfirmedText, "inbox": cli.DeliveryShowInboxText,
		"held": cli.DeliveryShowHeldText, "released": cli.DeliveryShowReleasedText,
		"denied": cli.DeliveryShowDeniedText, "expired": cli.DeliveryShowExpiredText,
		"refused": cli.DeliveryShowRefusedText, "dropped": cli.DeliveryShowDroppedText,
		"lost": cli.DeliveryShowLostText, "untracked": cli.DeliveryShowUntrackedText, "tool": cli.DeliveryShowToolText}
	deliveryWhy = map[[2]string]string{{"held", "person"}: cli.DeliveryWhyHeldPersonText,
		{"held", "host"}: cli.DeliveryWhyHeldHostText, {"expired", "ttl"}: cli.DeliveryWhyExpiredTtlText,
		{"untracked", "held_no_final"}:    cli.DeliveryWhyUntrackedHeldNoFinalText,
		{"queued", "requeued"}:            cli.DeliveryWhyQueuedRequeuedText,
		{"expired", "queue_ttl"}:          cli.DeliveryWhyExpiredQueueTtlText,
		{"expired", "queue_declined"}:     cli.DeliveryWhyExpiredQueueTtlText,
		{"refused", "queue_full"}:         cli.DeliveryWhyRefusedQueueFullText,
		{"dropped", "queue_overflow"}:     cli.DeliveryWhyDroppedQueueOverflowText,
		{"untracked", "too_many_tracked"}: cli.DeliveryWhyUntrackedTooManyTrackedText,
		{"inbox", "late"}:                 cli.DeliveryWhyInboxLateText, {"released", "late"}: cli.DeliveryWhyReleasedLateText,
		{"inbox", "uncertain"}:          cli.DeliveryWhyInboxUncertainText,
		{"inbox", "cant_answer"}:        cli.DeliveryWhyInboxCantAnswerText,
		{"dropped", "kept_too_long"}:    cli.DeliveryWhyDroppedKeptTooLongText,
		{"dropped", "cell_removed"}:     cli.DeliveryWhyDroppedCellRemovedText,
		{"dropped", "not_taken"}:        cli.DeliveryWhyDroppedNotTakenText,
		{"untracked", "held_restarted"}: cli.DeliveryWhyUntrackedHeldRestartedText,
		{"refused", "other_cell"}:       cli.DeliveryWhyRefusedOtherCellText,
		{"refused", "too_large"}:        cli.DeliveryWhyRefusedTooLargeText,
		{"refused", "link_busy"}:        cli.DeliveryWhyRefusedLinkBusyText,
		{"tool", "own_browser"}:         cli.DeliveryWhyToolOwnBrowserText,
		{"tool", "rcpt_unsent"}:         cli.DeliveryWhyToolRcptUnsentText,
		{"refused", "mesh_stopped"}:     cli.DeliveryWhyRefusedMeshStoppedText,
		{"refused", "clock_skew"}:       cli.DeliveryWhyRefusedClockSkewText,
		{"refused", "mesh_auth_failed"}: cli.DeliveryWhyRefusedMeshAuthFailedText}
	deliveryOwn = map[[2]string][2]string{
		{"refused", "not_this_session"}:     {cli.DeliveryOwnRefusedNotThisSessionText, cli.DeliveryOwnNeutralRefusedNotThisSessionText},
		{"refused", "session_check_failed"}: {cli.DeliveryOwnRefusedSessionCheckFailedText, cli.DeliveryOwnNeutralRefusedSessionCheckFailedText},
		{"refused", "unreadable"}:           {cli.DeliveryOwnRefusedUnreadableText, cli.DeliveryOwnNeutralRefusedUnreadableText},
		{"refused", "bad_token"}:            {cli.DeliveryOwnRefusedBadTokenText, cli.DeliveryOwnNeutralRefusedBadTokenText},
		{"unconfirmed", "uncertain"}:        {cli.DeliveryOwnUnconfirmedUncertainText, cli.DeliveryOwnNeutralUnconfirmedUncertainText}}
	policyReasons = map[string]bool{"denied": true, "denied_sender_side": true, "gate_refused": true,
		"not_granted": true, "local_deny": true, "unattended": true, "reply_closed": true, "rules_unavailable": true}
	// L13: the refusals the access rules alone decide, and the states that say a message got there
	ruleReasons  = map[string]bool{"not_granted": true, "rules_unavailable": true}
	arrivedState = map[string]bool{"inbox": true, "held": true, "released": true, "tool": true}
)

// refusalOver is amdx's _cell_diag_refusal_over (L13): is the refusal r of a message of ours a thing of the past, so
// that no advice about the access rules fits? A later message to the same cell arrived; or the rules refused it and
// they allow the pair now (may_out). denied_sender_side needs the first: a local deny stands beside rules that allow.
func refusalOver(r any, later, peers []any) bool {
	if !eq(get(r, "dir"), "out") {
		return false
	}
	pid, name := get(r, "peer_id"), get(r, "peer")
	for _, x := range later {
		st, _ := get(x, "status").(string)
		if eq(get(x, "dir"), "out") && arrivedState[st] &&
			((truthy(pid) && eq(get(x, "peer_id"), pid)) || (truthy(name) && eq(get(x, "peer"), name))) {
			return true
		}
	}
	if rs, _ := get(r, "reason").(string); !ruleReasons[rs] {
		return false
	}
	n, may := 0, false
	for _, p := range peers {
		if (truthy(pid) && eq(get(p, "instance_id"), pid)) || (!truthy(pid) && truthy(name) && eq(get(p, "name"), name)) {
			n, may = n+1, isTrue(get(p, "may_out"))
		}
	}
	return n == 1 && may
}

// ownHarnessName is amdx's _own_harness_name: the name a person reads for a cell's own harness kind, or "".
func ownHarnessName(kind any) string {
	k, ok := kind.(string)
	if !ok {
		return ""
	}
	if k == "claude" || k == "claude-stream" {
		k = "claude-code"
	}
	switch k {
	case "claude-code":
		return "Claude Code"
	case "grok":
		return "Grok Build"
	case "codex", "codex-desktop":
		return "Codex"
	case "cursor":
		return "Cursor"
	case "chatgpt":
		return "ChatGPT"
	case "agy":
		return "agy"
	case "codex-cli":
		return "Codex CLI"
	case "gemini-cli":
		return "Gemini CLI"
	case "opencode":
		return "OpenCode"
	case "grok-build":
		return "Grok Build"
	case "claude-desktop", "mcp-attach":
		return "Claude Desktop"
	}
	return ""
}

// deliveryLabel is amdx's _mesh_delivery_label.
func deliveryLabel(status string, reason, harness any) string {
	r, ok := reason.(string)
	if !ok {
		return ""
	}
	k := [2]string{status, r}
	if own, ok := deliveryOwn[k]; ok {
		if n := ownHarnessName(harness); n != "" {
			return cli.Format(own[0], "harness", n)
		}
		return own[1]
	}
	return deliveryWhy[k]
}

// OffMeshText is amdx's _cell_off_mesh_text, for `cell diagnose` and `mesh cells --json`.
func OffMeshText(code any) string {
	if eq(code, "cell_moved") {
		return cli.CellTextOffMeshMoved
	}
	if eq(code, "client_update_required") {
		return cli.CellTextOffMeshUpdate
	}
	if eq(code, "credential_store") {
		return cli.CellTextOffMeshCredStore
	}
	if eq(code, "openssl_unusable") {
		return cli.CellTextOffMeshOpenSSL
	}
	return cli.CellTextOffMeshOther
}

// peerLabel is amdx's _cell_peer_label.
func peerLabel(p any) string {
	iid, _ := get(p, "instance_id").(string)
	short := ""
	if strings.HasPrefix(iid, "ins_") {
		short = runeSlice(iid, 4, 12)
	} else {
		short = runeSlice(iid, 0, 8)
	}
	if truthy(get(p, "name")) {
		if short != "" {
			return "«" + show(get(p, "name"), 64) + "» (" + cli.Show(short, 12) + ")"
		}
		return "«" + show(get(p, "name"), 64) + "»"
	}
	if short == "" {
		short = "?"
	}
	return "«" + cli.Show(short, 12) + "»"
}

func runeSlice(s string, a, b int) string {
	r := []rune(s)
	if a > len(r) {
		return ""
	}
	if b > len(r) {
		b = len(r)
	}
	return string(r[a:b])
}

// kexLine is amdx's _cell_diag_kex_line.
func kexLine(p any) string {
	f := diagKex(p)
	if f == nil {
		return ""
	}
	k, _ := get(f, "kex").(string)
	g, hasG := get(f, "kex_group").(string)
	gs := "None"
	if hasG {
		gs = g
	}
	key := k
	if k == "classical" {
		key = "classical"
		if hasG {
			key = "classical_group"
		}
	}
	if isTrue(get(f, "kex_via")) {
		return cli.Format(diagKexText["via"], "kind", cli.Format(diagKexKind[key], "group", gs))
	}
	if k == "classical" && isTrue(get(f, "kex_policy")) {
		key += "_policy"
	} else if k == "hybrid" && isTrue(get(f, "kex_prepend")) {
		key = "hybrid_prepend"
	}
	return cli.Format(diagKexText[key], "group", gs)
}

// shellQuote is shlex.quote.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	for _, r := range s {
		if !(r < 128 && (r == '_' || r == '@' || r == '%' || r == '+' || r == '=' || r == ':' || r == ',' || r == '.' ||
			r == '/' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'))) {
			return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
		}
	}
	return s
}

// herdrReleaseCmd is amdx's _herdr_release_cmd(pane) (no binary named: `herdr`).
func herdrReleaseCmd(pane string) string {
	parts := []string{"herdr", "pane", "release-agent", pane, "--source", "herdr:claude", "--agent", "claude", "--seq",
		strconv.FormatInt(time.Now().UnixNano(), 10)}
	for i, p := range parts {
		parts[i] = shellQuote(p)
	}
	return strings.Join(parts, " ")
}

func gateFix(code any, fx []string) string {
	c := show(or(code, "?"), 40)
	kv := append([]string{"code", c}, fx...)
	switch c {
	case "token_expired", "revocation_stale", "token_signature", "federation_invalid":
		return cli.Format(cli.CellTextDiagGateStale, kv...)
	case "mesh_inactive", "revoked":
		return cli.Format(cli.CellTextDiagGateMesh, kv...)
	}
	return cli.Format(cli.CellTextDiagGateOther, kv...)
}

func hms(t int64) string { return gm(t).Format("15:04:05Z") }

// proxyRuns: whether a proxy surely runs that keeps the mesh state m up to date (the file outlives it). An older
// launcher's snapshot doesn't say: there it does unless one is known to have ended.
func proxyRuns(m any, ended bool) bool {
	if has(m, "proxy_running") {
		return isTrue(get(m, "proxy_running"))
	}
	return !ended
}

// isSelf is amdx's _cell_diag_is_self: whether peer is this cell's own name or instance id, and no other cell that it
// knows has that name.
func isSelf(doc cli.Obj, peer, cell any) bool {
	own := map[string]bool{}
	var known [][2]any
	for _, m := range asList(get(doc, "meshes")) {
		if id := get(m, "instance_id"); truthy(id) {
			own[key(id)] = true
		}
		for _, p := range asList(get(m, "peers")) {
			known = append(known, [2]any{get(p, "name"), get(p, "instance_id")})
		}
		for _, r := range asList(get(m, "deliveries")) {
			known = append(known, [2]any{get(r, "peer"), get(r, "peer_id")})
		}
	}
	if own[key(peer)] {
		return true
	}
	for _, k := range known {
		if eq(k[0], peer) && !own[key(k[1])] {
			return false
		}
	}
	return eq(peer, cell)
}

// report is amdx's _cell_diag_report: the lines (and the person's fixes) from a snapshot or a live collection.
func report(doc cli.Obj, peer any, inCell bool) []string {
	lm := get(doc, "launch")
	if !isObj(lm) {
		lm = cli.Obj{}
	}
	cell := or(or(get(lm, "cell"), get(doc, "agent")), "?")
	if truthy(peer) && isSelf(doc, peer, cell) {
		peer = nil // the cell itself was named: its report, no advice about a link with itself
	}
	head := cli.CellTextDiagHead
	if cleaned := selfrepair.LastQuietStaleLockPIDCount(); cleaned > 0 {
		head = fmt.Sprintf(DiagHeadCleanedText, cleaned)
	}
	out := []string{cli.Prog + " cell diagnose: " + head}
	mname := or(get(lm, "mesh_name"), get(lm, "mesh_id"))
	line := fmt.Sprintf(cli.DiagLineCellText, show(cell, 64))
	if truthy(mname) {
		line += fmt.Sprintf(cli.DiagLineInMeshText, show(mname, 64))
	}
	line += fmt.Sprintf(cli.DiagLineVersionText, show(get(doc, "cli"), 20))
	if truthy(get(lm, "tier")) {
		line += fmt.Sprintf(cli.DiagLineIsolationText, show(get(lm, "tier"), 20))
	}
	line += fmt.Sprintf(cli.DiagLineAsOfText, show(get(doc, "at"), 24))
	out = append(out, line)
	if py, ok := get(doc, "python").(cli.Obj); ok {
		t13 := "no"
		if isTrue(get(py, "tls13")) {
			t13 = "yes"
		}
		out = append(out, cli.Format(cli.RuntimeTextPython,
			"path", show(get(py, "path"), 200),
			"ssl", show(get(py, "ssl"), 60),
			"tls13", t13))
	}
	var fixes []string
	fx := []string{"prog", cli.Prog, "cell", show(cell, 64), "mesh", show(or(mname, "MESH"), 64),
		"peer", show(or(peer, "PEER"), 64)}
	fmtFix := func(t string, kv ...string) string { return cli.Format(t, append(kv, fx...)...) }
	ownGate := map[string]any{}
	for _, e := range asList(or(get(doc, "errors"), []any{})) {
		if isObj(e) && eq(get(e, "ev"), "gate_refused") && isTrue(get(e, "out")) && truthy(get(e, "msg_id")) {
			ownGate[key(get(e, "msg_id"))] = get(e, "code")
		}
	}
	if hint, ok := get(lm, "inbound_hint").(string); ok && diagInbound[hint] != "" {
		out = append(out, fmt.Sprintf(cli.DiagInboundText, diagInbound[hint]))
		if hint == "bypass" || hint == "hold" {
			fixes = append(fixes, fmtFix(diagFix["held"]))
		}
	}
	if _, ok := pyInt(get(lm, "proxy_exit")); ok {
		fixes = append(fixes, fmtFix(diagFix["proxy"], "code", pyStr(get(lm, "proxy_exit"))))
	}
	if hd := diagHerdr(get(lm, "herdr")); hd != nil {
		ver := cli.DiagVersionUnknownText
		vl := asList(get(hd, "version"))
		if len(vl) > 0 {
			var ps []string
			for _, x := range vl {
				ps = append(ps, pyStr(x))
			}
			ver = strings.Join(ps, ".")
		}
		restore, _ := get(hd, "restore").(string)
		what := "unknown"
		if t, ok := herdrRestore[restore]; ok {
			what = t
		}
		out = append(out, cli.Format(cli.CellTextDiagHerdr, "pane", pyStr(get(hd, "pane")), "ver", ver, "what", what))
		older := false
		if len(vl) == 3 && restore != "registered" {
			a, _ := strictInt(vl[0])
			b, _ := strictInt(vl[1])
			c, _ := strictInt(vl[2])
			older = a < 0 || (a == 0 && (b < 9 || (b == 9 && c < 5)))
		}
		if restore == "not_supported" || older {
			fixes = append(fixes, fmtFix(cli.DiagHerdrFixOldText, "ver", ver))
		} else if restore == "not_taken" || restore == "masked" {
			fixes = append(fixes, fmtFix(cli.DiagHerdrFixNotTakenText))
		}
		if src, ok := get(hd, "claim").(string); ok && src != "" && src != "a4sx" {
			out = append(out, cli.Format(cli.CellTextDiagHerdrClaim, "src", src))
			if src == "herdr:claude" {
				fixes = append(fixes, fmtFix(cli.DiagHerdrFixClaimText, "release", herdrReleaseCmd(pyStr(get(hd, "pane")))))
			}
		}
	}
	rules := asObj(or(get(doc, "rules"), cli.Obj{}))
	if len(rules) > 0 {
		rev := ""
		if _, ok := pyInt(get(rules, "policy_rev")); ok {
			rev = fmt.Sprintf(cli.DiagRulesRevText, pyStr(get(rules, "policy_rev")))
		}
		if eq(get(rules, "mode"), "preset") {
			out = append(out, cli.DiagRulesPresetText)
		} else {
			state := "verified"
			if isFalse(get(rules, "ok")) {
				state = cli.DiagNotVerifiedText
			}
			out = append(out, fmt.Sprintf(cli.DiagRulesText, show(or(get(rules, "mode"), "?"), 20), state, rev))
		}
	}
	var meshes []any
	for _, m := range asList(or(get(doc, "meshes"), []any{})) {
		if isObj(m) {
			meshes = append(meshes, m)
		}
	}
	off := asObj(get(doc, "mesh_off"))
	if len(off) > 0 { // Python: `if off:` (an empty one is falsy)
		reason := ""
		if truthy(get(off, "reason")) {
			reason = pyStr(get(off, "reason"))
		}
		out = append(out, fmt.Sprintf(cli.DiagStateText, OffMeshText(strings.SplitN(reason, ":", 2)[0])))
		out = append(out, fmt.Sprintf(cli.DiagReasonText, show(get(off, "reason"), 400)))
		for _, t := range asList(or(get(off, "trace"), []any{})) {
			out = append(out, "  "+show(t, 300))
		}
		out = append(out, fmt.Sprintf(cli.DiagFullLogText, pyStr(get(off, "log"))))
		if truthy(get(off, "fix")) {
			out = append(out, fmt.Sprintf(cli.DiagFixText, pyStr(get(off, "fix"))))
			fixes = append(fixes, pyStr(get(off, "fix")))
		} else {
			fixes = append(fixes, diagOffFixFor(get(off, "reason"), get(off, "log"), asObj(get(off, "moved_away"))))
		}
	} else if isTrue(get(doc, "agy_waiting_for_conversation")) {
		out = append(out, fmt.Sprintf(cli.DiagStateText, cli.AgyWaitingForConversationLabel))
	}
	for _, x := range asList(or(get(doc, "blocks"), []any{})) { // the person's blocks: one line each
		if t, ok := x.(string); ok {
			out = append(out, strings.NewReplacer("\n", "⟦U+000A⟧", "\t", "⟦U+0009⟧").Replace(cli.Show(t, 4096)))
		}
	}
	for _, r := range asList(or(get(doc, "notices"), []any{})) {
		if t, ok := get(r, "text").(string); ok && isObj(r) {
			out = append(out, noticeLine(get(r, "at"), t))
		}
	}
	if sp, ok := get(doc, "store_python").(string); ok {
		out = append(out, sp)
	}
	if mc := asObj(get(doc, "missing_a4sx_exe")); len(mc) > 0 {
		if msg, ok := get(mc, "message").(string); ok && msg != "" {
			fixes = append(fixes, msg)
		}
	}
	if wp := asObj(get(doc, "win_sock_path")); len(wp) > 0 {
		if msg, ok := get(wp, "message").(string); ok && msg != "" {
			fixes = append(fixes, msg)
		}
	}
	_, exited := pyInt(get(lm, "proxy_exit"))
	pd, ended := get(doc, "proxy_down").(cli.Obj)
	if len(off) > 0 {
	} else if exited && ended { // the launch's proxy came after the ended chat's: its own advice, above, is the one that fits
	} else if ended {
		out = append(out, fmt.Sprintf(cli.DiagReasonText, show(get(pd, "reason"), 400)))
		out = append(out, fmt.Sprintf(cli.DiagFullLogText, pyStr(get(pd, "log"))))
		fixes = append(fixes, diagOffFix(nil, get(pd, "log")))
	} else if len(meshes) == 0 {
		fixes = append(fixes, fmtFix(diagFix["no_mesh"]))
	}
	wantRules := isFalse(get(rules, "ok")) && !eq(get(rules, "mode"), "preset")
	seenPeer, rotated := false, false
	notOn := false // a mesh this cell isn't on now
	var flowSince []any
	nowT := time.Now()
	for _, m := range meshes {
		parts := []string{fmt.Sprintf(cli.DiagMeshLineText, show(get(m, "mesh_id"), 64),
			show(or(get(m, "instance_id"), "?"), 64))}
		if !eq(get(m, "policy_mode"), "grants") && !has(m, "traffic_legacy") {
			parts = append(parts, fmt.Sprintf(cli.DiagTrafficText, show(or(get(m, "traffic"), "?"), 20)))
		}
		if truthy(get(m, "rules")) {
			parts = append(parts, fmt.Sprintf(cli.DiagRulesPartText, show(get(m, "rules"), 20)))
		}
		out = append(out, strings.Join(parts, ", "))
		at := get(m, "list_at")
		pub := or(get(m, "publish"), cli.Obj{})
		stoppedV, stopped := get(pub, "mesh_stopped").(string)
		var again []string // parts that failed and are started again
		if l, ok := get(pub, "restarting").([]any); ok {
			for _, x := range l {
				if s, ok := x.(string); ok {
					again = append(again, s)
				}
			}
		}
		skew, skewInt := strictInt(get(pub, "clock_skew_s"))
		skewBad := skewInt && (skew > 60 || skew < -60)
		authErr, isAuthStr := get(pub, "auth_error").(string)
		hasAuth := isAuthStr && authErr != ""
		rat, ratInt := pyInt(get(m, "registry_at"))
		warming := false
		if !stopped && eq(get(m, "registry"), "warming") && ratInt {
			d := float64(nowT.UnixNano())/1e9 - float64(rat)
			warming = d >= -60 && d <= warmingFreshS
		}
		unregistered := !stopped && isFalse(get(m, "registered"))
		named := isFalse(get(pub, "published")) && truthy(get(pub, "error"))
		notOn = notOn || stopped || !warming && (unregistered || isFalse(get(pub, "published")))
		said := false
		if warming {
			if unregistered {
				out = append(out, "  "+cli.CellTextDiagWarmingNew)
			} else {
				out = append(out, "  "+cli.CellTextDiagWarming)
			}
			said = true
		} else if unregistered && !named {
			out = append(out, "  "+cli.CellTextDiagUnregistered)
			said = true
		}
		var flowingAt any
		atN, atInt := pyInt(at)
		lf := get(m, "list_fresh")
		switch {
		case (warming || unregistered) && !isFalse(lf):
		case isFalse(lf) && atInt:
			out = append(out, "  "+cli.Format(cli.CellTextDiagPaused, "hhmm", gm(atN).Format("15:04")))
		case isFalse(lf):
			out = append(out, "  "+cli.CellTextDiagNoList)
		case isTrue(lf) && proxyRuns(m, exited || ended) && !(stopped || hasAuth || len(again) > 0 || eq(get(m, "rules"), "unavailable") ||
			!(get(m, "mesh_status") == nil || eq(get(m, "mesh_status"), "active")) ||
			(!eq(get(m, "policy_mode"), "grants") && eq(get(m, "traffic"), "closed"))):
			out = append(out, "  "+cli.CellTextDiagFlowing)
			if atInt && atN > 0 {
				flowingAt = atN
			}
		}
		if len(again) > 0 && !stopped {
			hhmm, why := "?", "unexpected_error"
			if n, ok := pyInt(get(pub, "restarting_since")); ok {
				hhmm = gm(n).Format("15:04")
			}
			if s, ok := get(pub, "restarting_why").(string); ok {
				why = s
			}
			out = append(out, "  "+cli.Format(cli.CellTextDiagRestarting, "hhmm", hhmm, "parts",
				cli.Show(strings.Join(again, ", "), 120), "why", cli.Show(strings.ReplaceAll(why, "_", " "), 40)))
		}
		flowSince = append(flowSince, flowingAt)
		if stopped {
			out = append(out, fmt.Sprintf(cli.DiagSubStateText, OffMeshText(stoppedV)))
			if stoppedV == "cell_moved" || stoppedV == "client_update_required" {
				fixes = append(fixes, diagOffFixFor(stoppedV, nil, asObj(get(m, "moved_away"))))
			} else if len(off) == 0 || !meshOffWhy[stoppedV] {
				fixes = append(fixes, fmtFix(diagFix["off_mesh"]))
			}
		}
		if skewBad {
			dir := "behind"
			if skew <= 0 {
				dir = cli.DiagClockAheadText
			}
			abs := skew
			if abs < 0 {
				abs = -abs
			}
			out = append(out, fmt.Sprintf(cli.DiagClockText, strconv.FormatInt(abs, 10), dir))
			fixes = append(fixes, fmtFix(diagFix["clock_skew"]))
		}
		if hasAuth && !stopped {
			out = append(out, fmt.Sprintf(cli.DiagSigninFailingText, cli.Show(authErr, 40)))
			if authErr != "clock_skew" {
				fixes = append(fixes, fmtFix(diagFix["auth_error"], "code", cli.Show(authErr, 40)))
			}
		}
		if isFalse(get(pub, "published")) && !said {
			out = append(out, fmt.Sprintf(cli.DiagNotRegisteredText, show(or(get(pub, "error"), "unknown"), 40)))
		}
		if eq(get(m, "rules"), "unavailable") {
			wantRules = true
		}
		var rows, peers []any
		for _, r := range asList(or(get(m, "deliveries"), []any{})) {
			if isObj(r) {
				rows = append(rows, r)
			}
		}
		rotated = rotated || len(rows) >= deliveriesKeep
		for _, p := range asList(or(get(m, "peers"), []any{})) {
			if isObj(p) {
				peers = append(peers, p)
			}
		}
		if peer != nil {
			var fp, fr []any
			for _, p := range peers {
				if eq(get(p, "name"), peer) || eq(get(p, "instance_id"), peer) {
					fp = append(fp, p)
				}
			}
			for _, r := range rows {
				if eq(get(r, "peer"), peer) || eq(get(r, "peer_id"), peer) {
					fr = append(fr, r)
				}
			}
			peers, rows = fp, fr
		}
		if ta := toolAnswers(get(m, "tool_answers")); ta != nil && peer == nil {
			out = append(out, "  "+cli.Format(cli.CellTextDiagToolAnswers, "n", pyStr(get(ta, "n"))))
		}
		pl := fmt.Sprintf(cli.DiagPeersText, strconv.Itoa(len(peers)))
		if peer == nil {
			pl += fmt.Sprintf(cli.DiagOtherSessionsText, pyStr(get(m, "other_sessions")))
		}
		out = append(out, pl+"):")
		for _, p := range peers {
			seenPeer = true
			var lt string
			switch {
			case truthy(get(p, "link")):
				lt = show(get(p, "link"), 20)
			case stopped:
				lt = fmt.Sprintf(cli.DiagNoLinkOffText, cli.Show(stoppedV, 40))
			case hasAuth:
				lt = fmt.Sprintf(cli.DiagNoLinkSigninText, cli.Show(authErr, 40))
			default:
				lt = cli.DiagNoLinkText
			}
			l := "    " + peerLabel(p) + ": " + lt
			if truthy(get(p, "lan")) {
				l += " (LAN)"
			}
			out = append(out, l)
			if truthy(get(p, "link")) {
				if kl := kexLine(p); kl != "" {
					out = append(out, "      "+kl)
				}
			}
			if peer != nil && !truthy(get(p, "link")) && !stopped && !hasAuth {
				fixes = append(fixes, fmtFix(diagFix["no_link"]))
			}
		}
		// one line per message, its latest state
		var order []string
		latest := map[string]any{}
		for i, r := range rows {
			k := "#" + strconv.Itoa(i)
			if truthy(get(r, "msg_id")) {
				k = key(get(r, "dir")) + "\x00" + key(or(get(r, "peer_id"), get(r, "peer"))) + "\x00" + key(get(r, "msg_id"))
			}
			if _, ok := latest[k]; ok {
				for j, x := range order {
					if x == k {
						order = append(order[:j], order[j+1:]...)
						break
					}
				}
			}
			latest[k] = r
			order = append(order, k)
		}
		if len(order) > 10 {
			order = order[len(order)-10:]
		}
		if len(order) > 0 {
			seenPeer = true
			with := ""
			if truthy(peer) {
				with = fmt.Sprintf(cli.DiagWithPeerText, show(peer, 64))
			}
			out = append(out, fmt.Sprintf(cli.DiagLastDeliveriesText, with))
			var last []any
			for _, k := range order {
				last = append(last, latest[k])
			}
			today := nowT.UTC().Format("2006-01-02")
			for _, r := range last {
				when := "?"
				if truthy(get(r, "at")) {
					f, _ := num(get(r, "at"))
					t := gm(int64(f))
					if t.Format("2006-01-02") == today {
						when = t.Format("15:04:05Z")
					} else {
						when = t.Format("2006-01-02 15:04:05Z")
					}
				}
				st := pyStr(or(get(r, "status"), "?"))
				label := deliveryLabel(st, get(r, "reason"), get(m, "harness"))
				if label == "" {
					label = deliveryShow[st]
				}
				if label == "" {
					label = cli.Show(st, 20)
				}
				why := ""
				if truthy(get(r, "reason")) {
					why = " (" + show(get(r, "reason"), 40) + ")"
				}
				way := "from"
				if eq(get(r, "dir"), "out") {
					way = "to  "
				}
				out = append(out, "    "+when+" "+way+" "+show(or(get(r, "peer"), get(r, "peer_id")), 64)+"  msg "+
					show(or(get(r, "msg_id"), "?"), 40)+"  "+label+why)
			}
			for i, r := range last {
				if !eq(get(r, "status"), "refused") {
					continue
				}
				if code, ok := ownGate[key(get(r, "msg_id"))]; ok && truthy(get(r, "msg_id")) {
					fixes = append(fixes, gateFix(code, fx))
				} else if rs, ok := get(r, "reason").(string); ok && policyReasons[rs] && !refusalOver(r, last[i+1:], peers) {
					fixes = append(fixes, cli.Format(diagFix["refused"], "prog", cli.Prog, "cell", show(cell, 64),
						"mesh", show(or(mname, "MESH"), 64), "peer", show(or(or(peer, get(r, "peer")), "PEER"), 64)))
				}
			}
		}
	}
	if peer != nil && !seenPeer {
		k := "unknown_peer"
		if rotated {
			k = "unknown_peer_rotated"
		}
		fixes = append(fixes, fmtFix(diagFix[k], "keep", strconv.Itoa(deliveriesKeep)))
	}
	if wantRules {
		fixes = append(fixes, fmtFix(diagFix["rules"]))
	}
	var errs []any
	for _, e := range asList(or(get(doc, "errors"), []any{})) {
		if !isObj(e) {
			continue
		}
		if peer != nil && !(eq(get(e, "peer"), peer) || eq(get(e, "name"), peer) ||
			!truthy(or(get(e, "peer"), get(e, "name")))) {
			continue
		}
		errs = append(errs, e)
	}
	var since int64
	haveSince := len(flowSince) > 0
	for i, f := range flowSince {
		n, ok := f.(int64)
		if !ok {
			haveSince = false
			break
		}
		if i == 0 || n < since {
			since = n
		}
	}
	if len(errs) > 0 {
		earlier := haveSince
		for _, e := range errs {
			if t, ok := pyInt(get(e, "t")); !ok || t >= since {
				earlier = false
			}
		}
		if earlier {
			out = append(out, cli.Format(cli.CellTextDiagErrorsEarlier, "when", hms(since)))
		} else {
			out = append(out, cli.DiagErrorsCodesText)
		}
		tail := errs
		if len(tail) > 10 {
			tail = tail[len(tail)-10:]
		}
		for _, e := range tail {
			f, _ := num(or(get(e, "t"), 0))
			var rest []string
			for _, kv := range asObj(e) {
				if kv.K != "t" && kv.K != "ev" {
					rest = append(rest, kv.K+"="+show(kv.V, 80))
				}
			}
			out = append(out, strings.TrimRightFunc("  "+hms(int64(f))+" "+show(get(e, "ev"), 40)+" "+
				strings.Join(rest, " "), isPySpace))
		}
		for _, e := range errs {
			if eq(get(e, "ev"), "mesh_client_update_required") {
				fixes = append(fixes, fmtFix(diagFix["update"]))
				break
			}
		}
	} else {
		l := cli.DiagErrorsNoneText
		if inCell {
			l += cli.DiagSinceStartText
		}
		out = append(out, l)
	}
	if isTrue(get(doc, "binding_no_harness")) {
		fixes = append(fixes, fmt.Sprintf(agyplugin.TextAgyBindingNoHarness, show(cell, 64)))
	}
	if isTrue(get(doc, "agy_outside_host")) {
		fixes = append(fixes, cli.ApplyNativeCmd(cli.Format(agyplugin.TextAgyPushEnvMissingCLI, "name", show(cell, 64)), cli.NativeCmd()))
	}
	if isTrue(get(doc, "agy_waiting_for_conversation")) {
		fixes = append(fixes, cli.ApplyNativeCmd(cli.Format(agyplugin.TextAgyWaitingForConversationDiag, "name", show(cell, 64)), cli.NativeCmd()))
	}
	if mh := asObj(get(doc, "mcp_harness")); len(mh) > 0 {
		harness := pyStr(or(get(mh, "harness"), "mcp"))
		cfgPath := pyStr(or(get(mh, "config_path"), ""))
		var mhIssues []string
		for _, issV := range asList(or(get(mh, "issues"), []any{})) {
			if s, ok := issV.(string); ok && s != "" {
				mhIssues = append(mhIssues, s)
			}
		}
		var mhEnvNames []string
		for _, ev := range asList(or(get(mh, "env_names"), []any{})) {
			if s, ok := ev.(string); ok && s != "" {
				mhEnvNames = append(mhEnvNames, s)
			}
		}
		if len(mhIssues) > 0 || !isTrue(get(mh, "zero_secrets_ok")) {
			detail := harness
			if cfgPath != "" {
				detail += " (" + cfgPath + ")"
			}
			if len(mhIssues) > 0 {
				detail += ": " + strings.Join(mhIssues, ", ")
			} else {
				detail += ": unexpected_secret_fields"
			}
			if len(mhEnvNames) > 0 {
				detail += " [" + strings.Join(mhEnvNames, ", ") + "]"
			}
			fixes = append(fixes, detail)
		}
	}
	if cd := asObj(get(doc, "claude_desktop")); len(cd) > 0 {
		cfgPath := pyStr(or(get(cd, "config_path"), cdplugin.ConfigFileName))
		cmdPath := pyStr(or(get(cd, "command_path"), or(get(cd, "recorded_exe"), "?")))
		curExe, _ := os.Executable()
		if curExe == "" {
			curExe = cli.Prog
		}
		issList := asList(or(get(cd, "issues"), []any{}))
		hasForeign := false
		hasRiskyIssue := false
		for _, issV := range issList {
			switch iss, _ := issV.(string); iss {
			case "foreign_entry":
				hasForeign = true
			case "risky_env_in_entry":
				hasRiskyIssue = true
			}
		}
		var riskyNames []string
		riskySet := map[string]bool{}
		for _, rv := range asList(or(get(cd, "risky_env"), []any{})) {
			if s, ok := rv.(string); ok && s != "" {
				riskyNames = append(riskyNames, s)
				riskySet[s] = true
			}
		}
		var envNames []string
		hasNonRiskyEnv := false
		for _, ev := range asList(or(get(cd, "env_names"), []any{})) {
			if s, ok := ev.(string); ok && s != "" {
				envNames = append(envNames, s)
				if !riskySet[s] {
					hasNonRiskyEnv = true
				}
			}
		}
		for _, issV := range issList {
			iss, _ := issV.(string)
			switch iss {
			case "config_missing":
				fixes = append(fixes, strings.ReplaceAll(cdplugin.TextCDDiagConfigMissing, "{path}", cfgPath))
			case "entry_missing":
				fixes = append(fixes, strings.ReplaceAll(cdplugin.TextCDDiagEntryMissing, "{path}", cfgPath))
			case "foreign_entry":
				fixes = append(fixes, cdplugin.TextCDForeignEntryDiagnose)
			case "stale_exe_path":
				if !hasForeign {
					fixes = append(fixes, strings.NewReplacer("{path}", cfgPath, "{recorded}", cmdPath, "{current}", curExe).Replace(cdplugin.TextCDDiagStaleExePath))
				}
			case "command_sha256_mismatch":
				if !hasForeign {
					fixes = append(fixes, strings.NewReplacer("{path}", cfgPath, "{recorded}", cmdPath).Replace(cdplugin.TextCDDiagCommandHashMismatch))
				}
			case "malformed_json":
				fixes = append(fixes, strings.ReplaceAll(cdplugin.TextCDDiagMalformedConfig, "{path}", cfgPath))
			case "symlink_refused":
				fixes = append(fixes, strings.ReplaceAll(cdplugin.TextCDDiagSymlinkDetected, "{path}", cfgPath))
			case "risky_env_in_entry":
				if !hasForeign && len(riskyNames) > 0 {
					fixes = append(fixes, strings.NewReplacer("{names}", strings.Join(riskyNames, ", "), "{path}", cfgPath).Replace(cdplugin.TextCDRiskySettings))
				}
			case "unexpected_env_in_entry":
				if !hasForeign && !(hasRiskyIssue && len(riskyNames) > 0 && len(envNames) > 0 && !hasNonRiskyEnv) {
					fixes = append(fixes, strings.ReplaceAll(cdplugin.TextCDDiagUnexpectedSecret, "{path}", cfgPath))
				}
			}
		}
	}
	seen := map[string]bool{}
	var uniq []string
	for _, f := range fixes {
		if !seen[f] {
			seen[f] = true
			uniq = append(uniq, f)
		}
	}
	if len(uniq) > 0 {
		if inCell {
			out = append(out, cli.DiagPersonFixesText)
		} else {
			out = append(out, cli.DiagWhatToDoText)
		}
		for _, f := range uniq {
			out = append(out, "  - "+f)
		}
	} else if notOn { // never "nothing to fix" while the cell is off its mesh: the lines above say what is known
	} else if inCell {
		out = append(out, cli.DiagNothingPersonText)
	} else {
		out = append(out, cli.DiagNothingFixText)
	}
	return out
}
