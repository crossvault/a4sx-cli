package proxy

import (
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// TestB3AllSwitchesOnNoCrossTalk proves that enabling all new client switches
// simultaneously (all 4 auto-wake flags + A4SX_RESEND_UNCONFIRMED +
// A4SX_CHATGPT_ADD_CHAT + A4SX_TRY_OPEN_AGAIN + A4SX_CELLS_LIFECYCLE_UI +
// A4SX_EXPERIMENTAL) causes zero cross-firing between harnesses and preserves
// pull-only behavior on harnesses without an auto-wake driver (e.g. claude-desktop).
func TestB3AllSwitchesOnNoCrossTalk(t *testing.T) {
	var ocHits atomic.Int32
	ocSrv := newMockOpenCodeForkServer(t, "ses_b3_cross_01", `C:\work\b3`)
	ocSrv.onPrompt = func(forkID, ref, text string) {
		ocHits.Add(1)
	}

	t.Setenv(OpenCodeAutoWakeEnv, "1")
	t.Setenv(OpenCodeServerURLEnv, ocSrv.srv.URL)
	t.Setenv(OpenCodeSessionIDEnv, "ses_b3_cross_01")
	t.Setenv(CodexAutoWakeEnv, "1")
	t.Setenv(harness.EnvAutoWakeGrok, "1")
	t.Setenv("A4SX_GROK_SESSION_ID", "11111111-2222-4333-8444-555555555555")
	t.Setenv(harness.CursorAutoWakeEnv, "1")
	t.Setenv("A4SX_CURSOR_CHAT_ID", "cur_b3_chat_01")
	t.Setenv("A4SX_RESEND_UNCONFIRMED", "1")
	t.Setenv("A4SX_CHATGPT_ADD_CHAT", "1")
	t.Setenv("A4SX_TRY_OPEN_AGAIN", "1")
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "1")
	t.Setenv("A4SX_EXPERIMENTAL", "agy,codex,grok,opencode")

	if !resendUnconfirmedEnabled() {
		t.Fatal("expected A4SX_RESEND_UNCONFIRMED=1 to be active")
	}

	makeEP := func(t *testing.T, disp string) (*Proxy, *mcpAttachEndpoint) {
		t.Helper()
		dir := t.TempDir()
		attachDir := filepath.Join(dir, "attach")
		inboxDir := filepath.Join(dir, "inbox")
		p := &Proxy{
			Agent: "b3-cell-" + disp,
			conf: map[string]any{
				"attach_dir": attachDir,
				"inbox_dir":  inboxDir,
			},
		}
		iids := map[string]string{
			"claude-desktop": "ins_b30000000001",
			"opencode":       "ins_b30000000002",
			"grok":           "ins_b30000000003",
			"cursor":         "ins_b30000000004",
			"codex":          "ins_b30000000005",
		}
		iid := iids[disp]
		ep, err := newMCPAttachEndpoint(p, attachDir, inboxDir, iid, disp)
		if err != nil {
			t.Fatalf("newMCPAttachEndpoint(%s): %v", disp, err)
		}
		ocWaker, _, _ := OpenCodeWakerFromEnv([]string{
			OpenCodeAutoWakeEnv + "=1",
			OpenCodeServerURLEnv + "=" + ocSrv.srv.URL,
			OpenCodeSessionIDEnv + "=ses_b3_cross_01",
		}, disp)
		if ocWaker != nil {
			ep.setOpenCodeWaker(ocWaker)
		}
		p.mcpAttachEP = ep
		t.Cleanup(func() { ep.stop() })
		return p, ep
	}

	// 1. claude-desktop must stay strictly pull-only even with all switches ON.
	pCD, epCD := makeEP(t, "claude-desktop")
	if !pCD.isPullOnly() {
		t.Fatal("claude-desktop must remain pull-only when all switches are ON")
	}
	if epCD.codexWakeReady() || epCD.grokWakeReady() || epCD.hasAutoWake() || epCD.cursorWakeEnabled() {
		t.Fatal("claude-desktop unexpectedly activated a wake driver")
	}
	stCD := epCD.mcpStatus(false)
	if got := objVal(stCD, "delivery_mode"); got != "pull" {
		t.Fatalf("claude-desktop delivery_mode = %v, want pull", got)
	}

	// 2. opencode must activate ONLY OpenCode wake and NOT codex/grok/cursor (when explicitly opted in).
	pOC, epOC := makeEP(t, "opencode")
	optInTestCellAutoWake(t, epOC)
	if pOC.isPullOnly() {
		t.Fatal("opencode should be push-ready when A4SX_AUTO_WAKE_OPENCODE=1 and configured")
	}
	if !epOC.hasAutoWake() || epOC.codexWakeReady() || epOC.grokWakeReady() || epOC.cursorWakeEnabled() {
		t.Fatal("opencode activated unexpected sibling wake driver")
	}
	msgID := "01B3ALLSWITCHES00000000001.1122334455667788"
	if !agyattach.ValidMsgID(msgID) {
		t.Fatalf("invalid test msgID %q", msgID)
	}
	wireText := harness.RelayFirst + "peer1\nhello with all switches on\n" + harness.RelayLast
	if ok := pOC.deliverMCPAttach(map[string]any{"msg_id": msgID}, "peer1", "message", wireText, msgID, deliverOpts{}); !ok {
		t.Fatal("deliverMCPAttach(opencode) returned false")
	}
	epOC.openCodeWakeCtrl.waitIdle()
	if got := ocHits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 OpenCode wake HTTP call, got %d", got)
	}

	// 3. grok must activate ONLY Grok wake and NOT opencode/codex/cursor.
	pGrok, epGrok := makeEP(t, "grok")
	grokCellsFile := filepath.Join(t.TempDir(), "cells.json")
	writeTestCellsPolicy(t, grokCellsFile, `{"v":1,"cells":[],"auto_wake":["`+epGrok.iid+`"],"grok_allow_read":["`+epGrok.iid+`"]}`+"\n")
	epGrok.mcpMu.Lock()
	epGrok.cellsPath = grokCellsFile
	epGrok.mcpMu.Unlock()
	if pGrok.isPullOnly() {
		t.Fatal("grok should be push-ready when A4SX_AUTO_WAKE_GROK=1 and session UUID is valid")
	}
	if !epGrok.grokWakeReady() || epGrok.hasAutoWake() || epGrok.codexWakeReady() || epGrok.cursorWakeEnabled() {
		t.Fatal("grok activated unexpected sibling wake driver")
	}

	// 4. cursor must activate ONLY Cursor wake and NOT opencode/codex/grok.
	_, epCur := makeEP(t, "cursor")
	if !epCur.cursorWakeEnabled() || epCur.hasAutoWake() || epCur.codexWakeReady() || epCur.grokWakeReady() {
		t.Fatal("cursor activated unexpected sibling wake driver")
	}

	// 5. codex must activate ONLY Codex wake and NOT opencode/grok/cursor.
	_, epCodex := makeEP(t, "codex")
	if !epCodex.codexWakeEnabled() || epCodex.hasAutoWake() || epCodex.grokWakeReady() || epCodex.cursorWakeEnabled() {
		t.Fatal("codex activated unexpected sibling wake driver")
	}
}

func objVal(o pyjson.Obj, key string) any {
	for _, kv := range o {
		if kv.K == key {
			return kv.V
		}
	}
	return nil
}
