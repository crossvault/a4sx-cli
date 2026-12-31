package status

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestSaveCellGrokPermDeclineAndConfirm(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("APPDATA", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("A4SX_HOME", home)

	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iid    = "ins_44444444444444444444444444444444"
	)
	cellDir := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(cellDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(cellDir, "grok-cell.key"), []byte("dummy\n")); err != nil {
		t.Fatal(err)
	}
	meta := cli.Obj{
		{K: "scopes", V: []any{"mesh:join"}},
		{K: "name", V: "grok-cell"},
		{K: "instance_id", V: iid},
		{K: "cells", V: []any{iid}},
		{K: "meshes", V: []any{meshID}},
	}
	if err := cli.WritePrivate(filepath.Join(cellDir, "grok-cell.json"), []byte(cli.DumpsPy(meta, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.CellsList(cli.Streams{Out: io.Discard, Err: io.Discard}); err != nil {
		t.Fatal(err)
	}

	if res := SaveCellGrokPerm(iid, false, false, true); !res.OK || res.Summary != GrokReadDeclinedLabel {
		t.Fatalf("unexpected decline result: %+v", res)
	}
	pol, err := cli.ReadCellGrokPermPolicy(cli.CellsListPath(), iid)
	if err != nil || pol.AllowRead || pol.AllowSend || !pol.Declined {
		t.Fatalf("unexpected policy after decline: %+v err=%v", pol, err)
	}

	if res := SaveCellGrokPerm(iid, true, false, false); !res.OK {
		t.Fatalf("unexpected confirm result: %+v", res)
	}
	pol, err = cli.ReadCellGrokPermPolicy(cli.CellsListPath(), iid)
	if err != nil || !pol.AllowRead || pol.AllowSend || pol.Declined {
		t.Fatalf("unexpected policy after confirm: %+v err=%v", pol, err)
	}
}

func TestWakePermProfileAndVisibleDraftEscaping(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		for _, prog := range []string{"Grok", "Codex", "OpenCode"} {
			p := WakePermProfile(prog, goos)
			if !p.ReadDefaultTicked {
				t.Fatalf("%s/%s: read must default ticked", prog, goos)
			}
			if p.SendDefaultTicked {
				t.Fatalf("%s/%s: send MUST NEVER default ticked", prog, goos)
			}
			if p.HeldToFolder || p.WakeDefaultOn {
				t.Fatalf("%s/%s: unproven combo must default HeldToFolder=false, WakeDefaultOn=false", prog, goos)
			}
			if p.WakeOffByDefaultText == "" {
				t.Fatalf("%s/%s: expected WakeOffByDefaultText when wake is off by default", prog, goos)
			}
		}
	}

	vis, hasHidden := FormatVisibleDraft("Hello\u202E\u200B\uFEFF\x07\nworld\tend")
	if !hasHidden {
		t.Fatal("expected hasHidden=true")
	}
	want := "Hello[U+202E][U+200B][U+FEFF][U+0007]\nworld\tend"
	if vis != want {
		t.Fatalf("FormatVisibleDraft = %q, want %q", vis, want)
	}
}

func TestApproveGrokSendUsesUITokenAndDraftHashNoText(t *testing.T) {
	const (
		attachTok = "tok_shared_attach_secret_67890"
		uiTok     = "uitok_app_only_secret_12345678901234567890"
	)
	sum := sha256.Sum256([]byte("exact draft"))
	sha := hex.EncodeToString(sum[:])

	var gotAuth, gotOrigin, gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotOrigin = r.Header.Get("Origin")
		gotPath = r.URL.Path
		gotBody = nil
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"sent":true}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	a4sxDir := t.TempDir()
	cellsDir := filepath.Join(a4sxDir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sb, _ := json.Marshal(map[string]any{
		"v": 1, "pid": os.Getpid(), "port": port, "token": attachTok,
		"cell": "grok-a", "instance_id": "ins_GrokApprove01", "mcp_attach": true,
	})
	if err := os.WriteFile(filepath.Join(cellsDir, "ins_GrokApprove01.json"), sb, 0o600); err != nil {
		t.Fatal(err)
	}
	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid == os.Getpid() }
	defer func() { procAliveFn = origAlive }()

	// Without uiToken registered: MUST return approval_unavailable (NEVER fall back to attachTok!).
	ClearUIToken("ins_GrokApprove01")
	unavail := ApproveGrokSendWithClient(a4sxDir, "grok-a", "ins_GrokApprove01", "gdr_123", sha, srv.Client())
	if unavail.OK || unavail.Error != "approval_unavailable" || !unavail.Unavailable {
		t.Fatalf("expected approval_unavailable without uiToken, got %+v", unavail)
	}

	RegisterUIToken("ins_GrokApprove01", uiTok)
	defer ClearUIToken("ins_GrokApprove01")

	res := ApproveGrokSendWithClient(a4sxDir, "grok-a", "ins_GrokApprove01", "gdr_123", sha, srv.Client())
	if !res.OK || gotPath != "/v1/wake/approve-send" || gotAuth != "Bearer "+uiTok || gotOrigin != "" {
		t.Fatalf("unexpected ApproveGrokSend result: res=%+v path=%q auth=%q origin=%q", res, gotPath, gotAuth, gotOrigin)
	}
	if _, hasText := gotBody["text"]; hasText || gotBody["draft_id"] != "gdr_123" || gotBody["sha256"] != sha {
		t.Fatalf("approve-send body must contain ONLY draft_id+sha256 (no text): %+v", gotBody)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), attachTok) || strings.Contains(string(raw), uiTok) {
		t.Fatal("token leaked in ActionResult")
	}

	resReset := ResetGrokReadBlockWithClient(a4sxDir, "grok-a", "ins_GrokApprove01", srv.Client())
	if !resReset.OK || gotPath != "/v1/wake/reset-read-block" || gotAuth != "Bearer "+attachTok || gotOrigin != "" {
		t.Fatalf("unexpected ResetGrokReadBlock result (must use normal cell token): res=%+v path=%q auth=%q origin=%q", resReset, gotPath, gotAuth, gotOrigin)
	}
	// ResetGrokReadBlock works even with NO uiToken registered in memory!
	ClearUIToken("ins_GrokApprove01")
	resResetNoUI := ResetGrokReadBlockWithClient(a4sxDir, "grok-a", "ins_GrokApprove01", srv.Client())
	if !resResetNoUI.OK || gotAuth != "Bearer "+attachTok {
		t.Fatalf("ResetGrokReadBlock must succeed without uiToken using normal cell token: %+v auth=%q", resResetNoUI, gotAuth)
	}
}

func TestDecodeProxyStatusGrokPermFields(t *testing.T) {
	raw := []byte(`{
		"cell":"grok-a",
		"mcp_attach":true,
		"harness":"grok",
		"delivery_mode":"push",
		"auto_wake":true,
		"grok_auto_wake":true,
		"grok_allow_read":true,
		"grok_allow_send":false,
		"grok_perm_declined":false,
		"grok_read_blocked":false,
		"grok_ui_approval_available":true,
		"pending_send_approval":true,
		"pending_send_draft_id":"gdr_abc",
		"pending_send_sha256":"` + strings.Repeat("a", 64) + `",
		"pending_send_msg_id":"msg-99",
		"pending_send_peer":"alice",
		"pending_send_draft":"Line 1\u202E\nLine 2\u0000"
	}`)
	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ps.GrokAllowRead || ps.GrokAllowSend || !ps.GrokUIApprovalAvailable || !ps.PendingSendApproval ||
		ps.PendingSendDraftID != "gdr_abc" || ps.PendingSendDraft != "Line 1\u202E\nLine 2\u0000" ||
		!ps.PendingSendHasHidden || ps.PendingSendDraftVisible != "Line 1[U+202E]\nLine 2[U+0000]" {
		t.Fatalf("unexpected decoded Grok status: %+v", ps)
	}
}

func TestGrokPermUIModalAndVerbatimCopyContract(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("..", "assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("..", "assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	// 1. Exact verbatim wording in ONE combined window, read ticked, send UNCHECKED by default!
	for _, want := range []string{
		`id="modal-grok-perm"`,
		GrokPermWakeSentence,
		GrokPermWakeOffWarn,
		GrokPermAllowRead,
		GrokPermAllowSend,
		GrokPermFooter,
		`id="grok-perm-read" type="checkbox" checked`,
		`id="grok-perm-send" type="checkbox">`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing required Grok modal item: %q", want)
		}
	}

	// 2. Forbidden stale wording must be gone.
	for _, forbidden := range []string{
		"This counts for all your Grok chats on this computer.",
		"The final wording can differ from this draft.",
		"The answer has changed",
		`"Not now"`,
	} {
		if strings.Contains(html, forbidden) || strings.Contains(js, forbidden) {
			t.Fatalf("Grok UI MUST omit %q", forbidden)
		}
	}

	// 3. Exact verbatim runtime states, buttons, and hardening contracts in app.js.
	for _, want := range []string{
		GrokReadDeclinedLabel,
		GrokReadBlockedLabel,
		GrokPendingSendTitle,
		GrokPendingSendExactNote,
		GrokPendingSendHiddenNote,
		GrokPendingSendCLINote,
		GrokPendingSendNoTokenNote,
		GrokPendingSendFailedNote,
		GrokPendingSendApproveLabel,
		GrokPendingSendAlwaysLabel,
		GrokPendingSendDiscardLabel,
		PendingSendDiscardConfirm,
		PendingSendsFullText,
		GrokPendingSendRetryLabel,
		GrokPendingSendCopyLabel,
		GrokPendingSendOpenLabel,
		"DiscardWakeDraft",
		"pending_sends",
		"declineGrokPermModal",
		"Can write to this chat now:",
		"wants to answer",
		"but sending isn't allowed. Open the chat to answer.",
		"can now write to",
		"SetCellGrokPerm",
		"ApproveGrokSend",
		"ResetGrokReadBlock",
		"allowSend: false",
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing required Grok wake-perm contract item: %q", want)
		}
	}
}

func TestPostLoopbackWakeActionNoNameFallbackWhenInstanceIDSet(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	a4sxDir := t.TempDir()
	cellsDir := filepath.Join(a4sxDir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeCell := func(iid, name string) {
		sb, _ := json.Marshal(map[string]any{
			"v": 1, "pid": os.Getpid(), "port": port, "token": "tok_cell_" + iid,
			"cell": name, "instance_id": iid, "mcp_attach": true,
		})
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), sb, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCell("ins_OtherCell0001", "shared-name")

	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid == os.Getpid() }
	defer func() { procAliveFn = origAlive }()

	// Explicit instanceID that is not running must NOT fall back to matching cellName.
	res := ResetGrokReadBlockWithClient(a4sxDir, "shared-name", "ins_MissingCell01", srv.Client())
	if res.OK || res.Error != "not_running" || hits.Load() != 0 {
		t.Fatalf("expected not_running with 0 hits when instanceID mismatches, got res=%+v hits=%d", res, hits.Load())
	}

	// Empty instanceID with a single matching running cell succeeds.
	resOne := ResetGrokReadBlockWithClient(a4sxDir, "shared-name", "", srv.Client())
	if !resOne.OK || hits.Load() != 1 {
		t.Fatalf("expected single name match to succeed, got res=%+v hits=%d", resOne, hits.Load())
	}

	// Empty instanceID with two running cells sharing cellName must fail with ambiguous_cell.
	writeCell("ins_OtherCell0002", "shared-name")
	resAmb := ResetGrokReadBlockWithClient(a4sxDir, "shared-name", "", srv.Client())
	if resAmb.OK || resAmb.Error != "ambiguous_cell" || hits.Load() != 1 {
		t.Fatalf("expected ambiguous_cell with no extra hits, got res=%+v hits=%d", resAmb, hits.Load())
	}
}
