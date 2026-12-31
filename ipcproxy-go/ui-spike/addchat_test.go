package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestUI_AddChatHandler_HTTP(t *testing.T) {
	ui := newUI(status.Amdx{Bin: "a4sx"}, nil, false)
	ui.snap = &status.Snapshot{}
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }

	origOpen := discoverOpenChatsFn
	origAdd := addOpenChatFn
	t.Cleanup(func() {
		discoverOpenChatsFn = origOpen
		addOpenChatFn = origAdd
	})

	discoverOpenChatsFn = func() status.OpenChatsView {
		return status.OpenChatsView{
			Chats: []status.OpenChat{
				{
					SessionID:     "cc-sess-1",
					PID:           1001,
					Harness:       "claude-code",
					Program:       "Claude Code",
					Badge:         "CC",
					Title:         "Fix the login page",
					FolderBase:    "website",
					SuggestedName: "website",
					CanAttach:     true,
					PluginLoaded:  true,
				},
				{
					SessionID:  "codex-1",
					PID:        3003,
					Harness:    "codex",
					Program:    "Codex",
					Badge:      "CX",
					Title:      "backend",
					CanAttach:  false,
					ReasonCode: status.AddChatReasonUnsupported,
				},
			},
		}
	}

	var gotReq status.AddChatRequest
	addOpenChatFn = func(_ *status.ActionRunner, _ context.Context, req status.AddChatRequest) status.AddChatResult {
		gotReq = req
		if req.Harness == "codex" {
			return status.AddChatResult{
				OK:          false,
				Unsupported: true,
				ReasonCode:  status.AddChatReasonUnsupported,
				Summary:     status.TextCantAttachThisKindOfSession,
			}
		}
		return status.AddChatResult{
			OK:       true,
			Added:    true,
			CellName: req.CellName,
			MeshID:   req.MeshID,
			Program:  "Claude Code",
		}
	}

	h := ui.AddChatHandler()

	// 1. GET /open returns discovered open chats.
	req := httptest.NewRequest(http.MethodGet, "/open", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /open status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var view status.OpenChatsView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("unmarshal /open: %v", err)
	}
	if len(view.Chats) != 2 || !view.Chats[0].CanAttach || view.Chats[1].CanAttach {
		t.Fatalf("unexpected /open response: %+v", view)
	}

	// 2. POST /attach attaches a supported chat.
	body, _ := json.Marshal(status.AddChatRequest{
		PID:       "1001",
		SessionID: "cc-sess-1",
		Harness:   "claude-code",
		MeshID:    "msh_1234567890abcdef",
		CellName:  "website",
	})
	req = httptest.NewRequest(http.MethodPost, "/attach", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /attach status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var addRes status.AddChatResult
	if err := json.Unmarshal(rec.Body.Bytes(), &addRes); err != nil {
		t.Fatalf("unmarshal /attach: %v", err)
	}
	if !addRes.OK || !addRes.Added || gotReq.SessionID != "cc-sess-1" {
		t.Fatalf("unexpected /attach result: %+v (req=%+v)", addRes, gotReq)
	}

	// 3. Wrong method -> 405.
	req = httptest.NewRequest(http.MethodPost, "/open", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /open status = %d, want 405", rec.Code)
	}

	// 4. Invalid JSON -> 400.
	req = httptest.NewRequest(http.MethodPost, "/attach", strings.NewReader("{bad"))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /attach bad json status = %d, want 400", rec.Code)
	}
}

func TestAddChatAssets_WordingAndStructure(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	for _, want := range []string{
		`id="home-add-chat"`,
		`+ Add a chat`,
		`id="modal-add-chat"`,
		`a4sx found these open chats`,
		`The cell's name, whether it's online, and the messages this chat sends through the mesh leave this computer. Your chat history and files stay here unless the chat sends them.`,
		`id="addchat-approve-wrap"`,
		`id="addchat-approve-code"`,
		`id="addchat-approve-open"`,
		`Open approval page`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`a4sx found these open chats`,
		`"Add"`,
		`"Added"`,
		`A chat in a mesh is called a cell.`,
		`All ${prog} chats on this computer share this cell.`,
		`New messages wait until you ask ${prog} to read them.`,
		`addChatDoneMessage(`,
		`can't be added with one click yet.`,
		`call("OpenChats")`,
		`call("AddOpenChat"`,
		`approve_in_browser`,
		`plugin_not_installed`,
		`Set up`,
		`Set up Claude Code once so this chat can receive messages, then reopen the chat.`,
		`This chat gets its own cell. New messages wait here until you ask it to read them.`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
}

func TestAddChatAssets_PeerSuggestionAndThemeTokens(t *testing.T) {
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	css := string(cssBytes)

	// status/snapshot.go unwraps snap.mesh_peers[meshID] to a bare array; addChatPeerSuggestion must handle both array and {peers:[]}.
	_, afterFn, ok := strings.Cut(js, "function addChatPeerSuggestion(")
	if !ok {
		t.Fatal("app.js missing addChatPeerSuggestion")
	}
	fnBody, _, _ := strings.Cut(afterFn, "\n}")
	if !strings.Contains(fnBody, "Array.isArray(mp)") {
		t.Errorf("addChatPeerSuggestion must handle bare-array snap.mesh_peers[meshID] (Array.isArray(mp)), got:\n%s", fnBody)
	}

	// app.css defines --good-fg / --good-bg (light + dark themes), NOT --ok-fg / --ok-bg;
	// and disabled .addchat-added must stay opaque so "Added" stays legible in light mode.
	_, addchatCSS, ok := strings.Cut(css, "/* ---- + Add a chat ---- */")
	if !ok {
		t.Fatal("app.css missing + Add a chat section")
	}
	for _, bad := range []string{"--ok-fg", "--ok-bg"} {
		if strings.Contains(addchatCSS, bad) {
			t.Errorf("app.css + Add a chat uses undefined token %q (use --good-fg / --good-bg)", bad)
		}
	}
	for _, want := range []string{"var(--good-bg", "var(--good-fg", ".addchat-added:disabled"} {
		if !strings.Contains(addchatCSS, want) {
			t.Errorf("app.css + Add a chat missing %q", want)
		}
	}
}

func TestAddChatAssets_ApprovalDetectionAndPolish(t *testing.T) {
	js := appJS(t)
	block := jsPart(t, js, "// ---- + Add a chat: begin", "// ---- + Add a chat: end")

	// Closed-chat message must be present in app.js addchat block.
	if !strings.Contains(block, "This chat was closed. Nothing was added.") {
		t.Errorf("addchat block missing closed-chat message")
	}

	// Waiting hint must match the modal controls (× / Done), not "Click Cancel".
	if strings.Contains(block, "Click Cancel") {
		t.Errorf("addchat block must not contain %q", "Click Cancel")
	}
	if !strings.Contains(block, "Close this window to stop waiting.") {
		t.Errorf("addchat block missing %q", "Close this window to stop waiting.")
	}

	// Plugin setup copy must never expose a raw terminal command in Add a chat.
	if strings.Contains(block, "a4sx plugin install claude-code") {
		t.Errorf("addchat block must not tell users to run a4sx plugin install claude-code")
	}

	// Refresh while waiting must preserve the pending row in Waiting… (disabled) state.
	if !strings.Contains(block, `isWaiting ? "Waiting…" : "Add"`) {
		t.Errorf("renderAddChatList must keep pending row button in Waiting… state on Refresh")
	}

	// Must use dedicated detectAddChatApprovalDone (not generic detectAttachApprovalDone) and check chosen name / session match.
	if strings.Contains(block, "detectAttachApprovalDone") {
		t.Errorf("addchat block must use detectAddChatApprovalDone instead of detectAttachApprovalDone")
	}
	fn := jsPart(t, block, "function detectAddChatApprovalDone(", "\n}\n")
	for _, want := range []string{
		"addChatSessionMatches(",
		"addChatNormName(",
		"chosenNorm",
		"inBaseline(chosenNorm)",
		"closed: true",
	} {
		if !strings.Contains(fn, want) {
			t.Errorf("detectAddChatApprovalDone missing %q", want)
		}
	}
}
