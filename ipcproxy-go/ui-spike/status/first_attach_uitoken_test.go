package status

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestFirstAttachPendingUITokenPromotedAfterBrowserApproval(t *testing.T) {
	const (
		sid    = "mcp-claim-grok-msh_FirstAttach01"
		iid    = "ins_FirstAttachGrok01"
		draft  = "gdr_first_1"
		shaHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	uiTok := cli.NewUIToken()
	t.Cleanup(func() {
		ClearUIToken(iid)
		pendingUITokenMu.Lock()
		delete(pendingUITokenStore, sid)
		pendingUITokenMu.Unlock()
	})

	// 1. approve_in_browser with ui_approval_pending=true parks uiTok in memory by session_id.
	maybeRegisterUITokenFromAttach(map[string]any{
		"state":               ActionStatusApproveInBrowser,
		"session_id":          sid,
		"ui_approval_pending": true,
	}, uiTok)
	if LookupUIToken(iid) != "" {
		t.Fatalf("token must not be registered under instance_id before browser approval")
	}

	// 2. Stand up loopback proxy stub asserting Authorization uses Bearer <uiTok>.
	a4sxDir := t.TempDir()
	cellsDir := filepath.Join(a4sxDir, "attach", "cells")
	claimsDir := filepath.Join(a4sxDir, "attach", "claims")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(claimsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cell":                       "grok-first",
				"instance_id":                iid,
				"mcp_attach":                 true,
				"harness":                    "grok",
				"ui_approval_available":      true,
				"grok_ui_approval_available": true,
			})
		case "/v1/wake/approve-send":
			gotAuth = r.Header.Get("Authorization")
			if gotAuth != "Bearer "+uiTok {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"sent":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	stateBytes, _ := json.Marshal(map[string]any{
		"cell":        "grok-first",
		"instance_id": iid,
		"pid":         os.Getpid(),
		"port":        port,
		"token":       "cell_tok_must_not_be_used_for_ui_approval",
	})
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Before claim poller writes attached+ui_approval_ready, GrokUIApprovalAvailable is false.
	before := PollProxyStatusesWithClient(a4sxDir, srv.Client())
	if before["grok-first"].GrokUIApprovalAvailable {
		t.Fatalf("expected GrokUIApprovalAvailable=false before claim completes")
	}

	// 4. Detached claim poller finishes browser approval and records ui_approval_ready=true + instance_id.
	sum := sha256.Sum256([]byte(sid))
	claimPath := filepath.Join(claimsDir, hex.EncodeToString(sum[:])[:32]+".json")
	claimBytes, _ := json.Marshal(map[string]any{
		"state":             "attached",
		"cell":              "grok-first",
		"instance_id":       iid,
		"ui_approval_ready": true,
	})
	if err := os.WriteFile(claimPath, claimBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Next status poll promotes pending token -> uiTokenStore[iid]; cell is ready on very first attach!
	after := PollProxyStatusesWithClient(a4sxDir, srv.Client())
	ps := after["grok-first"]
	if !ps.UIApprovalAvailable || !ps.GrokUIApprovalAvailable {
		t.Fatalf("expected ui_approval_available=true and grok_ui_approval_available=true on first attach, got %+v", ps)
	}
	if LookupUIToken(iid) != uiTok {
		t.Fatalf("expected LookupUIToken(%s) to return promoted token", iid)
	}
	appRes := ApproveGrokSendWithClient(a4sxDir, "grok-first", iid, draft, shaHex, srv.Client())
	if !appRes.OK || gotAuth != "Bearer "+uiTok {
		t.Fatalf("ApproveGrokSend failed after promotion: res=%+v authMatch=%v", appRes, gotAuth == "Bearer "+uiTok)
	}

	// 6. Terminal failure clears pending token cleanly.
	failSID := "mcp-claim-opencode-msh_Denied01"
	failTok := cli.NewUIToken()
	maybeRegisterUITokenFromAttach(map[string]any{
		"state":               ActionStatusApproveInBrowser,
		"session_id":          failSID,
		"ui_approval_pending": true,
	}, failTok)
	failSum := sha256.Sum256([]byte(failSID))
	if err := os.WriteFile(filepath.Join(claimsDir, hex.EncodeToString(failSum[:])[:32]+".json"),
		[]byte(`{"state":"denied"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	promotePendingUITokens(a4sxDir)
	pendingUITokenMu.Lock()
	_, stillPending := pendingUITokenStore[failSID]
	pendingUITokenMu.Unlock()
	if stillPending {
		t.Fatalf("denied claim must clear pending UI token")
	}

	// 7. Attached claim WITHOUT ui_approval_ready must NOT register token.
	noReadySID := "mcp-claim-opencode-msh_NoReady01"
	noReadyIID := "ins_NoReady01"
	noReadyTok := cli.NewUIToken()
	t.Cleanup(func() { ClearUIToken(noReadyIID) })
	maybeRegisterUITokenFromAttach(map[string]any{
		"state":               ActionStatusApproveInBrowser,
		"session_id":          noReadySID,
		"ui_approval_pending": true,
	}, noReadyTok)
	nrSum := sha256.Sum256([]byte(noReadySID))
	nrBytes, _ := json.Marshal(map[string]any{
		"state":       "attached",
		"instance_id": noReadyIID,
	})
	if err := os.WriteFile(filepath.Join(claimsDir, hex.EncodeToString(nrSum[:])[:32]+".json"), nrBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	promotePendingUITokens(a4sxDir)
	if LookupUIToken(noReadyIID) != "" {
		t.Fatalf("attached claim without ui_approval_ready must not register token")
	}
}
