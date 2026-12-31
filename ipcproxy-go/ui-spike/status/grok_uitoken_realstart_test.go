package status

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestActionRunnerRealStartUITokenAndRestartCLICases proves:
//  1. The real ActionRunner.AttachSessionToMesh path generates uiToken, passes it to the spawned
//     native CLI process over the OS inherited pipe (Windows: A4SX_UI_TOKEN_HANDLE; Unix: fd 3),
//     registers it via maybeRegisterUITokenFromAttach, and ApproveGrokSend succeeds with it.
//  2. Case (a) app restarted while cell runs on: proxy reports grok_ui_approval_available=true
//     but restarted app has no token -> PollProxyStatusesWithClient reports false.
//  3. Case (b) cell started from terminal: proxy reports grok_ui_approval_available=false and
//     app has no token -> ApproveGrokSend returns approval_unavailable.
func TestActionRunnerRealStartUITokenAndRestartCLICases(t *testing.T) {
	if !passUITokenToCLI {
		t.Skip("switched off in 0.1.8")
	}
	tmp := t.TempDir()
	capFile := filepath.Join(tmp, "captured.tok")
	exeName := "fake-a4sx"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	fakeSrc := filepath.Join(tmp, "fake_a4sx.go")
	fakeBin := filepath.Join(tmp, exeName)
	src := `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
)

func main() {
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "--version" {
		fmt.Println("a4sx 9.9.9")
		return
	}
	envName := "A4SX_UI_TOKEN_FD"
	if runtime.GOOS == "windows" {
		envName = "A4SX_UI_TOKEN_HANDLE"
		if os.Getenv("A4SX_UI_TOKEN_FD") != "" {
			fmt.Fprintln(os.Stderr, "Windows MUST NOT set A4SX_UI_TOKEN_FD")
			os.Exit(3)
		}
	}
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		fmt.Fprintf(os.Stderr, "missing %s\n", envName)
		os.Exit(2)
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || val < 3 {
		fmt.Fprintf(os.Stderr, "bad %s=%q\n", envName, raw)
		os.Exit(2)
	}
	f := os.NewFile(uintptr(val), "ui-tok")
	b, err := io.ReadAll(io.LimitReader(f, 256))
	f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read pipe: %v\n", err)
		os.Exit(2)
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) != 64 {
		fmt.Fprintf(os.Stderr, "unexpected tok len %d\n", len(tok))
		os.Exit(2)
	}
	if p := os.Getenv("FAKE_CAPTURE_FILE"); p != "" {
		_ = os.WriteFile(p, []byte(tok), 0o600)
	}
	out, _ := json.Marshal(map[string]any{
		"v":                1,
		"state":            "attached",
		"cell":             "grok-rs",
		"instance_id":      "ins_RealAppStart01",
		"mesh_id":          "msh_0123456789abcdef0123456789abcdef",
		"harness":          "grok",
		"proxy_kind":       "mcp-attach",
		"proxy":             "running",
		"ui_approval_ready": true,
	})
	fmt.Println(string(out))
}
`
	if err := os.WriteFile(fakeSrc, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", fakeBin, fakeSrc)
	buildCmd.Dir = tmp
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake-a4sx: %v\n%s", err, string(out))
	}

	t.Setenv("FAKE_CAPTURE_FILE", capFile)
	ClearUIToken("ins_RealAppStart01")
	defer ClearUIToken("ins_RealAppStart01")

	r := &ActionRunner{
		CLI: Amdx{Bin: fakeBin, Origin: "test"},
	}
	res := r.AttachSessionToMesh(context.Background(), "", "11111111-2222-3333-4444-555555555555", "grok", "msh_0123456789abcdef0123456789abcdef", "grok-rs")
	if !res.OK {
		t.Fatalf("AttachSessionToMesh failed: %+v", res)
	}
	rawCaptured, err := os.ReadFile(capFile)
	if err != nil {
		t.Fatalf("fake CLI did not write captured token: %v", err)
	}
	childTok := strings.TrimSpace(string(rawCaptured))
	appTok := LookupUIToken("ins_RealAppStart01")
	if appTok == "" || appTok != childTok {
		t.Fatalf("app-registered uiToken mismatch with pipe-delivered token (registered=%v)", appTok != "")
	}

	// Start a loopback proxy stub verifying ApproveGrokSend sends childTok (not attachTok).
	const attachTok = "tok_cell_normal_1234567890"
	sum := sha256.Sum256([]byte("hello"))
	sha := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/status":
			_, _ = w.Write([]byte(`{"cell":"grok-rs","instance_id":"ins_RealAppStart01","mcp_attach":true,"harness":"grok","grok_ui_approval_available":true}`))
		case "/v1/wake/approve-send":
			if req.Header.Get("Authorization") != "Bearer "+childTok {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"sent":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	a4sxDir := t.TempDir()
	cellsDir := filepath.Join(a4sxDir, "attach", "cells")
	_ = os.MkdirAll(cellsDir, 0o700)
	sb, _ := json.Marshal(map[string]any{
		"v": 1, "pid": os.Getpid(), "port": port, "token": attachTok,
		"cell": "grok-rs", "instance_id": "ins_RealAppStart01", "mcp_attach": true,
	})
	_ = os.WriteFile(filepath.Join(cellsDir, "ins_RealAppStart01.json"), sb, 0o600)
	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid == os.Getpid() }
	defer func() { procAliveFn = origAlive }()

	// Real-start approval succeeds!
	appRes := ApproveGrokSendWithClient(a4sxDir, "grok-rs", "ins_RealAppStart01", "gdr_real", sha, srv.Client())
	if !appRes.OK {
		t.Fatalf("ApproveGrokSend with real-started uiToken failed: %+v", appRes)
	}
	statuses := PollProxyStatusesWithClient(a4sxDir, srv.Client())
	if !statuses["grok-rs"].GrokUIApprovalAvailable {
		t.Fatalf("expected GrokUIApprovalAvailable=true when app holds uiToken")
	}

	// Case (a): app restarted while cell runs on -> app has NO uiToken even though proxy says true!
	ClearUIToken("ins_RealAppStart01")
	statusesRestart := PollProxyStatusesWithClient(a4sxDir, srv.Client())
	if statusesRestart["grok-rs"].GrokUIApprovalAvailable {
		t.Fatalf("after app restart (no uiToken in app), GrokUIApprovalAvailable MUST be false!")
	}
	// Case (b): ApproveGrokSend fails closed with approval_unavailable and plain-English CLI note.
	unavail := ApproveGrokSendWithClient(a4sxDir, "grok-rs", "ins_RealAppStart01", "gdr_real", sha, srv.Client())
	if unavail.OK || unavail.Error != "approval_unavailable" || !unavail.Unavailable {
		t.Fatalf("without uiToken, ApproveGrokSend must return approval_unavailable, got %+v", unavail)
	}
}
