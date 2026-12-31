//go:build linux

package proxy

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// TestAgyAttachLinuxSimulatedWakeE2E compiles a real Linux ELF fake language_server binary inside
// a temporary install root and proves the full Linux push-wake pipeline end to end:
//   - real Verifier.Verify (O_NOFOLLOW + ELF magic + root containment + owner/perm + open handle)
//   - real ProbeVersionGate (runs `--help` with scrubbed env)
//   - real deliverAgyAttach -> DeliverPointer (`agentapi send-message --title=... <convID> <pointer>`)
//   - confirms ANTIGRAVITY_LS_ADDRESS + ANTIGRAVITY_CSRF_TOKEN reach send-message while --help is scrubbed.
func TestAgyAttachLinuxSimulatedWakeE2E(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not in PATH")
	}

	installRoot := t.TempDir()
	binDir := filepath.Join(installRoot, "resources", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(binDir, "language_server_linux_x64")

	// Build a tiny real ELF helper that emulates `language_server agentapi send-message`.
	srcDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "invocations.jsonl")
	src := `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func main() {
	args := os.Args[1:]
	rec := map[string]any{
		"args": args,
		"addr": os.Getenv("ANTIGRAVITY_LS_ADDRESS"),
		"csrf": os.Getenv("ANTIGRAVITY_CSRF_TOKEN"),
	}
	if b, err := json.Marshal(rec); err == nil {
		f, err := os.OpenFile(` + "`" + logFile + "`" + `, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
	if len(args) >= 3 && args[0] == "agentapi" && args[1] == "send-message" && args[2] == "--help" {
		fmt.Println("Usage: agentapi send-message [--title=<title>] [--as-user [--model=<flash_lite|flash|pro|model_id>]] <recipient_id> <content>")
		return
	}
	if len(args) >= 4 && args[0] == "agentapi" && args[1] == "send-message" && strings.HasPrefix(args[2], "--title=") {
		if os.Getenv("ANTIGRAVITY_LS_ADDRESS") == "" || os.Getenv("ANTIGRAVITY_CSRF_TOKEN") == "" {
			fmt.Fprintln(os.Stderr, "missing push env")
			os.Exit(2)
		}
		return
	}
	os.Exit(1)
}
`
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", fakeBin, srcFile)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build fake language_server failed: %v\n%s", err, string(out))
	}
	if err := os.Chmod(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}

	attachDir := t.TempDir()
	const (
		iid    = "ins_linuxAgyWake001"
		convID = "conv_linux_wake_42"
		msgID  = "01LINUXWAKE01.L1"
	)
	myPID := os.Getpid()
	myStart, err := pf.ProcStart(myPID)
	if err != nil || myStart == "" {
		t.Fatalf("ProcStart(self) = (%q, %v)", myStart, err)
	}

	// Seed live session registration + binding for convID.
	sessDoc, _ := json.Marshal(map[string]any{
		"v": 1, "seq": 1,
		"regs": []any{
			map[string]any{"host_pid": myPID, "proc_start": myStart, "session_id": convID, "seq": 1},
		},
	})
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), sessDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	bindDoc, _ := json.Marshal(map[string]any{
		"v": 1, "seq": 1,
		"sessions": map[string]any{
			convID: map[string]any{"seq": 1, "instance_id": iid, "cell": "linux-agy", "mesh_name": "Team", "harness": AgyAttachHarness},
		},
	})
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), bindDoc, 0o600); err != nil {
		t.Fatal(err)
	}

	sendEnv := append(os.Environ(),
		"ANTIGRAVITY_LS_ADDRESS=127.0.0.1:42123",
		"ANTIGRAVITY_CSRF_TOKEN=tok-linux-wake-test",
	)
	p := &Proxy{
		Agent:    "linux-agy",
		State:    t.TempDir(),
		launch:   "L1",
		conf:     map[string]any{"harness": AgyAttachHarness, "attach_dir": attachDir, "attach_cell": iid},
		byName:   map[string]string{"peer-bob": "Ibob"},
		mirrors:  map[string]*Mirror{},
		cells:    map[string]*cellMem{},
		links:    map[string]*Link{},
		nativeIn: NewOMap[string, *rcptEnt](),
		mdeliv:   map[int64]*mdeliv{},
		rcptKept: map[string]bool{},
	}
	ep := newAgyEndpoint(p, attachDir, iid, sendEnv)
	ep.verifier = &agyattach.Verifier{InstallRoot: installRoot}
	ep.binPath = fakeBin
	p.agyAttachEP = ep

	// 1. Verify + ProbeVersionGate
	tr, ok, err := ep.verifyAndProbe(context.Background())
	if !ok || err != nil || tr == nil {
		t.Fatalf("verifyAndProbe on Linux failed: ok=%v err=%v", ok, err)
	}
	tr.Close()
	if !ep.isPushReady() {
		t.Fatal("expected pushReady=true after Linux verifyAndProbe")
	}

	// 2. Deliver inbound mesh message -> must invoke fake language_server agentapi send-message
	delivered := p.deliverAgyAttach(map[string]any{"sessionId": convID}, "peer-bob", "msg", "hello from peer on linux", msgID, deliverOpts{})
	if !delivered {
		t.Fatal("deliverAgyAttach returned false")
	}

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read invocations log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least 2 invocations (--help + send-message), got %d:\n%s", len(lines), string(rawLog))
	}

	type inv struct {
		Args []string `json:"args"`
		Addr string   `json:"addr"`
		CSRF string   `json:"csrf"`
	}
	var helpInv, sendInv inv
	if err := json.Unmarshal([]byte(lines[0]), &helpInv); err != nil {
		t.Fatalf("unmarshal help inv: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &sendInv); err != nil {
		t.Fatalf("unmarshal send inv: %v", err)
	}

	// --help MUST run with scrubbed env (no ANTIGRAVITY_LS_ADDRESS / ANTIGRAVITY_CSRF_TOKEN)
	if helpInv.Addr != "" || helpInv.CSRF != "" {
		t.Errorf("--help probe leaked host env: addr=%q csrf=%q", helpInv.Addr, helpInv.CSRF)
	}
	// send-message MUST receive push env and fixed pointer args (no peer body, no --as-user)
	if sendInv.Addr != "127.0.0.1:42123" || sendInv.CSRF != "tok-linux-wake-test" {
		t.Errorf("send-message missing push env: addr=%q csrf=%q", sendInv.Addr, sendInv.CSRF)
	}
	wantRef := agyattach.ShortRef(msgID)
	if len(sendInv.Args) != 5 || sendInv.Args[0] != "agentapi" || sendInv.Args[1] != "send-message" || sendInv.Args[3] != convID || !strings.Contains(sendInv.Args[4], wantRef) {
		t.Errorf("unexpected send-message args: %v (want convID=%q ref=%q)", sendInv.Args, convID, wantRef)
	}
	if strings.Contains(strings.Join(sendInv.Args, " "), "hello from peer") {
		t.Errorf("send-message leaked peer body into argv: %v", sendInv.Args)
	}
}
