//go:build windows

package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// The real proxy in mesh mode on Windows, nothing faked (no meshGOOS, no access-check override): an attached cell's
// argv with the key as an inherited HANDLE (--mesh-key-handle), against a local fake registry. It must get past
// the hardening (the process DACL) and the key, and reach the registry. Until 2026-12-19 no gate ran this, and the
// Go proxy refused mesh mode on every Windows host (SetNonDumpable was a stub; --mesh-key-handle was ignored); only
// the Windows end-to-end attach found it.
const winMeshEnv = "A4SX_GO_TEST_WIN_MESH_RUN"

func TestWinMeshRunHelper(t *testing.T) {
	raw := os.Getenv(winMeshEnv)
	if raw == "" {
		t.Skip("child process of TestRealProxyJoinsAMeshOnWindows only")
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		os.Exit(99)
	}
	if os.Getenv(winMeshEnv+"_CMD") == "identity" {
		MainIdentity(args)
	} else {
		MainRun(args)
	}
	os.Exit(0)
}

func TestRealProxyJoinsAMeshOnWindows(t *testing.T) {
	var hits atomic.Int32
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"test_registry"}`))
	}))
	defer reg.Close()

	d, err := os.MkdirTemp("", "wm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	for _, sub := range []string{"keys", "cfg", "run", "state", "attach"} {
		if err := pf.MkdirAllPrivate(filepath.Join(d, sub)); err != nil {
			t.Fatal(err)
		}
	}
	keyPath := filepath.Join(d, "keys", "cell.key")
	kw, err := pf.CreatePrivate(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = kw.WriteString("ge_read_" + strings.Repeat("k", 40) + "\n")
	kw.Close()
	key, err := os.Open(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	h := windows.Handle(key.Fd())
	if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}
	// as cell attach does first (_ipc_identity): the agent's identity in its state folder
	idArgs, _ := json.Marshal([]string{"--agent", "wincell", "--island", "default", "--state", filepath.Join(d, "state")})
	idCmd := exec.Command(os.Args[0], "-test.run=^TestWinMeshRunHelper$", "-test.count=1")
	idCmd.Env = append(os.Environ(), winMeshEnv+"="+string(idArgs), winMeshEnv+"_CMD=identity", "HOME="+d,
		"USERPROFILE="+d, "LOCALAPPDATA="+d, "APPDATA="+d)
	idOut, err := idCmd.Output()
	if err != nil {
		t.Fatalf("identity: %v %s", err, idOut)
	}
	var ident struct {
		Aid string `json:"aid"`
	}
	for _, line := range strings.Split(string(idOut), "\n") {
		if strings.HasPrefix(line, "{") {
			_ = json.Unmarshal([]byte(line), &ident)
		}
	}
	if ident.Aid == "" {
		t.Fatalf("identity gave no aid: %q", idOut)
	}
	// and the overlay markers cell attach's prepare writes (the harness folders are this agent's)
	for _, m := range [][2]string{{"cfg", ".a4sx-overlay"}, {"run", ".a4sx-hrun"}} {
		f, err := pf.CreatePrivate(filepath.Join(d, m[0], m[1]))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(ident.Aid + "\n")
		f.Close()
	}
	args := []string{"--agent", "wincell", "--island", "default", "--config-dir", filepath.Join(d, "cfg"),
		"--runtime-dir", filepath.Join(d, "run"), "--state", filepath.Join(d, "state"),
		"--mesh", "msh_0123456789abcdef0123456789abcdef", "--mesh-tier", "reduced", "--mesh-registry", reg.URL,
		"--mesh-key-root", filepath.Join(d, "keys"), "--mesh-key-handle", strconv.Itoa(int(h)),
		"--mesh-cell", "ins_0123456789abcdef0123456789abcdef", "--harness-kind", AttachHarness,
		"--attach-dir", filepath.Join(d, "attach")}
	b, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0], "-test.run=^TestWinMeshRunHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), winMeshEnv+"="+string(b), "HOME="+d, "USERPROFILE="+d, "LOCALAPPDATA="+d,
		"APPDATA="+d)
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(h)}}
	// a file, not a pipe: the proxy's own children (zygote, mirrors) may hold an inherited pipe after the kill
	logf, err := os.Create(filepath.Join(d, "child.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr, cmd.Stdout = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(20 * time.Second)
	exited := false
wait:
	for hits.Load() == 0 {
		select {
		case <-done:
			exited = true
			break wait
		case <-deadline:
			break wait
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !exited {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the proxy didn't end 10 s after the kill")
		}
	}
	logf.Close()
	b, _ = os.ReadFile(filepath.Join(d, "child.log"))
	out := string(b)
	for _, refusal := range []string{MeshNonDumpableWinText, MeshNonDumpableText, MeshNeedsKeyFdText, "mesh key handle",
		KeyFdNotPrivateText} {
		if strings.Contains(out, refusal) {
			t.Fatalf("the proxy refused mesh mode on Windows: %q", out)
		}
	}
	if hits.Load() == 0 {
		t.Fatalf("the proxy never reached the registry; it said %q", out)
	}
}
