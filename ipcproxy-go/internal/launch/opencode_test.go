package launch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func setupOpenCodeTestHome(t *testing.T, cellName, instID, meshID, base string) (home, keyPath string) {
	t.Helper()
	// Windows enforces a short USERPROFILE/HOME length limit for unix socket paths (<=45 bytes).
	baseDir := ""
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(`D:\work\winpc-agy\tmp`); err == nil {
			baseDir = `D:\work\winpc-agy\tmp`
		}
	}
	var err error
	home, err = os.MkdirTemp(baseDir, "o")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("A4SX_HOME", filepath.Join(home, ".a4sx"))

	if err := os.MkdirAll(cli.StateHome(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := pf.SecureDir(cli.StateA4sx(), cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	c := writeStoredCellFixture(t, meshID, cellName, instID, base, "test-key-material")
	return home, c.Key
}

func buildFakeOpenCodeBin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakeoc.go")
	bin := filepath.Join(dir, "fakeoc")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	code := `package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		host, port := "127.0.0.1", "0"
		for i := 2; i < len(os.Args)-1; i++ {
			if os.Args[i] == "--hostname" {
				host = os.Args[i+1]
			} else if os.Args[i] == "--port" {
				port = os.Args[i+1]
			}
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(` + "`{\"ok\":true}`" + `))
		})
		mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(` + "`{\"id\":\"ses_fake_123\"}`" + `))
		})
		srv := &http.Server{Addr: host + ":" + port, Handler: mux}
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigCh
			os.Exit(0)
		}()
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "identity":
		stateDir := ""
		for i := 2; i < len(os.Args)-1; i++ {
			if os.Args[i] == "--state" {
				stateDir = os.Args[i+1]
			}
		}
		identPath := filepath.Join(filepath.Dir(stateDir), "identity.json")
		_ = os.MkdirAll(filepath.Dir(identPath), 0o700)
		b, _ := json.Marshal(map[string]any{"aid": "I1234567890123456789012345678901234567890123", "short_id": "12345678"})
		if err := os.WriteFile(identPath, b, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(string(b))
	case "run":
		confPath := ""
		for i := 2; i < len(os.Args)-1; i++ {
			if os.Args[i] == "--config" {
				confPath = os.Args[i+1]
			}
		}
		raw, err := os.ReadFile(confPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var conf struct {
			AttachDir  string ` + "`json:\"attach_dir\"`" + `
			AttachCell string ` + "`json:\"attach_cell\"`" + `
		}
		if err := json.Unmarshal(raw, &conf); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		attachPath := filepath.Join(conf.AttachDir, "cells", conf.AttachCell+".json")
		_ = os.MkdirAll(filepath.Dir(attachPath), 0o700)
		_ = os.WriteFile(attachPath, []byte(` + "`{\"ok\":true}`" + `), 0o600)
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case <-sigCh:
			os.Exit(0)
		case <-time.After(30 * time.Second):
			os.Exit(0)
		}
	default:
		os.Exit(2)
	}
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", bin, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake binary: %v\n%s", err, string(out))
	}
	return bin
}

func TestOpenCodeExplainStartsNothingAndSpendsNoCode(t *testing.T) {
	setupOpenCodeTestHome(t, "occell", "ins_oc123456", "msh_oc1", "staging.a4sx.example")

	t.Run("stored-cell", func(t *testing.T) {
		var out, errb bytes.Buffer
		rc := RunWithDeps([]string{"--cell", "occell", "--harness", "opencode", "--explain"}, cli.Streams{Out: &out, Err: &errb}, Deps{
			Env: []string{"OPENCODE_BIN=/nonexistent/opencode", "A4SX_IPC_PROXY_BIN=/nonexistent/proxy"},
		})
		if rc != 0 {
			t.Fatalf("rc=%d stderr=%s", rc, errb.String())
		}
		if !strings.Contains(out.String(), TextExplainHeader) {
			t.Fatalf("expected explain header, got:\n%s", out.String())
		}
		if strings.Contains(out.String(), "Claude Code") {
			t.Fatalf("opencode --explain must not describe Claude Code:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "opencode") {
			t.Fatalf("opencode --explain must describe opencode:\n%s", out.String())
		}
	})

	t.Run("by-code", func(t *testing.T) {
		codeSpent := false
		var out, errb bytes.Buffer
		rc := RunWithDeps([]string{"--cell", "-", "--harness", "opencode", "--explain"}, cli.Streams{Out: &out, Err: &errb}, Deps{
			Env: []string{"OPENCODE_BIN=/nonexistent/opencode", "A4SX_IPC_PROXY_BIN=/nonexistent/proxy"},
			CellByCode: func(s cli.Streams, given string) (func(string, func(*cli.Cell)) (*cli.Cell, error), error) {
				return func(wantMesh string, stored func(*cli.Cell)) (*cli.Cell, error) {
					codeSpent = true
					return nil, errors.New("must not spend code on --explain")
				}, nil
			},
		})
		if codeSpent {
			t.Fatalf("--explain spent the one-time code!")
		}
		if rc == 0 {
			if !strings.Contains(out.String(), TextExplainHeader) {
				t.Fatalf("expected explain header, got:\n%s", out.String())
			}
		} else if !strings.Contains(errb.String(), "The code wasn't used") {
			t.Fatalf("unexpected refusal rc=%d stderr=%s", rc, errb.String())
		}
	})
}

func TestOpenCodeUsesStoredStagingRegistryURL(t *testing.T) {
	setupOpenCodeTestHome(t, "ocstage", "ins_ocstage1", "msh_stage1", "staging.a4sx.example")
	fakeBin := buildFakeOpenCodeBin(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/session" {
			_, _ = w.Write([]byte(`{"id":"ses_stage_1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	stopCh := make(chan struct{})
	pr, pw := io.Pipe()
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- RunWithDeps([]string{"--cell", "ocstage", "--harness", "opencode"}, cli.Streams{Out: pw, Err: &errb}, Deps{
			ProxyBin:     fakeBin,
			StopCh:       stopCh,
			GraceTimeout: 2 * time.Second,
			Env: []string{
				"A4SX_OPENCODE_SERVER_URL=" + srv.URL,
				"OPENCODE_SERVER_USERNAME=opencode",
				"OPENCODE_SERVER_PASSWORD=secret",
			},
		})
	}()

	line, err := bufio.NewReader(pr).ReadString('\n')
	close(stopCh)
	rc := <-done
	if err != nil || !strings.Contains(line, "opencode cell ready:") {
		t.Fatalf("did not become ready: err=%v line=%q rc=%d stderr=%s", err, line, rc, errb.String())
	}

	confPath := filepath.Join(cli.StateA4sx(), "agents", "ocstage", "opencode-proxy-conf.json")
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read conf: %v", err)
	}
	var conf struct {
		Mesh struct {
			Registry string `json:"registry"`
		} `json:"mesh"`
	}
	if err := json.Unmarshal(raw, &conf); err != nil {
		t.Fatalf("parse conf: %v", err)
	}
	if conf.Mesh.Registry != "https://staging.a4sx.example" {
		t.Fatalf("mesh.registry = %q, want %q", conf.Mesh.Registry, "https://staging.a4sx.example")
	}
}

func TestOpenCodeRefusesSecondStartAlreadyRunning(t *testing.T) {
	setupOpenCodeTestHome(t, "oclock", "ins_oclock1", "msh_lock1", "staging.a4sx.example")
	fakeBin := buildFakeOpenCodeBin(t)

	island, err := resolveIslandForLaunch("", os.Environ(), true)
	if err != nil {
		t.Fatal(err)
	}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "oclock", InstanceID: "ins_oclock1", MeshID: "msh_lock1"}}
	lock, err := AcquireLaunchLock("oclock", island, cell)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()

	agentDir := filepath.Join(cli.StateA4sx(), "agents", "oclock")
	if err := os.MkdirAll(agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	confPath := filepath.Join(agentDir, "opencode-proxy-conf.json")
	sentinel := `{"sentinel":"keep-me"}`
	if err := os.WriteFile(confPath, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	rc := RunWithDeps([]string{"--cell", "oclock", "--harness", "opencode"}, cli.Streams{Out: &out, Err: &errb}, Deps{
		ProxyBin: fakeBin,
		Env:      []string{"OPENCODE_BIN=" + fakeBin},
	})
	if rc == 0 {
		t.Fatalf("expected second start to be refused, got rc=0 stdout=%s", out.String())
	}
	if !strings.Contains(strings.ToLower(errb.String()), "already running") {
		t.Fatalf("expected 'already running' in stderr, got: %s", errb.String())
	}
	after, err := os.ReadFile(confPath)
	if err != nil || string(after) != sentinel {
		t.Fatalf("conf was modified on refused second start: err=%v content=%q", err, string(after))
	}
}

func waitPIDGone(pid int, timeout time.Duration) bool {
	if pid <= 0 {
		return true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := pf.ProcStart(pid); err != nil {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func TestOpenCodeStopKillsBothChildProcesses(t *testing.T) {
	setupOpenCodeTestHome(t, "ocstop", "ins_ocstop1", "msh_stop1", "staging.a4sx.example")
	fakeBin := buildFakeOpenCodeBin(t)

	stopCh := make(chan struct{})
	pr, pw := io.Pipe()
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- RunWithDeps([]string{"--cell", "ocstop", "--harness", "opencode"}, cli.Streams{Out: pw, Err: &errb}, Deps{
			ProxyBin:     fakeBin,
			StopCh:       stopCh,
			GraceTimeout: 2 * time.Second,
			Env:          []string{"OPENCODE_BIN=" + fakeBin},
		})
	}()

	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil || !strings.Contains(line, "opencode cell ready:") {
		close(stopCh)
		<-done
		t.Fatalf("did not become ready: err=%v line=%q stderr=%s", err, line, errb.String())
	}
	parsePID := func(key string) int {
		for _, tok := range strings.Fields(line) {
			if strings.HasPrefix(tok, key+"=") {
				v, _ := strconv.Atoi(strings.TrimPrefix(tok, key+"="))
				return v
			}
		}
		return 0
	}
	ocPID := parsePID("opencode_pid")
	proxyPID := parsePID("proxy_pid")
	if ocPID <= 0 || proxyPID <= 0 {
		close(stopCh)
		<-done
		t.Fatalf("expected positive child PIDs in %q", line)
	}

	close(stopCh)
	rc := <-done
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	if !waitPIDGone(ocPID, 3*time.Second) {
		t.Errorf("opencode child pid %d is still alive after stop", ocPID)
	}
	if !waitPIDGone(proxyPID, 3*time.Second) {
		t.Errorf("proxy child pid %d is still alive after stop", proxyPID)
	}
}

func TestOpenCodeMissingBinaryLeavesCodeUnspent(t *testing.T) {
	setupOpenCodeTestHome(t, "ocmiss", "ins_ocmiss1", "msh_miss1", "staging.a4sx.example")
	fakeBin := buildFakeOpenCodeBin(t)

	codeSpent := false
	var out, errb bytes.Buffer
	rc := RunWithDeps([]string{"--cell", "-", "--harness", "opencode"}, cli.Streams{Out: &out, Err: &errb}, Deps{
		ProxyBin: fakeBin,
		Env:      []string{"OPENCODE_BIN=" + filepath.Join(t.TempDir(), "does-not-exist-opencode")},
		CellByCode: func(s cli.Streams, given string) (func(string, func(*cli.Cell)) (*cli.Cell, error), error) {
			return func(wantMesh string, stored func(*cli.Cell)) (*cli.Cell, error) {
				codeSpent = true
				return nil, errors.New("must not spend code when opencode binary is missing")
			}, nil
		},
	})
	if rc == 0 {
		t.Fatalf("expected failure for missing opencode binary, got rc=0")
	}
	if codeSpent {
		t.Fatalf("one-time code was spent even though opencode binary was missing!")
	}
	if !strings.Contains(strings.ToLower(errb.String()), "opencode") {
		t.Fatalf("expected opencode error in stderr, got: %s", errb.String())
	}
}

func TestOpenCodeUnsupportedOptions(t *testing.T) {
	if _, err := ParseFlags([]string{"--cell", "c1", "--harness", "opencode", "--ipc-proxy=off"}); err == nil {
		t.Fatalf("expected refusal for --harness opencode --ipc-proxy=off")
	} else {
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("expected UsageError for --ipc-proxy=off, got %T: %v", err, err)
		}
	}
	if _, err := ParseFlags([]string{"--cell", "c1", "--harness", "opencode", "--", "--extra"}); err == nil {
		t.Fatalf("expected refusal for extra args after --")
	} else {
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("expected UsageError for extra args after --, got %T: %v", err, err)
		}
	}
	opts, err := ParseFlags([]string{"--cell", "c1", "--harness", "opencode", "--no-sandbox", "--mesh-isolated", "--mesh-reduced-isolation"})
	if err != nil {
		t.Fatalf("unexpected error parsing sandbox flags with opencode: %v", err)
	}
	ignored := strings.Join(IgnoredFlags(opts), ",")
	for _, flag := range []string{"--no-sandbox", "--mesh-isolated", "--mesh-reduced-isolation"} {
		if !strings.Contains(ignored, flag) {
			t.Fatalf("expected %s in IgnoredFlags, got %q", flag, ignored)
		}
	}
}

func TestWaitOpenCodeServerFailsIfChildExits(t *testing.T) {
	sentPassword := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pass, ok := r.BasicAuth(); ok && pass != "" {
			sentPassword = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exited := make(chan error, 1)
	exited <- errors.New("boom")
	err := waitOpenCodeServer(context.Background(), srv.URL, "opencode", "secret-pass", 2*time.Second, exited)
	if err == nil {
		t.Fatalf("expected waitOpenCodeServer to fail when child exited")
	}
	if sentPassword {
		t.Fatalf("must not send password after child exited")
	}
}

func TestWaitOpenCodeServerHonorsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := waitOpenCodeServer(ctx, "http://127.0.0.1:1", "opencode", "secret-pass", 5*time.Second, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
