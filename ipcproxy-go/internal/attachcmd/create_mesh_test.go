package attachcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCreateMeshFlagExclusions(t *testing.T) {
	var out, errb bytes.Buffer
	s := cli.Streams{Out: &out, Err: &errb}

	rc, err := Cmd(s, []string{"--create-mesh", "demo", "--mesh", "msh_0123456789abcdef0123456789abcdef", "--json"})
	if err != nil || rc != 1 {
		t.Fatalf("--create-mesh + --mesh: got rc=%d err=%v, want rc=1 err=nil", rc, err)
	}
	out.Reset()
	errb.Reset()

	rc, err = Cmd(s, []string{"--create-mesh", "demo", "--join", "-", "--json"})
	if err != nil || rc != 1 {
		t.Fatalf("--create-mesh + --join: got rc=%d err=%v, want rc=1 err=nil", rc, err)
	}
}

func TestClaimWaitsProgressiveSchedule(t *testing.T) {
	if len(claimWaits) < 2 {
		t.Fatalf("claimWaits too short: %v", claimWaits)
	}
	if claimWaits[0] != 250*time.Millisecond {
		t.Fatalf("claimWaits[0] = %v, want 250ms", claimWaits[0])
	}
	if claimWaits[len(claimWaits)-1] != 5*time.Second {
		t.Fatalf("claimWaits[last] = %v, want 5s", claimWaits[len(claimWaits)-1])
	}
}

func TestCreateMeshRunsAfterPreflightChecks(t *testing.T) {
	const (
		existingMeshID = "msh_11111111111111111111111111111111"
		createdMeshID  = "msh_22222222222222222222222222222222"
		existingIID    = "ins_11111111111111111111111111111111"
		claimID        = "clm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)

	setupServer := func(t *testing.T) (*atomic.Int32, *atomic.Int32, *string) {
		t.Helper()
		var createCount, claimCount atomic.Int32
		var lastClaimMesh string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == "POST" && r.URL.Path == "/meshes":
				createCount.Add(1)
				w.WriteHeader(201)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"mesh_id":        createdMeshID,
					"name":           "new-mesh",
					"traffic_policy": "own",
				})
			case r.Method == "POST" && r.URL.Path == "/meshes/cells/claim":
				claimCount.Add(1)
				raw, _ := io.ReadAll(r.Body)
				var body map[string]any
				_ = json.Unmarshal(raw, &body)
				if mid, ok := body["mesh_id"].(string); ok {
					lastClaimMesh = mid
				}
				w.WriteHeader(201)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"claim_id":    claimID,
					"user_code":   "ABCD-EFGH",
					"poll_secret": "a4sx_mcl_" + strings.Repeat("Z", 22),
					"expires_in":  300,
				})
			default:
				w.WriteHeader(404)
			}
		}))
		t.Cleanup(srv.Close)

		d := t.TempDir()
		for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
			t.Setenv(k, d)
		}
		t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(d, "claude-cfg"))
		t.Setenv("A4SX_BASE", strings.TrimPrefix(srv.URL, "http://"))
		t.Setenv("A4SX_SESSION", "ge_sess_create_mesh_order_test_123456")
		t.Setenv("A4SX_MESH_SESSION", "")
		t.Setenv("AGENT_MDX_MESH_SESSION", "")
		t.Setenv("A4SX_CELL", "")

		oSpawn := targetSpawnPoller
		oProc := targetProcFacts
		oPlugin := ThePlugin
		oHost := findHost
		t.Cleanup(func() {
			targetSpawnPoller = oSpawn
			targetProcFacts = oProc
			ThePlugin = oPlugin
			findHost = oHost
		})
		ThePlugin = &countingPlugin{}
		targetProcFacts = func(pid int) *cli.ProcFacts {
			return &cli.ProcFacts{Argv: []string{"a4sx"}, PPid: 1, Start: "111", Mine: true}
		}
		targetSpawnPoller = func(argv []string, stdin []byte, logPath string, envp []string) (int, error) {
			return os.Getpid(), nil
		}
		return &createCount, &claimCount, &lastClaimMesh
	}

	t.Run("already_bound_claude_session", func(t *testing.T) {
		createCount, claimCount, _ := setupServer(t)
		h := &ccattach.Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}
		findHost = func() *ccattach.Host { return h }

		registerOther(t, h, "startup")
		seedLocalCell(t, "builder", existingIID, existingMeshID, "existing-mesh")
		if _, err := ccattach.Bind(otherMeshSID, ccattach.Entry{
			Name: "builder", InstanceID: existingIID, MeshID: existingMeshID, MeshName: "existing-mesh",
		}, "/", h, &ccattach.Displaced{}); err != nil {
			t.Fatal(err)
		}

		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{"--create-mesh", "new-mesh", "--json"})
		if err != nil || rc != 1 {
			t.Fatalf("got rc=%d err=%v, want rc=1 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "Nothing was changed") {
			t.Fatalf("expected 'Nothing was changed' in output, got: %s", out.String())
		}
		if got := createCount.Load(); got != 0 {
			t.Fatalf("POST /meshes called %d times on already-bound session, want 0", got)
		}
		if got := claimCount.Load(); got != 0 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 0", got)
		}
	})

	t.Run("pending_claim_claude_session", func(t *testing.T) {
		createCount, claimCount, _ := setupServer(t)
		h := &ccattach.Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}
		findHost = func() *ccattach.Host { return h }

		registerOther(t, h, "startup")
		if _, err := ccattach.WriteClaimStatus(otherMeshSID, cli.Obj{
			{K: "state", V: "approve_in_browser"},
			{K: "verification_url", V: otherMeshLink},
			{K: "user_code", V: "AAAA-BBBB"},
			{K: "expires_at", V: time.Now().Add(5 * time.Minute).UTC().Format("2006-01-02T15:04:05Z")},
			{K: "mesh_id", V: existingMeshID},
			{K: "poller_pid", V: h.Pid},
			{K: "poller_start", V: h.Start},
		}, ""); err != nil {
			t.Fatal(err)
		}

		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{"--create-mesh", "new-mesh", "--json"})
		if err != nil || rc != 1 {
			t.Fatalf("got rc=%d err=%v, want rc=1 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "Nothing was changed") {
			t.Fatalf("expected 'Nothing was changed' in output, got: %s", out.String())
		}
		if got := createCount.Load(); got != 0 {
			t.Fatalf("POST /meshes called %d times on pending-claim session, want 0", got)
		}
		if got := claimCount.Load(); got != 0 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 0", got)
		}
	})

	t.Run("no_host_session_preflight_fail", func(t *testing.T) {
		createCount, claimCount, _ := setupServer(t)
		findHost = func() *ccattach.Host { return nil }
		seedLocalCell(t, "builder", existingIID, existingMeshID, "existing-mesh")

		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{"--create-mesh", "new-mesh", "--as", "builder", "--json"})
		if err != nil || rc != 1 {
			t.Fatalf("got rc=%d err=%v, want rc=1 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if got := createCount.Load(); got != 0 {
			t.Fatalf("POST /meshes called %d times when no host session found, want 0", got)
		}
		if got := claimCount.Load(); got != 0 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 0", got)
		}
	})

	t.Run("already_bound_agy_conversation", func(t *testing.T) {
		createCount, claimCount, _ := setupServer(t)
		seedLocalCell(t, "builder", existingIID, existingMeshID, "existing-mesh")
		if _, err := ccattach.Bind(otherMeshSID, ccattach.Entry{
			Name: "builder", InstanceID: existingIID, MeshID: existingMeshID, MeshName: "existing-mesh", Harness: cli.AgyAttachHarness,
		}, "/", nil, &ccattach.Displaced{}); err != nil {
			t.Fatal(err)
		}

		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{
			"--harness", "agy", "--conversation", otherMeshSID, "--create-mesh", "new-mesh", "--json",
		})
		if err != nil || rc != 1 {
			t.Fatalf("got rc=%d err=%v, want rc=1 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if !strings.Contains(out.String(), "Nothing was changed") {
			t.Fatalf("expected 'Nothing was changed' in output, got: %s", out.String())
		}
		if got := createCount.Load(); got != 0 {
			t.Fatalf("POST /meshes called %d times on already-bound agy conversation, want 0", got)
		}
		if got := claimCount.Load(); got != 0 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 0", got)
		}
	})

	t.Run("target_pid_bad_preflight_fail", func(t *testing.T) {
		createCount, claimCount, _ := setupServer(t)
		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{
			"--target-pid", "not-a-pid", "--create-mesh", "new-mesh", "--json",
		})
		if err != nil || rc != 1 {
			t.Fatalf("got rc=%d err=%v, want rc=1 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if got := createCount.Load(); got != 0 {
			t.Fatalf("POST /meshes called %d times on invalid --target-pid, want 0", got)
		}
		if got := claimCount.Load(); got != 0 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 0", got)
		}
	})

	t.Run("preflight_passes_creates_mesh_then_claims", func(t *testing.T) {
		createCount, claimCount, lastClaimMesh := setupServer(t)
		h := &ccattach.Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}
		findHost = func() *ccattach.Host { return h }

		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{"--create-mesh", "new-mesh", "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("got rc=%d err=%v, want rc=0 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if got := createCount.Load(); got != 1 {
			t.Fatalf("POST /meshes called %d times, want 1", got)
		}
		if got := claimCount.Load(); got != 1 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 1", got)
		}
		if *lastClaimMesh != createdMeshID {
			t.Fatalf("claim mesh_id = %q, want %q", *lastClaimMesh, createdMeshID)
		}
	})

	t.Run("mcp_attach_preflight_passes_creates_mesh_then_claims", func(t *testing.T) {
		createCount, claimCount, lastClaimMesh := setupServer(t)

		var out, errb bytes.Buffer
		rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{"--harness", "codex", "--create-mesh", "new-mesh", "--json"})
		if err != nil || rc != 0 {
			t.Fatalf("got rc=%d err=%v, want rc=0 err=nil; out=%s err=%s", rc, err, out.String(), errb.String())
		}
		if got := createCount.Load(); got != 1 {
			t.Fatalf("POST /meshes called %d times, want 1", got)
		}
		if got := claimCount.Load(); got != 1 {
			t.Fatalf("POST /meshes/cells/claim called %d times, want 1", got)
		}
		if *lastClaimMesh != createdMeshID {
			t.Fatalf("claim mesh_id = %q, want %q", *lastClaimMesh, createdMeshID)
		}
	})
}
