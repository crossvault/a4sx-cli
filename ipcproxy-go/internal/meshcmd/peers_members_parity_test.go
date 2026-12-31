package meshcmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func findPython(t *testing.T) string {
	t.Helper()
	var cands []string
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	for _, c := range names {
		if p, err := exec.LookPath(c); err == nil {
			cands = append(cands, p)
		}
	}
	// Also scan every PATH directory so a leading WindowsApps Store stub (rc=9009)
	// cannot shadow a real python.exe / python3.exe later in PATH.
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		for _, name := range names {
			if filepath.IsAbs(name) {
				continue
			}
			exe := name
			if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(exe), ".exe") {
				exe += ".exe"
			}
			p := filepath.Join(dir, exe)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				cands = append(cands, p)
			}
		}
	}
	seen := make(map[string]bool, len(cands))
	for _, p := range cands {
		key := p
		if runtime.GOOS == "windows" {
			key = strings.ToLower(filepath.Clean(p))
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out, err := exec.Command(p, "-I", "-c", "import sys; print(sys.version_info[0])").Output()
		if err == nil && strings.TrimSpace(string(out)) == "3" {
			return p
		}
	}
	t.Skip("python3 not found")
	return ""
}

func amdxPyPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	p := filepath.Join(filepath.Dir(file), "..", "..", "..", "cli", "amdx.py")
	if _, err := os.Stat(p); err != nil {
		t.Skipf("cli/amdx.py not found at %s", p)
	}
	return p
}

func TestMeshPeersAndMembersParityWithPython(t *testing.T) {
	py := findPython(t)
	amdx := amdxPyPath(t)

	const mid = "msh_0123456789abcdef0123456789abcdef"
	const me = "mbr_me_1111"
	const other = "mbr_colleague_2222"

	var stateMu sync.Mutex
	policyMode := "grants"
	authStatus := 200

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		stateMu.Lock()
		curAuth := authStatus
		curMode := policyMode
		stateMu.Unlock()
		if curAuth != 200 {
			w.WriteHeader(curAuth)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"sign in again"}}`))
			return
		}
		switch r.URL.Path {
		case "/meshes/" + mid:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mesh_id":      mid,
				"name":         "testmesh",
				"my_member_id": me,
				"role":         "owner",
				"policy_rev":   3,
				"policy_mode":  curMode,
			})
		case "/meshes/" + mid + "/instances":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"instances": []any{
					map[string]any{
						"instance_id": "ins_own_1",
						"name":        "my-cell",
						"aid":         "aid_own_1",
						"member_id":   me,
						"isolation":   "reduced",
						"status":      "active",
						"presence":    "online",
						"tags":        []any{"dev", "BAD TAG!"},
					},
					map[string]any{
						"instance_id": "ins_other_1",
						"name":        "bob-1",
						"aid":         "aid_other_1",
						"member_id":   other,
						"status":      "active",
						"presence":    "online",
						"tag_count":   2,
					},
					map[string]any{
						"instance_id": "ins_other_2",
						"name":        "pluto",
						"aid":         "aid_other_2",
						"member_id":   other,
						"status":      "pending",
						"tags":        []any{},
					},
				},
			})
		case "/meshes/" + mid + "/policy/effective":
			if r.URL.Query().Get("view") == "pairs" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rows": []any{
						map[string]any{
							"src": "ins_own_1",
							"out": []any{
								map[string]any{"dst": "ins_other_1", "caps": []any{"message"}},
							},
							"blocked": []any{},
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cells": []any{
					map[string]any{"instance_id": "ins_own_1", "group_id": "g1"},
					map[string]any{"instance_id": "ins_other_1", "group_id": "g1"},
				},
			})
		case "/meshes/" + mid + "/members":
			cur := r.URL.Query().Get("cursor")
			if cur == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"members": []any{
						map[string]any{
							"member_id":    me,
							"display_name": "Alice",
							"role":         "owner",
							"status":       "active",
							"instances":    []any{map[string]any{"instance_id": "ins_own_1"}},
						},
					},
					"next_cursor": "p2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"members": []any{
					map[string]any{
						"member_id":    other,
						"display_name": "Bob",
						"role":         "member",
						"status":       "active",
						"instances":    []any{map[string]any{"instance_id": "ins_other_1"}},
					},
				},
			})
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"nope"}}`))
		}
	}))
	defer srv.Close()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("A4SX_BASE", srv.URL)
	t.Setenv("A4SX_SESSION", "ge_sess_parity_token_123456")
	t.Setenv("A4SX_MESH_SESSION", "")
	t.Setenv("AGENT_MDX_MESH_SESSION", "")

	runPy := func(args ...string) (int, string, string) {
		cmd := exec.Command(py, append([]string{amdx}, args...)...)
		cmd.Env = os.Environ()
		var out, errb bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errb
		err := cmd.Run()
		rc := 0
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("python run %v: %v", args, err)
		}
		lf := func(b bytes.Buffer) string { return strings.TrimSpace(strings.ReplaceAll(b.String(), "\r\n", "\n")) } // Windows
		return rc, lf(out), lf(errb)
	}

	runGo := func(fn func(cli.Streams, []string) (int, error), args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc, err := fn(cli.Streams{Out: &out, Err: &errb}, args)
		if err != nil {
			t.Fatalf("go run %v unexpected err: %v", args, err)
		}
		return rc, strings.TrimSpace(out.String()), strings.TrimSpace(errb.String())
	}

	// 1. mesh peers <mid> --json (grants mode)
	pyRC, pyOut, pyErr := runPy("mesh", "peers", mid, "--json")
	goRC, goOut, goErr := runGo(Peers, mid, "--json")
	if pyRC != 0 || goRC != 0 {
		t.Fatalf("peers grants rc: py=%d (%s) go=%d (%s)", pyRC, pyErr, goRC, goErr)
	}
	if goOut != pyOut {
		t.Fatalf("peers grants JSON mismatch:\nGO: %s\nPY: %s", goOut, pyOut)
	}

	// 2. mesh peers <mid> --json (groups mode)
	stateMu.Lock()
	policyMode = "groups"
	stateMu.Unlock()
	pyRC, pyOut, pyErr = runPy("mesh", "peers", mid, "--json")
	goRC, goOut, goErr = runGo(Peers, mid, "--json")
	if pyRC != 0 || goRC != 0 {
		t.Fatalf("peers groups rc: py=%d (%s) go=%d (%s)", pyRC, pyErr, goRC, goErr)
	}
	if goOut != pyOut {
		t.Fatalf("peers groups JSON mismatch:\nGO: %s\nPY: %s", goOut, pyOut)
	}

	// 3. mesh members <mid> --json (multi-page pagination)
	pyRC, pyOut, pyErr = runPy("mesh", "members", mid, "--json")
	goRC, goOut, goErr = runGo(Members, mid, "--json")
	if pyRC != 0 || goRC != 0 {
		t.Fatalf("members rc: py=%d (%s) go=%d (%s)", pyRC, pyErr, goRC, goErr)
	}
	if goOut != pyOut {
		t.Fatalf("members JSON mismatch:\nGO: %s\nPY: %s", goOut, pyOut)
	}

	// 4. HTTP 401 error parity on mesh peers --json
	stateMu.Lock()
	authStatus = 401
	stateMu.Unlock()
	pyRC, pyOut, _ = runPy("mesh", "peers", mid, "--json")
	goRC, goOut, _ = runGo(Peers, mid, "--json")
	if goRC != pyRC || goRC == 0 {
		t.Fatalf("401 rc mismatch: go=%d py=%d", goRC, pyRC)
	}
	var goObj, pyObj map[string]any
	if err := json.Unmarshal([]byte(goOut), &goObj); err != nil {
		t.Fatalf("go 401 not valid JSON: %s", goOut)
	}
	if err := json.Unmarshal([]byte(pyOut), &pyObj); err != nil {
		t.Fatalf("py 401 not valid JSON: %s", pyOut)
	}
	if goObj["v"] != pyObj["v"] || (goObj["error"] == nil) != (pyObj["error"] == nil) {
		t.Fatalf("401 JSON shape mismatch:\nGO: %s\nPY: %s", goOut, pyOut)
	}
}
