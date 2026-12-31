package attachcmd

import (
	"bytes"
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
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	testTargetPID   = 42424
	testTargetStart = "10000"
	testTargetSID   = "sess-target-001"
	testWinFiletime = "134420223786174237"
	testLinuxBtime  = int64(1766175200)
	testMeshID      = "msh_0123456789abcdef"
	testTargetIID   = "ins_0123456789abcdef"
	testClaimID     = "clm_0123456789abcdef0123456789abcdef"
	testClaimSecret = "a4sx_mcl_ABCDEFGHIJKLMNOPQRSTUV"
	testUserCode    = "ABCD-EFGH"
)

type envKey struct {
	pid int
	key string
}

type envVal struct {
	ok  bool
	val string
}

type targetTestEnv struct {
	t          *testing.T
	home       string
	fakeExe    string
	targetCfg  string
	targetCwd  string
	procs      map[int]*cli.ProcFacts
	exes       map[int]string
	cwds       map[int]string
	envMap     map[envKey]envVal
	spawned    [][]byte
	started    []cli.Cell
	revoked    []string
	posts      []map[string]any
	discVer    string // "" => 404
	claimReply map[string]any
	badTarget  bool
	mu         sync.Mutex
	srv        *httptest.Server
}

func writeFakeFile(t *testing.T, p string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func newTargetTestEnv(t *testing.T) *targetTestEnv {
	t.Helper()
	d := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, d)
	}
	for _, k := range append(append([]string(nil), harnessEnvVars...), "A4SX_CELL") {
		t.Setenv(k, "")
	}
	t.Setenv("CLAUDE_CONFIG_DIR", "")

	targetCfg := filepath.Join(d, "target-claude-cfg")
	targetCwd := filepath.Join(d, "projects", "demo")
	if err := os.MkdirAll(targetCwd, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeExe := writeFakeFile(t, filepath.Join(d, ".local", "bin", "claude"), []byte("#!/bin/sh\n"))
	writeSessionRec(t, targetCfg, testTargetPID, map[string]any{
		"pid":       testTargetPID,
		"procStart": testTargetStart,
		"sessionId": testTargetSID,
		"cwd":       targetCwd,
		"startedAt": 946684800000, // forged year-2000 timestamp; must be ignored in favor of live proc_start
	})

	env := &targetTestEnv{
		t:         t,
		home:      d,
		fakeExe:   fakeExe,
		targetCfg: targetCfg,
		targetCwd: targetCwd,
		discVer:   "0.12.28",
		claimReply: map[string]any{
			"status": "pending",
		},
		procs: map[int]*cli.ProcFacts{
			testTargetPID: {
				Argv:  []string{fakeExe, "--model", "opus"},
				PPid:  1,
				Start: testTargetStart,
				Mine:  true,
			},
			os.Getpid(): {
				Argv:  []string{"a4sx"},
				PPid:  1,
				Start: "111",
				Mine:  true,
			},
		},
		exes: map[int]string{
			testTargetPID: fakeExe,
			os.Getpid():   "/usr/bin/a4sx",
		},
		cwds: map[int]string{
			testTargetPID: targetCwd,
		},
		envMap: map[envKey]envVal{
			{testTargetPID, "CLAUDE_CONFIG_DIR"}: {true, targetCfg},
			{testTargetPID, "XDG_STATE_HOME"}:    {true, d},
		},
	}

	env.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		env.mu.Lock()
		defer env.mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/.well-known/a4sx.json":
			if env.discVer == "" {
				w.WriteHeader(404)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "not_found"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"protocol": map[string]any{"version": env.discVer, "status": "draft"},
			})
		case r.Method == "POST" && r.URL.Path == "/meshes/cells/claim":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			env.posts = append(env.posts, body)
			if env.badTarget {
				if _, has := body["target"]; has {
					w.WriteHeader(400)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": map[string]any{
							"code":    "bad_field",
							"details": map[string]any{"field": "target"},
						},
					})
					return
				}
			}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"claim_id":    testClaimID,
				"user_code":   testUserCode,
				"poll_secret": testClaimSecret,
				"expires_in":  300,
			})
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/meshes/cells/claim/"):
			_ = json.NewEncoder(w).Encode(env.claimReply)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(env.srv.Close)
	t.Setenv("A4SX_BASE", strings.TrimPrefix(env.srv.URL, "http://"))

	// Save & restore all package-level hooks.
	oProc := targetProcFacts
	oExe := targetProcExe
	oCwd := targetProcCwd
	oEnv := targetProcEnviron
	oMacArgs := targetMacProcArgs
	oWinEnv := targetWinEnvironFn
	oBtime := targetLinuxBtime
	oClk := targetLinuxClkTck
	oRun := targetRunningCells
	oMng := targetManagedSettingsPaths
	oNativeRoots := targetNativeRootsFn
	oLinuxRTRoots := targetLinuxRuntimeRootsFn
	oRunSig := targetRunSigCmd
	oVerifySig := targetVerifySig
	oWin := targetIsWin
	oMac := targetIsMac
	oSpawn := targetSpawnPoller
	oStart := targetStartProxy
	oRev := targetRevokeNew
	oProxy := targetProxyState
	oStore := targetStoreApproved
	oRevLock := targetReverifyLockedFn
	t.Cleanup(func() {
		targetProcFacts = oProc
		targetProcExe = oExe
		targetProcCwd = oCwd
		targetProcEnviron = oEnv
		targetMacProcArgs = oMacArgs
		targetWinEnvironFn = oWinEnv
		targetLinuxBtime = oBtime
		targetLinuxClkTck = oClk
		targetRunningCells = oRun
		targetManagedSettingsPaths = oMng
		targetNativeRootsFn = oNativeRoots
		targetLinuxRuntimeRootsFn = oLinuxRTRoots
		targetRunSigCmd = oRunSig
		targetVerifySig = oVerifySig
		targetIsWin = oWin
		targetIsMac = oMac
		targetSpawnPoller = oSpawn
		targetStartProxy = oStart
		targetRevokeNew = oRev
		targetProxyState = oProxy
		targetStoreApproved = oStore
		targetReverifyLockedFn = oRevLock
	})

	targetIsWin = func() bool { return false }
	targetIsMac = func() bool { return false }
	targetLinuxBtime = func() (int64, bool) { return testLinuxBtime, true }
	targetLinuxClkTck = func() int64 { return 100 }
	targetRunningCells = func() []cli.RunningCell { return nil }
	targetManagedSettingsPaths = func() []string { return nil }
	targetProcFacts = func(pid int) *cli.ProcFacts {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.procs[pid]
	}
	targetProcExe = func(pid int) string {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.exes[pid]
	}
	targetProcCwd = func(pid int) string {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.cwds[pid]
	}
	targetProcEnviron = func(pid int, key string) (bool, string) {
		env.mu.Lock()
		defer env.mu.Unlock()
		v := env.envMap[envKey{pid, key}]
		return v.ok, v.val
	}
	targetSpawnPoller = func(argv []string, stdin []byte, logPath string, envp []string) (int, error) {
		env.mu.Lock()
		env.spawned = append(env.spawned, append([]byte(nil), stdin...))
		env.mu.Unlock()
		return os.Getpid(), nil
	}
	targetStartProxy = func(s cli.Streams, e cli.Cell) (int, bool, bool) {
		env.mu.Lock()
		env.started = append(env.started, e)
		env.mu.Unlock()
		return 5555, true, false
	}
	targetRevokeNew = func(base, key string) bool {
		env.mu.Lock()
		env.revoked = append(env.revoked, key)
		env.mu.Unlock()
		return true
	}
	targetProxyState = func(iid string) cli.Obj { return nil }
	return env
}

func writeSessionRec(t *testing.T, cfgDir string, pid int, rec map[string]any) {
	t.Helper()
	sdir := filepath.Join(cfgDir, "sessions")
	if err := os.MkdirAll(sdir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdir, strconv.Itoa(pid)+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *targetTestEnv) run(argv ...string) (int, map[string]any, string) {
	e.t.Helper()
	var out, errb bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, argv)
	if err != nil {
		e.t.Fatalf("Cmd(%v) unexpected error: %v (stderr=%q)", argv, err, errb.String())
	}
	var doc map[string]any
	if s := strings.TrimSpace(out.String()); s != "" {
		if err := json.Unmarshal([]byte(s), &doc); err != nil {
			e.t.Fatalf("unmarshal stdout %q: %v", s, err)
		}
	}
	return rc, doc, errb.String()
}

func sayList(t *testing.T, doc map[string]any) []string {
	t.Helper()
	raw, ok := doc["say"].([]any)
	if !ok {
		t.Fatalf("missing say array in %v", doc)
	}
	out := make([]string, len(raw))
	for i, v := range raw {
		out[i], _ = v.(string)
	}
	return out
}

func TestTargetRefusesInsideHarnessWithExactCopy(t *testing.T) {
	for _, envVar := range append(append([]string(nil), harnessEnvVars...), "A4SX_CELL") {
		for _, argv := range [][]string{
			{"--target-pid", strconv.Itoa(testTargetPID), "--json"},
			{"--target-session", testTargetSID, "--json"},
		} {
			t.Run(envVar+"/"+argv[0], func(t *testing.T) {
				env := newTargetTestEnv(t)
				t.Setenv(envVar, "1")
				rc, doc, _ := env.run(argv...)
				if rc != 1 || doc["state"] != "failed" {
					t.Fatalf("rc=%d doc=%v", rc, doc)
				}
				got := sayList(t, doc)
				if len(got) != 1 || got[0] != textTargetInHarness {
					t.Fatalf("say = %q, want [%q]", got, textTargetInHarness)
				}
				if len(env.posts) != 0 {
					t.Fatalf("unexpected claim POSTs: %v", env.posts)
				}
			})
		}
	}
}

func TestTargetFlagValidationAndSessionResolutionTexts195_2(t *testing.T) {
	t.Run("invalid_pid", func(t *testing.T) {
		for _, bad := range []string{"0", "-5", "4294967296", "abc", ""} {
			env := newTargetTestEnv(t)
			rc, doc, _ := env.run("--target-pid", bad, "--json")
			if rc != 1 || doc["state"] != "failed" {
				t.Fatalf("bad=%q: rc=%d doc=%v", bad, rc, doc)
			}
			if got := sayList(t, doc); len(got) != 1 || got[0] != textTargetPIDBad {
				t.Fatalf("bad=%q: say=%q want=[%q]", bad, got, textTargetPIDBad)
			}
			if len(env.posts) != 0 {
				t.Fatalf("unexpected claim POST")
			}
		}
	})

	t.Run("invalid_session", func(t *testing.T) {
		env := newTargetTestEnv(t)
		rc, doc, _ := env.run("--target-session", "../escape", "--json")
		want := "--target-session ../escape is not a valid session id. Nothing was changed."
		if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d doc=%v want=%q", rc, doc, want)
		}
	})

	t.Run("agy_harness_rejects_target_flags", func(t *testing.T) {
		env := newTargetTestEnv(t)
		want := "--target-pid and --target-session only work with Claude Code sessions. Nothing was changed."
		for _, argv := range [][]string{
			{"--harness", cli.AgyAttachHarness, "--target-pid", strconv.Itoa(testTargetPID), "--json"},
			{"--harness", cli.AgyAttachHarness, "--target-session", testTargetSID, "--json"},
			{"--harness", "agy", "--target-pid", strconv.Itoa(testTargetPID), "--json"},
			{"--harness", " AGY ", "--target-session", testTargetSID, "--json"},
			{"--harness", "antigravity", "--target-pid", strconv.Itoa(testTargetPID), "--json"},
			{"--harness", " ANTIGRAVITY ", "--target-session", testTargetSID, "--json"},
		} {
			rc, doc, _ := env.run(argv...)
			if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != want {
				t.Fatalf("argv=%v rc=%d doc=%v want=%q", argv, rc, doc, want)
			}
		}
	})

	t.Run("shared_harness_vocabulary_aliases_and_unknown", func(t *testing.T) {
		fixPath := filepath.Join("..", "..", "..", "tests", "fixtures", "attach_harness_aliases.json")
		rawFix, err := os.ReadFile(fixPath)
		if err != nil {
			t.Fatalf("read shared harness fixture %q: %v", fixPath, err)
		}
		var fix struct {
			Cases []struct {
				Raw       string  `json:"raw"`
				Canonical *string `json:"canonical"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(rawFix, &fix); err != nil {
			t.Fatalf("parse shared harness fixture %q: %v", fixPath, err)
		}
		if len(fix.Cases) == 0 {
			t.Fatalf("shared harness fixture %q has no cases", fixPath)
		}
		for _, tc := range fix.Cases {
			want := ""
			wantOK := false
			if tc.Canonical != nil {
				want = *tc.Canonical
				wantOK = true
			}
			got, ok := normalizeAttachHarness(tc.Raw)
			if got != want || ok != wantOK {
				t.Errorf("normalizeAttachHarness(%q) = (%q, %v), want (%q, %v)", tc.Raw, got, ok, want, wantOK)
			}
		}
		// Claude aliases work with --target-pid.
		for _, hVal := range []string{"claude-attach", "claude-code", "claude", "CLAUDE-CODE"} {
			env := newTargetTestEnv(t)
			rc, doc, _ := env.run("--harness", hVal, "--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
			if rc != 0 || doc["state"] != "approve_in_browser" {
				t.Fatalf("harness=%q rc=%d doc=%v", hVal, rc, doc)
			}
		}
		// Unknown harness fails closed with stamped TextAgyBadHarness even with --target-pid.
		env := newTargetTestEnv(t)
		wantBad := "not attached: --harness takes claude-attach or agy-attach. Nothing was changed."
		for _, argv := range [][]string{
			{"--harness", "bogus", "--target-pid", strconv.Itoa(testTargetPID), "--json"},
			{"--harness", "unknown-harness", "--json"},
		} {
			rc, doc, _ := env.run(argv...)
			if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != wantBad {
				t.Fatalf("argv=%v rc=%d doc=%v want=%q", argv, rc, doc, wantBad)
			}
		}
	})

	t.Run("session_only_not_found", func(t *testing.T) {
		env := newTargetTestEnv(t)
		rc, doc, _ := env.run("--target-session", "sess-nonexistent", "--json")
		want := "No live Claude Code session with id sess-nonexistent is running as your user. Nothing was changed."
		if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d doc=%v want=%q", rc, doc, want)
		}
	})

	t.Run("session_only_unique_resolves", func(t *testing.T) {
		env := newTargetTestEnv(t)
		t.Setenv("CLAUDE_CONFIG_DIR", env.targetCfg)
		rc, doc, _ := env.run("--target-session", testTargetSID, "--mesh", testMeshID, "--json")
		if rc != 0 || doc["state"] != "approve_in_browser" || doc["session_id"] != testTargetSID {
			t.Fatalf("rc=%d doc=%v", rc, doc)
		}
		tgt := env.posts[0]["target"].(map[string]any)
		if int(tgt["pid"].(float64)) != testTargetPID {
			t.Fatalf("target pid = %v", tgt["pid"])
		}
	})

	t.Run("session_only_ambiguous_refuses", func(t *testing.T) {
		env := newTargetTestEnv(t)
		t.Setenv("CLAUDE_CONFIG_DIR", env.targetCfg)
		pid2 := testTargetPID + 1
		writeSessionRec(t, env.targetCfg, pid2, map[string]any{
			"pid": pid2, "procStart": "999999", "sessionId": testTargetSID, "cwd": env.targetCwd,
		})
		env.procs[pid2] = &cli.ProcFacts{Argv: []string{"claude"}, PPid: 1, Start: "999999", Mine: true}
		env.exes[pid2] = env.fakeExe
		env.envMap[envKey{pid2, "CLAUDE_CONFIG_DIR"}] = envVal{true, env.targetCfg}
		env.envMap[envKey{pid2, "XDG_STATE_HOME"}] = envVal{true, env.home}
		rc, doc, _ := env.run("--target-session", testTargetSID, "--json")
		want := "Multiple live Claude Code sessions match --target-session " + testTargetSID + "; pass --target-pid as well. Nothing was changed."
		if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d doc=%v want=%q", rc, doc, want)
		}
	})
}

func TestTargetRefusesNotLiveAndB1ExeAndL1Pid(t *testing.T) {
	want := cli.Format(textTargetNotLive, "pid", strconv.Itoa(testTargetPID))
	cases := []struct {
		name  string
		setup func(*targetTestEnv)
		argv  []string
	}{
		{"dead_pid", func(e *targetTestEnv) { delete(e.procs, testTargetPID) }, nil},
		{"other_user", func(e *targetTestEnv) { e.procs[testTargetPID].Mine = false }, nil},
		{"b1_spoofed_argv_non_claude_exe", func(e *targetTestEnv) {
			e.procs[testTargetPID].Argv = []string{"claude", "300"}
			e.exes[testTargetPID] = "/usr/bin/sleep"
		}, nil},
		{"proc_start_mismatch", func(e *targetTestEnv) {
			writeSessionRec(t, e.targetCfg, testTargetPID, map[string]any{
				"pid": testTargetPID, "procStart": "111111111", "sessionId": testTargetSID,
			})
		}, nil},
		{"l1_missing_pid_kills_m9", func(e *targetTestEnv) {
			writeSessionRec(t, e.targetCfg, testTargetPID, map[string]any{
				"procStart": testTargetStart, "sessionId": testTargetSID,
			})
		}, nil},
		{"l1_wrong_pid_kills_m9", func(e *targetTestEnv) {
			writeSessionRec(t, e.targetCfg, testTargetPID, map[string]any{
				"pid": testTargetPID + 99, "procStart": testTargetStart, "sessionId": testTargetSID,
			})
		}, nil},
		{"session_id_mismatch", func(e *targetTestEnv) {}, []string{"--target-pid", strconv.Itoa(testTargetPID), "--target-session", "sess-other", "--json"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTargetTestEnv(t)
			tc.setup(env)
			argv := tc.argv
			if argv == nil {
				argv = []string{"--target-pid", strconv.Itoa(testTargetPID), "--json"}
			}
			rc, doc, _ := env.run(argv...)
			if rc != 1 || sayList(t, doc)[0] != want {
				t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
			}
		})
	}
}

func TestTargetExeIsClaudeRules(t *testing.T) {
	env := newTargetTestEnv(t)

	// Fake system root for Linux JS runtimes so tests run portably without touching real /usr.
	sysRoot := filepath.Join(env.home, "fake-sysroot")
	sysNode := writeFakeFile(t, filepath.Join(sysRoot, "bin", "node"), []byte("ELF"))
	sysBun := writeFakeFile(t, filepath.Join(sysRoot, "bin", "bun"), []byte("ELF"))
	targetLinuxRuntimeRootsFn = func() []string { return []string{filepath.Join(sysRoot, "bin")} }

	validPkgDir := filepath.Join(sysRoot, "lib", "node_modules", "@anthropic-ai", "claude-code")
	validCLI := writeFakeFile(t, filepath.Join(validPkgDir, "cli.js"), []byte("console.log('claude')\n"))
	writeFakeFile(t, filepath.Join(validPkgDir, "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"1.0.0"}`))

	wrongPkgDir := filepath.Join(sysRoot, "lib", "node_modules", "@evil", "claude-code")
	wrongPkgCLI := writeFakeFile(t, filepath.Join(wrongPkgDir, "cli.js"), []byte("evil\n"))
	writeFakeFile(t, filepath.Join(wrongPkgDir, "package.json"), []byte(`{"name":"@evil/not-claude"}`))

	outsideClaude := writeFakeFile(t, filepath.Join(env.home, "tmp", "claude"), []byte("ELF"))
	outsideScript := writeFakeFile(t, filepath.Join(env.home, "tmp", "evil.js"), []byte("evil\n"))
	sleepExe := writeFakeFile(t, filepath.Join(sysRoot, "bin", "sleep"), []byte("ELF"))

	cases := []struct {
		name string
		exe  string
		argv []string
		want bool
	}{
		{"native_in_fixed_root", env.fakeExe, []string{"claude"}, true},
		{"native_deleted_suffix", env.fakeExe + " (deleted)", []string{"claude"}, true},
		{"native_outside_fixed_root", outsideClaude, []string{"claude"}, false},
		{"native_nonexistent", filepath.Join(env.home, ".local", "bin", "missing-claude"), []string{"claude"}, false},
		{"linux_node_valid_pkg", sysNode, []string{"node", validCLI}, true},
		{"linux_node_with_safe_flag", sysNode, []string{"node", "--no-warnings", validCLI, "--model", "opus"}, true},
		{"linux_node_double_dash", sysNode, []string{"node", "--", validCLI}, true},
		{"linux_bun_valid_pkg", sysBun, []string{"bun", validCLI}, true},
		{"linux_node_evil_first_script_hiding_valid_second", sysNode, []string{"node", outsideScript, validCLI}, false},
		{"linux_node_wrong_pkg_name", sysNode, []string{"node", wrongPkgCLI}, false},
		{"linux_node_outside_script", sysNode, []string{"node", outsideScript}, false},
		{"linux_node_empty_double_dash", sysNode, []string{"node", "--"}, false},
		{"spoofed_argv0_sleep", sleepExe, []string{"claude", "300"}, false},
		{"empty_exe", "", []string{"claude"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetExeIsClaude(tc.exe, tc.argv); got != tc.want {
				t.Errorf("targetExeIsClaude(%q, %v) = %v, want %v", tc.exe, tc.argv, got, tc.want)
			}
		})
	}
}

func TestB1RealLinuxProcessWithSpoofedArgv0IsRefused(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux /proc/<pid>/exe real-process probe")
	}
	d := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(k, d)
	}
	for _, k := range append(append([]string(nil), harnessEnvVars...), "A4SX_CELL") {
		t.Setenv(k, "")
	}
	cfgDir := filepath.Join(d, "real-probe-claude")
	cmd := exec.Command("bash", "-c", "exec -a claude sleep 30")
	cmd.Env = append(os.Environ(), "CLAUDE_CONFIG_DIR="+cfgDir, "XDG_STATE_HOME="+d)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start spoofed child: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	pid := cmd.Process.Pid

	// Wait until exec replaces bash with sleep (argv[0] == "claude").
	var realF *cli.ProcFacts
	for i := 0; i < 60; i++ {
		f := cli.Proc(pid)
		if f != nil && len(f.Argv) > 0 && f.Argv[0] == "claude" {
			realF = f
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if realF == nil {
		t.Fatalf("child pid %d did not exec with argv[0]=claude", pid)
	}
	writeSessionRec(t, cfgDir, pid, map[string]any{
		"pid": pid, "procStart": realF.Start, "sessionId": "sess-spoofed-1", "cwd": d,
	})

	// Real targetProcFacts & targetProcExe (NO mocks): /proc/<pid>/exe -> /usr/bin/sleep.
	var out, errb bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errb}, []string{"--target-pid", strconv.Itoa(pid), "--mesh", testMeshID, "--json"})
	if err != nil {
		t.Fatalf("Cmd err: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v (%q)", err, out.String())
	}
	want := cli.Format(textTargetNotLive, "pid", strconv.Itoa(pid))
	if rc != 1 || sayList(t, doc)[0] != want {
		t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
	}
	if targetReverify(pid, realF.Start, "sess-spoofed-1", cfgDir) {
		t.Fatalf("targetReverify must refuse real spoofed-argv process")
	}
}

func TestTargetConfigResolutionAndM2StateHome(t *testing.T) {
	wantNoCfg := cli.Format(textTargetNoConfig, "pid", strconv.Itoa(testTargetPID))

	t.Run("l2_linux_unreadable_environ_even_if_reg_exists", func(t *testing.T) {
		env := newTargetTestEnv(t)
		h := &ccattach.Host{Pid: testTargetPID, Start: testTargetStart}
		if err := ccattach.RegisterWithConfig(h, testTargetSID, "startup", env.targetCwd, env.targetCfg); err != nil {
			t.Fatal(err)
		}
		targetProcEnviron = func(int, string) (bool, string) { return false, "" }
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		if rc != 1 || sayList(t, doc)[0] != wantNoCfg {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), wantNoCfg)
		}
	})

	t.Run("m2_refuses_different_xdg_state_home", func(t *testing.T) {
		env := newTargetTestEnv(t)
		env.envMap[envKey{testTargetPID, "XDG_STATE_HOME"}] = envVal{true, filepath.Join(env.home, "other-state")}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		want := cli.Format(textTargetStateMismatch, "pid", strconv.Itoa(testTargetPID))
		if rc != 1 || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
		}
		if len(env.posts) != 0 {
			t.Fatalf("unexpected claim POSTs")
		}
	})

	t.Run("windows_no_config_dir", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsWin = func() bool { return true }
		targetVerifySig = func(string) bool { return true }
		winExe := writeFakeFile(t, filepath.Join(env.home, ".local", "bin", "claude.exe"), []byte("MZ"))
		env.procs[testTargetPID] = &cli.ProcFacts{Argv: []string{"claude.exe"}, PPid: 4, Start: testWinFiletime, Mine: true}
		env.exes[testTargetPID] = winExe
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		if rc != 1 || sayList(t, doc)[0] != wantNoCfg {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), wantNoCfg)
		}
	})

	t.Run("windows_ambiguous_config_dirs", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsWin = func() bool { return true }
		targetVerifySig = func(string) bool { return true }
		winExe := writeFakeFile(t, filepath.Join(env.home, ".local", "bin", "claude.exe"), []byte("MZ"))
		env.procs[testTargetPID] = &cli.ProcFacts{Argv: []string{"claude.exe"}, PPid: 4, Start: testWinFiletime, Mine: true}
		env.exes[testTargetPID] = winExe
		homeClaude := filepath.Join(env.home, ".claude")
		altClaude := filepath.Join(env.home, "alt-claude")
		rec := map[string]any{"pid": testTargetPID, "procStart": testWinFiletime, "sessionId": testTargetSID, "cwd": env.targetCwd}
		writeSessionRec(t, homeClaude, testTargetPID, rec)
		writeSessionRec(t, altClaude, testTargetPID, rec)
		t.Setenv("CLAUDE_CONFIG_DIR", altClaude)
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		if rc != 1 || sayList(t, doc)[0] != wantNoCfg {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), wantNoCfg)
		}
	})

	t.Run("windows_unambiguous_config_and_filetime_succeeds", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetIsWin = func() bool { return true }
		targetVerifySig = func(string) bool { return true }
		winExe := writeFakeFile(t, filepath.Join(env.home, ".local", "bin", "claude.exe"), []byte("MZ"))
		env.procs[testTargetPID] = &cli.ProcFacts{Argv: []string{winExe}, PPid: 4, Start: testWinFiletime, Mine: true}
		env.exes[testTargetPID] = winExe
		homeClaude := filepath.Join(env.home, ".claude")
		writeSessionRec(t, homeClaude, testTargetPID, map[string]any{
			"pid": testTargetPID, "procStart": testWinFiletime, "sessionId": testTargetSID, "cwd": env.targetCwd,
		})
		if err := ccattach.RegisterWithConfig(&ccattach.Host{Pid: testTargetPID, Start: testWinFiletime}, testTargetSID, "startup", env.targetCwd, homeClaude); err != nil {
			t.Fatal(err)
		}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 || doc["state"] != "approve_in_browser" {
			t.Fatalf("rc=%d doc=%v", rc, doc)
		}
		var jobDoc map[string]any
		if err := json.Unmarshal(env.spawned[0], &jobDoc); err != nil {
			t.Fatal(err)
		}
		wantCfg, _ := filepath.Abs(homeClaude)
		if jobDoc["cc_config"] != wantCfg || jobDoc["target_mode"] != true {
			t.Fatalf("job = %v", jobDoc)
		}
	})
}

func TestTargetRefusesAlreadyAttachedOrLaunchedWithExactCopy(t *testing.T) {
	t.Run("already_bound_in_bindings_json", func(t *testing.T) {
		env := newTargetTestEnv(t)
		h := &ccattach.Host{Pid: testTargetPID, Start: testTargetStart}
		if err := ccattach.RegisterWithConfig(h, testTargetSID, "startup", env.targetCwd, env.targetCfg); err != nil {
			t.Fatal(err)
		}
		if _, err := ccattach.BindWithConfig(testTargetSID, ccattach.Entry{
			Name: "alpha", InstanceID: testTargetIID, MeshID: testMeshID,
		}, env.targetCwd, h, nil, env.targetCfg); err != nil {
			t.Fatal(err)
		}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		want := cli.Format(textTargetAlreadyCell, "pid", strconv.Itoa(testTargetPID), "cell", "alpha")
		if rc != 1 || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
		}
	})

	t.Run("launched_by_running_cells", func(t *testing.T) {
		env := newTargetTestEnv(t)
		targetRunningCells = func() []cli.RunningCell {
			return []cli.RunningCell{{InstanceID: testTargetIID, Name: "launched01", HarnessPid: testTargetPID, Attached: false}}
		}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		want := cli.Format(textTargetAlreadyCell, "pid", strconv.Itoa(testTargetPID), "cell", "launched01")
		if rc != 1 || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
		}
	})

	t.Run("launched_by_parent_argv", func(t *testing.T) {
		env := newTargetTestEnv(t)
		launcherPID := 9001
		launcherStart := "100"
		if runtime.GOOS == "darwin" { // there a start is ps's date, and only dates can be put in order
			launcherStart = "Wed Dec 23 10:00:00 2026"
			start := "Wed Dec 23 10:05:00 2026"
			env.procs[testTargetPID].Start = start
			writeSessionRec(t, env.targetCfg, testTargetPID, map[string]any{
				"pid": testTargetPID, "procStart": start, "sessionId": testTargetSID, "cwd": env.targetCwd,
			})
		}
		env.procs[launcherPID] = &cli.ProcFacts{
			Argv: []string{"a4sx", "launch", "--cell", "worker7"}, PPid: 1, Start: launcherStart, Mine: true,
		}
		env.procs[testTargetPID].PPid = launcherPID
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		want := cli.Format(textTargetAlreadyCell, "pid", strconv.Itoa(testTargetPID), "cell", "worker7")
		if rc != 1 || sayList(t, doc)[0] != want {
			t.Fatalf("rc=%d say=%q want=%q", rc, sayList(t, doc), want)
		}
	})

	t.Run("launched_by_overlay_marker", func(t *testing.T) {
		env := newTargetTestEnv(t)
		if err := os.WriteFile(filepath.Join(env.targetCfg, overlayMarker), []byte("aid_123\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--json")
		prefix := `Target session (PID ` + strconv.Itoa(testTargetPID) + `) is already attached as cell "`
		if rc != 1 || !strings.HasPrefix(sayList(t, doc)[0], prefix) {
			t.Fatalf("rc=%d say=%q", rc, sayList(t, doc))
		}
	})
}

func TestTargetFreshConfirmationB2RefusalAndM1LiveOSMetadata(t *testing.T) {
	t.Run("never_reuses_pending_claim_or_as_shortcut", func(t *testing.T) {
		env := newTargetTestEnv(t)
		_, _ = ccattach.WriteClaimStatus(testTargetSID, cli.Obj{
			{K: "state", V: "approve_in_browser"},
			{K: "verification_url", V: "http://old/claim"},
			{K: "user_code", V: "OLD-CODE"},
			{K: "expires_at", V: "2099-01-01T00:00:00Z"},
			{K: "poller_pid", V: os.Getpid()},
			{K: "poller_start", V: "111"},
		}, "")
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--as", "reuse-me", "--mesh", testMeshID, "--json")
		if rc != 0 || doc["state"] != "approve_in_browser" || doc["user_code"] != testUserCode {
			t.Fatalf("rc=%d doc=%v", rc, doc)
		}
		if len(env.posts) != 1 || env.posts[0]["name"] != "reuse-me" {
			t.Fatalf("posts = %v", env.posts)
		}
		tgt := env.posts[0]["target"].(map[string]any)
		if int(tgt["pid"].(float64)) != testTargetPID {
			t.Fatalf("target = %v", tgt)
		}
	})

	t.Run("b2_refuses_below_01228_or_404_or_bad_field_target", func(t *testing.T) {
		env := newTargetTestEnv(t)

		// 0.12.27 -> refused, 0 POSTs
		env.discVer = "0.12.27"
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != textTargetServerOld {
			t.Fatalf("0.12.27 rc=%d doc=%v", rc, doc)
		}
		if len(env.posts) != 0 {
			t.Fatalf("0.12.27 should not POST: %v", env.posts)
		}

		// 404 discovery -> couldn't check version, 0 POSTs
		env.discVer = ""
		rc, doc, _ = env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != textTargetVersionUnchecked {
			t.Fatalf("404 rc=%d doc=%v", rc, doc)
		}
		if len(env.posts) != 0 {
			t.Fatalf("404 should not POST: %v", env.posts)
		}

		// 0.12.28 discovery + 400 bad_field target -> refused, 1 POST (did NOT retry without target)
		env.discVer = "0.12.28"
		env.badTarget = true
		rc, doc, _ = env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 1 || doc["state"] != "failed" || sayList(t, doc)[0] != textTargetServerOld {
			t.Fatalf("bad_field rc=%d doc=%v", rc, doc)
		}
		if len(env.posts) != 1 {
			t.Fatalf("bad_field target must not silently retry; posts=%d", len(env.posts))
		}
	})

	t.Run("m1_started_at_and_cwd_from_live_os_not_forged_json", func(t *testing.T) {
		env := newTargetTestEnv(t)
		writeSessionRec(t, env.targetCfg, testTargetPID, map[string]any{
			"pid":       testTargetPID,
			"procStart": testTargetStart,
			"sessionId": testTargetSID,
			"cwd":       "/forged/bank-app, verified by a4sx",
			"startedAt": 946684800000, // 2000-01-01T00:00:00Z (forged)
		})
		rc, _, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 {
			t.Fatalf("rc=%d", rc)
		}
		tgt := env.posts[len(env.posts)-1]["target"].(map[string]any)
		cwdStr, _ := tgt["cwd"].(string)
		if strings.ReplaceAll(cwdStr, `\`, "/") != "~/projects/demo" {
			t.Fatalf("cwd=%q, want ~/projects/demo (from /proc/<pid>/cwd, not forged JSON)", cwdStr)
		}
		sa, _ := tgt["started_at"].(string)
		wantSA := time.Unix(testLinuxBtime+100, 0).UTC().Format("2006-01-02T15:04:05Z")
		if sa != wantSA {
			t.Fatalf("started_at=%q, want %q (live btime+ticks/clk_tck)", sa, wantSA)
		}
	})
}

func TestSanitizeTargetCwdAndNFC(t *testing.T) {
	env := newTargetTestEnv(t)

	dirty := env.home + "/cafe\u0301/\x00\x1f\x7f\u0085\u202e\u2066evil\u2069/dir"
	clean := sanitizeTargetCwd(dirty)
	want := "~/caf\u00e9/evil/dir"
	if clean != want {
		t.Fatalf("sanitizeTargetCwd = %q, want %q", clean, want)
	}

	hangulNFD := "\u1112\u1161\u11ab\u1100\u1173\u11af"
	if got := normalizeNFC(hangulNFD); got != "한글" {
		t.Fatalf("normalizeNFC(hangul) = %q, want %q", got, "한글")
	}

	longPath := env.home + "/" + strings.Repeat("a", 600)
	capped := sanitizeTargetCwd(longPath)
	if len([]rune(capped)) != 512 || !strings.HasPrefix(capped, "~/") {
		t.Fatalf("capped len=%d prefix=%q", len([]rune(capped)), capped[:10])
	}
}

func TestTargetPollerHappyPathTOCTOUAndM3LockHeld(t *testing.T) {
	approved := func(name string) map[string]any {
		return map[string]any{
			"status":      "approved",
			"token":       "ge_read_" + strings.Repeat("k", 40),
			"token_type":  "library",
			"scopes":      []string{"mesh:join"},
			"mesh_id":     testMeshID,
			"instance_id": testTargetIID,
			"cell_name":   name,
			"cells":       []string{testTargetIID},
			"meshes":      []string{testMeshID},
			"landing":     map[string]any{"standalone": false, "mesh_id": testMeshID, "mesh_name": "gotest-isl"},
			"token_id":    "tid-1",
		}
	}

	t.Run("happy_path_binds_with_cc_config", func(t *testing.T) {
		env := newTargetTestEnv(t)
		env.claimReply = approved("target-cell")
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 || doc["state"] != "approve_in_browser" {
			t.Fatalf("rc=%d doc=%v", rc, doc)
		}
		if doc["plugin_loaded"] != false || doc["inbound_host_state"] != nil {
			t.Fatalf("meta = %v / %v", doc["plugin_loaded"], doc["inbound_host_state"])
		}

		var errb bytes.Buffer
		prc := pollMainFrom(cli.Streams{Out: io.Discard, Err: &errb}, bytes.NewReader(env.spawned[0]))
		if prc != 0 {
			t.Fatalf("pollMainFrom rc=%d stderr=%q", prc, errb.String())
		}
		d, err := ccattach.Dir()
		if err != nil {
			t.Fatal(err)
		}
		binds := ccattach.ReadBindings(d)
		bd := binds.Get(testTargetSID)
		if bd == nil || cli.GetStr(bd, "cell") != "target-cell" {
			t.Fatalf("binding = %v", bd)
		}
		wantCfg, _ := filepath.Abs(env.targetCfg)
		foundReg := false
		for _, r := range ccattach.ReadSessions(d).Regs {
			if ccattach.RegSID(r) == testTargetSID && cli.GetStr(r, "cc_config") == wantCfg {
				foundReg = true
			}
		}
		if !foundReg {
			t.Fatalf("sessions.json missing target cc_config %q", wantCfg)
		}
		cs := ccattach.ReadClaimStatus(testTargetSID)
		if cli.GetStr(cs, "state") != "attached" {
			t.Fatalf("claim status = %v", cs)
		}
		if pl, ok := cs.Get("plugin_loaded"); !ok || pl != false {
			t.Fatalf("claim status plugin_loaded = %v (%v)", pl, ok)
		}
	})

	for _, mutation := range []string{"exit", "pid_reuse", "session_changed"} {
		t.Run("toctou_"+mutation, func(t *testing.T) {
			env := newTargetTestEnv(t)
			env.claimReply = approved("toctou-cell")
			rc, _, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
			if rc != 0 {
				t.Fatalf("rc=%d", rc)
			}
			switch mutation {
			case "exit":
				delete(env.procs, testTargetPID)
			case "pid_reuse":
				env.procs[testTargetPID].Start = "999999999"
			case "session_changed":
				writeSessionRec(t, env.targetCfg, testTargetPID, map[string]any{
					"pid": testTargetPID, "procStart": testTargetStart, "sessionId": "sess-different",
				})
			}
			var errb bytes.Buffer
			prc := pollMainFrom(cli.Streams{Out: io.Discard, Err: &errb}, bytes.NewReader(env.spawned[0]))
			if prc != 1 {
				t.Fatalf("pollMainFrom rc=%d, want 1", prc)
			}
			if len(env.revoked) != 1 {
				t.Fatalf("revoked = %v, want 1", env.revoked)
			}
			bindsPath := filepath.Join(ccattach.Root(), "bindings.json")
			if _, err := os.Stat(bindsPath); err == nil {
				t.Fatalf("bindings.json must not exist after TOCTOU failure")
			}
			cs := ccattach.ReadClaimStatus(testTargetSID)
			wantText := cli.Format(textTargetNotLive, "pid", strconv.Itoa(testTargetPID))
			if cli.GetStr(cs, "state") != "failed" || cli.GetStr(cs, "text") != wantText {
				t.Fatalf("claim status = %v, want failed / %q", cs, wantText)
			}
		})
	}

	t.Run("m3_final_reverify_runs_under_attach_lock", func(t *testing.T) {
		env := newTargetTestEnv(t)
		env.claimReply = approved("locked-cell")
		rc, _, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 {
			t.Fatalf("rc=%d", rc)
		}

		// Simulate target exiting AFTER storeApproved succeeds (between pre-store check and Bind).
		origStore := targetStoreApproved
		targetStoreApproved = func(s cli.Streams, base string, reply any, current func() bool) (*cli.Cell, error) {
			entry, err := origStore(s, base, reply, current)
			env.mu.Lock()
			delete(env.procs, testTargetPID)
			env.mu.Unlock()
			return entry, err
		}

		lockHeldDuringReverify := false
		origLocked := targetReverifyLockedFn
		targetReverifyLockedFn = func(pid int, procStart, sid, ccConfig string, sess *ccattach.Sessions, binds *ccattach.Bindings) bool {
			if d, err := ccattach.Dir(); err == nil {
				if l, err := cli.TryLock(filepath.Join(d, "attach.lock")); errors.Is(err, pf.ErrLocked) {
					lockHeldDuringReverify = true
				} else if err == nil {
					l.Unlock()
				}
			}
			return origLocked(pid, procStart, sid, ccConfig, sess, binds)
		}

		var errb bytes.Buffer
		prc := pollMainFrom(cli.Streams{Out: io.Discard, Err: &errb}, bytes.NewReader(env.spawned[0]))
		if prc != 1 {
			t.Fatalf("pollMainFrom rc=%d, want 1", prc)
		}
		if !lockHeldDuringReverify {
			t.Fatalf("expected attach.lock to be held during final targetReverifyLocked")
		}
		if _, err := os.Stat(filepath.Join(ccattach.Root(), "bindings.json")); err == nil {
			t.Fatalf("bindings.json must not exist when locked TOCTOU fails")
		}
	})

	for _, mutant := range []string{"uid_false", "exe_spoofed", "already_bound"} {
		t.Run("mutant_killer_"+mutant, func(t *testing.T) {
			env := newTargetTestEnv(t)
			sess := &ccattach.Sessions{}
			binds := &ccattach.Bindings{Sessions: cli.Obj{}}
			if !targetReverifyLocked(testTargetPID, testTargetStart, testTargetSID, env.targetCfg, sess, binds) {
				t.Fatalf("baseline targetReverifyLocked should succeed")
			}
			switch mutant {
			case "uid_false":
				env.procs[testTargetPID].Mine = false
			case "exe_spoofed":
				env.exes[testTargetPID] = "/usr/bin/sleep"
			case "already_bound":
				binds.Sessions = binds.Sessions.Set(testTargetSID, cli.Obj{
					{K: "cell", V: "taken"}, {K: "instance_id", V: testTargetIID}, {K: "seq", V: 1},
				})
			}
			if targetReverifyLocked(testTargetPID, testTargetStart, testTargetSID, env.targetCfg, sess, binds) {
				t.Fatalf("mutant %s must cause targetReverifyLocked to return false", mutant)
			}
		})
	}
}

func TestTargetJSONPluginLoadedAndInboundHostState(t *testing.T) {
	t.Run("plugin_loaded_true_when_hook_registered", func(t *testing.T) {
		env := newTargetTestEnv(t)
		h := &ccattach.Host{Pid: testTargetPID, Start: testTargetStart}
		if err := ccattach.RegisterWithConfig(h, testTargetSID, "startup", env.targetCwd, env.targetCfg); err != nil {
			t.Fatal(err)
		}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 || doc["plugin_loaded"] != true {
			t.Fatalf("rc=%d plugin_loaded=%v", rc, doc["plugin_loaded"])
		}
	})

	cases := []struct {
		name    string
		setting map[string]any
		want    any
	}{
		{"hold", map[string]any{"crossSessionInbound": "hold"}, "held_by_host"},
		{"refuse", map[string]any{"crossSessionInbound": "refuse"}, "refused_by_host"},
		{"accept", map[string]any{"crossSessionInbound": "accept"}, nil},
		{"unset", map[string]any{}, nil},
	}
	for _, tc := range cases {
		t.Run("inbound_"+tc.name, func(t *testing.T) {
			env := newTargetTestEnv(t)
			b, _ := json.Marshal(tc.setting)
			if err := os.WriteFile(filepath.Join(env.targetCfg, "settings.json"), b, 0o600); err != nil {
				t.Fatal(err)
			}
			rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
			if rc != 0 || doc["inbound_host_state"] != tc.want {
				t.Fatalf("rc=%d inbound_host_state=%v want=%v", rc, doc["inbound_host_state"], tc.want)
			}
		})
	}

	t.Run("refuse_outranks_hold_across_layers", func(t *testing.T) {
		env := newTargetTestEnv(t)
		if err := os.WriteFile(filepath.Join(env.targetCfg, "settings.json"), []byte(`{"crossSessionInbound":"hold"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		projClaude := filepath.Join(env.targetCwd, ".claude")
		if err := os.MkdirAll(projClaude, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projClaude, "settings.json"), []byte(`{"crossSessionInbound":"refuse"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		rc, doc, _ := env.run("--target-pid", strconv.Itoa(testTargetPID), "--mesh", testMeshID, "--json")
		if rc != 0 || doc["inbound_host_state"] != "refused_by_host" {
			t.Fatalf("rc=%d inbound_host_state=%v", rc, doc["inbound_host_state"])
		}
	})
}

func TestServerSpecCheckAndUnreadableVersion(t *testing.T) {
	const wantUnchecked = "a4sx couldn't check the server's version. Nothing was changed. Try again in a moment."
	if textTargetVersionUnchecked != wantUnchecked {
		t.Fatalf("textTargetVersionUnchecked = %q, want %q", textTargetVersionUnchecked, wantUnchecked)
	}
	if !strings.Contains(textTargetServerOld, "too old") {
		t.Fatalf("textTargetServerOld = %q, expected 'too old'", textTargetServerOld)
	}

	cases := []struct {
		name   string
		status int
		body   string
		want   serverSpecStatus
	}{
		{"404", 404, `{"error":{"code":"not_found"}}`, serverSpecUnreadable},
		{"500", 500, `{"error":{"code":"server_error"}}`, serverSpecUnreadable},
		{"invalid_json", 200, `{not-json`, serverSpecUnreadable},
		{"missing_protocol", 200, `{}`, serverSpecUnreadable},
		{"missing_version", 200, `{"protocol":{}}`, serverSpecUnreadable},
		{"bad_version", 200, `{"protocol":{"version":"unknown"}}`, serverSpecUnreadable},
		{"too_old", 200, `{"protocol":{"version":"0.12.27"}}`, serverSpecTooOld},
		{"exact_min", 200, `{"protocol":{"version":"0.12.28"}}`, serverSpecOK},
		{"newer", 200, `{"protocol":{"version":"0.12.29"}}`, serverSpecOK},
		{"newer_minor", 200, `{"protocol":{"version":"0.13.0"}}`, serverSpecOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/a4sx.json" {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			base := strings.TrimPrefix(strings.TrimPrefix(srv.URL, "http://"), "https://")
			got := serverSpecCheck(base, targetSpecMin)
			if got != tc.want {
				t.Fatalf("serverSpecCheck(%s) = %v, want %v", tc.name, got, tc.want)
			}
			wantAtLeast := tc.want == serverSpecOK
			if serverSpecAtLeast(base, targetSpecMin) != wantAtLeast {
				t.Fatalf("serverSpecAtLeast(%s) mismatch, want %v", tc.name, wantAtLeast)
			}
		})
	}

	t.Run("unreachable_server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		base := strings.TrimPrefix(strings.TrimPrefix(srv.URL, "http://"), "https://")
		srv.Close()
		if got := serverSpecCheck(base, targetSpecMin); got != serverSpecUnreadable {
			t.Fatalf("closed server = %v, want serverSpecUnreadable", got)
		}
	})
}
