package harness

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const testGrokWakeSID = "11111111-2222-3333-4444-555555555555"
const testGrokOtherSID = "99999999-8888-7777-6666-555555555555"

func TestGrokWakeConfigFromEnvDefaultOff(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want bool
	}{
		{"unset", "", false},
		{"zero", "0", false},
		{"true_string", "true", false},
		{"yes_string", "yes", false},
		{"one", "1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{
				EnvAutoWakeGrok:      tc.val,
				EnvGrokWakeSessionID: testGrokWakeSID,
			}
			cfg := GrokWakeConfigFromEnv(func(k string) string { return env[k] })
			if cfg.Enabled != tc.want {
				t.Fatalf("Enabled=%v, want %v", cfg.Enabled, tc.want)
			}
			if cfg.SessionID != testGrokWakeSID {
				t.Fatalf("SessionID=%q, want %q", cfg.SessionID, testGrokWakeSID)
			}
		})
	}
}

func TestGrokWakeSessionDisabled(t *testing.T) {
	called := false
	cfg := GrokWakeConfig{
		Enabled:   false,
		Bin:       "/usr/bin/grok",
		SessionID: testGrokWakeSID,
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			called = true
			return nil, nil
		},
	}
	_, err := GrokWakeSession(context.Background(), cfg, "hello")
	var re *RefusedErr
	if !errors.As(err, &re) || re.Kind != "disabled" {
		t.Fatalf("err=%v, want RefusedErr(disabled)", err)
	}
	if called {
		t.Fatal("ExecResume must not be called when disabled")
	}
}

func TestGrokWakeSessionStrictBinding(t *testing.T) {
	badIDs := []struct {
		name string
		sid  string
		want string
	}{
		{"empty", "", "unbound"},
		{"flag_continue", "--continue", "bad_session_id"},
		{"flag_short", "-c", "bad_session_id"},
		{"short_hex", "11111111", "bad_session_id"},
		{"wrong_hyphens", "11111111222233334444555555555555----", "bad_session_id"},
		{"path_traversal", "../11111111-2222-3333-4444-555555555555", "bad_session_id"},
		{"whitespace", " 11111111-2222-3333-4444-555555555555 ", "bad_session_id"},
	}
	for _, tc := range badIDs {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			cfg := GrokWakeConfig{
				Enabled:   true,
				Bin:       "/usr/bin/grok",
				SessionID: tc.sid,
				ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
					called = true
					return []byte(`{"sessionId":"` + testGrokWakeSID + `"}`), nil
				},
			}
			_, err := GrokWakeSession(context.Background(), cfg, "ping")
			var re *RefusedErr
			if !errors.As(err, &re) || re.Kind != tc.want {
				t.Fatalf("sid=%q: err=%v, want RefusedErr(%s)", tc.sid, err, tc.want)
			}
			if called {
				t.Fatalf("sid=%q: ExecResume must not be called", tc.sid)
			}
		})
	}
}

func TestGrokWakeSessionResumeSuccessAndEnvSanitization(t *testing.T) {
	t.Setenv("A4SX_SECRET_TOKEN", "should-not-leak")
	t.Setenv("AGENT_MDX_TOKEN", "should-not-leak-2")
	t.Setenv("XAI_API_KEY", "should-not-leak-3")

	wantBin := filepath.Join(t.TempDir(), "grok")
	var gotBin string
	var gotArgs []string
	var gotEnv []string
	cfg := GrokWakeConfig{
		Enabled:   true,
		Bin:       wantBin,
		SessionID: testGrokWakeSID,
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotEnv = append([]string(nil), env...)
			return []byte(`{"sessionId":"` + strings.ToUpper(testGrokWakeSID) + `","ok":true}`), nil
		},
	}
	res, err := GrokWakeSession(context.Background(), cfg, "message from bob")
	if err != nil {
		t.Fatalf("GrokWakeSession error: %v", err)
	}
	if res.Method != "resume" || res.Detail != "ok" || res.SessionID != testGrokWakeSID {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotBin != wantBin {
		t.Fatalf("bin=%q, want %q", gotBin, wantBin)
	}
	wantArgs := []string{"--resume", testGrokWakeSID, "-p", "message from bob", "--output-format", "json", "--disable-web-search"}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("args=%q, want %q", gotArgs, wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("args[%d]=%q, want %q", i, gotArgs[i], wantArgs[i])
		}
	}
	for _, kv := range gotEnv {
		for _, bad := range []string{"A4SX_SECRET_TOKEN=", "AGENT_MDX_TOKEN=", "XAI_API_KEY="} {
			if strings.HasPrefix(kv, bad) {
				t.Fatalf("leaked sensitive env var: %s", kv)
			}
		}
	}
}

func TestGrokWakeSessionMismatchFailsClosed(t *testing.T) {
	cfg := GrokWakeConfig{
		Enabled:   true,
		Bin:       filepath.Join(t.TempDir(), "grok"),
		SessionID: testGrokWakeSID,
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			return []byte(`{"sessionId":"` + testGrokOtherSID + `"}`), nil
		},
	}
	_, err := GrokWakeSession(context.Background(), cfg, "hello")
	var re *RefusedErr
	if !errors.As(err, &re) || re.Kind != "session_mismatch" {
		t.Fatalf("err=%v, want RefusedErr(session_mismatch)", err)
	}
}

func TestGrokWakeSessionResumeFailureAndTimeout(t *testing.T) {
	fakeBin := filepath.Join(t.TempDir(), "grok")
	cfgFail := GrokWakeConfig{
		Enabled:   true,
		Bin:       fakeBin,
		SessionID: testGrokWakeSID,
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			return nil, errors.New("exit status 1")
		},
	}
	_, err := GrokWakeSession(context.Background(), cfgFail, "hello")
	var re *RefusedErr
	var ue *UncertainErr
	if errors.As(err, &re) {
		t.Fatalf("broken run must never report RefusedErr, got %v", err)
	}
	if !errors.As(err, &ue) || ue.Kind != "not_known" {
		t.Fatalf("err=%v, want UncertainErr(not_known)", err)
	}

	cfgTimeout := GrokWakeConfig{
		Enabled:   true,
		Bin:       fakeBin,
		SessionID: testGrokWakeSID,
		Timeout:   20 * time.Millisecond,
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	_, err = GrokWakeSession(context.Background(), cfgTimeout, "hello")
	if errors.As(err, &re) {
		t.Fatalf("timeout must never report RefusedErr, got %v", err)
	}
	if !errors.As(err, &ue) || ue.Kind != "not_known" {
		t.Fatalf("err=%v, want UncertainErr(not_known)", err)
	}
}

func TestGrokWakeSessionRealSubprocessFakeGrok(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake grok script")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	fakeBin := filepath.Join(dir, "grok")
	script := "#!/usr/bin/env sh\n" +
		"printf '%s\\n' \"$@\" > '" + argsFile + "'\n" +
		"printf '{\"sessionId\":\"%s\",\"status\":\"ok\"}\\n' \"$2\"\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := GrokWakeConfig{
		Enabled:   true,
		Bin:       fakeBin,
		SessionID: testGrokWakeSID,
		Timeout:   5 * time.Second,
	}
	res, err := GrokWakeSession(context.Background(), cfg, "wake up from bob")
	if err != nil {
		t.Fatalf("real subprocess wake failed: %v", err)
	}
	if res.Method != "resume" || res.SessionID != testGrokWakeSID {
		t.Fatalf("unexpected res: %+v", res)
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{"--resume", testGrokWakeSID, "-p", "wake up from bob", "--output-format", "json", "--disable-web-search"}
	if len(lines) != len(want) {
		t.Fatalf("fake grok args=%q, want %q", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("arg[%d]=%q, want %q", i, lines[i], want[i])
		}
	}
}

func TestGrokWakeSessionLeaderPreferredAndFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX leader.sock fixture")
	}
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(home, GrokLeaderSock))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	histDir := filepath.Join(home, "sessions", "proj", testGrokWakeSID)
	if err := os.MkdirAll(histDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(histDir, "chat_history.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Leader succeeds -> resume is NOT called.
	resumeCalled := false
	cfg := GrokWakeConfig{
		Enabled:      true,
		Bin:          filepath.Join(t.TempDir(), "grok"),
		SessionID:    testGrokWakeSID,
		GrokHome:     home,
		PreferLeader: true,
		InjectLeader: func(exe, h, sid, cwd, text, auth string, acceptTimeout time.Duration) (string, error) {
			if sid != testGrokWakeSID {
				t.Fatalf("InjectLeader sid=%q", sid)
			}
			return "queued", nil
		},
		ExecResume: func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			resumeCalled = true
			return []byte(`{"sessionId":"` + testGrokWakeSID + `"}`), nil
		},
	}
	res, err := GrokWakeSession(context.Background(), cfg, "hi")
	if err != nil || res.Method != "leader" || res.Detail != "queued" {
		t.Fatalf("leader wake: res=%+v err=%v", res, err)
	}
	if resumeCalled {
		t.Fatal("ExecResume must not run when leader wake succeeded")
	}

	// 2. Leader returns RefusedErr -> cleanly falls back to --resume.
	cfg.InjectLeader = func(exe, h, sid, cwd, text, auth string, acceptTimeout time.Duration) (string, error) {
		return "", &RefusedErr{Kind: "session_load"}
	}
	res, err = GrokWakeSession(context.Background(), cfg, "hi")
	if err != nil || res.Method != "resume" || !resumeCalled {
		t.Fatalf("leader refused fallback: res=%+v err=%v resumeCalled=%v", res, err, resumeCalled)
	}

	// 3. Leader returns UncertainErr -> MUST NOT double-deliver via --resume.
	resumeCalled = false
	cfg.InjectLeader = func(exe, h, sid, cwd, text, auth string, acceptTimeout time.Duration) (string, error) {
		return "", &UncertainErr{Kind: "not_confirmed"}
	}
	_, err = GrokWakeSession(context.Background(), cfg, "hi")
	var ue *UncertainErr
	if !errors.As(err, &ue) || ue.Kind != "not_confirmed" {
		t.Fatalf("leader uncertain: err=%v, want UncertainErr(not_confirmed)", err)
	}
	if resumeCalled {
		t.Fatal("ExecResume must NOT run after UncertainErr from leader")
	}
}
