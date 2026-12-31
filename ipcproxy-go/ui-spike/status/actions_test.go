package status

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateCellName(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"cell01",
		"devlaptop-agy",
		"work.dev_1",
		"A1_b2.c3-d4",
		strings.Repeat("a", 64),
	}
	for _, name := range valid {
		if err := ValidateCellName(name); err != nil {
			t.Errorf("ValidateCellName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		" ",
		"--flag",
		"-c",
		".hidden",
		"_leading",
		"../etc/passwd",
		"a..b",
		"cell;rm -rf /",
		"cell && whoami",
		"cell | cat",
		"cell$(id)",
		"cell`id`",
		"cell with spaces",
		"cell\tname",
		"cell\nname",
		"cell/sub",
		`cell\sub`,
		"cell\x00null",
		"héllo",
		strings.Repeat("a", 65),
	}
	for _, name := range invalid {
		if err := ValidateCellName(name); err == nil {
			t.Errorf("ValidateCellName(%q) expected error, got nil", name)
		}
	}
}

func TestActionRunnerRejectsBadCellNamesWithoutRunningCommand(t *testing.T) {
	called := 0
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			called++
			return CommandOutput{}, nil
		},
	}

	badNames := []string{"--help", "-v", "cell;id", "../secret", "two words", "", "a..b"}
	for _, bad := range badNames {
		for _, res := range []ActionResult{
			runner.StopCell(context.Background(), bad),
			runner.AttachCell(context.Background(), bad, ""),
			runner.DiagnoseCell(context.Background(), bad),
		} {
			if res.OK || res.Status != ActionStatusError || res.Error == "" {
				t.Errorf("action %s(%q) should fail validation, got %+v", res.Action, bad, res)
			}
			if res.Cell != "" {
				t.Errorf("action %s(%q) should not echo invalid cell name, got %q", res.Action, bad, res.Cell)
			}
		}
	}
	if called != 0 {
		t.Fatalf("command runner must never be invoked for invalid cell names, called %d times", called)
	}
}

func TestActionRunnerValidCallsAndArgv(t *testing.T) {
	var gotArgs [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			cp := append([]string(nil), args...)
			gotArgs = append(gotArgs, cp)
			switch args[0] {
			case "mesh":
				return CommandOutput{Stdout: []byte("stopped cell01\n")}, nil
			case "cell":
				if args[1] == "attach" {
					return CommandOutput{Stdout: []byte(`{"cell":"cell01","state":"running","pid":4242}`)}, nil
				}
				return CommandOutput{Stdout: []byte("cell01: mesh up, 2 links (1 direct, 1 relay)\n")}, nil
			case "host-status":
				return CommandOutput{Stdout: []byte(`{"state":"running","version":"0.860.0","running_cells":3,"uptime":"2h15m"}`)}, nil
			case "update":
				return CommandOutput{Stdout: []byte("Updated a4sx to 0.861.0\n")}, nil
			default:
				return CommandOutput{}, errors.New("unexpected command")
			}
		},
	}

	rStop := runner.StopCell(context.Background(), "cell01")
	if !rStop.OK || rStop.Status != ActionStatusOK || rStop.Cell != "cell01" {
		t.Fatalf("StopCell failed: %+v", rStop)
	}

	rAttach := runner.AttachCell(context.Background(), "cell01", "")
	if !rAttach.OK || rAttach.Status != ActionStatusOK || rAttach.Data["state"] != "running" {
		t.Fatalf("AttachCell failed: %+v", rAttach)
	}
	if rAttach.Summary != "Cell cell01 is running" {
		t.Fatalf("unexpected AttachCell summary: %q", rAttach.Summary)
	}

	rDiag := runner.DiagnoseCell(context.Background(), "cell01")
	if !rDiag.OK || rDiag.Status != ActionStatusOK || !strings.Contains(rDiag.Output, "2 links") {
		t.Fatalf("DiagnoseCell failed: %+v", rDiag)
	}

	rHost := runner.HostStatus(context.Background())
	if !rHost.OK || rHost.Status != ActionStatusOK || rHost.Data["version"] != "0.860.0" {
		t.Fatalf("HostStatus failed: %+v", rHost)
	}
	if !strings.Contains(rHost.Summary, "orchestrator running") || !strings.Contains(rHost.Summary, "v0.860.0") || !strings.Contains(rHost.Summary, "3 cells") {
		t.Fatalf("unexpected HostStatus summary: %q", rHost.Summary)
	}

	rUpd := runner.RunUpdate(context.Background())
	if !rUpd.OK || rUpd.Status != ActionStatusOK {
		t.Fatalf("RunUpdate failed: %+v", rUpd)
	}

	wantArgs := [][]string{
		{"mesh", "cell", "stop", "cell01"},
		{"cell", "attach", "--as", "cell01", "--json"},
		{"cell", "diagnose", "--cell", "cell01"},
		{"host-status", "--json"},
		{"update"},
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, wantArgs)
	}
}

func TestActionRunnerSecretAndURLFragmentRedaction(t *testing.T) {
	secrets := []string{
		"super_secret_bearer_9999",
		"secret_query_tok_777",
		"secret_code_888",
		"fragment_must_vanish",
		"pair_magic_secret",
		"dbpass123",
		"a4sx_tok_topsecretvalue123",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"CELL_KEY_RAW_SECRET",
		"PAIR-9999-SECRET",
		"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC",
	}

	rawDiag := strings.Join([]string{
		"\x1b[32mcell01 ok\x1b[0m",
		"Authorization: Bearer super_secret_bearer_9999",
		"docs: https://a4sx.crossvault.de/docs",
		"signin: https://alice:dbpass123@a4sx.crossvault.de/auth?token=secret_query_tok_777&code=secret_code_888&view=ok#fragment_must_vanish",
		"pair: https://a4sx.crossvault.de/pair/pair_magic_secret#fragment_must_vanish",
		"env: A4SX_TOKEN=a4sx_tok_topsecretvalue123",
		"jwt: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		`json: {"cell":"cell01","cell_key":"CELL_KEY_RAW_SECRET","pairing_code":"PAIR-9999-SECRET"}`,
		"-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC\n-----END PRIVATE KEY-----",
	}, "\n")

	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			if args[0] == "cell" && args[1] == "diagnose" {
				return CommandOutput{Stdout: []byte(rawDiag)}, nil
			}
			if args[0] == "cell" && args[1] == "attach" {
				return CommandOutput{Stdout: []byte(`{
					"cell": "cell01",
					"state": "running",
					"token": "super_secret_bearer_9999",
					"cell_key": "CELL_KEY_RAW_SECRET",
					"pairing_code": "PAIR-9999-SECRET",
					"sign_in_url": "https://a4sx.crossvault.de/signin/pair_magic_secret#fragment_must_vanish",
					"nested": {"note": "Bearer a4sx_tok_topsecretvalue123", "url": "https://a4sx.crossvault.de/status#fragment_must_vanish"}
				}`)}, nil
			}
			return CommandOutput{}, nil
		},
	}

	diagRes := runner.DiagnoseCell(context.Background(), "cell01")
	if !diagRes.OK {
		t.Fatalf("DiagnoseCell failed: %+v", diagRes)
	}
	if strings.Contains(diagRes.Output, "\x1b[") {
		t.Fatalf("ANSI escape codes were not stripped: %q", diagRes.Output)
	}
	if !strings.Contains(diagRes.Output, "https://a4sx.crossvault.de/docs") {
		t.Fatalf("benign URL should be preserved, got:\n%s", diagRes.Output)
	}
	for _, sec := range secrets {
		if strings.Contains(diagRes.Output, sec) {
			t.Errorf("secret %q leaked into DiagnoseCell output:\n%s", sec, diagRes.Output)
		}
	}

	attachRes := runner.AttachCell(context.Background(), "cell01", "")
	if !attachRes.OK {
		t.Fatalf("AttachCell failed: %+v", attachRes)
	}
	serialized, err := json.Marshal(attachRes)
	if err != nil {
		t.Fatalf("marshal attachRes: %v", err)
	}
	for _, sec := range secrets {
		if strings.Contains(string(serialized), sec) {
			t.Errorf("secret %q leaked into serialized AttachCell JSON:\n%s", sec, string(serialized))
		}
	}
	if attachRes.Data["cell"] != "cell01" || attachRes.Data["state"] != "running" {
		t.Fatalf("benign fields should remain intact, got %+v", attachRes.Data)
	}
}

func TestActionRunnerOutputTruncation(t *testing.T) {
	runner := &ActionRunner{
		CLI:            Amdx{Bin: "fake"},
		MaxOutputBytes: 120,
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{Stdout: []byte(strings.Repeat("line-of-diagnostic-text\n", 40))}, nil
		},
	}
	res := runner.DiagnoseCell(context.Background(), "cell01")
	if !res.OK {
		t.Fatalf("expected ok, got %+v", res)
	}
	if len(res.Output) > 120 || !strings.Contains(res.Output, "output truncated") {
		t.Fatalf("expected truncated output <= 120 bytes, got len=%d: %q", len(res.Output), res.Output)
	}
}

func TestActionRunnerTimeoutAndCancellation(t *testing.T) {
	t.Run("default_timeout", func(t *testing.T) {
		runner := &ActionRunner{
			CLI:            Amdx{Bin: "fake"},
			DefaultTimeout: 40 * time.Millisecond,
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				<-ctx.Done()
				return CommandOutput{}, ctx.Err()
			},
		}
		res := runner.StopCell(context.Background(), "cell01")
		if res.OK || res.Status != ActionStatusTimeout {
			t.Fatalf("expected timeout result, got %+v", res)
		}
		att := runner.AttachCell(context.Background(), "cell01", "")
		if att.OK || att.Status != ActionStatusTimeout || att.Summary != "Starting cell cell01 timed out" {
			t.Fatalf("expected AttachCell timeout summary, got %+v", att)
		}
	})

	t.Run("caller_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{}, ctx.Err()
			},
		}
		res := runner.DiagnoseCell(ctx, "cell01")
		if res.OK || res.Status != ActionStatusCancelled {
			t.Fatalf("expected cancelled result, got %+v", res)
		}
	})
}

func TestActionRunnerMissingCLI(t *testing.T) {
	// Zero-value Amdx without RunCmd override never touches host binaries and returns unavailable cleanly.
	runner := NewActionRunner(Amdx{})
	runner.InstallDir = filepath.Join(t.TempDir(), "no-install")
	for _, res := range []ActionResult{
		runner.StopCell(context.Background(), "cell01"),
		runner.AttachCell(context.Background(), "cell01", ""),
		runner.DiagnoseCell(context.Background(), "cell01"),
		runner.HostStatus(context.Background()),
		runner.RunUpdate(context.Background()),
		runner.StartLogin(context.Background(), nil),
		runner.Logout(context.Background()),
	} {
		if res.OK || res.Status != ActionStatusUnavailable || !res.Unavailable {
			t.Errorf("action %s with missing CLI expected unavailable, got %+v", res.Action, res)
		}
		if res.Error != ErrCLINotFound.Error() {
			t.Errorf("action %s expected ErrCLINotFound %q, got %q", res.Action, ErrCLINotFound.Error(), res.Error)
		}
	}

	// Direct Amdx.Run with missing CLI also returns the stamped verbatim message.
	if _, err := (Amdx{}).Run(time.Second, "mesh", "me", "--json"); err == nil || err.Error() != "a4sx isn't installed on this computer, or this app can't find it. Install a4sx, or set A4SX_CLI_BIN to its path." {
		t.Fatalf("Amdx.Run missing CLI error mismatch: %v", err)
	}

	// Runner returning exec.ErrNotFound also maps to unavailable.
	runnerNotFound := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{}, exec.ErrNotFound
		},
	}
	res := runnerNotFound.HostStatus(context.Background())
	if res.OK || res.Status != ActionStatusUnavailable || !res.Unavailable {
		t.Fatalf("expected exec.ErrNotFound to map to unavailable, got %+v", res)
	}
}

func TestHostStatusOlderCLIGracefulUnavailable(t *testing.T) {
	cases := []struct {
		name           string
		output         CommandOutput
		err            error
		wantStatus     string
		wantUnavail    bool
		wantNoUpdate   bool
	}{
		{
			name:        "go_unknown_command",
			output:      CommandOutput{Stderr: []byte(`Error: unknown command "host-status" for "a4sx"`), ExitCode: 1},
			err:         errors.New("exit status 1"),
			wantStatus:  ActionStatusUnavailable,
			wantUnavail: true,
		},
		{
			name:        "python_argparse_invalid_choice",
			output:      CommandOutput{Stderr: []byte(`amdx.py: error: argument cmd: invalid choice: 'host-status'`), ExitCode: 2},
			err:         errors.New("exit status 2"),
			wantStatus:  ActionStatusUnavailable,
			wantUnavail: true,
		},
		{
			name:         "json_orchestrator_unavailable",
			output:       CommandOutput{Stdout: []byte(`{"v":1,"error":{"code":"unavailable","message":"orchestrator not running"}}`), ExitCode: 0},
			err:          nil,
			wantStatus:   ActionStatusNotSetUp,
			wantUnavail:  false,
			wantNoUpdate: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &ActionRunner{
				CLI: Amdx{Bin: "fake"},
				RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
					return tc.output, tc.err
				},
			}
			res := runner.HostStatus(context.Background())
			if res.OK || res.Status != tc.wantStatus || res.Unavailable != tc.wantUnavail {
				t.Fatalf("expected status=%s unavail=%v, got %+v", tc.wantStatus, tc.wantUnavail, res)
			}
			if tc.wantNoUpdate && strings.Contains(strings.ToLower(res.Summary), "update a4sx") {
				t.Fatalf("expected neutral not_set_up summary without Update a4sx, got %q", res.Summary)
			}
		})
	}
}

func TestRunUpdateGracefulStates(t *testing.T) {
	t.Run("platform_not_served", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{
					Stderr:   []byte("update check: ErrPlatformNotServed (windows/arm64)"),
					ExitCode: 1,
				}, errors.New("exit status 1")
			},
		}
		res := runner.RunUpdate(context.Background())
		if !res.OK || res.Status != ActionStatusNotServed || !res.Unavailable {
			t.Fatalf("expected graceful not_served state, got %+v", res)
		}
	})

	t.Run("already_up_to_date", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte("a4sx 0.860.0 is already up-to-date\n")}, nil
			},
		}
		res := runner.RunUpdate(context.Background())
		if !res.OK || res.Status != ActionStatusUpToDate {
			t.Fatalf("expected up_to_date state, got %+v", res)
		}

		// Python `a4sx update` printing `X -> X` (identical before/after version) must also be up_to_date.
		runnerSame := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte("a4sx updated: 0.59.193 -> 0.59.193 (no change)\n")}, nil
			},
		}
		resSame := runnerSame.RunUpdate(context.Background())
		if !resSame.OK || resSame.Status != ActionStatusUpToDate || resSame.Summary != "Already up to date" {
			t.Fatalf("expected identical version arrow X -> X to be up_to_date, got %+v", resSame)
		}
	})

	t.Run("attach_json_error_envelope", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{
					Stdout: []byte(`{"v":1,"error":{"code":"not_signed_in","message":"please sign in first"}}`),
				}, nil
			},
		}
		res := runner.AttachCell(context.Background(), "cell01", "")
		if res.OK || res.Status != ActionStatusError || !strings.Contains(res.Error, "please sign in first") || res.Summary != "Couldn't start cell cell01" {
			t.Fatalf("expected JSON error envelope failure, got %+v", res)
		}
	})
}

func TestExtractPairingCode(t *testing.T) {
	if got := ExtractPairingCode("      ABCD-EFGH"); got != "ABCD-EFGH" {
		t.Fatalf("standalone code mismatch: got %q", got)
	}
	if got := ExtractPairingCode("  still waiting… — approve the code K7M2-P9Q4"); got != "K7M2-P9Q4" {
		t.Fatalf("keyword code mismatch: got %q", got)
	}
	if got := ExtractPairingCode("https://session-exchange.com/auth/cli?code=ABCD-EFGH#clm_123456"); got != "" {
		t.Fatalf("must not extract pairing code from URL, got %q", got)
	}
	if got := ExtractPairingCode("2026-1219"); got != "" {
		t.Fatalf("must not treat numeric date as pairing code, got %q", got)
	}
}

func TestStartLoginStreamsPairingCodeAndScrubsSecrets(t *testing.T) {
	secrets := []string{
		"clm_secret_poll_12345",
		"clm_secret_fragment_999",
		"ge_sess_secret987654321",
		"a4sx_mpc_supersecret123",
	}
	lines := []string{
		"signing in to https://session-exchange.com",
		"Open this URL in your browser and sign in:",
		"  https://session-exchange.com/auth/cli?code=clm_secret_poll_12345#clm_secret_fragment_999",
		"On the approval page, confirm this code matches (anti-phishing check):",
		"      ABCD-EFGH",
		"waiting for you to sign in and approve in the browser...",
		"debug: Bearer ge_sess_secret987654321 a4sx_mpc_supersecret123",
		"signed in as alice@example.com.",
	}

	var gotArgs []string
	var updates []LoginState
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunStreamCmd: func(ctx context.Context, args []string, onLine func(string)) (CommandOutput, error) {
			gotArgs = append([]string(nil), args...)
			for _, ln := range lines {
				if onLine != nil {
					onLine(ln)
				}
			}
			return CommandOutput{Stdout: []byte(strings.Join(lines, "\n") + "\n")}, nil
		},
	}

	res := runner.StartLogin(context.Background(), func(st LoginState) {
		updates = append(updates, st)
	})
	if !reflect.DeepEqual(gotArgs, []string{"login"}) {
		t.Fatalf("unexpected login argv: %#v", gotArgs)
	}
	if !res.OK || res.Status != ActionStatusOK || res.Summary != "Signed in as alice@example.com" {
		t.Fatalf("unexpected StartLogin result: %+v", res)
	}
	if res.Data["pairing_code"] != "ABCD-EFGH" {
		t.Fatalf("expected pairing_code ABCD-EFGH preserved, got %+v", res.Data)
	}
	if !strings.Contains(res.Output, "ABCD-EFGH") {
		t.Fatalf("expected pairing code preserved in output, got:\n%s", res.Output)
	}
	if len(updates) == 0 || updates[len(updates)-1].PairingCode != "ABCD-EFGH" {
		t.Fatalf("expected streaming LoginState update with pairing code, got %+v", updates)
	}

	rawRes, _ := json.Marshal(res)
	rawUpdates, _ := json.Marshal(updates)
	for _, sec := range secrets {
		if strings.Contains(string(rawRes), sec) {
			t.Errorf("secret %q leaked into StartLogin result: %s", sec, string(rawRes))
		}
		if strings.Contains(string(rawUpdates), sec) {
			t.Errorf("secret %q leaked into streamed LoginState: %s", sec, string(rawUpdates))
		}
	}
}

func TestStartLoginNoBrowserEnv(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want string
	}{
		{"empty", "", TextOpenedBrowserWaitingForYouTo},
		{"zero", "0", TextOpenedBrowserWaitingForYouTo},
		{"false", "false", TextOpenedBrowserWaitingForYouTo},
		{"FALSE_padded", "  FALSE  ", TextOpenedBrowserWaitingForYouTo},
		{"one", "1", TextApproveSignInInYourBrowser},
		{"true", "true", TextApproveSignInInYourBrowser},
		{"yes_padded", "  yes  ", TextApproveSignInInYourBrowser},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("A4SX_NO_BROWSER", tc.val)
			var last LoginState
			runner := &ActionRunner{
				CLI: Amdx{Bin: "fake"},
				RunStreamCmd: func(ctx context.Context, args []string, onLine func(string)) (CommandOutput, error) {
					const line = "waiting for you to sign in"
					if onLine != nil {
						onLine(line)
					}
					return CommandOutput{Stdout: []byte(line + "\n")}, nil
				},
			}
			_ = runner.StartLogin(context.Background(), func(st LoginState) {
				last = st
			})
			if last.Summary != tc.want {
				t.Fatalf("A4SX_NO_BROWSER=%q: Summary = %q, want %q", tc.val, last.Summary, tc.want)
			}
		})
	}
}

func TestStartLoginCancelTimeoutAndLogout(t *testing.T) {
	t.Run("login_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunStreamCmd: func(ctx context.Context, args []string, onLine func(string)) (CommandOutput, error) {
				cancel()
				<-ctx.Done()
				return CommandOutput{}, ctx.Err()
			},
		}
		res := runner.StartLogin(ctx, nil)
		if res.OK || res.Status != ActionStatusCancelled || res.Summary != "Sign-in cancelled" {
			t.Fatalf("expected cancelled login, got %+v", res)
		}
	})

	t.Run("login_timeout", func(t *testing.T) {
		runner := &ActionRunner{
			CLI:          Amdx{Bin: "fake"},
			LoginTimeout: 40 * time.Millisecond,
			RunStreamCmd: func(ctx context.Context, args []string, onLine func(string)) (CommandOutput, error) {
				<-ctx.Done()
				return CommandOutput{}, ctx.Err()
			},
		}
		res := runner.StartLogin(context.Background(), nil)
		if res.OK || res.Status != ActionStatusTimeout || res.Summary != "Sign-in timed out" {
			t.Fatalf("expected timed out login, got %+v", res)
		}
	})

	t.Run("logout_ok_and_already_signed_out", func(t *testing.T) {
		var gotArgs []string
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				gotArgs = append([]string(nil), args...)
				return CommandOutput{Stdout: []byte("signed out on session-exchange.com (ge_sess_secret123456)\n")}, nil
			},
		}
		res := runner.Logout(context.Background())
		if !reflect.DeepEqual(gotArgs, []string{"logout"}) || !res.OK || res.Summary != "Signed out of a4sx" {
			t.Fatalf("unexpected Logout result: args=%#v res=%+v", gotArgs, res)
		}
		if strings.Contains(res.Output, "ge_sess_secret123456") {
			t.Fatalf("session token leaked into Logout output: %q", res.Output)
		}

		runner2 := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte("not signed in here — no stored a4sx credential to remove.\n")}, nil
			},
		}
		res2 := runner2.Logout(context.Background())
		if !res2.OK || res2.Summary != "Already signed out" {
			t.Fatalf("unexpected already-signed-out Logout result: %+v", res2)
		}
	})
}

func TestUpdateChecker15MinTTLCacheAndParsing(t *testing.T) {
	now := time.Date(2026, 12, 19, 16, 0, 0, 0, time.UTC)
	var checkCalls int

	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			if len(args) == 1 && args[0] == "--version" {
				return CommandOutput{Stdout: []byte("a4sx v0.860.0\n")}, nil
			}
			checkCalls++
			if checkCalls == 1 {
				return CommandOutput{Stdout: []byte(`{"available":true,"current_version":"0.860.0","latest_version":"0.861.0"}`)}, nil
			}
			return CommandOutput{Stdout: []byte("update available: 0.860.0 -> 0.862.0\n")}, nil
		},
	}

	checker := &UpdateChecker{
		Runner: runner,
		TTL:    UpdateCheckTTL,
		Now:    func() time.Time { return now },
	}

	s1 := checker.Get(context.Background(), false)
	if !s1.Available || s1.CurrentVersion != "0.860.0" || s1.LatestVersion != "0.861.0" || checkCalls != 1 {
		t.Fatalf("unexpected initial UpdateState: %+v (calls=%d)", s1, checkCalls)
	}

	// Within 15-min TTL: hits cache cleanly without re-running CLI.
	now = now.Add(14*time.Minute + 59*time.Second)
	s2 := checker.Get(context.Background(), false)
	if checkCalls != 1 || s2.LatestVersion != "0.861.0" {
		t.Fatalf("expected 15-min cache hit, got calls=%d state=%+v", checkCalls, s2)
	}

	// Past 15-min TTL: re-checks and parses plain text version arrow cleanly.
	now = now.Add(2 * time.Second)
	s3 := checker.Get(context.Background(), false)
	if checkCalls != 2 || !s3.Available || s3.LatestVersion != "0.862.0" {
		t.Fatalf("expected refresh after TTL expiry, got calls=%d state=%+v", checkCalls, s3)
	}

	// Graceful no-op when offline or CLI missing / unsupported flag.
	offlineRunner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			return CommandOutput{Stderr: []byte("unknown flag: --check")}, errors.New("exit status 2")
		},
	}
	if off := offlineRunner.CheckUpdate(context.Background()); off.Available {
		t.Fatalf("unsupported --check must report Available=false, got %+v", off)
	}
}

func TestAttachToMeshValidationArgvAndRedaction(t *testing.T) {
	var gotArgs [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			return CommandOutput{
				Stdout: []byte(`{"cell":"work-cell","claim_url":"https://a4sx.crossvault.de/claim/tok_secret_1#clm_secret_frag","token":"ge_sess_secret_999","next":"confirm ABCD-EFGH"}`),
			}, nil
		},
	}

	// Rejects bad mesh IDs and bad optional cell names without calling runner.
	for _, bad := range []struct{ mesh, cell string }{
		{"", ""},
		{"not-a-mesh", ""},
		{"msh_", ""},
		{"msh_abc;id", ""},
		{"--flag", ""},
		{"msh_abc123", "--bad"},
		{"msh_abc123", "../escape"},
	} {
		if res := runner.AttachToMesh(context.Background(), bad.mesh, bad.cell); res.OK {
			t.Errorf("AttachToMesh(%q, %q) should have failed validation, got %+v", bad.mesh, bad.cell, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("runner must not be called for invalid AttachToMesh args, got %#v", gotArgs)
	}

	// Valid without optional cell name.
	r1 := runner.AttachToMesh(context.Background(), "msh_abc123", "")
	if !r1.OK || r1.Status != ActionStatusOK {
		t.Fatalf("AttachToMesh without name failed: %+v", r1)
	}
	// Valid with optional cell name.
	r2 := runner.AttachToMesh(context.Background(), "msh_abc123", "work-cell")
	if !r2.OK || r2.Cell != "work-cell" || r2.Data["confirmation_code"] != "ABCD-EFGH" {
		t.Fatalf("AttachToMesh with name failed: %+v", r2)
	}

	wantArgs := [][]string{
		{"cell", "attach", "--mesh", "msh_abc123", "--json"},
		{"cell", "attach", "--mesh", "msh_abc123", "--as", "work-cell", "--json"},
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("AttachToMesh argv mismatch:\n got: %#v\nwant: %#v", gotArgs, wantArgs)
	}

	raw, _ := json.Marshal(r2)
	for _, sec := range []string{"clm_secret_frag", "ge_sess_secret_999", "tok_secret_1"} {
		if strings.Contains(string(raw), sec) {
			t.Errorf("secret %q leaked into AttachToMesh result: %s", sec, string(raw))
		}
	}
}

func TestOpenFolderCellStateFolderAndOpenURL(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(filePath, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "agents", "cell01", "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var openedDirs []string
	var openedURLs []string
	runner := &ActionRunner{
		A4SXDir: dir,
		OpenFolderFn: func(d string) error {
			openedDirs = append(openedDirs, d)
			return nil
		},
		OpenURLFn: func(u string) error {
			openedURLs = append(openedURLs, u)
			return nil
		},
	}

	// Valid existing directory passes.
	if res := runner.OpenFolder(dir); !res.OK {
		t.Fatalf("OpenFolder(valid dir) failed: %+v", res)
	}
	// Valid cell state folder passes.
	if res := runner.OpenCellStateFolder("cell01"); !res.OK {
		t.Fatalf("OpenCellStateFolder(cell01) failed: %+v", res)
	}
	if !reflect.DeepEqual(openedDirs, []string{filepath.Clean(dir), filepath.Clean(stateDir)}) {
		t.Fatalf("unexpected openedDirs: %#v", openedDirs)
	}

	// Unsafe / missing / non-directory paths are refused without calling OpenFolderFn.
	for _, bad := range []string{"", "relative/dir", "../escape", filePath, filepath.Join(dir, "missing"), "https://example.com", "--flag", dir + "\nwhoami"} {
		if res := runner.OpenFolder(bad); res.OK {
			t.Errorf("OpenFolder(%q) must fail, got %+v", bad, res)
		}
	}
	if res := runner.OpenCellStateFolder("../evil"); res.OK {
		t.Fatalf("OpenCellStateFolder(../evil) must fail")
	}
	if len(openedDirs) != 2 {
		t.Fatalf("invalid folder paths must never invoke OpenFolderFn, got %#v", openedDirs)
	}

	// OpenURL accepts only clean https:// URLs.
	if res := runner.OpenURL("https://a4sx.crossvault.de/meshes/m/msh_123"); !res.OK {
		t.Fatalf("OpenURL(https) failed: %+v", res)
	}
	for _, badURL := range []string{"", "http://a4sx.crossvault.de/", "file:///C:/Windows", "javascript:alert(1)", "https://user:pass@example.com/", "https://example.com/a b"} {
		if res := runner.OpenURL(badURL); res.OK {
			t.Errorf("OpenURL(%q) must fail, got %+v", badURL, res)
		}
	}
	if !reflect.DeepEqual(openedURLs, []string{"https://a4sx.crossvault.de/meshes/m/msh_123"}) {
		t.Fatalf("unexpected openedURLs: %#v", openedURLs)
	}
}

func TestHostStatusRealOrchestratorSchema(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantSub []string
	}{
		{
			name:    "running_with_targets",
			payload: `{"v":1,"ok":true,"orchestrator_running":true,"journal":{"v":1,"state":"idle","attempts":0,"max_attempts":3},"snapshot":{"running":true,"draining":false,"targets":[{"instance_id":"ins_1","cell_name":"cell01","state":"healthy","local_healthy":true},{"instance_id":"ins_2","cell_name":"cell02","state":"stopped_by_user","local_healthy":false}]}}`,
			wantSub: []string{"orchestrator running", "2 cells (1 healthy)"},
		},
		{
			name:    "stopped_with_zero_targets",
			payload: `{"v":1,"ok":true,"orchestrator_running":false,"journal":{"v":1,"state":"idle"},"snapshot":{"running":false,"draining":false,"targets":[]}}`,
			wantSub: []string{"orchestrator stopped", "0 cells"},
		},
		{
			name:    "draining_with_verifying_journal",
			payload: `{"v":1,"ok":true,"orchestrator_running":true,"journal":{"v":1,"state":"verifying","target_version":"0.890.0","attempts":1,"max_attempts":3},"snapshot":{"running":true,"draining":true,"targets":[{"instance_id":"ins_1","cell_name":"cell01","state":"healthy","local_healthy":true}]}}`,
			wantSub: []string{"orchestrator draining", "journal verifying", "target v0.890.0", "1 cell (1 healthy)"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &ActionRunner{
				CLI: Amdx{Bin: "fake"},
				RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
					return CommandOutput{Stdout: []byte(tc.payload)}, nil
				},
			}
			res := runner.HostStatus(context.Background())
			if !res.OK || res.Status != ActionStatusOK {
				t.Fatalf("HostStatus failed: %+v", res)
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(res.Summary, sub) {
					t.Errorf("summary %q missing %q", res.Summary, sub)
				}
			}
		})
	}
}

func TestCheckUpdateVersionReportingAndW5RefusalStates(t *testing.T) {
	t.Run("up_to_date_reports_cli_version", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				if len(args) == 1 && args[0] == "--version" {
					return CommandOutput{Stdout: []byte("a4sx 0.59.195  (server 0.59.195)\n")}, nil
				}
				return CommandOutput{Stdout: []byte("Already up to date\n")}, nil
			},
		}
		st := runner.CheckUpdate(context.Background())
		if st.Available {
			t.Fatalf("expected Available=false, got %+v", st)
		}
		if st.CLIVersion != "0.59.195" || st.CurrentVersion != "0.59.195" {
			t.Fatalf("expected CLIVersion=0.59.195, got %+v", st)
		}
		if !st.SelfUpdateSupported {
			t.Fatalf("expected SelfUpdateSupported=true when up-to-date check succeeds, got %+v", st)
		}
		if st.DownloadURL != DefaultDownloadPageURL {
			t.Fatalf("DownloadURL = %q, want %q", st.DownloadURL, DefaultDownloadPageURL)
		}
	})

	t.Run("w5_refused_with_newer_server_version_in_version_output", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				if len(args) == 1 && args[0] == "--version" {
					return CommandOutput{Stdout: []byte("a4sx 0.59.195  (server 0.59.196)\n")}, nil
				}
				return CommandOutput{
					Stderr:   []byte("a4sx: update refused: no signed native a4sx update archive is served for windows-x64 yet. Nothing was changed.\n"),
					ExitCode: 1,
				}, errors.New("exit status 1")
			},
		}
		st := runner.CheckUpdate(context.Background())
		if !st.Available || st.LatestVersion != "0.59.196" || st.CLIVersion != "0.59.195" {
			t.Fatalf("expected W5 refused update state with latest=0.59.196, got %+v", st)
		}
		if st.SelfUpdateSupported {
			t.Fatalf("expected SelfUpdateSupported=false on W5 refusal, got %+v", st)
		}
		if st.SelfUpdateReason != "Self-update is unavailable" {
			t.Fatalf("SelfUpdateReason = %q, want %q", st.SelfUpdateReason, "Self-update is unavailable")
		}
		if st.DownloadURL != DefaultDownloadPageURL || strings.Contains(st.DownloadURL, "a4sx.dev") {
			t.Fatalf("unexpected DownloadURL: %q", st.DownloadURL)
		}
	})

	t.Run("w5_refused_json_enforces_strict_download_host_allowlist", func(t *testing.T) {
		for _, badURL := range []string{
			"https://a4sx.dev/download",
			"https://evil.example/download",
			"https://evil-session-exchange.com/download",
			"http://session-exchange.com/download",
			"https://user:pass@session-exchange.com/download",
		} {
			runner := &ActionRunner{
				CLI: Amdx{Bin: "fake"},
				RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
					if len(args) == 1 && args[0] == "--version" {
						return CommandOutput{Stdout: []byte("a4sx 0.59.195\n")}, nil
					}
					return CommandOutput{
						Stdout: []byte(`{"available":true,"current_version":"0.59.195","latest_version":"0.59.197","self_update_supported":false,"download_url":"` + badURL + `"}`),
					}, nil
				},
			}
			st := runner.CheckUpdate(context.Background())
			if !st.Available || st.SelfUpdateSupported || st.LatestVersion != "0.59.197" {
				t.Fatalf("expected refused update state for %q, got %+v", badURL, st)
			}
			if st.DownloadURL != DefaultDownloadPageURL {
				t.Fatalf("disallowed URL %q must fall back to %q, got %q", badURL, DefaultDownloadPageURL, st.DownloadURL)
			}
		}

		// Allowed session-exchange.com / subdomain HTTPS URLs are preserved.
		for _, goodURL := range []string{
			"https://session-exchange.com/download",
			"https://www.session-exchange.com/download",
		} {
			if got := safeDownloadURL(goodURL); got != goodURL {
				t.Fatalf("safeDownloadURL(%q) = %q, want %q", goodURL, got, goodURL)
			}
		}
	})

	t.Run("supported_self_update_json", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				if len(args) == 1 && args[0] == "--version" {
					return CommandOutput{Stdout: []byte("a4sx 0.860.0\n")}, nil
				}
				return CommandOutput{
					Stdout: []byte(`{"available":true,"current_version":"0.860.0","latest_version":"0.861.0","self_update_supported":true}`),
				}, nil
			},
		}
		st := runner.CheckUpdate(context.Background())
		if !st.Available || !st.SelfUpdateSupported || st.LatestVersion != "0.861.0" || st.CLIVersion != "0.860.0" {
			t.Fatalf("expected supported update state, got %+v", st)
		}
	})

	t.Run("run_update_w5_platform_not_served_text", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{
					Stderr:   []byte("a4sx: update refused: no signed native a4sx update archive is served for windows-x64 yet. Nothing was changed.\n"),
					ExitCode: 1,
				}, errors.New("exit status 1")
			},
		}
		res := runner.RunUpdate(context.Background())
		if !res.OK || res.Status != ActionStatusNotServed || !res.Unavailable {
			t.Fatalf("expected not_served result for W5 refusal, got %+v", res)
		}
	})
}

func TestExtractJSONErrorMessage(t *testing.T) {
	cases := []struct {
		name   string
		parsed map[string]any
		want   string
	}{
		{
			name:   "nil map",
			parsed: nil,
			want:   "",
		},
		{
			name:   "error string",
			parsed: map[string]any{"error": "cell already bound"},
			want:   "cell already bound",
		},
		{
			name:   "nested error message",
			parsed: map[string]any{"error": map[string]any{"message": "mesh not found"}},
			want:   "mesh not found",
		},
		{
			name:   "say single line",
			parsed: map[string]any{"v": float64(1), "state": "failed", "say": []any{"PID 44788 is not a live Claude Code session"}},
			want:   "PID 44788 is not a live Claude Code session",
		},
		{
			name:   "say multiple lines joined",
			parsed: map[string]any{"v": float64(1), "state": "failed", "say": []any{"PID 44788 is not a live Claude Code session.", "Nothing was changed."}},
			want:   "PID 44788 is not a live Claude Code session. Nothing was changed.",
		},
		{
			name:   "say scrubs pairing secrets",
			parsed: map[string]any{"say": []any{"failed with code: ONE_TIME_RAW_SECRET_555 and a4sx_mcc_secret_cell_code_999"}},
			want:   "failed with code: [REDACTED] and [REDACTED]",
		},
		{
			name:   "message string",
			parsed: map[string]any{"state": "failed", "message": "handshake rejected"},
			want:   "handshake rejected",
		},
		{
			name:   "no error fields",
			parsed: map[string]any{"v": float64(1), "state": "failed"},
			want:   "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractJSONErrorMessage(tc.parsed); got != tc.want {
				t.Errorf("extractJSONErrorMessage() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAttachCellAndAttachToMeshFailedJSONSayError(t *testing.T) {
	const failedSayJSON = `{"v":1,"state":"failed","say":["PID 44788 is not a live Claude Code session"]}`
	const wantMsg = "PID 44788 is not a live Claude Code session"

	t.Run("AttachCell_extracts_say_error", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(failedSayJSON), ExitCode: 1}, errors.New("exit status 1")
			},
		}
		res := runner.AttachCell(context.Background(), "cell01", "")
		if res.OK || res.Status != ActionStatusError {
			t.Fatalf("expected error result, got %+v", res)
		}
		if res.Error != wantMsg {
			t.Fatalf("AttachCell res.Error = %q, want %q", res.Error, wantMsg)
		}
	})

	t.Run("AttachToMesh_extracts_say_error", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(failedSayJSON), ExitCode: 1}, errors.New("exit status 1")
			},
		}
		res := runner.AttachToMesh(context.Background(), "msh_abc1", "cell01")
		if res.OK || res.Status != ActionStatusError {
			t.Fatalf("expected error result, got %+v", res)
		}
		if res.Error != wantMsg {
			t.Fatalf("AttachToMesh res.Error = %q, want %q", res.Error, wantMsg)
		}
	})

	t.Run("never_falls_back_to_opening_brace", func(t *testing.T) {
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(`{"v":1,"state":"failed"}`), ExitCode: 1}, errors.New("exit status 1")
			},
		}
		for _, res := range []ActionResult{
			runner.AttachCell(context.Background(), "cell01", ""),
			runner.AttachToMesh(context.Background(), "msh_abc1", "cell01"),
		} {
			if res.OK || res.Status != ActionStatusError {
				t.Fatalf("%s expected error result, got %+v", res.Action, res)
			}
			if res.Error == "{" || res.Error == "[" || res.Error == "" {
				t.Fatalf("%s res.Error must not be bare JSON brace or empty, got %q", res.Action, res.Error)
			}
		}
	})
}

func TestAttachToMeshAndAttachCellApproveInBrowser(t *testing.T) {
	const validURL = "https://session-exchange.com/meshes/claim#clm_attach_998877"
	const validCode = "W4X9-R2T5"
	validJSON := `{"v":1,"state":"approve_in_browser","verification_url":"` + validURL + `","user_code":"` + validCode + `","expires_in":599,"token":"ge_sess_secret_42"}`

	t.Run("AttachToMesh_valid_approve_in_browser", func(t *testing.T) {
		var opened []string
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			OpenURLFn: func(u string) error {
				opened = append(opened, u)
				return nil
			},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(validJSON)}, nil
			},
		}

		res := runner.AttachToMesh(context.Background(), "msh_abc1", "work-cell")
		if !res.OK || res.Status != ActionStatusApproveInBrowser {
			t.Fatalf("expected approve_in_browser result, got %+v", res)
		}
		if res.Summary != "Approve in your browser to finish attaching" {
			t.Fatalf("Summary = %q, want %q", res.Summary, "Approve in your browser to finish attaching")
		}
		if res.Data["verification_url"] != validURL || res.Data["user_code"] != validCode {
			t.Fatalf("expected preserved verification_url & user_code in res.Data, got %+v", res.Data)
		}
		if !reflect.DeepEqual(opened, []string{validURL}) {
			t.Fatalf("opened URLs = %#v, want [%q]", opened, validURL)
		}
		if strings.Contains(res.Output, "clm_attach_998877") || strings.Contains(res.Output, "ge_sess_secret_42") {
			t.Errorf("sensitive claim fragment/token leaked into res.Output:\n%s", res.Output)
		}
	})

	t.Run("AttachCell_valid_approve_in_browser", func(t *testing.T) {
		var opened []string
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			OpenURLFn: func(u string) error {
				opened = append(opened, u)
				return nil
			},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(validJSON)}, nil
			},
		}

		res := runner.AttachCell(context.Background(), "cell01", "")
		if !res.OK || res.Status != ActionStatusApproveInBrowser {
			t.Fatalf("expected approve_in_browser result, got %+v", res)
		}
		if res.Summary != "Approve in your browser to finish attaching" {
			t.Fatalf("Summary = %q, want %q", res.Summary, "Approve in your browser to finish attaching")
		}
		if res.Data["verification_url"] != validURL || res.Data["user_code"] != validCode {
			t.Fatalf("expected preserved verification_url & user_code in res.Data, got %+v", res.Data)
		}
		if !reflect.DeepEqual(opened, []string{validURL}) {
			t.Fatalf("opened URLs = %#v, want [%q]", opened, validURL)
		}
		if strings.Contains(res.Output, "clm_attach_998877") || strings.Contains(res.Output, "ge_sess_secret_42") {
			t.Errorf("sensitive claim fragment/token leaked into res.Output:\n%s", res.Output)
		}
	})

	t.Run("cross_origin_untrusted_verification_url_refused_fail_closed", func(t *testing.T) {
		badJSON := `{"v":1,"state":"approve_in_browser","verification_url":"https://evil.example/meshes/claim#clm_bad","user_code":"W4X9-R2T5","expires_in":599}`
		var opened []string
		runner := &ActionRunner{
			CLI: Amdx{Bin: "fake"},
			OpenURLFn: func(u string) error {
				opened = append(opened, u)
				return nil
			},
			RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(badJSON)}, nil
			},
		}

		for _, res := range []ActionResult{
			runner.AttachToMesh(context.Background(), "msh_abc1", "work-cell"),
			runner.AttachCell(context.Background(), "cell01", ""),
		} {
			if res.OK || res.Status != ActionStatusError {
				t.Errorf("%s expected fail-closed error on untrusted URL, got %+v", res.Action, res)
			}
			if _, hasURL := res.Data["verification_url"]; hasURL {
				t.Errorf("%s must not preserve untrusted verification_url in res.Data: %+v", res.Action, res.Data)
			}
		}
		if len(opened) != 0 {
			t.Fatalf("OpenURL must never be called for untrusted URLs, opened=%#v", opened)
		}
	})
}

func TestStripSSHEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"SSH_CONNECTION=10.0.0.1 54321 10.0.0.2 22",
		"SSH_CLIENT=10.0.0.1 54321 22",
		"SSH_TTY=/dev/ttys001",
		"ssh_connection=lowercase-should-strip",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"SSH_CLIENT_EXTRA=keep",
		"HOME=/Users/tester",
	}
	got := stripSSHEnv(in)
	want := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"SSH_CLIENT_EXTRA=keep",
		"HOME=/Users/tester",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stripSSHEnv mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

// dumpSSHEnvAndExit is the child of TestActionRunnerStripsSSHEnvForChildCLI. TestMain calls it before it makes the
// temp root: a child that ends with os.Exit would leave its root behind.
func dumpSSHEnvAndExit() {
	_, hasConn := os.LookupEnv("SSH_CONNECTION")
	_, hasClient := os.LookupEnv("SSH_CLIENT")
	_, hasTTY := os.LookupEnv("SSH_TTY")
	payload := map[string]any{
		"has_ssh_connection": hasConn,
		"has_ssh_client":     hasClient,
		"has_ssh_tty":        hasTTY,
		"keep":               os.Getenv("A4SX_TEST_KEEP_ENV"),
		"auth_sock":          os.Getenv("SSH_AUTH_SOCK"),
	}
	b, _ := json.Marshal(payload)
	_, _ = os.Stdout.Write(append(b, '\n'))
	os.Exit(0)
}

func TestActionRunnerStripsSSHEnvForChildCLI(t *testing.T) {
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	// Stage selfExe in a private directory so validateExeSecurity passes even when host %TEMP% has broader ACLs.
	privDir := filepath.Join(t.TempDir(), "priv-bin")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatalf("mkdir privDir: %v", err)
	}
	makePrivateTestDir(t, privDir)
	stagedExe := filepath.Join(privDir, filepath.Base(selfExe))
	rawExe, err := os.ReadFile(selfExe)
	if err != nil {
		t.Fatalf("read selfExe: %v", err)
	}
	if err := os.WriteFile(stagedExe, rawExe, 0o700); err != nil {
		t.Fatalf("write stagedExe: %v", err)
	}

	t.Setenv("A4SX_TEST_HELPER_DUMP_SSH_ENV", "1")
	t.Setenv("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 22")
	t.Setenv("SSH_CLIENT", "192.0.2.1 50000 22")
	t.Setenv("SSH_TTY", "/dev/ttys002")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/test-ssh-agent")
	t.Setenv("A4SX_TEST_KEEP_ENV", "preserved-value")

	runner := NewActionRunner(Amdx{Bin: stagedExe})
	args := []string{"-test.run=^$"} // no test, should the variable ever get lost on the way

	verify := func(mode string, out CommandOutput, runErr error) {
		t.Helper()
		if runErr != nil {
			t.Fatalf("%s child failed: %v (stdout=%q stderr=%q)", mode, runErr, string(out.Stdout), string(out.Stderr))
		}
		var got struct {
			HasSSHConnection bool   `json:"has_ssh_connection"`
			HasSSHClient     bool   `json:"has_ssh_client"`
			HasSSHTTY        bool   `json:"has_ssh_tty"`
			Keep             string `json:"keep"`
			AuthSock         string `json:"auth_sock"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(string(out.Stdout))), &got); err != nil {
			t.Fatalf("%s decode helper output %q: %v", mode, string(out.Stdout), err)
		}
		if got.HasSSHConnection || got.HasSSHClient || got.HasSSHTTY {
			t.Fatalf("%s child CLI still saw SSH env vars: %+v", mode, got)
		}
		if got.Keep != "preserved-value" || got.AuthSock != "/tmp/test-ssh-agent" {
			t.Fatalf("%s child CLI dropped non-stripped env vars: %+v", mode, got)
		}
	}

	outDirect, errDirect := runner.execDirectWithCLI(context.Background(), runner.CLI, args)
	verify("execDirectWithCLI", outDirect, errDirect)

	var streamedLines []string
	outStream, errStream := runner.execStreamDirect(context.Background(), args, func(line string) {
		streamedLines = append(streamedLines, line)
	})
	verify("execStreamDirect", outStream, errStream)
	if len(streamedLines) == 0 {
		t.Fatalf("execStreamDirect did not stream helper output")
	}
}

func TestValidateApproveInBrowserURLOriginPinning(t *testing.T) {
	// 1. Default pinned origin accepts exact https://session-exchange.com/meshes/claim and rejects arbitrary subdomains.
	const defaultValid = "https://session-exchange.com/meshes/claim#clm_tok_123"
	if got, err := ValidateApproveInBrowserURL(defaultValid); err != nil || got != defaultValid {
		t.Fatalf("ValidateApproveInBrowserURL(default) = (%q, %v), want (%q, nil)", got, err, defaultValid)
	}
	for _, bad := range []string{
		"",
		"https://app.session-exchange.com/meshes/claim#clm_sub",
		"https://evil.session-exchange.com/meshes/claim#clm_sub",
		"https://a.b.session-exchange.com/meshes/claim#clm_sub",
		"https://evil-session-exchange.com/meshes/claim#clm_1",
		"https://session-exchange.com.evil.example/meshes/claim#clm_1",
		"http://session-exchange.com/meshes/claim#clm_1",
		"https://session-exchange.com:443/meshes/claim#clm_1",
		"https://session-exchange.com:8443/meshes/claim#clm_1",
		"https://user:pass@session-exchange.com/meshes/claim#clm_1",
		"https://session-exchange.com/meshes/claim/extra#clm_1",
		"https://session-exchange.com/meshes/claim?next=https://evil.example#clm_1",
		"https://session-exchange.com/other#clm_1",
		`https://session-exchange.com\meshes\claim#clm_1`,
		"https://session-exchange.com/meshes/claim\x00#clm_1",
	} {
		if got, err := ValidateApproveInBrowserURL(bad); err == nil {
			t.Errorf("ValidateApproveInBrowserURL(%q) unexpectedly succeeded: %q", bad, got)
		}
	}

	// 2. Configured subdomain base origin pins strictly to that exact subdomain (rejecting apex and other subdomains).
	const stagingBase = "https://staging.session-exchange.com/meshes/m/msh_1"
	if got := ConfiguredApproveOrigin(stagingBase); got != "https://staging.session-exchange.com" {
		t.Fatalf("ConfiguredApproveOrigin(%q) = %q, want https://staging.session-exchange.com", stagingBase, got)
	}
	const stagingClaim = "https://staging.session-exchange.com/meshes/claim#clm_stage"
	if got, err := ValidateApproveInBrowserURLForOrigin(stagingClaim, stagingBase); err != nil || got != stagingClaim {
		t.Fatalf("ValidateApproveInBrowserURLForOrigin(staging) = (%q, %v), want (%q, nil)", got, err, stagingClaim)
	}
	for _, mismatch := range []string{
		"https://session-exchange.com/meshes/claim#clm_apex",
		"https://other.session-exchange.com/meshes/claim#clm_other",
		"https://evil.example/meshes/claim#clm_evil",
	} {
		if got, err := ValidateApproveInBrowserURLForOrigin(mismatch, stagingBase); err == nil {
			t.Errorf("ValidateApproveInBrowserURLForOrigin(%q, %q) must fail closed, got %q", mismatch, stagingBase, got)
		}
	}

	// 3. Invalid or untrusted configured base origins fail closed to DefaultApproveOrigin.
	for _, badBase := range []string{
		"",
		"https://evil.example",
		"http://staging.session-exchange.com",
		"https://staging.session-exchange.com:8443",
		"https://u:p@staging.session-exchange.com",
		"javascript:alert(1)",
	} {
		if got := ConfiguredApproveOrigin(badBase); got != DefaultApproveOrigin {
			t.Errorf("ConfiguredApproveOrigin(%q) = %q, want %q", badBase, got, DefaultApproveOrigin)
		}
		if _, err := ValidateApproveInBrowserURLForOrigin("https://evil.example/meshes/claim#clm_1", badBase); err == nil {
			t.Errorf("ValidateApproveInBrowserURLForOrigin(evil, %q) must fail closed", badBase)
		}
	}

	// 4. SnapshotWebBaseURL matches JS webBaseURL() precedence and fails closed on untrusted URLs.
	if got := SnapshotWebBaseURL(nil); got != DefaultApproveOrigin {
		t.Fatalf("SnapshotWebBaseURL(nil) = %q, want %q", got, DefaultApproveOrigin)
	}
	snapPolicy := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"policy": map[string]any{"url": "https://staging.session-exchange.com/meshes/m/msh_1/traffic"}},
			},
		},
		Me: map[string]any{"web_url": "https://other.session-exchange.com"},
	}
	if got := SnapshotWebBaseURL(snapPolicy); got != "https://staging.session-exchange.com" {
		t.Fatalf("SnapshotWebBaseURL(policy) = %q, want https://staging.session-exchange.com", got)
	}
	snapUntrusted := &Snapshot{
		Me: map[string]any{"web_url": "https://evil.example/console"},
	}
	if got := SnapshotWebBaseURL(snapUntrusted); got != DefaultApproveOrigin {
		t.Fatalf("SnapshotWebBaseURL(untrusted) = %q, want %q", got, DefaultApproveOrigin)
	}
}

func TestExecDirectWithCLIReturnsAttachUITokenPipeError(t *testing.T) {
	if !passUITokenToCLI {
		t.Skip("passUITokenToCLI is disabled; attachUITokenPipeFn is not invoked by execDirectWithCLI")
	}
	orig := attachUITokenPipeFn
	t.Cleanup(func() { attachUITokenPipeFn = orig })
	boom := errors.New("pipe exhausted")
	attachUITokenPipeFn = func(cmd *exec.Cmd, tok string) (func(), error) {
		return func() {}, boom
	}

	fakeBin := filepath.Join(t.TempDir(), "a4sx-fake")
	if runtime.GOOS == "windows" {
		fakeBin += ".exe"
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		src, err := os.Open(exe)
		if err != nil {
			t.Fatal(err)
		}
		dst, err := os.OpenFile(fakeBin, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
		if err != nil {
			_ = src.Close()
			t.Fatal(err)
		}
		_, copyErr := io.Copy(dst, src)
		closeErr := dst.Close()
		_ = src.Close()
		if copyErr != nil {
			t.Fatal(copyErr)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
	} else {
		if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	runner := &ActionRunner{}
	tok := strings.Repeat("a", 64)
	_, err := runner.execDirectWithCLI(withUIToken(context.Background(), tok), Amdx{Bin: fakeBin}, []string{"version"})
	if !errors.Is(err, boom) {
		t.Fatalf("expected wrapped AttachUITokenPipe error, got %v", err)
	}
	if strings.Contains(err.Error(), tok) {
		t.Fatal("UI token leaked in error message")
	}
}
