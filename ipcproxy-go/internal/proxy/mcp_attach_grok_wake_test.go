package proxy

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
)

const mcpGrokTestSID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

func TestMCPAttachGrokWakeDefaultOffUnchanged(t *testing.T) {
	t.Setenv(harness.EnvAutoWakeGrok, "")
	f := newMCPFixture(t, "grok-build")
	wakeCalled := make(chan struct{}, 1)
	cfg := f.ep.getGrokWakeConfig()
	cfg.Bin = filepath.Join(t.TempDir(), "grok")
	cfg.SessionID = mcpGrokTestSID
	cfg.ExecResume = func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
		wakeCalled <- struct{}{}
		return []byte(`{"sessionId":"` + mcpGrokTestSID + `"}`), nil
	}
	f.ep.setGrokWakeConfig(cfg)

	relayText := harness.RelayFirst + "\nhello grok\n" + harness.RelayLast
	if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relayText, "msg-grok-off-1", deliverOpts{}) {
		t.Fatal("deliverMCPAttach returned false")
	}
	select {
	case <-wakeCalled:
		t.Fatal("wake must NOT run when A4SX_AUTO_WAKE_GROK is OFF")
	case <-time.After(50 * time.Millisecond):
	}
	total, unread, err := f.ep.inbox.Stats()
	if err != nil || total != 1 || unread != 1 {
		t.Fatalf("inbox stats=(%d,%d,%v), want (1,1,nil)", total, unread, err)
	}
}

func TestMCPAttachGrokWakeEnabledStrictBindingPointerOnly(t *testing.T) {
	for _, disp := range []string{"grok", "grok-build"} {
		t.Run(disp, func(t *testing.T) {
			t.Setenv(harness.EnvAutoWakeGrok, "1")
			t.Setenv(harness.EnvGrokWakeSessionID, mcpGrokTestSID)
			t.Setenv(harness.EnvGrokWakeBin, filepath.Join(t.TempDir(), "grok"))
			f := newMCPFixture(t, disp)
			cellsPath := filepath.Join(t.TempDir(), "cells.json")
			f.ep.cellsPath = cellsPath
			seedGrokPermCellsJSON(t, cellsPath, f.ep.iid, true, false, false)

			argsCh := make(chan []string, 1)
			cfg := f.ep.getGrokWakeConfig()
			cfg.ExecResume = func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
				argsCh <- append([]string(nil), args...)
				return []byte(`{"sessionId":"` + mcpGrokTestSID + `"}`), nil
			}
			f.ep.setGrokWakeConfig(cfg)

			const secretBody = "please review PR SECRET_BODY_NEVER_ON_ARGV"
			relayText := harness.RelayFirst + "\n" + secretBody + "\n" + harness.RelayLast
			if !f.p.deliverMCPAttach(nil, "alice (mesh)", "prompting", relayText, "msg-grok-on-1", deliverOpts{}) {
				t.Fatal("deliverMCPAttach returned false")
			}

			var gotArgs []string
			select {
			case gotArgs = <-argsCh:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for async grok wake")
			}
			wantRef := agyattach.ShortRef("msg-grok-on-1")
			wantPtr, err := agyattach.FormatPointer(wantRef)
			if err != nil {
				t.Fatal(err)
			}
			if len(gotArgs) != 9 || gotArgs[0] != "--resume" || gotArgs[1] != mcpGrokTestSID || gotArgs[2] != "-p" || gotArgs[4] != "--output-format" || gotArgs[5] != "json" || gotArgs[6] != "--disable-web-search" || gotArgs[7] != "--allow" || gotArgs[8] != harness.GrokReadAllowRule {
				t.Fatalf("unexpected wake args: %q", gotArgs)
			}
			if strings.Contains(gotArgs[3], secretBody) {
				t.Fatalf("untrusted peer body leaked onto grok argv: %q", gotArgs[3])
			}
			if gotArgs[3] != wantPtr {
				t.Fatalf("grok -p prompt = %q, want fixed pointer %q", gotArgs[3], wantPtr)
			}
			total, unread, err := f.ep.inbox.Stats()
			if err != nil || total != 1 || unread != 1 {
				t.Fatalf("inbox stats=(%d,%d,%v), want (1,1,nil)", total, unread, err)
			}
		})
	}
}

func TestMCPAttachGrokWakeNonGrokHarnessUnaffected(t *testing.T) {
	t.Setenv(harness.EnvAutoWakeGrok, "1")
	t.Setenv(harness.EnvGrokWakeSessionID, mcpGrokTestSID)
	t.Setenv(harness.EnvGrokWakeBin, filepath.Join(t.TempDir(), "grok"))
	f := newMCPFixture(t, "cursor")

	wakeCalled := make(chan struct{}, 1)
	cfg := f.ep.getGrokWakeConfig()
	cfg.ExecResume = func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
		wakeCalled <- struct{}{}
		return []byte(`{"sessionId":"` + mcpGrokTestSID + `"}`), nil
	}
	f.ep.setGrokWakeConfig(cfg)

	relayText := harness.RelayFirst + "\nhello cursor\n" + harness.RelayLast
	if !f.p.deliverMCPAttach(nil, "alice (mesh)", "prompting", relayText, "msg-cursor-1", deliverOpts{}) {
		t.Fatal("deliverMCPAttach returned false")
	}
	select {
	case <-wakeCalled:
		t.Fatal("Grok wake must NOT run for non-Grok harness display")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestMCPAttachGrokWakeCleanFallbackOnFailure(t *testing.T) {
	cases := []struct {
		name string
		sid  string
		exec func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error)
	}{
		{"unbound_session", "", nil},
		{"bad_session_id", "not-a-uuid", nil},
		{"exec_error", mcpGrokTestSID, func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			return nil, errors.New("boom")
		}},
		{"session_mismatch", mcpGrokTestSID, func(ctx context.Context, bin string, args []string, cwd string, env []string) ([]byte, error) {
			return []byte(`{"sessionId":"99999999-8888-7777-6666-555555555555"}`), nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(harness.EnvAutoWakeGrok, "1")
			t.Setenv(harness.EnvGrokWakeSessionID, tc.sid)
			t.Setenv(harness.EnvGrokWakeBin, filepath.Join(t.TempDir(), "grok"))
			f := newMCPFixture(t, "grok-build")
			cfg := f.ep.getGrokWakeConfig()
			cfg.ExecResume = tc.exec
			f.ep.setGrokWakeConfig(cfg)

			relayText := harness.RelayFirst + "\nimportant msg\n" + harness.RelayLast
			if !f.p.deliverMCPAttach(nil, "bob (mesh)", "prompting", relayText, "msg-fallback-"+tc.name, deliverOpts{}) {
				t.Fatal("deliverMCPAttach must still return true (durable inbox fallback) when wake fails")
			}
			f.ep.grokWakeCtrl.stop()
			total, unread, err := f.ep.inbox.Stats()
			if err != nil || total != 1 || unread != 1 {
				t.Fatalf("inbox must retain message on wake failure: stats=(%d,%d,%v)", total, unread, err)
			}
		})
	}
}

func TestMCPAttachGrokWakeStatusGlobalOffReason(t *testing.T) {
	cases := []struct {
		name       string
		envVal     string
		sid        string
		wantReason string
	}{
		{"env_unset_valid_sid", "", mcpGrokTestSID, "global_off"},
		{"env_unset_empty_sid", "", "", "global_off"},
		{"env_zero_valid_sid", "0", mcpGrokTestSID, "global_off"},
		{"env_on_bad_sid", "1", "not-a-uuid", "bad_session_id"},
		{"env_on_empty_sid", "1", "", "unbound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(harness.EnvAutoWakeGrok, tc.envVal)
			t.Setenv(harness.EnvGrokWakeSessionID, tc.sid)
			f := newMCPFixture(t, "grok-build")
			cellsFile := filepath.Join(t.TempDir(), "cells.json")
			writeTestCellsPolicy(t, cellsFile, `{"cells":[],"auto_wake":["`+mcpTestIID+`"],"grok_allow_read":["`+mcpTestIID+`"]}`)
			f.ep.mcpMu.Lock()
			f.ep.cellsPath = cellsFile
			f.ep.mcpMu.Unlock()

			code, st, _ := f.req(t, http.MethodGet, "/v1/status", f.ep.token, "", nil)
			if code != 200 {
				t.Fatalf("GET /v1/status code = %d, want 200", code)
			}
			if st["auto_wake"] != false || st["delivery_mode"] != "pull" {
				t.Fatalf("status = %v, want auto_wake=false delivery_mode=pull", st)
			}
			if got := st["auto_wake_reason"]; got != tc.wantReason {
				t.Fatalf("auto_wake_reason = %q, want %q (status=%v)", got, tc.wantReason, st)
			}
		})
	}
}
