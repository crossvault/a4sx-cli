package status

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func isolatedDetector(dir string, runCmd CommandRunner) *AccountDetector {
	return &AccountDetector{
		AntigravityStoragePath: filepath.Join(dir, "antigravity", "app_storage.json"),
		ClaudeUserConfigPath:   filepath.Join(dir, "user-home", ".claude.json"),
		A4SXDir:                filepath.Join(dir, "a4sx-state"),
		RunCmd:                 runCmd,
	}
}

func TestAccountDetectorAntigravityIgnoresSiblingSecrets(t *testing.T) {
	dir := t.TempDir()
	det := isolatedDetector(dir, func(ctx context.Context, args []string) (CommandOutput, error) {
		return CommandOutput{}, ErrCLINotFound
	})
	if err := os.MkdirAll(filepath.Dir(det.AntigravityStoragePath), 0o700); err != nil {
		t.Fatal(err)
	}

	const (
		secretTok    = "ya29.super_secret_oauth_token_999"
		secretCookie = "SID=very_secret_cookie_value"
		secretKey    = "a4sx_tok_must_never_serialize_123"
	)
	raw := map[string]any{
		"agy.onboarding.lastLoginUsername": "owner@example.com",
		"auth.accessToken":                 secretTok,
		"session.cookie":                   secretCookie,
		"api_key":                          secretKey,
		"nested":                           map[string]any{"refresh_token": "rt_secret_888"},
	}
	b, _ := json.Marshal(raw)
	if err := os.WriteFile(det.AntigravityStoragePath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	snap := &Snapshot{
		Proxies: map[string]ProxyStatus{
			"wk8-agy": {Cell: "wk8-agy", AgyAttach: true, Harness: "agy-attach"},
		},
	}

	got := det.Get(context.Background(), snap, false)
	if got.CacheTTLSeconds != int(AccountCacheTTL.Seconds()) {
		t.Fatalf("unexpected CacheTTLSeconds: %d", got.CacheTTLSeconds)
	}
	if len(got.Accounts) != 1 {
		t.Fatalf("expected 1 account (antigravity), got %+v", got.Accounts)
	}
	acc := got.Accounts[0]
	if acc.Provider != ProviderAntigravity || acc.BillingMode != BillingSubscription || acc.Account != "owner@example.com" {
		t.Fatalf("unexpected antigravity account: %+v", acc)
	}
	if !reflect.DeepEqual(acc.Cells, []string{"wk8-agy"}) {
		t.Fatalf("expected wk8-agy mapped to antigravity, got %+v", acc.Cells)
	}
	if acc.UsageSummary != UnavailableQuotaAntigravity {
		t.Fatalf("unexpected antigravity quota message: %q, want %q", acc.UsageSummary, UnavailableQuotaAntigravity)
	}

	serialized, _ := json.Marshal(got)
	for _, sec := range []string{secretTok, secretCookie, secretKey, "rt_secret_888"} {
		if strings.Contains(string(serialized), sec) {
			t.Fatalf("sibling secret %q leaked into AccountsSnapshot JSON: %s", sec, string(serialized))
		}
	}

	// Nested agy.onboarding.lastLoginUsername format is also supported.
	nestedPath := filepath.Join(dir, "nested_app_storage.json")
	_ = os.WriteFile(nestedPath, []byte(`{"agy":{"onboarding":{"lastLoginUsername":"nested@example.com"}},"token":"tok_ignore_999"}`), 0o600)
	if u := readAntigravityUsername(nestedPath); u != "nested@example.com" {
		t.Fatalf("expected nested username, got %q", u)
	}
}

func TestAccountDetectorClaudePerCellOverlayAndUserDefaultAllowlist(t *testing.T) {
	dir := t.TempDir()
	det := isolatedDetector(dir, func(ctx context.Context, args []string) (CommandOutput, error) {
		return CommandOutput{}, ErrCLINotFound
	})

	// User-level ~/.claude.json with allowlisted oauthAccount + sensitive project paths, history, and tokens.
	writeJSONFile(t, det.ClaudeUserConfigPath, map[string]any{
		"oauthAccount": map[string]any{
			"emailAddress":     "personal@example.com",
			"organizationName": "Personal Workspace",
			"billingType":      "claude_max",
			"accountUuid":      "uuid-must-not-leak",
			"accessToken":      "sk-ant-secret-user-token-999",
		},
		"projects": map[string]any{
			`C:\Users\secret-user\private-repo`: map[string]any{
				"history": []string{"secret prompt history 1", "secret prompt history 2"},
			},
		},
		"session_cookie": "cookie_secret_user_888",
	})

	// Per-cell overlay for cell-work (<a4sxDir>/harness/cell-work/claude/.claude.json) with a DIFFERENT account.
	overlayPath := filepath.Join(det.A4SXDir, "harness", "cell-work", "claude", ".claude.json")
	writeJSONFile(t, overlayPath, map[string]any{
		"oauthAccount": map[string]any{
			"emailAddress":     "work@acme.example",
			"organizationName": "Acme Corp",
			"billingType":      "stripe_subscription",
			"refreshToken":     "rt_overlay_secret_777",
		},
		"projects": map[string]any{
			"/srv/confidential/project-alpha": map[string]any{"lastCost": 12.34},
		},
		"api_key": "sk-ant-overlay-key-666",
	})

	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "cell-work", "harness": "claude"},
				map[string]any{"name": "cell-home", "harness": "claude-vscode"},
				map[string]any{"name": "cell-cli"},
			},
		},
	}

	got := det.Get(context.Background(), snap, false)
	if len(got.Accounts) != 2 {
		t.Fatalf("expected 2 claude-code account entries (cell overlay + user default), got %+v", got.Accounts)
	}

	// Cell overlay entry first, user default entry second.
	ov := got.Accounts[0]
	if ov.Provider != ProviderClaudeCode || ov.Source != AccountSourceCellOverlay {
		t.Fatalf("expected cell overlay first, got %+v", ov)
	}
	if ov.Account != "work@acme.example · Acme Corp" || ov.Plan != "Claude Subscription" {
		t.Fatalf("unexpected overlay label/plan: %+v", ov)
	}
	if !reflect.DeepEqual(ov.Cells, []string{"cell-work"}) {
		t.Fatalf("expected only cell-work under overlay account, got %+v", ov.Cells)
	}
	if ov.UsageSummary != UnavailableQuotaClaude {
		t.Fatalf("unexpected claude quota message: %q, want %q", ov.UsageSummary, UnavailableQuotaClaude)
	}

	def := got.Accounts[1]
	if def.Provider != ProviderClaudeCode || def.Source != AccountSourceUserDefault {
		t.Fatalf("expected user default second, got %+v", def)
	}
	if def.Account != "personal@example.com · Personal Workspace" || def.Plan != "Claude Max" {
		t.Fatalf("unexpected default label/plan: %+v", def)
	}
	if ca := got.CellAccounts["cell-work"]; ca.Account != "work@acme.example · Acme Corp" || ca.Plan != "Claude Subscription" || ca.Source != AccountSourceCellOverlay {
		t.Fatalf("unexpected CellAccounts[cell-work]: %+v", ca)
	}
	if ca := got.CellAccounts["cell-home"]; ca.Account != "personal@example.com · Personal Workspace" || ca.Plan != "Claude Max" || ca.Source != AccountSourceUserDefault {
		t.Fatalf("unexpected CellAccounts[cell-home]: %+v", ca)
	}
	if !reflect.DeepEqual(def.Cells, []string{"cell-cli", "cell-home"}) {
		t.Fatalf("expected cell-cli and cell-home under user default, got %+v", def.Cells)
	}
	if def.UsageSummary != UnavailableQuotaClaude {
		t.Fatalf("unexpected default claude quota message: %q", def.UsageSummary)
	}

	// Verify ZERO leakage of non-allowlisted fields (tokens, cookies, UUIDs, project paths, prompt history).
	serialized, _ := json.Marshal(got)
	for _, forbidden := range []string{
		"uuid-must-not-leak",
		"sk-ant-secret-user-token-999",
		"secret-user",
		"private-repo",
		"secret prompt history",
		"cookie_secret_user_888",
		"rt_overlay_secret_777",
		"project-alpha",
		"sk-ant-overlay-key-666",
	} {
		if strings.Contains(string(serialized), forbidden) {
			t.Fatalf("forbidden field %q leaked into AccountsSnapshot JSON: %s", forbidden, string(serialized))
		}
	}
}

func TestAccountDetectorUsageParsingAndCellMapping(t *testing.T) {
	dir := t.TempDir()
	var gotArgs []string
	det := isolatedDetector(dir, func(ctx context.Context, args []string) (CommandOutput, error) {
		gotArgs = append([]string(nil), args...)
		return CommandOutput{Stdout: []byte(`{
			"plan": "pro",
			"mesh_plan": {"plan_name": "Team Pro"},
			"bytes_today": {"used": 1572864, "limit": 1073741824},
			"links": {"open": 3, "limit": 25},
			"router": {"requests_today": 12, "tokens_today": 4500},
			"token": "ge_sess_should_be_stripped_999"
		}`)}, nil
	})
	writeJSONFile(t, det.AntigravityStoragePath, map[string]any{"agy.onboarding.lastLoginUsername": "agy@example.com"})

	snap := &Snapshot{
		Me: map[string]any{"account": map[string]any{"email": "router@example.com"}},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "cell-agy"},
				map[string]any{"name": "cell-claude", "harness": "claude-vscode"},
				map[string]any{"name": "cell-cli"},
			},
		},
		Proxies: map[string]ProxyStatus{
			"cell-agy": {Cell: "cell-agy", AgyAttach: true, Harness: "agy-attach"},
		},
	}

	got := det.Get(context.Background(), snap, false)
	if !reflect.DeepEqual(gotArgs, []string{"mesh", "usage", "--json"}) {
		t.Fatalf("unexpected CLI args: %#v", gotArgs)
	}
	if len(got.Accounts) != 3 {
		t.Fatalf("expected 3 accounts (antigravity, claude-code, a4sx-router), got %+v", got.Accounts)
	}

	byProv := map[string]AccountUsage{}
	for _, a := range got.Accounts {
		byProv[a.Provider] = a
	}

	if a := byProv[ProviderAntigravity]; a.Account != "agy@example.com" || !reflect.DeepEqual(a.Cells, []string{"cell-agy"}) || a.UsageSummary != UnavailableQuotaAntigravity {
		t.Fatalf("antigravity mapping mismatch: %+v", a)
	}
	if a := byProv[ProviderClaudeCode]; a.BillingMode != BillingSubscription || !reflect.DeepEqual(a.Cells, []string{"cell-claude", "cell-cli"}) || a.UsageSummary != UnavailableQuotaClaude {
		t.Fatalf("claude-code mapping mismatch: %+v", a)
	}
	r := byProv[ProviderA4SXRouter]
	if r.BillingMode != BillingRouter || r.Account != "router@example.com" || r.Plan != "Team Pro" {
		t.Fatalf("a4sx-router metadata mismatch: %+v", r)
	}
	if !reflect.DeepEqual(r.Cells, []string{"cell-agy", "cell-claude", "cell-cli"}) {
		t.Fatalf("a4sx-router cells mismatch: %+v", r.Cells)
	}
	for _, want := range []string{"1.5 MB / 1.0 GB relay today", "3 / 25 links", "12 requests today", "4500 tokens today"} {
		if !strings.Contains(r.UsageSummary, want) {
			t.Errorf("router UsageSummary missing %q: %q", want, r.UsageSummary)
		}
	}
	rawJSON, _ := json.Marshal(got)
	if strings.Contains(string(rawJSON), "ge_sess_should_be_stripped_999") {
		t.Fatalf("token leaked into AccountsSnapshot JSON")
	}
}

func TestAccountDetectorTTLCacheAndForceRefresh(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	var cliCalls atomic.Int32
	det := isolatedDetector(dir, func(ctx context.Context, args []string) (CommandOutput, error) {
		n := cliCalls.Add(1)
		return CommandOutput{Stdout: []byte(`{"bytes_today":{"used":1024,"limit":2048},"links":{"open":` + string(rune('0'+n)) + `,"limit":10}}`)}, nil
	})
	det.TTL = AccountCacheTTL
	det.Now = func() time.Time { return now }
	writeJSONFile(t, det.AntigravityStoragePath, map[string]any{"agy.onboarding.lastLoginUsername": "first@example.com"})

	first := det.Get(context.Background(), nil, false)
	if cliCalls.Load() != 1 || first.UpdatedAt != now.Unix() {
		t.Fatalf("expected 1 initial CLI call, got calls=%d snap=%+v", cliCalls.Load(), first)
	}

	// Modify file on disk, advance clock 4m59s (within 5m TTL): must hit in-memory cache with 0 extra CLI/disk reads.
	writeJSONFile(t, det.AntigravityStoragePath, map[string]any{"agy.onboarding.lastLoginUsername": "second@example.com"})
	now = now.Add(4*time.Minute + 59*time.Second)
	cached := det.Get(context.Background(), nil, false)
	if cliCalls.Load() != 1 {
		t.Fatalf("expected cache hit within 5m TTL, got %d CLI calls", cliCalls.Load())
	}
	if cached.Accounts[0].Account != "first@example.com" || cached.UpdatedAt != first.UpdatedAt {
		t.Fatalf("expected cached account data, got %+v", cached)
	}

	// ForceRefresh bypasses TTL immediately.
	forced := det.Get(context.Background(), nil, true)
	if cliCalls.Load() != 2 {
		t.Fatalf("expected ForceRefresh to trigger CLI call, got %d", cliCalls.Load())
	}
	if forced.Accounts[0].Account != "second@example.com" || forced.UpdatedAt != now.Unix() {
		t.Fatalf("expected refreshed account data, got %+v", forced)
	}

	// Advance past 5m TTL: expires and refreshes automatically.
	now = now.Add(5*time.Minute + time.Second)
	expired := det.Get(context.Background(), nil, false)
	if cliCalls.Load() != 3 || expired.UpdatedAt != now.Unix() {
		t.Fatalf("expected automatic refresh after TTL expiry, calls=%d snap=%+v", cliCalls.Load(), expired)
	}
}

func TestAccountDetectorMissingMalformedAndSignedOutGraceful(t *testing.T) {
	dir := t.TempDir()
	badAgy := filepath.Join(dir, "bad_app_storage.json")
	badClaude := filepath.Join(dir, "bad_claude.json")
	_ = os.WriteFile(badAgy, []byte(`{not valid json`), 0o600)
	_ = os.WriteFile(badClaude, []byte(`{not valid claude`), 0o600)

	cases := []struct {
		name       string
		agyPath    string
		claudePath string
		runCmd     CommandRunner
	}{
		{
			name:       "missing_files_and_missing_cli",
			agyPath:    filepath.Join(dir, "does_not_exist_agy.json"),
			claudePath: filepath.Join(dir, "does_not_exist_claude.json"),
			runCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{}, ErrCLINotFound
			},
		},
		{
			name:       "malformed_json_and_signed_out_envelope",
			agyPath:    badAgy,
			claudePath: badClaude,
			runCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stdout: []byte(`{"v":1,"error":{"code":"not_signed_in","message":"not signed in"}}`)}, nil
			},
		},
		{
			name:       "older_cli_error",
			agyPath:    filepath.Join(dir, "missing2.json"),
			claudePath: filepath.Join(dir, "missing2_claude.json"),
			runCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
				return CommandOutput{Stderr: []byte("unknown command usage"), ExitCode: 1}, errors.New("exit status 1")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			det := &AccountDetector{
				AntigravityStoragePath: tc.agyPath,
				ClaudeUserConfigPath:   tc.claudePath,
				A4SXDir:                filepath.Join(dir, "empty-state-"+tc.name),
				RunCmd:                 tc.runCmd,
			}
			got := det.Get(context.Background(), nil, false)
			if got.Accounts == nil || len(got.Accounts) != 0 {
				t.Fatalf("expected empty non-nil Accounts slice, got %+v", got.Accounts)
			}
		})
	}
}

func TestHarnessDetectionAntigravityCursorClaudeAndNoFalseMatches(t *testing.T) {
	cases := []struct {
		name       string
		harness    string
		entrypoint string
		agyAttach  bool
		cmdline    string
		cellName   string
		want       string
	}{
		{"agy_flag", "", "", true, "", "cell01", "agy-attach"},
		{"agy_bridge_cmdline", "", "", false, `python3 C:\plugins\a4sx\bridge.py --cell foo`, "foo", "agy-attach"},
		{"agy_cell_name_suffix", "", "", false, "", "devlaptop-agy", "agy-attach"},
		{"agy_cell_name_product", "", "", false, "", "acmeco-product-agy", "agy-attach"},
		{"cursor_cmdline", "", "", false, `C:\Users\me\AppData\Local\Programs\cursor\Cursor.exe`, "dev-box", "cursor"},
		{"cursor_cell_name", "", "", false, "", "devlaptop-cursor", "cursor"},
		{"cursor_explicit", "cursor", "", false, "", "cell02", "cursor"},
		{"opencode_cell_name", "", "", false, "", "dev-opencode", "opencode"},
		{"codex_cmdline", "", "", false, "/usr/local/bin/codex", "box1", "codex"},
		{"claude_attach_norm", "claude-attach", "", false, "", "cell03", "claude-code"},
		{"strategy_no_false_agy", "", "", false, "", "strategy-cell", ""},
		{"claude_explicit", "claude-vscode", "", false, "", "devlaptop-agy", "claude-vscode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectHarnessFull(tc.harness, tc.entrypoint, tc.agyAttach, tc.cmdline, tc.cellName)
			if got != tc.want {
				t.Errorf("DetectHarnessFull(%q,%q,%v,%q,%q) = %q, want %q",
					tc.harness, tc.entrypoint, tc.agyAttach, tc.cmdline, tc.cellName, got, tc.want)
			}
		})
	}

	// Verify Accounts & Usage maps Antigravity & Cursor cells to their own cards, never Claude Code.
	dir := t.TempDir()
	det := isolatedDetector(dir, func(ctx context.Context, args []string) (CommandOutput, error) {
		return CommandOutput{}, ErrCLINotFound
	})
	writeJSONFile(t, det.AntigravityStoragePath, map[string]any{"agy.onboarding.lastLoginUsername": "owner@example.com"})
	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "devlaptop-agy"},
				map[string]any{"name": "acmeco-product-agy"},
				map[string]any{"name": "devlaptop-cursor"},
				map[string]any{"name": "devlaptop-cell01"},
			},
		},
	}
	got := det.Get(context.Background(), snap, false)
	byProv := map[string]AccountUsage{}
	for _, a := range got.Accounts {
		byProv[a.Provider] = a
	}
	if !reflect.DeepEqual(byProv[ProviderAntigravity].Cells, []string{"acmeco-product-agy", "devlaptop-agy"}) {
		t.Fatalf("antigravity cells mismatch: %+v", byProv[ProviderAntigravity])
	}
	if !reflect.DeepEqual(byProv[ProviderCursor].Cells, []string{"devlaptop-cursor"}) || byProv[ProviderCursor].UsageSummary != UnavailableQuotaCursor {
		t.Fatalf("cursor card mismatch: %+v", byProv[ProviderCursor])
	}
	if !reflect.DeepEqual(byProv[ProviderClaudeCode].Cells, []string{"devlaptop-cell01"}) {
		t.Fatalf("claude cells must not absorb agy/cursor cells, got: %+v", byProv[ProviderClaudeCode])
	}
}

func TestRateLimitDecodingFileAndStatusMerge(t *testing.T) {
	// 1. Decode /v1/status rate_limits payload (object schema with used_percentage + RFC3339 & Unix resets_at).
	rawStatus := []byte(`{
		"cell": "devlaptop-cell01",
		"mesh": "up",
		"links": 1,
		"rate_limits": {
			"five_hour": {"used_percentage": 22.5, "resets_at": "2026-12-19T20:00:00Z"},
			"seven_day": {"used_percentage": 8.0, "resets_at": 1798281600}
		}
	}`)
	ps, err := DecodeProxyStatus(rawStatus)
	if err != nil {
		t.Fatalf("DecodeProxyStatus: %v", err)
	}
	if len(ps.RateLimits) != 2 {
		t.Fatalf("expected 2 rate limit windows from /v1/status, got %+v", ps.RateLimits)
	}
	if ps.RateLimits[0].Label != "Weekly limit" || ps.RateLimits[0].RemainingPct != 92 || ps.RateLimits[0].UsedPct != 8 || ps.RateLimits[0].Source != "v1/status" {
		t.Fatalf("unexpected weekly window: %+v", ps.RateLimits[0])
	}
	if ps.RateLimits[1].Label != "5h limit" || ps.RateLimits[1].RemainingPct != 77.5 || ps.RateLimits[1].ResetsAt != "2026-12-19T20:00:00Z" {
		t.Fatalf("unexpected 5h window: %+v", ps.RateLimits[1])
	}

	// 2. Local <a4sxDir>/attach/rate-limits/<cell>.json closed schema ignores unknown/secret fields & rejects bad names.
	dir := t.TempDir()
	det := isolatedDetector(dir, func(ctx context.Context, args []string) (CommandOutput, error) {
		return CommandOutput{}, ErrCLINotFound
	})
	rlDir := filepath.Join(det.A4SXDir, "attach", "rate-limits")
	writeJSONFile(t, filepath.Join(rlDir, "devlaptop-agy.json"), map[string]any{
		"five_hour":   map[string]any{"used_percentage": 85.0, "resets_at": "2026-12-19T18:30:00Z"},
		"seven_day":   map[string]any{"used_percentage": 8.0, "resets_at": "2026-12-26T10:00:00Z"},
		"updated_at":  "2026-12-19T15:40:00Z",
		"oauth_token": "secret_rl_token_must_vanish",
		"cookie":      "secret_rl_cookie_must_vanish",
	})
	writeJSONFile(t, filepath.Join(rlDir, "--bad-flag.json"), map[string]any{
		"seven_day": map[string]any{"used_percentage": 50.0},
	})
	if bad := readCellRateLimitFile(rlDir, "../escape"); bad != nil {
		t.Fatalf("bad cell name must be rejected, got %+v", bad)
	}

	writeJSONFile(t, det.AntigravityStoragePath, map[string]any{"agy.onboarding.lastLoginUsername": "owner@example.com"})
	snap := &Snapshot{
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "devlaptop-agy"},
				map[string]any{"name": "devlaptop-cell01"},
			},
		},
		Proxies: map[string]ProxyStatus{
			"devlaptop-cell01": ps,
		},
	}

	got := det.Get(context.Background(), snap, false)
	if _, hasBad := got.CellLimits["--bad-flag"]; hasBad {
		t.Fatalf("invalid cell filename --bad-flag must be ignored")
	}
	if len(got.CellLimits["devlaptop-agy"]) != 2 || got.CellLimits["devlaptop-agy"][0].RemainingPct != 92 {
		t.Fatalf("expected devlaptop-agy file limits loaded, got %+v", got.CellLimits["devlaptop-agy"])
	}
	if len(got.CellLimits["devlaptop-cell01"]) != 2 || got.CellLimits["devlaptop-cell01"][0].Source != "v1/status" {
		t.Fatalf("expected devlaptop-cell01 /v1/status limits merged, got %+v", got.CellLimits["devlaptop-cell01"])
	}
	byProv := map[string]AccountUsage{}
	for _, a := range got.Accounts {
		byProv[a.Provider] = a
	}
	if len(byProv[ProviderAntigravity].Limits) != 2 || len(byProv[ProviderClaudeCode].Limits) != 2 {
		t.Fatalf("expected account cards populated with limits: agy=%+v claude=%+v",
			byProv[ProviderAntigravity].Limits, byProv[ProviderClaudeCode].Limits)
	}
	if ca := got.CellAccounts["devlaptop-cell01"]; ca.Weekly == nil || ca.Weekly.Label != "Weekly limit" || ca.Weekly.RemainingPct != 92 {
		t.Fatalf("expected CellAccounts[devlaptop-cell01].Weekly populated, got %+v", ca)
	}
	if ca := got.CellAccounts["devlaptop-agy"]; ca.Provider != ProviderAntigravity || ca.Weekly == nil || ca.Weekly.RemainingPct != 92 {
		t.Fatalf("expected CellAccounts[devlaptop-agy].Weekly populated, got %+v", ca)
	}
	rawJSON, _ := json.Marshal(got)
	for _, sec := range []string{"secret_rl_token_must_vanish", "secret_rl_cookie_must_vanish"} {
		if strings.Contains(string(rawJSON), sec) {
			t.Fatalf("secret %q leaked from rate-limits file: %s", sec, string(rawJSON))
		}
	}
}

func TestFormatResetCountdown(t *testing.T) {
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	cases := []struct {
		resetsAt string
		want     string
	}{
		{"2026-12-26T10:00:00Z", "Resets in 6d 19h"},
		{"2026-12-21T15:00:00Z", "Resets in 2d"},
		{"2026-12-19T19:12:00Z", "Resets in 4h 12m"},
		{"2026-12-19T15:45:00Z", "Resets in 45m"},
		{"2026-12-19T15:00:30Z", "Resets soon"},
		{"not-a-timestamp", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := FormatResetCountdown(tc.resetsAt, now); got != tc.want {
			t.Errorf("FormatResetCountdown(%q) = %q, want %q", tc.resetsAt, got, tc.want)
		}
	}
}

func TestClaudePlanTierFormatting(t *testing.T) {
	cases := []struct {
		billing, sub, tier, want string
	}{
		{"stripe_subscription", "max", "default_claude_max_20x", "Claude Max (20x)"},
		{"stripe_subscription", "max", "default_claude_max_5x", "Claude Max (5x)"},
		{"", "ultra", "", "Claude Ultra"},
		{"", "pro", "", "Claude Pro"},
		{"stripe_subscription", "", "", "Claude Subscription"},
	}
	for _, tc := range cases {
		if got := formatClaudePlan(tc.billing, tc.sub, tc.tier); got != tc.want {
			t.Errorf("formatClaudePlan(%q,%q,%q) = %q, want %q", tc.billing, tc.sub, tc.tier, got, tc.want)
		}
	}
}

func TestRouterAccountHasOnlyTheReportedName(t *testing.T) {
	usage := map[string]any{"v": 1.0, "plan": "free", "email": "one@example.com", "account": map[string]any{"name": "Name One"}}
	for name, tc := range map[string]struct {
		me   any
		want string
	}{
		"no name":                   {map[string]any{"v": 1.0, "cells": []any{}}, "a4sx account"},
		"no answer":                 {nil, "a4sx account"},
		"no name from other fields": {map[string]any{"username": "Name One", "user": "Name One"}, "a4sx account"},
		"reported name is shown":    {map[string]any{"account": map[string]any{"display_name": "Name Two", "email": "two@example.com"}}, "Name Two"},
		"reported address":          {map[string]any{"account": map[string]any{"email": "two@example.com"}}, "two@example.com"},
	} {
		got := buildAccountsSnapshot(0, 0, "", claudeAccountInfo{}, nil, nil, usage, true, &Snapshot{Me: tc.me})
		if n := len(got.Accounts); n != 1 || got.Accounts[0].Account != tc.want {
			t.Errorf("%s: %+v, want %q", name, got.Accounts, tc.want)
		}
	}
}
