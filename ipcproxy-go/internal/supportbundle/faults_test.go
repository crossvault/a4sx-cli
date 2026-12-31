package supportbundle

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertNoLeak(t *testing.T, b *Bundle, needles ...string) {
	t.Helper()
	for name, data := range b.Files {
		raw := string(data)
		stripped := stripForScan(raw)
		for _, n := range needles {
			if n == "" {
				continue
			}
			nl := strings.ToLower(n)
			if strings.Contains(strings.ToLower(raw), nl) {
				t.Fatalf("LEAK in %s (raw): found %q", name, n)
			}
			if strings.Contains(strings.ToLower(stripped), nl) {
				t.Fatalf("LEAK in %s (stripped): found %q", name, n)
			}
		}
	}
	if bytes.Contains(bytes.ToLower(b.ZIP), []byte("secret-canary")) {
		t.Fatalf("LEAK in raw ZIP bytes")
	}
}

// TestTwentyMadeUpFaults exercises all 20 synthetic fault scenarios from spec §5
// completely offline with zero network, live a4sx, or protected user state.
func TestTwentyMadeUpFaults(t *testing.T) {
	t.Run("01_expired_session_revoked_token", func(t *testing.T) {
		fakeTok := "a4sx_rt_DUMMYREVOKEDTOKEN1234567890"
		f := baselineFacts()
		f.RawSnapshotErrors = map[string]string{"me": "HTTP 401 unauthorized: " + fakeTok}
		bl := &Blocklist{}
		bl.Add(fakeTok)
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.ErrorsSummary.SnapshotErrorSources["me"] != ErrAuthExpired {
			t.Fatalf("me source = %q, want auth_expired", b.Summary.ErrorsSummary.SnapshotErrorSources["me"])
		}
		if b.Summary.ErrorsSummary.RecentErrorCodes[ErrAuthExpired] < 1 {
			t.Fatalf("expected recent auth_expired >= 1, got %+v", b.Summary.ErrorsSummary.RecentErrorCodes)
		}
		assertNoLeak(t, b, fakeTok, "DUMMYREVOKEDTOKEN", "a4sx_rt_")
	})

	t.Run("02_missing_webview2", func(t *testing.T) {
		f := baselineFacts()
		f.Versions.WebView2Status = "missing"
		f.Versions.WebView2Version = `HKLM\SOFTWARE\Microsoft\EdgeUpdate`
		b, err := Build(Options{Now: testNow(), Facts: f})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.Versions.WebView2Status != "missing" || b.Summary.Versions.WebView2Version != "" {
			t.Fatalf("unexpected webview2: %+v", b.Summary.Versions)
		}
		assertNoLeak(t, b, "HKLM", "EdgeUpdate", "SOFTWARE")
	})

	t.Run("03_unsupported_old_webview2", func(t *testing.T) {
		f := baselineFacts()
		f.Versions.WebView2Status = "unsupported"
		f.Versions.WebView2Version = "85.0.0.100"
		b, err := Build(Options{Now: testNow(), Facts: f})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.Versions.WebView2Status != "unsupported" || b.Summary.Versions.WebView2Version != "85.0.0.100" {
			t.Fatalf("unexpected webview2: %+v", b.Summary.Versions)
		}
	})

	t.Run("04_firewall_outbound_block", func(t *testing.T) {
		f := baselineFacts()
		b, err := Build(Options{
			Now:          testNow(),
			IncludeProbe: true,
			Facts:        f,
			ProbeFn: func(ctx context.Context) ProbeResult {
				return ProbeResult{DNSOK: true, TLSOK: false, HTTPStatus: 0, TimedOut: true, Err: errors.New("dial tcp 198.51.100.99:443: i/o timeout")}
			},
		})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		pe := b.Summary.ConnectivityProbes.PublicEndpoint
		if !pe.DNSOK || pe.HTTPStatus != 0 || pe.LatencyMSBucket != "timeout" || pe.ErrorClass != ErrTimeout {
			t.Fatalf("unexpected probe: %+v", pe)
		}
		assertNoLeak(t, b, "198.51.100.99", "dial tcp")
	})

	t.Run("05_corporate_proxy_auth_required", func(t *testing.T) {
		f := baselineFacts()
		f.SystemProxyMode = "http_env"
		bl := &Blocklist{}
		bl.AddAll("proxy.corp.invalid", "corpuser", "corppass99")
		b, err := Build(Options{
			Now:          testNow(),
			IncludeProbe: true,
			Facts:        f,
			Blocklist:    bl,
			ProbeFn: func(ctx context.Context) ProbeResult {
				return ProbeResult{DNSOK: true, TLSOK: false, HTTPStatus: 407, Err: nil}
			},
		})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.ConnectivityProbes.SystemProxyMode != "http_env" {
			t.Fatalf("proxy mode = %q", b.Summary.ConnectivityProbes.SystemProxyMode)
		}
		pe := b.Summary.ConnectivityProbes.PublicEndpoint
		if pe.HTTPStatus != 407 || pe.ErrorClass != ErrProxyAuthRequired {
			t.Fatalf("unexpected probe: %+v", pe)
		}
		assertNoLeak(t, b, "proxy.corp.invalid", "corpuser", "corppass99")
	})

	t.Run("06_tls_interception_bad_cert", func(t *testing.T) {
		f := baselineFacts()
		bl := &Blocklist{}
		bl.AddAll("Corp-MITM-CA", "proxy-ca.internal.invalid")
		b, err := Build(Options{
			Now:          testNow(),
			IncludeProbe: true,
			Facts:        f,
			Blocklist:    bl,
			ProbeFn: func(ctx context.Context) ProbeResult {
				return ProbeResult{
					DNSOK: true,
					TLSOK: false,
					Err:   fmt.Errorf("%w issuer=Corp-MITM-CA host=proxy-ca.internal.invalid", x509.UnknownAuthorityError{}),
				}
			},
		})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		pe := b.Summary.ConnectivityProbes.PublicEndpoint
		if pe.TLSOK || pe.ErrorClass != ErrTLSError {
			t.Fatalf("unexpected probe: %+v", pe)
		}
		assertNoLeak(t, b, "Corp-MITM-CA", "proxy-ca.internal.invalid")
	})

	t.Run("07_defender_quarantine_missing_cli", func(t *testing.T) {
		f := baselineFacts()
		f.CellsSummary.ManifestStatus = "exe_missing"
		f.HostServices.MissingCLINoticePresent = true
		f.HostServices.MissingCLICanSelfReinstall = false
		bl := &Blocklist{}
		bl.AddAll(`C:\Users\Alice\AppData\Local\a4sx\bin\a4sx.exe`, "Alice")
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.CellsSummary.ManifestStatus != "exe_missing" ||
			!b.Summary.ErrorsSummary.DefenderQuarantineSuspected ||
			!b.Summary.HostServices.MissingCLINoticePresent {
			t.Fatalf("unexpected defender state: manifest=%s defender=%t notice=%t",
				b.Summary.CellsSummary.ManifestStatus, b.Summary.ErrorsSummary.DefenderQuarantineSuspected,
				b.Summary.HostServices.MissingCLINoticePresent)
		}
		assertNoLeak(t, b, "Alice", "AppData", "a4sx.exe")
	})

	t.Run("08_corrupt_cells_json", func(t *testing.T) {
		f := baselineFacts()
		f.CellsSummary.CellsJSONStatus = "corrupt"
		f.CellsSummary.TotalCells = 0
		f.RawRecentErrors = []string{`truncated json {"email":"bob@example.com","key":"a4sx_mpc_SECRET12345"}`}
		bl := &Blocklist{}
		bl.AddAll("bob@example.com", "a4sx_mpc_SECRET12345")
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.CellsSummary.CellsJSONStatus != "corrupt" || b.Summary.CellsSummary.TotalCells != 0 {
			t.Fatalf("unexpected cells_summary: %+v", b.Summary.CellsSummary)
		}
		assertNoLeak(t, b, "bob@example.com", "a4sx_mpc_SECRET12345")
	})

	t.Run("09_local_port_conflict", func(t *testing.T) {
		f := baselineFacts()
		f.RawRecentErrors = []string{"listen tcp 127.0.0.1:49123: bind: address already in use (pid 88421)"}
		b, err := Build(Options{Now: testNow(), Facts: f})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !b.Summary.ErrorsSummary.PortConflictDetected || b.Summary.ErrorsSummary.RecentErrorCodes[ErrPortInUse] < 1 {
			t.Fatalf("unexpected errors: %+v", b.Summary.ErrorsSummary)
		}
		assertNoLeak(t, b, "49123", "88421", "127.0.0.1")
	})

	t.Run("10_outdated_opencode", func(t *testing.T) {
		f := baselineFacts()
		f.CellsSummary.ByHarness["opencode"] = HarnessSummary{
			Installed:       true,
			PluginInstalled: false,
			Version:         "1.2.3",
			WakeMode:        "none",
		}
		bl := &Blocklist{}
		bl.Add(`/opt/homebrew/bin/opencode`)
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		oc := b.Summary.CellsSummary.ByHarness["opencode"]
		if oc.Version != "1.2.3" || oc.PluginInstalled {
			t.Fatalf("unexpected opencode: %+v", oc)
		}
		assertNoLeak(t, b, "/opt/homebrew/bin/opencode", "homebrew")
	})

	t.Run("11_shared_wake_brake_active", func(t *testing.T) {
		f := baselineFacts()
		f.CellsSummary.WakeBrakeActivePairs = 2
		bl := &Blocklist{}
		bl.AddAll("secret-cell-alpha", "secret-peer-beta")
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.CellsSummary.WakeBrakeActivePairs != 2 {
			t.Fatalf("wake_brake_active_pairs = %d, want 2", b.Summary.CellsSummary.WakeBrakeActivePairs)
		}
		assertNoLeak(t, b, "secret-cell-alpha", "secret-peer-beta")
	})

	t.Run("12_full_disk", func(t *testing.T) {
		f := baselineFacts()
		f.Environment.DiskFreeMBRounded = 0
		f.Environment.DiskLow = true
		f.RawRecentErrors = []string{`write C:\data\state: ENOSPC no space left on device`}
		b, err := Build(Options{Now: testNow(), Facts: f})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.Environment.DiskFreeMBRounded != 0 || !b.Summary.Environment.DiskLow {
			t.Fatalf("unexpected disk env: %+v", b.Summary.Environment)
		}
		if b.Summary.ErrorsSummary.RecentErrorCodes[ErrDiskFull] < 1 {
			t.Fatalf("expected disk_full >= 1, got %+v", b.Summary.ErrorsSummary.RecentErrorCodes)
		}
		assertNoLeak(t, b, `C:\data`, "ENOSPC")
	})

	t.Run("13_corrupt_install_manifest", func(t *testing.T) {
		f := baselineFacts()
		f.CellsSummary.ManifestStatus = "corrupt"
		f.RawRecentErrors = []string{"corrupt install-manifest.json: invalid character 'x'"}
		b, err := Build(Options{Now: testNow(), Facts: f})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.CellsSummary.ManifestStatus != "corrupt" {
			t.Fatalf("manifest_status = %q, want corrupt", b.Summary.CellsSummary.ManifestStatus)
		}
		assertNoLeak(t, b, "invalid character")
	})

	t.Run("14_wrong_system_clock_skew", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "proxy.log")
		content := `{"ev":"mesh_clock_skew","t":1798196040,"skew_ms":914231,"peer":"peer-clock-secret"}` + "\n"
		if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f := baselineFacts()
		bl := &Blocklist{}
		bl.Add("peer-clock-secret")
		b, err := Build(Options{Now: testNow(), Facts: f, LogPaths: []string{logPath}, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !b.Summary.ErrorsSummary.ClockSkewDetected || b.Summary.ProxyLogHistogram.Events["mesh_clock_skew"].Count != 1 {
			t.Fatalf("unexpected clock skew state: err=%+v hist=%+v", b.Summary.ErrorsSummary, b.Summary.ProxyLogHistogram)
		}
		assertNoLeak(t, b, "914231", "peer-clock-secret")
	})

	t.Run("15_space_umlaut_windows_username", func(t *testing.T) {
		f := baselineFacts()
		f.Environment.PathHasNonASCIIOrSpace = true
		bl := &Blocklist{}
		bl.AddAll("Max Müller", "Max", "Müller", `C:\Users\Max Müller\AppData\Local\a4sx`)
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !b.Summary.Environment.PathHasNonASCIIOrSpace {
			t.Fatalf("expected path_has_non_ascii_or_space=true")
		}
		assertNoLeak(t, b, "Max Müller", "Max", "Müller", `C:\Users`)
	})

	t.Run("16_non_admin_broken_folder_acl", func(t *testing.T) {
		f := baselineFacts()
		f.Environment.IsElevated = false
		f.Environment.HasAdminGroup = false
		f.HostServices.FolderPrivacy = FolderPrivacySummary{
			StateDirOK:  false,
			ConfigDirOK: true,
			IssueCodes:  []string{"world_readable"},
		}
		bl := &Blocklist{}
		bl.AddAll("S-1-5-21-999999-888888-777777-1001", `/home/nonadmin/.local/state/a4sx`)
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		fp := b.Summary.HostServices.FolderPrivacy
		if fp.StateDirOK || len(fp.IssueCodes) != 1 || fp.IssueCodes[0] != "world_readable" {
			t.Fatalf("unexpected folder_privacy: %+v", fp)
		}
		assertNoLeak(t, b, "S-1-5-21", "/home/nonadmin")
	})

	t.Run("17_autostart_hijacked_watchdog_off", func(t *testing.T) {
		f := baselineFacts()
		f.HostServices.Autostart = AutostartSummary{Supported: true, Enabled: true, SignInEntry: "other"}
		f.HostServices.Watchdog = WatchdogSummary{Supported: true, Enabled: false}
		bl := &Blocklist{}
		bl.AddAll(`a4sx-watchdog-task-SECRET99`, `C:\Hijacked\other.exe`)
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.HostServices.Autostart.SignInEntry != "other" ||
			b.Summary.HostServices.Watchdog.Enabled ||
			b.Summary.HostServices.Watchdog.ErrorCode != ErrNone {
			t.Fatalf("unexpected host_services: %+v", b.Summary.HostServices)
		}
		assertNoLeak(t, b, "a4sx-watchdog-task-SECRET99", `C:\Hijacked`, "other.exe")
	})

	t.Run("18_poisoned_proxy_log_crash_loop", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "proxy.log")
		var buf strings.Builder
		poisonLines := []string{
			`{"ev":"drop","t":1798196040,"peer":"evilpeer","msg":"body secret-canary eyJhbGciOiJIUzI1NiJ9.abcdefghij.klmnopqrst"}`,
			`{"ev":"gate_refused","t":1798196040,"reason":"Bearer SECRETTOKEN1234567890"}`,
			`{"ev":"dial_failed","t":1798196040,"error":"alice@example.org 198.51.100.42 2001:db8::42 https://priv.internal.invalid/x?k=1"}`,
			`{"ev":"relay_conn_error","t":1798196040,"detail":"a4sx_m` + "\u200b" + `pc_SPLITTOKEN1234567890 ABCD-EFGH"}`,
			`{"ev":"brand_new_unknown_ev","t":1798196040,"body":"should never appear"}`,
		}
		for i := 0; i < 500; i++ {
			buf.WriteString(poisonLines[i%len(poisonLines)])
			buf.WriteByte('\n')
		}
		if err := os.WriteFile(logPath, []byte(buf.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		bl := &Blocklist{}
		bl.AddAll("evilpeer", "secret-canary", "SECRETTOKEN1234567890", "alice@example.org",
			"198.51.100.42", "2001:db8::42", "priv.internal.invalid", "SPLITTOKEN1234567890",
			"ABCD-EFGH", "brand_new_unknown_ev", "should never appear")
		b, err := Build(Options{Now: testNow(), Facts: baselineFacts(), LogPaths: []string{logPath}, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		h := b.Summary.ProxyLogHistogram
		if h.LinesParsed != 500 || h.Events["drop"].Count != 100 || h.OtherUnknownCount != 100 {
			t.Fatalf("unexpected histogram: %+v", h)
		}
		assertNoLeak(t, b, "evilpeer", "secret-canary", "SECRETTOKEN", "alice@example.org",
			"198.51.100.42", "2001:db8::42", "priv.internal.invalid", "SPLITTOKEN",
			"ABCD-EFGH", "brand_new_unknown_ev", "should never appear")
	})

	t.Run("19_automatic_rollback_notice_active", func(t *testing.T) {
		f := baselineFacts()
		f.HostServices.RollbackNoticePresent = true
		f.HostServices.UpdateState = "rolled_back"
		bl := &Blocklist{}
		bl.AddAll(`C:\staging\a4sx-installer-tmp-99.exe`)
		b, err := Build(Options{Now: testNow(), Facts: f, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if !b.Summary.HostServices.RollbackNoticePresent || b.Summary.HostServices.UpdateState != "rolled_back" {
			t.Fatalf("unexpected rollback state: %+v", b.Summary.HostServices)
		}
		assertNoLeak(t, b, "staging", "a4sx-installer-tmp-99")
	})

	t.Run("20_antigravity_push_env_missing_100_cells_oversized_log", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "proxy.log")
		var buf strings.Builder
		// Write > 1 MiB of older filler lines first so the 256 KiB tail reader MUST truncate them.
		oldLine := `{"ev":"old_filler_event","t":1798100000,"conv":"conv-old-secret-id-999"}` + "\n"
		for buf.Len() < 1024*1024 {
			buf.WriteString(oldLine)
		}
		for i := 0; i < 20; i++ {
			buf.WriteString(`{"ev":"agy_trust_notice","t":1798196040,"conv":"conv-recent-secret-888"}` + "\n")
		}
		if err := os.WriteFile(logPath, []byte(buf.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		f := baselineFacts()
		f.CellsSummary.TotalCells = 100
		f.CellsSummary.PushEnvMissingCount = 3
		bl := &Blocklist{}
		bl.AddAll("conv-old-secret-id-999", "conv-recent-secret-888", "cell-name-99")
		b, err := Build(Options{Now: testNow(), Facts: f, LogPaths: []string{logPath}, Blocklist: bl})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if b.Summary.CellsSummary.TotalCells != 100 || b.Summary.CellsSummary.PushEnvMissingCount != 3 {
			t.Fatalf("unexpected cell counts: %+v", b.Summary.CellsSummary)
		}
		if b.Summary.ProxyLogHistogram.Events["agy_trust_notice"].Count != 20 {
			t.Fatalf("agy_trust_notice count = %d, want 20", b.Summary.ProxyLogHistogram.Events["agy_trust_notice"].Count)
		}
		if b.TotalBytes > MaxArchiveBytes {
			t.Fatalf("archive too large: %d > %d", b.TotalBytes, MaxArchiveBytes)
		}
		assertNoLeak(t, b, "conv-old-secret-id-999", "conv-recent-secret-888", "cell-name-99", "old_filler_event")
	})
}
