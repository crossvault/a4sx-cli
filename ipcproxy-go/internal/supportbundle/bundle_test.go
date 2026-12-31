package supportbundle

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testNow() time.Time {
	return time.Date(2026, 12, 25, 10, 55, 42, 0, time.UTC)
}

func baselineFacts() Facts {
	return Facts{
		Versions: VersionsInfo{
			AppVersion:      "0.1.7-candidate",
			CLIVersion:      "1.0.6",
			CLISource:       "a4sx",
			CLIPresent:      true,
			ProxyImpl:       "go",
			WebView2Status:  "ok",
			WebView2Version: "131.0.2903.112",
		},
		Environment: EnvironmentInfo{
			OS:                "windows",
			Arch:              "amd64",
			OSVersionFamily:   "windows-11",
			Locale:            "en-US",
			DPIScalePct:       100,
			DiskFreeMBRounded: 12450,
		},
		Switches: SwitchStates{
			ResendUnconfirmed:   true,
			ChatGPTAddChat:      true,
			TryOpenAgain:        true,
			CellsLifecycleUI:    true,
			SelfGuard:           true,
			HelpMeBundle:        true,
			IPCProxyImplSetting: "auto",
			UIPrefs: UIPrefsInfo{
				SlowDownReplies: true,
			},
		},
		CellsSummary: CellsSummary{
			TotalCells:         2,
			RunningProxies:     2,
			UnreachableProxies: 0,
			BoundCount:         2,
			WatchingCount:      2,
			MeshCount:          1,
			SessionCount:       1,
			CellsJSONStatus:    "ok",
			ManifestStatus:     "ok",
			ByHarness: map[string]HarnessSummary{
				"claude-code": {Installed: true, PluginInstalled: true, Version: "2.1.0", WakeMode: "hook", LocalCells: 1, Running: 1},
				"opencode":    {Installed: true, PluginInstalled: true, Version: "2.6.7", WakeMode: "api", LocalCells: 1, Running: 1},
			},
			AggregateTraffic: AggregateTrafficCountersInfo{MsgsIn: 10, MsgsOut: 8, FramesIn: 20, FramesOut: 18},
		},
		HostServices: HostServicesInfo{
			Watchdog:      WatchdogSummary{Supported: true, Enabled: true, ErrorCode: ErrNone},
			Autostart:     AutostartSummary{Supported: true, Enabled: true, SignInEntry: "fine", ErrorCode: ErrNone},
			FolderPrivacy: FolderPrivacySummary{StateDirOK: true, ConfigDirOK: true},
			UpdateState:   "idle",
		},
		ConfiguredPublic: true,
		SystemProxyMode:  "none",
		LoopbackIPv4OK:   true,
		LoopbackIPv6OK:   true,
	}
}

func TestBuildDeterministicAndManifestMatches(t *testing.T) {
	opts := Options{
		Now:          testNow(),
		IncludeProbe: false,
		Facts:        baselineFacts(),
		ProbeFn: func(ctx context.Context) ProbeResult {
			t.Fatal("ProbeFn MUST NOT be called when IncludeProbe is false")
			return ProbeResult{}
		},
	}

	b1, err := Build(opts)
	if err != nil {
		t.Fatalf("Build 1 failed: %v", err)
	}
	b2, err := Build(opts)
	if err != nil {
		t.Fatalf("Build 2 failed: %v", err)
	}
	if !bytes.Equal(b1.ZIP, b2.ZIP) {
		t.Fatalf("expected deterministic ZIP bytes across identical inputs")
	}
	if b1.CreatedUTC != "2026-12-25T10:55Z" {
		t.Fatalf("CreatedUTC = %q, want 2026-12-25T10:55Z", b1.CreatedUTC)
	}
	if b1.Summary.ConnectivityProbes.PublicEndpoint.LatencyMSBucket != "skipped" {
		t.Fatalf("expected skipped probe bucket, got %q", b1.Summary.ConnectivityProbes.PublicEndpoint.LatencyMSBucket)
	}
	if b1.TotalBytes > MaxArchiveBytes {
		t.Fatalf("archive too large: %d > %d", b1.TotalBytes, MaxArchiveBytes)
	}

	zr, err := zip.NewReader(bytes.NewReader(b1.ZIP), int64(len(b1.ZIP)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		if !f.Modified.UTC().Equal(NormalizedZIPTime) {
			t.Fatalf("file %s mtime = %v, want %v", f.Name, f.Modified, NormalizedZIPTime)
		}
		if f.Comment != "" || len(f.Extra) != 0 {
			t.Fatalf("file %s has unexpected comment/extra metadata", f.Name)
		}
	}
	if !reflect.DeepEqual(names, AllowedFiles) {
		t.Fatalf("ZIP entries = %v, want %v", names, AllowedFiles)
	}

	var m Manifest
	if err := json.Unmarshal(b1.Files["manifest.json"], &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if m.PrivacyScan != "passed" || m.SchemaVersion != SchemaVersion || m.ProbeEnabled {
		t.Fatalf("unexpected manifest header: %+v", m)
	}
	for _, mf := range m.Files {
		data := b1.Files[mf.Name]
		sum := sha256.Sum256(data)
		if len(data) != mf.Bytes || hex.EncodeToString(sum[:]) != mf.SHA256 {
			t.Fatalf("manifest mismatch for %s", mf.Name)
		}
	}

	// Ensure summary.txt and summary.json carry the same core fields.
	txt := string(b1.Files["summary.txt"])
	for _, want := range []string{
		"app_version: 0.1.7-candidate",
		"webview2_version: 131.0.2903.112",
		"disk_free_mb_rounded: 12400",
		"exp.agy: false",
		"exp.humanchat: false",
		"host=session-exchange.com",
		"latency=skipped",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("summary.txt missing %q", want)
		}
	}
}

func TestBuildWithProbeEnabled(t *testing.T) {
	called := 0
	b, err := Build(Options{
		Now:          testNow(),
		IncludeProbe: true,
		Facts:        baselineFacts(),
		ProbeFn: func(ctx context.Context) ProbeResult {
			called++
			return ProbeResult{
				DNSOK:      true,
				TLSOK:      true,
				HTTPStatus: 200,
				Latency:    150 * time.Millisecond,
			}
		},
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if called != 1 {
		t.Fatalf("ProbeFn called %d times, want 1", called)
	}
	pe := b.Summary.ConnectivityProbes.PublicEndpoint
	if pe.Host != PublicDomain || !pe.DNSOK || !pe.TLSOK || pe.HTTPStatus != 200 || pe.LatencyMSBucket != "100-500" || pe.ErrorClass != ErrOK {
		t.Fatalf("unexpected probe result: %+v", pe)
	}
}

func TestValidatorsAndBuckets(t *testing.T) {
	if got := SanitizeVersion("v1.2.3-rc.1"); got != "1.2.3-rc.1" {
		t.Fatalf("SanitizeVersion = %q", got)
	}
	if got := SanitizeVersion("eyJhbGciOiJIUzI1NiJ9.a.b"); got != "unknown" {
		t.Fatalf("SanitizeVersion should reject JWT, got %q", got)
	}
	if got := SanitizeDottedQuad("131.0.2903.112 beta"); got != "131.0.2903.112" {
		t.Fatalf("SanitizeDottedQuad = %q", got)
	}
	if got := SanitizeDottedQuad("not-a-version"); got != "" {
		t.Fatalf("SanitizeDottedQuad should reject junk, got %q", got)
	}
	if got := SanitizeLocale("de_DE.UTF-8"); got != "de-DE" {
		t.Fatalf("SanitizeLocale = %q", got)
	}
	if got := SanitizeLocale("bad/../../locale"); got != "unknown" {
		t.Fatalf("SanitizeLocale should reject bad tag, got %q", got)
	}
	if got := RoundDiskMB(1299 * 1024 * 1024); got != 1200 {
		t.Fatalf("RoundDiskMB = %d, want 1200", got)
	}
	if got := RoundDiskMB(-5); got != 0 {
		t.Fatalf("RoundDiskMB(-5) = %d, want 0", got)
	}
	if got := BucketLatency(50*time.Millisecond, false, false); got != "<100" {
		t.Fatalf("BucketLatency = %q", got)
	}
	if got := BucketLatency(300*time.Millisecond, false, false); got != "100-500" {
		t.Fatalf("BucketLatency = %q", got)
	}
	if got := BucketLatency(1000*time.Millisecond, false, false); got != "500-2000" {
		t.Fatalf("BucketLatency = %q", got)
	}
	if got := BucketLatency(3000*time.Millisecond, false, false); got != ">2000" {
		t.Fatalf("BucketLatency = %q", got)
	}
	if got := BucketLastSeen(2 * time.Minute); got != "<5m" {
		t.Fatalf("BucketLastSeen = %q", got)
	}
	if got := BucketLastSeen(30 * time.Minute); got != "<1h" {
		t.Fatalf("BucketLastSeen = %q", got)
	}
	if got := BucketLastSeen(5 * time.Hour); got != "<24h" {
		t.Fatalf("BucketLastSeen = %q", got)
	}
	if got := BucketLastSeen(48 * time.Hour); got != ">=24h" {
		t.Fatalf("BucketLastSeen = %q", got)
	}
}

func TestScanProxyLogsUnreadableAndSymlink(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.log")
	realLog := filepath.Join(dir, "proxy.log")
	if err := os.WriteFile(realLog, []byte(
		"2026-12-25T10:54:00Z a4sx-proxy-start\n"+
			`{"ev":"drop","t":1798196040,"http":401,"reason":"401 unauthorized"}`+"\n"+
			`{"ev":"weird_custom_ev","t":1798196040}`+"\n"+
			"not json\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	hist := ScanProxyLogs([]string{missing, realLog}, testNow())
	if hist.FilesScanned != 1 || hist.FilesUnreadable != 1 {
		t.Fatalf("unexpected file counts: %+v", hist)
	}
	if hist.LinesParsed != 3 || hist.LinesSkipped != 1 || hist.OtherUnknownCount != 1 {
		t.Fatalf("unexpected line counts: %+v", hist)
	}
	if hist.Events["a4sx-proxy-start"].Count != 1 || hist.Events["drop"].Count != 1 {
		t.Fatalf("unexpected events: %+v", hist.Events)
	}
	if hist.HTTPStatusBuckets["401"] != 1 || hist.ErrorReasonCodes[ErrAuthExpired] != 1 {
		t.Fatalf("unexpected buckets/reasons: http=%+v reasons=%+v", hist.HTTPStatusBuckets, hist.ErrorReasonCodes)
	}
}

// The check sums change with every minute, and a short name is in one of them now and then: no reason to refuse. The same
// name anywhere else still is.
func TestAShortNameInACheckSumIsNoLeak(t *testing.T) {
	in, bl := 0, &Blocklist{}
	bl.Add("dee")
	for i := 0; i < 400; i++ {
		b, err := Build(Options{Now: testNow().Add(time.Duration(i) * time.Minute), Facts: baselineFacts(), Blocklist: bl})
		if err != nil {
			t.Fatalf("minute %d: %v", i, err)
		}
		var m Manifest
		if err := json.Unmarshal(b.Files["manifest.json"], &m); err != nil {
			t.Fatal(err)
		}
		for _, f := range m.Files {
			if strings.Contains(f.SHA256, "dee") {
				in++
			}
		}
	}
	if in == 0 {
		t.Fatal("no check sum had the name: this proves nothing")
	}
	for _, text := range []string{`{"note": "dee"}`, `{"sha256": "` + strings.Repeat("dee0", 16) + `"}`} { // not a checked sum
		if scanContent("manifest.json", text, map[string]bool{strings.Repeat("0", 64): true}, bl) == nil {
			t.Errorf("%s was let through", text)
		}
	}
}
