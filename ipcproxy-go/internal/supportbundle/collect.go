package supportbundle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const defaultProbeTimeout = 5 * time.Second

// Build constructs an in-memory, default-deny, Layer-1/2/3 verified support bundle.
// If opts.IncludeProbe is false, zero network sockets are opened.
// If Layer-3 ScanArchive fails, Build returns (nil, ErrPrivacyRefused) with zero bytes exposed.
func Build(opts Options) (*Bundle, error) {
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	createdUTC := SanitizeCreatedUTC(now)

	// Collect dynamic blocklist entries from caller + current OS identity and ALWAYS clear after scan.
	bl := &Blocklist{}
	if opts.Blocklist != nil {
		bl.AddAll(opts.Blocklist.values...)
	}
	addOSIdentityToBlocklist(bl)
	defer bl.Clear()

	// Scan proxy.log files using bounded 256 KiB tail reads without following symlinks.
	hist := ScanProxyLogs(opts.LogPaths, now)

	// Optional single unauthenticated connectivity check to https://session-exchange.com/.
	probe := PublicEndpointProbe{
		Host:            PublicDomain,
		DNSOK:           false,
		TLSOK:           false,
		HTTPStatus:      0,
		LatencyMSBucket: "skipped",
		ErrorClass:      ErrNone,
	}
	if opts.IncludeProbe {
		fn := opts.ProbeFn
		if fn == nil {
			fn = DefaultProbe
		}
		pctx, cancel := context.WithTimeout(context.Background(), defaultProbeTimeout)
		pr := fn(pctx)
		cancel()
		probe = publicEndpointFromResult(pr)
	}

	summary := buildSummary(createdUTC, opts.IncludeProbe, opts.Facts, probe, hist)

	summaryJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, err
	}
	summaryJSON = append(summaryJSON, '\n')
	summaryTXT := []byte(renderSummaryTXT(summary))
	readmeTXT := []byte(renderReadmeTXT(createdUTC, opts.IncludeProbe))

	files := map[string][]byte{
		"README.txt":   readmeTXT,
		"summary.json": summaryJSON,
		"summary.txt":  summaryTXT,
	}
	if opts.testMutateFiles != nil {
		opts.testMutateFiles(files)
	}

	manifest := buildManifest(createdUTC, opts.IncludeProbe, files)
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestJSON = append(manifestJSON, '\n')
	files["manifest.json"] = manifestJSON

	zipBytes, totalBytes, err := packZip(files)
	if err != nil {
		return nil, err
	}

	if err := ScanArchive(zipBytes, bl); err != nil {
		// Fail closed: drop all bytes before returning.
		clear(zipBytes)
		for k, b := range files {
			clear(b)
			delete(files, k)
		}
		return nil, err
	}

	return &Bundle{
		CreatedUTC:   createdUTC,
		ProbeEnabled: opts.IncludeProbe,
		Summary:      summary,
		Files:        files,
		ZIP:          zipBytes,
		TotalBytes:   totalBytes,
	}, nil
}

// DefaultProbe performs ONE unauthenticated HEAD (falling back to GET only on 405)
// request to https://session-exchange.com/ with strict 5s timeout, no cookies,
// no Authorization, no custom headers, and no redirects to other hosts.
func DefaultProbe(ctx context.Context) ProbeResult {
	start := time.Now()
	target := "https://" + PublicDomain + "/"

	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	tr := &http.Transport{
		Proxy: cli.ProxyFromEnvironmentOrSystem,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
		TLSHandshakeTimeout: defaultProbeTimeout,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   defaultProbeTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if strings.ToLower(req.URL.Hostname()) != PublicDomain || len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	dnsOK := true
	tlsOK := false
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return ProbeResult{DNSOK: false, TLSOK: false, Latency: time.Since(start), Err: err}
	}
	resp, err := client.Do(req)
	if err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no such host") || strings.Contains(lower, "lookup ") {
			dnsOK = false
		}
		timedOut := errors.Is(err, context.DeadlineExceeded) || strings.Contains(lower, "timeout")
		return ProbeResult{
			DNSOK:    dnsOK,
			TLSOK:    tlsOK,
			Latency:  time.Since(start),
			TimedOut: timedOut,
			Err:      err,
		}
	}
	_ = resp.Body.Close()
	tlsOK = resp.TLS != nil
	status := resp.StatusCode
	if status == http.StatusMethodNotAllowed {
		greq, gerr := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if gerr == nil {
			gresp, gerr := client.Do(greq)
			if gerr == nil {
				_ = gresp.Body.Close()
				tlsOK = gresp.TLS != nil
				status = gresp.StatusCode
			}
		}
	}
	return ProbeResult{
		DNSOK:      true,
		TLSOK:      tlsOK,
		HTTPStatus: status,
		Latency:    time.Since(start),
	}
}

func publicEndpointFromResult(pr ProbeResult) PublicEndpointProbe {
	out := PublicEndpointProbe{
		Host:            PublicDomain,
		DNSOK:           pr.DNSOK,
		TLSOK:           pr.TLSOK,
		HTTPStatus:      pr.HTTPStatus,
		LatencyMSBucket: BucketLatency(pr.Latency, pr.TimedOut, false),
		ErrorClass:      ErrOK,
	}
	if out.HTTPStatus < 0 || out.HTTPStatus > 599 {
		out.HTTPStatus = 0
	}
	switch {
	case pr.TimedOut:
		out.ErrorClass = ErrTimeout
		out.LatencyMSBucket = "timeout"
	case pr.Err != nil:
		out.ErrorClass = MapErrorClass(pr.Err.Error())
	case out.HTTPStatus == http.StatusProxyAuthRequired:
		out.ErrorClass = ErrProxyAuthRequired
	case out.HTTPStatus == http.StatusUnauthorized:
		out.ErrorClass = ErrAuthExpired
	case out.HTTPStatus == http.StatusTooManyRequests:
		out.ErrorClass = ErrRateLimited
	case out.HTTPStatus >= 500:
		out.ErrorClass = ErrHTTP5xx
	case out.HTTPStatus >= 400:
		out.ErrorClass = ErrHTTP4xx
	case out.HTTPStatus == 0 && !pr.DNSOK:
		out.ErrorClass = ErrDNSFailed
	case out.HTTPStatus == 0 && !pr.TLSOK:
		out.ErrorClass = ErrTLSError
	default:
		out.ErrorClass = ErrOK
	}
	return out
}

func buildSummary(createdUTC string, probeEnabled bool, f Facts, probe PublicEndpointProbe, hist ProxyLogHistogram) Summary {
	// Versions — strict regex allowlists only.
	wvStatus := sanitizeEnum(f.Versions.WebView2Status, "not_applicable", "ok", "missing", "unsupported", "not_applicable")
	wvVer := ""
	if wvStatus != "missing" && wvStatus != "not_applicable" {
		wvVer = SanitizeDottedQuad(f.Versions.WebView2Version)
	}
	versions := VersionsInfo{
		AppVersion:      SanitizeVersion(f.Versions.AppVersion),
		CLIVersion:      SanitizeVersion(f.Versions.CLIVersion),
		CLISource:       sanitizeEnum(f.Versions.CLISource, "none", "a4sx", "amdx", "none"),
		CLIPresent:      f.Versions.CLIPresent,
		ProxyImpl:       sanitizeEnum(f.Versions.ProxyImpl, "unknown", "go", "py", "unknown"),
		WebView2Status:  wvStatus,
		WebView2Version: wvVer,
	}

	// Environment — booleans, clamped ints, and BCP-47 locale only.
	osName := f.Environment.OS
	if osName == "" {
		osName = runtime.GOOS
	}
	osName = sanitizeEnum(osName, "unknown", "windows", "linux", "darwin", "unknown")
	archName := f.Environment.Arch
	if archName == "" {
		archName = runtime.GOARCH
	}
	archName = sanitizeEnum(archName, "unknown", "amd64", "arm64", "386", "arm", "unknown")
	dpi := f.Environment.DPIScalePct
	if dpi < 50 || dpi > 400 {
		dpi = 0
	}
	diskRounded := (max(f.Environment.DiskFreeMBRounded, 0) / 100) * 100
	diskLow := f.Environment.DiskLow || (diskRounded < 500 && f.Environment.DiskFreeMBRounded >= 0)
	env := EnvironmentInfo{
		OS:                     osName,
		Arch:                   archName,
		OSVersionFamily:        sanitizeEnum(f.Environment.OSVersionFamily, "unknown", "windows-11", "windows-10", "macos", "linux", "unknown"),
		Locale:                 SanitizeLocale(f.Environment.Locale),
		DPIScalePct:            dpi,
		DiskFreeMBRounded:      diskRounded,
		DiskLow:                diskLow,
		IsElevated:             f.Environment.IsElevated,
		HasAdminGroup:          f.Environment.HasAdminGroup,
		HomeOnNonDefaultDrive:  f.Environment.HomeOnNonDefaultDrive,
		PathHasNonASCIIOrSpace: f.Environment.PathHasNonASCIIOrSpace,
	}

	// Switches — booleans and enum only.
	sw := f.Switches
	sw.IPCProxyImplSetting = sanitizeEnum(sw.IPCProxyImplSetting, "auto", "auto", "go", "py", "other")

	// Cells summary — fixed canonical harness keys, counts only.
	byHarness := make(map[string]HarnessSummary, len(AllHarnessKeys))
	for _, k := range AllHarnessKeys {
		hs := f.CellsSummary.ByHarness[string(k)]
		ver := ""
		if hs.Version != "" {
			if v := SanitizeVersion(hs.Version); v != "unknown" {
				ver = v
			}
		}
		byHarness[string(k)] = HarnessSummary{
			Installed:       hs.Installed,
			PluginInstalled: hs.PluginInstalled,
			Version:         ver,
			WakeMode:        sanitizeEnum(hs.WakeMode, "none", "hook", "api", "push", "pull", "none"),
			LocalCells:      max(hs.LocalCells, 0),
			Running:         max(hs.Running, 0),
		}
	}
	manifestStatus := sanitizeEnum(f.CellsSummary.ManifestStatus, "unknown", "ok", "missing", "corrupt", "exe_missing", "unknown")
	cells := CellsSummary{
		TotalCells:           max(f.CellsSummary.TotalCells, 0),
		RunningProxies:       max(f.CellsSummary.RunningProxies, 0),
		UnreachableProxies:   max(f.CellsSummary.UnreachableProxies, 0),
		BoundCount:           max(f.CellsSummary.BoundCount, 0),
		WatchingCount:        max(f.CellsSummary.WatchingCount, 0),
		PullOnlyCount:        max(f.CellsSummary.PullOnlyCount, 0),
		PushReadyCount:       max(f.CellsSummary.PushReadyCount, 0),
		PushEnvMissingCount:  max(f.CellsSummary.PushEnvMissingCount, 0),
		MeshCount:            max(f.CellsSummary.MeshCount, 0),
		SessionCount:         max(f.CellsSummary.SessionCount, 0),
		WakeBrakeActivePairs: max(f.CellsSummary.WakeBrakeActivePairs, 0),
		CellsJSONStatus:      sanitizeEnum(f.CellsSummary.CellsJSONStatus, "unknown", "ok", "missing", "corrupt", "permission_error", "unknown"),
		ManifestStatus:       manifestStatus,
		ByHarness:            byHarness,
		AggregateTraffic: AggregateTrafficCountersInfo{
			MsgsIn:    max(f.CellsSummary.AggregateTraffic.MsgsIn, 0),
			MsgsOut:   max(f.CellsSummary.AggregateTraffic.MsgsOut, 0),
			FramesIn:  max(f.CellsSummary.AggregateTraffic.FramesIn, 0),
			FramesOut: max(f.CellsSummary.AggregateTraffic.FramesOut, 0),
			Dropped:   max(f.CellsSummary.AggregateTraffic.Dropped, 0),
		},
	}

	// Host services — enums and booleans only (never TaskName, path, or raw error).
	wdErr := SanitizeErrorClass(f.HostServices.Watchdog.ErrorCode)
	if f.HostServices.Watchdog.ErrorCode == "" {
		wdErr = ErrNone
	}
	if strings.TrimSpace(f.RawWatchdogError) != "" {
		wdErr = MapErrorClass(f.RawWatchdogError)
	}
	asErr := SanitizeErrorClass(f.HostServices.Autostart.ErrorCode)
	if f.HostServices.Autostart.ErrorCode == "" {
		asErr = ErrNone
	}
	if strings.TrimSpace(f.RawAutostartError) != "" {
		asErr = MapErrorClass(f.RawAutostartError)
	}
	issueSet := map[string]bool{}
	for _, code := range f.HostServices.FolderPrivacy.IssueCodes {
		c := strings.ToLower(strings.TrimSpace(code))
		if AllowedFolderIssueCodes[c] {
			issueSet[c] = true
		} else if c != "" {
			issueSet["unknown"] = true
		}
	}
	issues := make([]string, 0, len(issueSet))
	for c := range issueSet {
		issues = append(issues, c)
	}
	sort.Strings(issues)

	host := HostServicesInfo{
		Watchdog: WatchdogSummary{
			Supported:    f.HostServices.Watchdog.Supported,
			Enabled:      f.HostServices.Watchdog.Enabled,
			NeedsInstall: f.HostServices.Watchdog.NeedsInstall,
			NoCLI:        f.HostServices.Watchdog.NoCLI,
			ErrorCode:    wdErr,
		},
		Autostart: AutostartSummary{
			Supported:   f.HostServices.Autostart.Supported,
			Enabled:     f.HostServices.Autostart.Enabled,
			SignInEntry: sanitizeEnum(f.HostServices.Autostart.SignInEntry, "fine", "fine", "ours", "other", "alone", "error"),
			ErrorCode:   asErr,
		},
		FolderPrivacy: FolderPrivacySummary{
			StateDirOK:  f.HostServices.FolderPrivacy.StateDirOK,
			ConfigDirOK: f.HostServices.FolderPrivacy.ConfigDirOK,
			IssueCodes:  issues,
		},
		RollbackNoticePresent:      f.HostServices.RollbackNoticePresent,
		MissingCLINoticePresent:    f.HostServices.MissingCLINoticePresent,
		MissingCLICanSelfReinstall: f.HostServices.MissingCLICanSelfReinstall,
		UpdateState:                sanitizeEnum(f.HostServices.UpdateState, "idle", "idle", "checking", "downloading", "verifying", "rolled_back", "error"),
	}

	// Errors summary — codes and counts only.
	sources := make(map[string]ErrorClass, len(SnapshotErrorSourceKeys))
	for _, k := range SnapshotErrorSourceKeys {
		sources[k] = ErrOK
		if v, ok := f.ErrorsSummary.SnapshotErrorSources[k]; ok && v != "" {
			sources[k] = SanitizeErrorClass(v)
		}
		if raw, ok := f.RawSnapshotErrors[k]; ok && strings.TrimSpace(raw) != "" {
			sources[k] = MapErrorClass(raw)
		}
	}
	recent := map[ErrorClass]int{}
	for k, n := range f.ErrorsSummary.RecentErrorCodes {
		c := SanitizeErrorClass(k)
		if n > 0 && c != ErrOK && c != ErrNone {
			recent[c] += n
		}
	}
	for _, raw := range f.RawRecentErrors {
		c := MapErrorClass(raw)
		if c != ErrOK && c != ErrNone {
			recent[c]++
		}
	}
	for _, k := range SnapshotErrorSourceKeys {
		if c := sources[k]; c != ErrOK && c != ErrNone {
			recent[c]++
		}
	}
	lastInternal := f.ErrorsSummary.LastInternalErrorClass
	if lastInternal == "" {
		lastInternal = ErrNone
	} else {
		lastInternal = SanitizeErrorClass(lastInternal)
	}
	if strings.TrimSpace(f.RawLastInternal) != "" {
		lastInternal = MapErrorClass(f.RawLastInternal)
	}

	clockSkew := f.ErrorsSummary.ClockSkewDetected || f.ClockSkewFlag || hist.Events["mesh_clock_skew"].Count > 0 || recent[ErrClockSkew] > 0
	portConflict := f.ErrorsSummary.PortConflictDetected || f.PortConflictFlag || recent[ErrPortInUse] > 0
	defender := host.MissingCLINoticePresent || manifestStatus == "exe_missing"

	errs := ErrorsSummary{
		SnapshotErrorSources:        sources,
		RecentErrorCodes:            recent,
		LastInternalErrorClass:      lastInternal,
		InternalErrorCount24h:       max(f.ErrorsSummary.InternalErrorCount24h, 0),
		PortConflictDetected:        portConflict,
		ClockSkewDetected:           clockSkew,
		DefenderQuarantineSuspected: defender,
	}

	// Connectivity probes.
	totalLocal := cells.RunningProxies + cells.UnreachableProxies
	conn := ConnectivityProbes{
		Enabled:                  probeEnabled,
		PublicEndpoint:           probe,
		ConfiguredServerIsPublic: f.ConfiguredPublic,
		SystemProxyMode:          sanitizeEnum(f.SystemProxyMode, "none", "none", "http_env", "pac", "manual", "unknown"),
		LoopbackIPv4OK:           f.LoopbackIPv4OK,
		LoopbackIPv6OK:           f.LoopbackIPv6OK,
		LocalProxyReachable: LocalProxyReachableInfo{
			Reachable: cells.RunningProxies,
			Total:     totalLocal,
		},
	}

	var docSummary *DoctorSummary
	if f.DoctorSummary != nil {
		rc := f.DoctorSummary.RelayPreflightClass
		if rc == "" {
			rc = ErrNone
		} else {
			rc = SanitizeErrorClass(rc)
		}
		if probeEnabled && rc == ErrNone {
			rc = probe.ErrorClass
		}
		docSummary = &DoctorSummary{
			SymlinkWarnings:     max(f.DoctorSummary.SymlinkWarnings, 0),
			PermWarnings:        max(f.DoctorSummary.PermWarnings, 0),
			RelayPreflightClass: rc,
		}
	}

	return Summary{
		SchemaVersion:      SchemaVersion,
		CreatedUTC:         createdUTC,
		Versions:           versions,
		Environment:        env,
		Switches:           sw,
		CellsSummary:       cells,
		HostServices:       host,
		ErrorsSummary:      errs,
		ConnectivityProbes: conn,
		ProxyLogHistogram:  hist,
		DoctorSummary:      docSummary,
	}
}

func buildManifest(createdUTC string, probeEnabled bool, files map[string][]byte) Manifest {
	names := []string{"README.txt", "summary.json", "summary.txt"}
	mfs := make([]ManifestFile, 0, len(names))
	for _, n := range names {
		data := files[n]
		sum := sha256.Sum256(data)
		mfs = append(mfs, ManifestFile{
			Name:   n,
			Bytes:  len(data),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	return Manifest{
		SchemaVersion: SchemaVersion,
		CreatedUTC:    createdUTC,
		ProbeEnabled:  probeEnabled,
		PrivacyScan:   "passed",
		Files:         mfs,
	}
}

func renderReadmeTXT(createdUTC string, probeEnabled bool) string {
	probeLine := "Network check: skipped (no network requests were made)."
	if probeEnabled {
		probeLine = "Network check: one unauthenticated check to https://" + PublicDomain + "/ was run."
	}
	var b strings.Builder
	b.WriteString("a4sx Support Report\n")
	b.WriteString("===================\n\n")
	b.WriteString("Created (UTC): " + createdUTC + "\n")
	b.WriteString(probeLine + "\n\n")
	b.WriteString("Nothing was sent automatically. This file stays on your computer unless you\n")
	b.WriteString("choose to share it with support.\n\n")
	b.WriteString("Files inside this archive:\n")
	b.WriteString("- README.txt: this explanation\n")
	b.WriteString("- manifest.json: file sizes, SHA-256 hashes, and privacy check result\n")
	b.WriteString("- summary.json: structured summary of versions, settings, counts, and error codes\n")
	b.WriteString("- summary.txt: plain-text version of the exact same summary\n\n")
	b.WriteString("What is never collected:\n")
	b.WriteString("- Keys, tokens, passwords, JWTs, invite codes, or pairing codes\n")
	b.WriteString("- Emails, usernames, display names, or local folder paths\n")
	b.WriteString("- Cell names, mesh names, peer names, IDs, or chat message bodies\n")
	b.WriteString("- Raw log lines, raw error messages, or IP addresses\n")
	return b.String()
}

func renderSummaryTXT(s Summary) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "a4sx Support Summary\n")
	fmt.Fprintf(&b, "schema_version: %d\n", s.SchemaVersion)
	fmt.Fprintf(&b, "created_utc: %s\n\n", s.CreatedUTC)

	fmt.Fprintf(&b, "[versions]\n")
	fmt.Fprintf(&b, "app_version: %s\n", s.Versions.AppVersion)
	fmt.Fprintf(&b, "cli_version: %s\n", s.Versions.CLIVersion)
	fmt.Fprintf(&b, "cli_source: %s\n", s.Versions.CLISource)
	fmt.Fprintf(&b, "cli_present: %t\n", s.Versions.CLIPresent)
	fmt.Fprintf(&b, "proxy_impl: %s\n", s.Versions.ProxyImpl)
	fmt.Fprintf(&b, "webview2_status: %s\n", s.Versions.WebView2Status)
	if s.Versions.WebView2Version != "" {
		fmt.Fprintf(&b, "webview2_version: %s\n", s.Versions.WebView2Version)
	}

	fmt.Fprintf(&b, "\n[environment]\n")
	fmt.Fprintf(&b, "os: %s\n", s.Environment.OS)
	fmt.Fprintf(&b, "arch: %s\n", s.Environment.Arch)
	fmt.Fprintf(&b, "os_version_family: %s\n", s.Environment.OSVersionFamily)
	fmt.Fprintf(&b, "locale: %s\n", s.Environment.Locale)
	fmt.Fprintf(&b, "dpi_scale_pct: %d\n", s.Environment.DPIScalePct)
	fmt.Fprintf(&b, "disk_free_mb_rounded: %d\n", s.Environment.DiskFreeMBRounded)
	fmt.Fprintf(&b, "disk_low: %t\n", s.Environment.DiskLow)
	fmt.Fprintf(&b, "is_elevated: %t\n", s.Environment.IsElevated)
	fmt.Fprintf(&b, "has_admin_group: %t\n", s.Environment.HasAdminGroup)
	fmt.Fprintf(&b, "home_on_non_default_drive: %t\n", s.Environment.HomeOnNonDefaultDrive)
	fmt.Fprintf(&b, "path_has_non_ascii_or_space: %t\n", s.Environment.PathHasNonASCIIOrSpace)

	fmt.Fprintf(&b, "\n[switches]\n")
	fmt.Fprintf(&b, "auto_wake_opencode: %t\n", s.Switches.AutoWakeOpenCode)
	fmt.Fprintf(&b, "auto_wake_codex: %t\n", s.Switches.AutoWakeCodex)
	fmt.Fprintf(&b, "auto_wake_grok: %t\n", s.Switches.AutoWakeGrok)
	fmt.Fprintf(&b, "auto_wake_cursor: %t\n", s.Switches.AutoWakeCursor)
	fmt.Fprintf(&b, "resend_unconfirmed: %t\n", s.Switches.ResendUnconfirmed)
	fmt.Fprintf(&b, "chatgpt_add_chat: %t\n", s.Switches.ChatGPTAddChat)
	fmt.Fprintf(&b, "try_open_again: %t\n", s.Switches.TryOpenAgain)
	fmt.Fprintf(&b, "cells_lifecycle_ui: %t\n", s.Switches.CellsLifecycleUI)
	fmt.Fprintf(&b, "try_cell_chat: %t\n", s.Switches.TryCellChat)
	fmt.Fprintf(&b, "self_guard: %t\n", s.Switches.SelfGuard)
	fmt.Fprintf(&b, "autostart_service: %t\n", s.Switches.AutostartService)
	fmt.Fprintf(&b, "non_interactive: %t\n", s.Switches.NonInteractive)
	fmt.Fprintf(&b, "no_update_notice: %t\n", s.Switches.NoUpdateNotice)
	fmt.Fprintf(&b, "debug: %t\n", s.Switches.Debug)
	fmt.Fprintf(&b, "help_me_bundle: %t\n", s.Switches.HelpMeBundle)
	fmt.Fprintf(&b, "ipc_proxy_impl_setting: %s\n", s.Switches.IPCProxyImplSetting)
	fmt.Fprintf(&b, "exp.agy: %t\n", s.Switches.ExperimentalFlags.Agy)
	fmt.Fprintf(&b, "exp.codex: %t\n", s.Switches.ExperimentalFlags.Codex)
	fmt.Fprintf(&b, "exp.grok: %t\n", s.Switches.ExperimentalFlags.Grok)
	fmt.Fprintf(&b, "exp.opencode: %t\n", s.Switches.ExperimentalFlags.OpenCode)
	fmt.Fprintf(&b, "exp.browser: %t\n", s.Switches.ExperimentalFlags.Browser)
	fmt.Fprintf(&b, "exp.humanchat: %t\n", s.Switches.ExperimentalFlags.HumanChat)
	fmt.Fprintf(&b, "exp.personchat: %t\n", s.Switches.ExperimentalFlags.PersonChat)
	fmt.Fprintf(&b, "exp.personprompts: %t\n", s.Switches.ExperimentalFlags.PersonPrompts)
	fmt.Fprintf(&b, "exp.persontalk: %t\n", s.Switches.ExperimentalFlags.PersonTalk)
	fmt.Fprintf(&b, "exp.personhold: %t\n", s.Switches.ExperimentalFlags.PersonHold)
	fmt.Fprintf(&b, "start_hidden: %t\n", s.Switches.UIPrefs.StartHidden)
	fmt.Fprintf(&b, "back_to_last_good: %t\n", s.Switches.UIPrefs.BackToLastGood)
	fmt.Fprintf(&b, "slow_down_replies: %t\n", s.Switches.UIPrefs.SlowDownReplies)

	fmt.Fprintf(&b, "\n[cells_summary]\n")
	fmt.Fprintf(&b, "total_cells: %d\n", s.CellsSummary.TotalCells)
	fmt.Fprintf(&b, "running_proxies: %d\n", s.CellsSummary.RunningProxies)
	fmt.Fprintf(&b, "unreachable_proxies: %d\n", s.CellsSummary.UnreachableProxies)
	fmt.Fprintf(&b, "bound_count: %d\n", s.CellsSummary.BoundCount)
	fmt.Fprintf(&b, "watching_count: %d\n", s.CellsSummary.WatchingCount)
	fmt.Fprintf(&b, "pull_only_count: %d\n", s.CellsSummary.PullOnlyCount)
	fmt.Fprintf(&b, "push_ready_count: %d\n", s.CellsSummary.PushReadyCount)
	fmt.Fprintf(&b, "push_env_missing_count: %d\n", s.CellsSummary.PushEnvMissingCount)
	fmt.Fprintf(&b, "mesh_count: %d\n", s.CellsSummary.MeshCount)
	fmt.Fprintf(&b, "session_count: %d\n", s.CellsSummary.SessionCount)
	fmt.Fprintf(&b, "wake_brake_active_pairs: %d\n", s.CellsSummary.WakeBrakeActivePairs)
	fmt.Fprintf(&b, "cells_json_status: %s\n", s.CellsSummary.CellsJSONStatus)
	fmt.Fprintf(&b, "manifest_status: %s\n", s.CellsSummary.ManifestStatus)
	for _, k := range AllHarnessKeys {
		hs := s.CellsSummary.ByHarness[string(k)]
		fmt.Fprintf(&b, "harness.%s: installed=%t plugin=%t wake=%s cells=%d running=%d",
			k, hs.Installed, hs.PluginInstalled, hs.WakeMode, hs.LocalCells, hs.Running)
		if hs.Version != "" {
			fmt.Fprintf(&b, " version=%s", hs.Version)
		}
		fmt.Fprintf(&b, "\n")
	}
	fmt.Fprintf(&b, "traffic: msgs_in=%d msgs_out=%d frames_in=%d frames_out=%d dropped=%d\n",
		s.CellsSummary.AggregateTraffic.MsgsIn,
		s.CellsSummary.AggregateTraffic.MsgsOut,
		s.CellsSummary.AggregateTraffic.FramesIn,
		s.CellsSummary.AggregateTraffic.FramesOut,
		s.CellsSummary.AggregateTraffic.Dropped)

	fmt.Fprintf(&b, "\n[host_services]\n")
	fmt.Fprintf(&b, "watchdog: supported=%t enabled=%t needs_install=%t no_cli=%t error=%s\n",
		s.HostServices.Watchdog.Supported, s.HostServices.Watchdog.Enabled,
		s.HostServices.Watchdog.NeedsInstall, s.HostServices.Watchdog.NoCLI, s.HostServices.Watchdog.ErrorCode)
	fmt.Fprintf(&b, "autostart: supported=%t enabled=%t sign_in_entry=%s error=%s\n",
		s.HostServices.Autostart.Supported, s.HostServices.Autostart.Enabled,
		s.HostServices.Autostart.SignInEntry, s.HostServices.Autostart.ErrorCode)
	fmt.Fprintf(&b, "folder_privacy: state_dir_ok=%t config_dir_ok=%t issues=%s\n",
		s.HostServices.FolderPrivacy.StateDirOK, s.HostServices.FolderPrivacy.ConfigDirOK,
		strings.Join(s.HostServices.FolderPrivacy.IssueCodes, ","))
	fmt.Fprintf(&b, "rollback_notice_present: %t\n", s.HostServices.RollbackNoticePresent)
	fmt.Fprintf(&b, "missing_cli_notice_present: %t\n", s.HostServices.MissingCLINoticePresent)
	fmt.Fprintf(&b, "missing_cli_can_self_reinstall: %t\n", s.HostServices.MissingCLICanSelfReinstall)
	fmt.Fprintf(&b, "update_state: %s\n", s.HostServices.UpdateState)

	fmt.Fprintf(&b, "\n[errors_summary]\n")
	for _, k := range SnapshotErrorSourceKeys {
		fmt.Fprintf(&b, "source.%s: %s\n", k, s.ErrorsSummary.SnapshotErrorSources[k])
	}
	rkeys := make([]string, 0, len(s.ErrorsSummary.RecentErrorCodes))
	for k := range s.ErrorsSummary.RecentErrorCodes {
		rkeys = append(rkeys, string(k))
	}
	sort.Strings(rkeys)
	for _, k := range rkeys {
		fmt.Fprintf(&b, "recent.%s: %d\n", k, s.ErrorsSummary.RecentErrorCodes[ErrorClass(k)])
	}
	fmt.Fprintf(&b, "last_internal_error_class: %s\n", s.ErrorsSummary.LastInternalErrorClass)
	fmt.Fprintf(&b, "internal_error_count_24h: %d\n", s.ErrorsSummary.InternalErrorCount24h)
	fmt.Fprintf(&b, "port_conflict_detected: %t\n", s.ErrorsSummary.PortConflictDetected)
	fmt.Fprintf(&b, "clock_skew_detected: %t\n", s.ErrorsSummary.ClockSkewDetected)
	fmt.Fprintf(&b, "defender_quarantine_suspected: %t\n", s.ErrorsSummary.DefenderQuarantineSuspected)

	fmt.Fprintf(&b, "\n[connectivity_probes]\n")
	fmt.Fprintf(&b, "enabled: %t\n", s.ConnectivityProbes.Enabled)
	fmt.Fprintf(&b, "public_endpoint: host=%s dns_ok=%t tls_ok=%t http_status=%d latency=%s error=%s\n",
		s.ConnectivityProbes.PublicEndpoint.Host, s.ConnectivityProbes.PublicEndpoint.DNSOK,
		s.ConnectivityProbes.PublicEndpoint.TLSOK, s.ConnectivityProbes.PublicEndpoint.HTTPStatus,
		s.ConnectivityProbes.PublicEndpoint.LatencyMSBucket, s.ConnectivityProbes.PublicEndpoint.ErrorClass)
	fmt.Fprintf(&b, "configured_server_is_public: %t\n", s.ConnectivityProbes.ConfiguredServerIsPublic)
	fmt.Fprintf(&b, "system_proxy_mode: %s\n", s.ConnectivityProbes.SystemProxyMode)
	fmt.Fprintf(&b, "loopback_ipv4_ok: %t\n", s.ConnectivityProbes.LoopbackIPv4OK)
	fmt.Fprintf(&b, "loopback_ipv6_ok: %t\n", s.ConnectivityProbes.LoopbackIPv6OK)
	fmt.Fprintf(&b, "local_proxy_reachable: %d/%d\n",
		s.ConnectivityProbes.LocalProxyReachable.Reachable, s.ConnectivityProbes.LocalProxyReachable.Total)

	fmt.Fprintf(&b, "\n[proxy_log_histogram]\n")
	fmt.Fprintf(&b, "files_scanned: %d\n", s.ProxyLogHistogram.FilesScanned)
	fmt.Fprintf(&b, "files_unreadable: %d\n", s.ProxyLogHistogram.FilesUnreadable)
	fmt.Fprintf(&b, "lines_parsed: %d\n", s.ProxyLogHistogram.LinesParsed)
	fmt.Fprintf(&b, "lines_skipped: %d\n", s.ProxyLogHistogram.LinesSkipped)
	fmt.Fprintf(&b, "other_unknown_count: %d\n", s.ProxyLogHistogram.OtherUnknownCount)
	for _, k := range sortedKeys(s.ProxyLogHistogram.Events) {
		ev := s.ProxyLogHistogram.Events[k]
		fmt.Fprintf(&b, "event.%s: count=%d last_seen=%s\n", k, ev.Count, ev.LastSeenBucket)
	}
	for _, k := range sortedKeys(s.ProxyLogHistogram.HTTPStatusBuckets) {
		fmt.Fprintf(&b, "http.%s: %d\n", k, s.ProxyLogHistogram.HTTPStatusBuckets[k])
	}
	erkeys := make([]string, 0, len(s.ProxyLogHistogram.ErrorReasonCodes))
	for k := range s.ProxyLogHistogram.ErrorReasonCodes {
		erkeys = append(erkeys, string(k))
	}
	sort.Strings(erkeys)
	for _, k := range erkeys {
		fmt.Fprintf(&b, "reason.%s: %d\n", k, s.ProxyLogHistogram.ErrorReasonCodes[ErrorClass(k)])
	}
	if s.DoctorSummary != nil {
		fmt.Fprintf(&b, "\n[doctor_summary]\n")
		fmt.Fprintf(&b, "symlink_warnings: %d\n", s.DoctorSummary.SymlinkWarnings)
		fmt.Fprintf(&b, "perm_warnings: %d\n", s.DoctorSummary.PermWarnings)
		fmt.Fprintf(&b, "relay_preflight_class: %s\n", s.DoctorSummary.RelayPreflightClass)
	}
	return b.String()
}

func addOSIdentityToBlocklist(bl *Blocklist) {
	if bl == nil {
		return
	}
	if u, err := user.Current(); err == nil && u != nil {
		addIdentityParts(bl, u.Username)
		addIdentityParts(bl, u.Name)
	}
	for _, env := range []string{"USERNAME", "USER", "LOGNAME"} {
		addIdentityParts(bl, os.Getenv(env))
	}
	for _, env := range []string{"HOME", "USERPROFILE"} {
		if d := strings.TrimSpace(os.Getenv(env)); d != "" {
			if base := filepath.Base(d); base != "" && base != "." && base != string(os.PathSeparator) {
				addIdentityParts(bl, base)
			}
		}
	}
}

// osIdentitySchemaWords lists brand/schema tokens that legitimately appear in
// static report boilerplate or enum values; when derived automatically from OS
// display-name splitting (e.g. a full name like "a4sx test"), these single-word
// fragments are skipped so they don't trigger false-positive self-refusals.
// The full multi-word name, exact account name (e.g. "exampleuser"), and all path,
// email, token, IP, and hostname rules remain strictly enforced.
var osIdentitySchemaWords = map[string]bool{
	"a4sx": true, "amdx": true, "admin": true, "auto": true, "cell": true,
	"cells": true, "cli": true, "dev": true, "error": true, "false": true,
	"file": true, "files": true, "go": true, "gui": true, "home": true,
	"idle": true, "linux": true, "local": true, "macos": true, "mesh": true,
	"none": true, "ok": true, "other": true, "proxy": true, "py": true,
	"report": true, "root": true, "summary": true, "support": true,
	"system": true, "test": true, "true": true, "unknown": true, "user": true,
	"windows": true,
}

func addIdentityParts(bl *Blocklist, s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	// Handle DOMAIN\user on Windows without losing the full value.
	if i := strings.LastIndexByte(s, '\\'); i >= 0 && i+1 < len(s) {
		addIdentityWord(bl, s)
		s = strings.TrimSpace(s[i+1:])
	}
	addIdentityWord(bl, s)
	// Handle multi-word display names like "Max Müller".
	for _, part := range strings.Fields(s) {
		if len(part) >= 2 {
			addIdentityWord(bl, part)
		}
	}
}

func addIdentityWord(bl *Blocklist, w string) {
	w = strings.TrimSpace(w)
	if w == "" || osIdentitySchemaWords[strings.ToLower(w)] {
		return
	}
	bl.Add(w)
}
