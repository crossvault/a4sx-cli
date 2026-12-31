// Package supportbundle builds a privacy-first, default-deny, preview-first
// support archive entirely in memory. Nothing is ever sent over the network
// automatically, and Build fails closed with zero bytes if ScanArchive detects
// any private detail or archive anomaly.
package supportbundle

import (
	"context"
	"errors"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	// SchemaVersion is the support bundle schema version.
	SchemaVersion = 1

	// MaxArchiveBytes caps total uncompressed size of all files in the archive.
	MaxArchiveBytes = 512 * 1024

	// MaxTailBytes caps how many bytes are read from the tail of each proxy.log.
	MaxTailBytes = 256 * 1024

	// MaxLogFiles caps how many proxy.log files a single collection may scan.
	MaxLogFiles = 200

	// PublicDomain is the only literal hostname allowed verbatim in probe output.
	PublicDomain = cli.PublicDomain

	// RefusalMessage is the plain-language message shown when ScanArchive fails closed.
	RefusalMessage = "Couldn't verify that this report is free of private details. Nothing was saved or copied."
)

// NormalizedZIPTime is stamped on every ZIP entry header so local file mtimes leak nothing.
var NormalizedZIPTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// AllowedFiles lists the exact 4 files permitted inside a support bundle, in sorted order.
var AllowedFiles = []string{
	"README.txt",
	"manifest.json",
	"summary.json",
	"summary.txt",
}

// ErrPrivacyRefused is returned (with nil bundle / 0 bytes) when Layer-3 self-scan fails.
var ErrPrivacyRefused = errors.New(RefusalMessage)

// ErrorClass is the canonical allowlisted error category enum.
type ErrorClass string

const (
	ErrOK                  ErrorClass = "ok"
	ErrNone                ErrorClass = "none"
	ErrTimeout             ErrorClass = "timeout"
	ErrAuthExpired         ErrorClass = "auth_expired"
	ErrNetworkUnreachable  ErrorClass = "network_unreachable"
	ErrDNSFailed           ErrorClass = "dns_failed"
	ErrTLSError            ErrorClass = "tls_error"
	ErrProxyAuthRequired   ErrorClass = "proxy_auth_required"
	ErrHTTP4xx             ErrorClass = "http_4xx"
	ErrHTTP5xx             ErrorClass = "http_5xx"
	ErrRateLimited         ErrorClass = "rate_limited"
	ErrParseError          ErrorClass = "parse_error"
	ErrPermissionDenied    ErrorClass = "permission_denied"
	ErrNotFound            ErrorClass = "not_found"
	ErrPortInUse           ErrorClass = "port_in_use"
	ErrDiskFull            ErrorClass = "disk_full"
	ErrMissingCLI          ErrorClass = "missing_cli"
	ErrCorruptState        ErrorClass = "corrupt_state"
	ErrClockSkew           ErrorClass = "clock_skew"
	ErrWebView2Missing     ErrorClass = "webview2_missing"
	ErrWebView2Unsupported ErrorClass = "webview2_unsupported"
	ErrIncompatibleHarness ErrorClass = "incompatible_harness"
	ErrCancelled           ErrorClass = "cancelled"
	ErrUnknown             ErrorClass = "unknown"
)

var allowedErrorClasses = map[ErrorClass]bool{
	ErrOK: true, ErrNone: true, ErrTimeout: true, ErrAuthExpired: true,
	ErrNetworkUnreachable: true, ErrDNSFailed: true, ErrTLSError: true,
	ErrProxyAuthRequired: true, ErrHTTP4xx: true, ErrHTTP5xx: true,
	ErrRateLimited: true, ErrParseError: true, ErrPermissionDenied: true,
	ErrNotFound: true, ErrPortInUse: true, ErrDiskFull: true,
	ErrMissingCLI: true, ErrCorruptState: true, ErrClockSkew: true,
	ErrWebView2Missing: true, ErrWebView2Unsupported: true,
	ErrIncompatibleHarness: true, ErrCancelled: true, ErrUnknown: true,
}

// HarnessKey is a canonical fixed key for cells_summary.by_harness.
type HarnessKey string

const (
	HarnessClaudeCode    HarnessKey = "claude-code"
	HarnessClaudeDesktop HarnessKey = "claude-desktop"
	HarnessCodex         HarnessKey = "codex"
	HarnessChatGPT       HarnessKey = "chatgpt"
	HarnessOpenCode      HarnessKey = "opencode"
	HarnessGrok          HarnessKey = "grok"
	HarnessCursor        HarnessKey = "cursor"
	HarnessAntigravity   HarnessKey = "antigravity"
	HarnessOther         HarnessKey = "other"
)

// AllHarnessKeys lists the fixed canonical keys in deterministic order.
var AllHarnessKeys = []HarnessKey{
	HarnessClaudeCode,
	HarnessClaudeDesktop,
	HarnessCodex,
	HarnessChatGPT,
	HarnessOpenCode,
	HarnessGrok,
	HarnessCursor,
	HarnessAntigravity,
	HarnessOther,
}

// SnapshotErrorSourceKeys lists the fixed keys in errors_summary.snapshot_error_sources.
var SnapshotErrorSourceKeys = []string{
	"cells", "me", "usage", "meshes", "peers", "members", "proxies", "watchdog", "harnesses",
}

// EventAllowlist contains the 35 canonical cellcmd error events plus known lifecycle/wake/brake events.
var EventAllowlist = map[string]bool{
	// 35 canonical cellcmd errorEvents (ipcproxy-go/internal/cellcmd/diagnose.go).
	"drop":                        true,
	"gate_refused":                true,
	"nack_local":                  true,
	"nack_rx":                     true,
	"nack_ignored":                true,
	"link_refused":                true,
	"dial_refused":                true,
	"dial_failed":                 true,
	"ann_refused":                 true,
	"relay_declined":              true,
	"relay_dial_failed":           true,
	"relay_conn_error":            true,
	"relay_listen_failed":         true,
	"mesh_link_refused":           true,
	"mesh_handshake_refused":      true,
	"mesh_fail_closed":            true,
	"mesh_client_update_required": true,
	"mesh_stopped":                true,
	"mesh_peers_unavailable":      true,
	"mint_failed":                 true,
	"publish_failed":              true,
	"registry_error":              true,
	"sync_error":                  true,
	"link_send_failed":            true,
	"mirror_error":                true,
	"mirror_lost":                 true,
	"mirror_deliver_unavailable":  true,
	"harness_ambiguous":           true,
	"harness_no_key":              true,
	"rcpt_untracked":              true,
	"revocations_failed":          true,
	"notice_dropped":              true,
	"mesh_clock_skew":             true,
	"agy_push_off":                true,
	"agy_trust_notice":            true,

	// Lifecycle / wake / brake events.
	"a4sx-proxy-start":   true,
	"start":              true,
	"stop":               true,
	"mesh_up":            true,
	"access_rules":       true,
	"wake_brake_on":      true,
	"wake_brake_off":     true,
	"push_env_missing":   true,
	"update_rolled_back": true,
}

// AllowedFolderIssueCodes strictly bounds folder_privacy.issue_codes.
var AllowedFolderIssueCodes = map[string]bool{
	"world_readable":      true,
	"group_readable":      true,
	"world_writable":      true,
	"group_writable":      true,
	"wrong_owner":         true,
	"symlink_found":       true,
	"unverified_acl":      true,
	"missing_dir":         true,
	"permission_denied":   true,
	"null_dacl":           true,
	"everyone_ace":        true,
	"inherited_acl_broad": true,
	"unknown":             true,
}

// Manifest describes the exact contents and hashes of the archive.
type Manifest struct {
	SchemaVersion int            `json:"schema_version"`
	CreatedUTC    string         `json:"created_utc"`
	ProbeEnabled  bool           `json:"probe_enabled"`
	PrivacyScan   string         `json:"privacy_scan"`
	Files         []ManifestFile `json:"files"`
}

// ManifestFile records one member file's exact name, byte length, and SHA-256 hex digest.
type ManifestFile struct {
	Name   string `json:"name"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Summary is the default-deny typed schema emitted as summary.json and rendered as summary.txt.
type Summary struct {
	SchemaVersion      int                `json:"schema_version"`
	CreatedUTC         string             `json:"created_utc"`
	Versions           VersionsInfo       `json:"versions"`
	Environment        EnvironmentInfo    `json:"environment"`
	Switches           SwitchStates       `json:"switches"`
	CellsSummary       CellsSummary       `json:"cells_summary"`
	HostServices       HostServicesInfo   `json:"host_services"`
	ErrorsSummary      ErrorsSummary      `json:"errors_summary"`
	ConnectivityProbes ConnectivityProbes `json:"connectivity_probes"`
	ProxyLogHistogram  ProxyLogHistogram  `json:"proxy_log_histogram"`
	DoctorSummary      *DoctorSummary     `json:"doctor_summary,omitempty"`
}

// DoctorSummary holds allowlisted pre-flight health counts and ErrorClass only — zero paths or raw errors.
type DoctorSummary struct {
	SymlinkWarnings     int        `json:"symlink_warnings"`
	PermWarnings        int        `json:"perm_warnings"`
	RelayPreflightClass ErrorClass `json:"relay_preflight_class"`
}

// VersionsInfo holds sanitized version/status fields only.
type VersionsInfo struct {
	AppVersion      string `json:"app_version"`
	CLIVersion      string `json:"cli_version"`
	CLISource       string `json:"cli_source"`
	CLIPresent      bool   `json:"cli_present"`
	ProxyImpl       string `json:"proxy_impl"`
	WebView2Status  string `json:"webview2_status"`
	WebView2Version string `json:"webview2_version,omitempty"`
}

// EnvironmentInfo holds safe platform traits without usernames, paths, or drive letters.
type EnvironmentInfo struct {
	OS                     string `json:"os"`
	Arch                   string `json:"arch"`
	OSVersionFamily        string `json:"os_version_family"`
	Locale                 string `json:"locale"`
	DPIScalePct            int    `json:"dpi_scale_pct"`
	DiskFreeMBRounded      int64  `json:"disk_free_mb_rounded"`
	DiskLow                bool   `json:"disk_low"`
	IsElevated             bool   `json:"is_elevated"`
	HasAdminGroup          bool   `json:"has_admin_group"`
	HomeOnNonDefaultDrive  bool   `json:"home_on_non_default_drive"`
	PathHasNonASCIIOrSpace bool   `json:"path_has_non_ascii_or_space"`
}

// SwitchStates holds booleans and fixed enums only (never raw env strings).
type SwitchStates struct {
	AutoWakeOpenCode    bool              `json:"auto_wake_opencode"`
	AutoWakeCodex       bool              `json:"auto_wake_codex"`
	AutoWakeGrok        bool              `json:"auto_wake_grok"`
	AutoWakeCursor      bool              `json:"auto_wake_cursor"`
	ResendUnconfirmed   bool              `json:"resend_unconfirmed"`
	ChatGPTAddChat      bool              `json:"chatgpt_add_chat"`
	TryOpenAgain        bool              `json:"try_open_again"`
	CellsLifecycleUI    bool              `json:"cells_lifecycle_ui"`
	TryCellChat         bool              `json:"try_cell_chat"`
	SelfGuard           bool              `json:"self_guard"`
	AutostartService    bool              `json:"autostart_service"`
	NonInteractive      bool              `json:"non_interactive"`
	NoUpdateNotice      bool              `json:"no_update_notice"`
	Debug               bool              `json:"debug"`
	HelpMeBundle        bool              `json:"help_me_bundle"`
	IPCProxyImplSetting string            `json:"ipc_proxy_impl_setting"`
	ExperimentalFlags   ExperimentalFlags `json:"experimental_flags"`
	UIPrefs             UIPrefsInfo       `json:"ui_prefs"`
}

// ExperimentalFlags holds boolean states for known experimental switches.
type ExperimentalFlags struct {
	Agy           bool `json:"agy"`
	Codex         bool `json:"codex"`
	Grok          bool `json:"grok"`
	OpenCode      bool `json:"opencode"`
	Browser       bool `json:"browser"`
	HumanChat     bool `json:"humanchat"`
	PersonChat    bool `json:"personchat"`
	PersonPrompts bool `json:"personprompts"`
	PersonTalk    bool `json:"persontalk"`
	PersonHold    bool `json:"personhold"`
}

// UIPrefsInfo holds non-secret desktop UI preference booleans.
type UIPrefsInfo struct {
	StartHidden     bool `json:"start_hidden"`
	BackToLastGood  bool `json:"back_to_last_good"`
	SlowDownReplies bool `json:"slow_down_replies"`
}

// CellsSummary holds counts and harness metadata only — zero names or IDs.
type CellsSummary struct {
	TotalCells           int                          `json:"total_cells"`
	RunningProxies       int                          `json:"running_proxies"`
	UnreachableProxies   int                          `json:"unreachable_proxies"`
	BoundCount           int                          `json:"bound_count"`
	WatchingCount        int                          `json:"watching_count"`
	PullOnlyCount        int                          `json:"pull_only_count"`
	PushReadyCount       int                          `json:"push_ready_count"`
	PushEnvMissingCount  int                          `json:"push_env_missing_count"`
	MeshCount            int                          `json:"mesh_count"`
	SessionCount         int                          `json:"session_count"`
	WakeBrakeActivePairs int                          `json:"wake_brake_active_pairs"`
	CellsJSONStatus      string                       `json:"cells_json_status"`
	ManifestStatus       string                       `json:"manifest_status"`
	ByHarness            map[string]HarnessSummary    `json:"by_harness"`
	AggregateTraffic     AggregateTrafficCountersInfo `json:"aggregate_traffic"`
}

// HarnessSummary holds safe per-harness status without binary paths.
type HarnessSummary struct {
	Installed       bool   `json:"installed"`
	PluginInstalled bool   `json:"plugin_installed"`
	Version         string `json:"version"`
	WakeMode        string `json:"wake_mode"`
	LocalCells      int    `json:"local_cells"`
	Running         int    `json:"running"`
}

// AggregateTrafficCountersInfo holds summed integer counters across local proxies.
type AggregateTrafficCountersInfo struct {
	MsgsIn    int64 `json:"msgs_in"`
	MsgsOut   int64 `json:"msgs_out"`
	FramesIn  int64 `json:"frames_in"`
	FramesOut int64 `json:"frames_out"`
	Dropped   int64 `json:"dropped"`
}

// HostServicesInfo holds watchdog, autostart, folder privacy, and update status enums.
type HostServicesInfo struct {
	Watchdog                   WatchdogSummary      `json:"watchdog"`
	Autostart                  AutostartSummary     `json:"autostart"`
	FolderPrivacy              FolderPrivacySummary `json:"folder_privacy"`
	RollbackNoticePresent      bool                 `json:"rollback_notice_present"`
	MissingCLINoticePresent    bool                 `json:"missing_cli_notice_present"`
	MissingCLICanSelfReinstall bool                 `json:"missing_cli_can_self_reinstall"`
	UpdateState                string               `json:"update_state"`
}

// WatchdogSummary omits TaskName and raw Error text.
type WatchdogSummary struct {
	Supported    bool       `json:"supported"`
	Enabled      bool       `json:"enabled"`
	NeedsInstall bool       `json:"needs_install"`
	NoCLI        bool       `json:"no_cli"`
	ErrorCode    ErrorClass `json:"error_code"`
}

// AutostartSummary omits exe paths and raw Error text.
type AutostartSummary struct {
	Supported   bool       `json:"supported"`
	Enabled     bool       `json:"enabled"`
	SignInEntry string     `json:"sign_in_entry"`
	ErrorCode   ErrorClass `json:"error_code"`
}

// FolderPrivacySummary omits paths, usernames, and SIDs.
type FolderPrivacySummary struct {
	StateDirOK  bool     `json:"state_dir_ok"`
	ConfigDirOK bool     `json:"config_dir_ok"`
	IssueCodes  []string `json:"issue_codes"`
}

// ErrorsSummary holds allowlisted error codes and counts only — zero raw error text.
type ErrorsSummary struct {
	SnapshotErrorSources        map[string]ErrorClass `json:"snapshot_error_sources"`
	RecentErrorCodes            map[ErrorClass]int    `json:"recent_error_codes"`
	LastInternalErrorClass      ErrorClass            `json:"last_internal_error_class"`
	InternalErrorCount24h       int                   `json:"internal_error_count_24h"`
	PortConflictDetected        bool                  `json:"port_conflict_detected"`
	ClockSkewDetected           bool                  `json:"clock_skew_detected"`
	DefenderQuarantineSuspected bool                  `json:"defender_quarantine_suspected"`
}

// ConnectivityProbes summarizes opt-in probe and local loopback checks.
type ConnectivityProbes struct {
	Enabled                  bool                    `json:"enabled"`
	PublicEndpoint           PublicEndpointProbe     `json:"public_endpoint"`
	ConfiguredServerIsPublic bool                    `json:"configured_server_is_public"`
	SystemProxyMode          string                  `json:"system_proxy_mode"`
	LoopbackIPv4OK           bool                    `json:"loopback_ipv4_ok"`
	LoopbackIPv6OK           bool                    `json:"loopback_ipv6_ok"`
	LocalProxyReachable      LocalProxyReachableInfo `json:"local_proxy_reachable"`
}

// PublicEndpointProbe describes the single unauthenticated check to session-exchange.com.
type PublicEndpointProbe struct {
	Host            string     `json:"host"`
	DNSOK           bool       `json:"dns_ok"`
	TLSOK           bool       `json:"tls_ok"`
	HTTPStatus      int        `json:"http_status"`
	LatencyMSBucket string     `json:"latency_ms_bucket"`
	ErrorClass      ErrorClass `json:"error_class"`
}

// LocalProxyReachableInfo holds reachable/total counts only.
type LocalProxyReachableInfo struct {
	Reachable int `json:"reachable"`
	Total     int `json:"total"`
}

// ProxyLogHistogram aggregates proxy.log events strictly by allowlist.
type ProxyLogHistogram struct {
	FilesScanned      int                    `json:"files_scanned"`
	FilesUnreadable   int                    `json:"files_unreadable"`
	LinesParsed       int                    `json:"lines_parsed"`
	LinesSkipped      int                    `json:"lines_skipped"`
	Events            map[string]EventBucket `json:"events"`
	OtherUnknownCount int                    `json:"other_unknown_count"`
	HTTPStatusBuckets map[string]int         `json:"http_status_buckets"`
	ErrorReasonCodes  map[ErrorClass]int     `json:"error_reason_codes"`
}

// EventBucket holds count and coarsened recency bucket for one allowlisted event.
type EventBucket struct {
	Count          int    `json:"count"`
	LastSeenBucket string `json:"last_seen_bucket"`
}

// Bundle is a fully scanned, verified in-memory support bundle ready for user preview.
type Bundle struct {
	CreatedUTC   string
	ProbeEnabled bool
	Summary      Summary
	Files        map[string][]byte
	ZIP          []byte
	TotalBytes   int
}

// Blocklist holds sensitive dynamic strings checked in Layer 3 and cleared right after scan.
type Blocklist struct {
	values []string
}

// Add records a sensitive string to block (ignored if empty).
func (b *Blocklist) Add(s string) {
	if b == nil || s == "" {
		return
	}
	b.values = append(b.values, s)
}

// AddAll records multiple sensitive strings to block.
func (b *Blocklist) AddAll(items ...string) {
	if b == nil {
		return
	}
	for _, s := range items {
		b.Add(s)
	}
}

// Clear wipes the in-memory blocklist strings so they are discarded immediately after scan.
func (b *Blocklist) Clear() {
	if b == nil {
		return
	}
	for i := range b.values {
		b.values[i] = ""
	}
	b.values = nil
}

// ProbeResult is returned by an injectable ProbeFunc for session-exchange.com.
type ProbeResult struct {
	DNSOK      bool
	TLSOK      bool
	HTTPStatus int
	Latency    time.Duration
	TimedOut   bool
	Err        error
}

// ProbeFunc performs the single unauthenticated connectivity check to session-exchange.com.
type ProbeFunc func(ctx context.Context) ProbeResult

// Facts carries pre-extracted, safe host facts from the caller (never raw Snapshot or os.Environ).
type Facts struct {
	Versions         VersionsInfo
	Environment      EnvironmentInfo
	Switches         SwitchStates
	CellsSummary     CellsSummary
	HostServices     HostServicesInfo
	ErrorsSummary    ErrorsSummary
	DoctorSummary    *DoctorSummary
	SystemProxyMode  string
	ConfiguredPublic bool
	LoopbackIPv4OK   bool
	LoopbackIPv6OK   bool
	ClockSkewFlag    bool
	PortConflictFlag bool

	// Raw error strings used strictly for MapErrorClass classification — NEVER stored verbatim.
	RawSnapshotErrors map[string]string
	RawRecentErrors   []string
	RawLastInternal   string
	RawWatchdogError  string
	RawAutostartError string
}

// Options configures a single in-memory support bundle build.
type Options struct {
	Now             time.Time
	IncludeProbe    bool
	ProbeFn         ProbeFunc
	Facts           Facts
	LogPaths        []string
	Blocklist       *Blocklist
	LocalProbeCheck bool // when true, tests default loopback IPv4/IPv6 listeners if not set in Facts

	// testMutateFiles is strictly for internal package tests (e.g., Layer-3 fail-closed negative test).
	testMutateFiles func(files map[string][]byte)
}
