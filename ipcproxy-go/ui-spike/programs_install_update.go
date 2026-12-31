// G1 #10 Part 2: "Programs" Install & Update (strictly behind A4SX_PROGRAMS_INSTALL_UPDATE=1).
// The conditions A1-A5, B1-B7, and C are enforced here.

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	// ProgramActionInstall identifies a fresh install plan.
	ProgramActionInstall = "install"
	// ProgramActionUpdate identifies an update plan.
	ProgramActionUpdate = "update"

	// ProgramRouteModeTerminal opens a visible user terminal with a fixed program + argv.
	ProgramRouteModeTerminal = "terminal"
	// ProgramRouteModeBrowserURL opens an official HTTPS download page in the user's browser.
	ProgramRouteModeBrowserURL = "browser_url"

	// Install method constants (B1).
	InstallMethodWinget  = "winget"
	InstallMethodNPM     = "npm"
	InstallMethodNative  = "native"
	InstallMethodUnknown = "unknown"

	// Verification codes (A5 & C).
	VerifyWingetSHA256  = "winget_manifest_sha256"
	VerifyNPMChecksum   = "npm_registry_checksum"
	VerifyInstallerOS   = "downloaded_installer_os_check"
	VerifySelfUpdater   = "self_updater_unverified"
	VerifyOfficialPage  = "official_https_page"
	VerifyTLSNoChecksum = "tls_only_no_published_checksum"

	// PlanTokenTTL bounds how long a single-use confirmation token remains valid (A3).
	PlanTokenTTL = 2 * time.Minute

	// ElevationTermsNoticeText is always displayed in the confirmation dialog.
	ElevationTermsNoticeText = "a4sx will not run this in the background, will not bypass Windows UAC, and will not accept license terms for you."

	// ElevatedWarningText is shown when a4sx itself runs as Administrator/root (B3).
	ElevatedWarningText = "a4sx is running with administrator privileges. To avoid opening an elevated terminal, copy this command and run it in a normal terminal window."
)

// ProgramInstallRoute describes one explicit, compiled-in install/update route for a platform.
type ProgramInstallRoute struct {
	Label                     string   `json:"label,omitempty"`
	Method                    string   `json:"method,omitempty"` // "winget" | "npm" | "native" | "unknown"
	Mode                      string   `json:"mode"`             // "terminal" or "browser_url"
	InstallArgv               []string `json:"install_argv,omitempty"`
	UpdateArgv                []string `json:"update_argv,omitempty"`
	InstallCmd                string   `json:"install_cmd,omitempty"`
	UpdateCmd                 string   `json:"update_cmd,omitempty"`
	RollbackText              string   `json:"rollback_text,omitempty"`
	RollbackURL               string   `json:"rollback_url,omitempty"`
	SourceURL                 string   `json:"source_url"`
	Verification              string   `json:"verification"`
	IsPipedScript             bool     `json:"is_piped_script"`
	RequiresUAC               string   `json:"requires_uac"`
	AcceptsTermsAutomatically bool     `json:"accepts_terms_automatically"`
}

// ProgramPlatformRoutes groups primary and optional alternative routes for one OS.
type ProgramPlatformRoutes struct {
	Primary      ProgramInstallRoute   `json:"primary"`
	Alternatives []ProgramInstallRoute `json:"alternatives,omitempty"`
}

// ProgramManifestEntry holds the compiled-in allowlist for one program (A5).
type ProgramManifestEntry struct {
	ID                  string                           `json:"id"`
	Name                string                           `json:"name"`
	AllowedDomains      []string                         `json:"allowed_domains"`
	AllowedPathPrefixes map[string][]string              `json:"allowed_path_prefixes,omitempty"`
	OfficialURL         string                           `json:"official_url"`
	TestedVersionRange  string                           `json:"a4sx_tested_version_range"`
	BinaryCandidates    []string                         `json:"binary_candidates,omitempty"`
	Platforms           map[string]ProgramPlatformRoutes `json:"platforms"`
}

// ProgramInstallPlan is returned for the confirmation dialog BEFORE anything executes.
type ProgramInstallPlan struct {
	OK                   bool     `json:"ok"`
	Enabled              bool     `json:"enabled"`
	ProgramID            string   `json:"program_id"`
	ProgramName          string   `json:"program_name,omitempty"`
	Action               string   `json:"action"` // "install" or "update"
	Mode                 string   `json:"mode,omitempty"`
	InstallMethod        string   `json:"install_method,omitempty"`
	Command              string   `json:"command,omitempty"`
	Argv                 []string `json:"argv,omitempty"`
	SourceURL            string   `json:"source_url,omitempty"`
	RollbackHint         string   `json:"rollback_hint,omitempty"`
	VerificationLabel    string   `json:"verification_label,omitempty"`
	IsPipedScript        bool     `json:"is_piped_script,omitempty"`
	RunningCells         int      `json:"running_cells,omitempty"`
	RunningCellWarning   string   `json:"running_cell_warning,omitempty"`
	CompatibilityStatus  string   `json:"compatibility_status,omitempty"` // "verified" | "unknown" | "incompatible"
	CompatibilityWarning string   `json:"compatibility_warning,omitempty"`
	ElevationTermsNotice string   `json:"elevation_terms_notice,omitempty"`
	IsElevated           bool     `json:"is_elevated,omitempty"`
	CopyOnly             bool     `json:"copy_only,omitempty"`
	ElevatedWarning      string   `json:"elevated_warning,omitempty"`
	ConfirmationToken    string   `json:"confirmation_token,omitempty"`
	ExpiresAt            string   `json:"expires_at,omitempty"`
	Error                string   `json:"error,omitempty"`
}

// ProgramConfirmResult is returned by UI.RunConfirmedProgramAction.
type ProgramConfirmResult struct {
	OK        bool   `json:"ok"`
	ProgramID string `json:"program_id,omitempty"`
	Action    string `json:"action,omitempty"`
	Mode      string `json:"mode,omitempty"`
	CopyOnly  bool   `json:"copy_only,omitempty"`
	Command   string `json:"command,omitempty"`
	Summary   string `json:"summary"`
	Detail    string `json:"detail,omitempty"`
}

// storedProgramPlan holds the full server-side plan bound to a single-use crypto/rand token (A3).
type storedProgramPlan struct {
	Token       string
	ProgramID   string
	ProgramName string
	Action      string
	Route       ProgramInstallRoute
	Mode        string
	Argv        []string
	Command     string
	SourceURL   string
	CopyOnly    bool
	ExpiresAt   time.Time
}

type programActionPlanStore struct {
	mu    sync.Mutex
	plans map[string]storedProgramPlan
}

// ProgramInstallExecutor isolates the only two side effects allowed in Part 2.
type ProgramInstallExecutor interface {
	OpenVisibleTerminal(dir, exe string, args []string) error
	OpenOfficialURL(rawURL string) error
}

// Injectable test seams (production uses safe OS defaults).
var (
	programRandReadFn    func([]byte) (int, error)    = rand.Read
	programNowFn         func() time.Time             = func() time.Time { return time.Now().UTC() }
	programGOOSFn        func() string                = func() string { return runtime.GOOS }
	programLookPathFn    func(string) (string, error) = exec.LookPath
	programStatFileFn    func(string) bool            = isRegularFile
	programSystem32DirFn func() string                = defaultWindowsSystem32Dir
	programUserHomeDirFn func() (string, error)       = os.UserHomeDir
	programIsElevatedFn  func() bool                  = status.IsElevated
	programEnvironFn     func() []string              = os.Environ
	programExecutor      ProgramInstallExecutor       = defaultProgramInstallExecutor{}
)

func isRegularFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

func defaultWindowsSystem32Dir() string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = strings.TrimSpace(os.Getenv("WINDIR"))
	}
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32")
}

// builtinProgramInstallManifest is compiled into the Go binary (A5).
// Never loaded from disk or a remote server.
// Zero piped remote scripts (B7); every winget route passes --source winget (B4);
// rollback hints with <version> are text-only (B6); English descriptions are never commands (A1).
var builtinProgramInstallManifest = []ProgramManifestEntry{
	{
		ID:                 "claude-code",
		Name:               "Claude Code",
		AllowedDomains:     []string{"claude.ai", "code.claude.com", "docs.anthropic.com"},
		OfficialURL:        "https://code.claude.com",
		TestedVersionRange: "unverified-pending-ci",
		BinaryCandidates:   []string{"claude"},
		Platforms: map[string]ProgramPlatformRoutes{
			"windows": {
				Primary: ProgramInstallRoute{
					Label:        "WinGet",
					Method:       InstallMethodWinget,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"winget.exe", "install", "--source", "winget", "--id", "Anthropic.ClaudeCode", "-e"},
					UpdateArgv:   []string{"winget.exe", "upgrade", "--source", "winget", "--id", "Anthropic.ClaudeCode", "-e"},
					InstallCmd:   "winget install --source winget --id Anthropic.ClaudeCode -e",
					UpdateCmd:    "winget upgrade --source winget --id Anthropic.ClaudeCode -e",
					RollbackText: "winget install --source winget --id Anthropic.ClaudeCode -e --version <version>",
					SourceURL:    "https://code.claude.com",
					Verification: VerifyWingetSHA256,
					RequiresUAC:  "only_if_system_scope",
				},
				Alternatives: []ProgramInstallRoute{
					{
						Label:        "npm global package",
						Method:       InstallMethodNPM,
						Mode:         ProgramRouteModeTerminal,
						InstallArgv:  []string{"npm.cmd", "install", "-g", "@anthropic-ai/claude-code"},
						UpdateArgv:   []string{"npm.cmd", "update", "-g", "@anthropic-ai/claude-code"},
						InstallCmd:   "npm install -g @anthropic-ai/claude-code",
						UpdateCmd:    "npm update -g @anthropic-ai/claude-code",
						RollbackText: "npm install -g @anthropic-ai/claude-code@<version>",
						SourceURL:    "https://code.claude.com",
						Verification: VerifyNPMChecksum,
						RequiresUAC:  "only_if_prefix_protected",
					},
					{
						Label:        "Official Claude Code page",
						Method:       InstallMethodNative,
						Mode:         ProgramRouteModeBrowserURL,
						SourceURL:    "https://code.claude.com",
						Verification: VerifyOfficialPage,
						RequiresUAC:  "no",
					},
				},
			},
			"darwin": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@anthropic-ai/claude-code"},
					UpdateArgv:   []string{"npm", "update", "-g", "@anthropic-ai/claude-code"},
					InstallCmd:   "npm install -g @anthropic-ai/claude-code",
					UpdateCmd:    "npm update -g @anthropic-ai/claude-code",
					RollbackText: "npm install -g @anthropic-ai/claude-code@<version>",
					SourceURL:    "https://code.claude.com",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "no",
				},
			},
			"linux": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@anthropic-ai/claude-code"},
					UpdateArgv:   []string{"npm", "update", "-g", "@anthropic-ai/claude-code"},
					InstallCmd:   "npm install -g @anthropic-ai/claude-code",
					UpdateCmd:    "npm update -g @anthropic-ai/claude-code",
					RollbackText: "npm install -g @anthropic-ai/claude-code@<version>",
					SourceURL:    "https://code.claude.com",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
			},
		},
	},
	{
		ID:             "codex",
		Name:           "ChatGPT & Codex",
		AllowedDomains: []string{"chatgpt.com", "openai.com", "github.com"},
		AllowedPathPrefixes: map[string][]string{
			"github.com": {"/openai/codex"},
		},
		OfficialURL:        "https://chatgpt.com/codex",
		TestedVersionRange: "unverified-pending-ci",
		BinaryCandidates:   []string{"codex"},
		Platforms: map[string]ProgramPlatformRoutes{
			"windows": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm.cmd", "install", "-g", "@openai/codex"},
					UpdateArgv:   []string{"npm.cmd", "install", "-g", "@openai/codex@latest"},
					InstallCmd:   "npm install -g @openai/codex",
					UpdateCmd:    "npm install -g @openai/codex@latest",
					RollbackText: "npm install -g @openai/codex@<version>",
					SourceURL:    "https://github.com/openai/codex",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
				Alternatives: []ProgramInstallRoute{
					{
						Label:        "Codex desktop app (WinGet)",
						Method:       InstallMethodWinget,
						Mode:         ProgramRouteModeTerminal,
						InstallArgv:  []string{"winget.exe", "install", "--source", "winget", "--id", "OpenAI.Codex", "-e"},
						UpdateArgv:   []string{"winget.exe", "upgrade", "--source", "winget", "--id", "OpenAI.Codex", "-e"},
						InstallCmd:   "winget install --source winget --id OpenAI.Codex -e",
						UpdateCmd:    "winget upgrade --source winget --id OpenAI.Codex -e",
						SourceURL:    "https://chatgpt.com/codex",
						Verification: VerifyWingetSHA256,
						RequiresUAC:  "only_if_system_scope",
					},
					{
						Label:        "Official Codex page",
						Method:       InstallMethodNative,
						Mode:         ProgramRouteModeBrowserURL,
						SourceURL:    "https://chatgpt.com/codex",
						Verification: VerifyOfficialPage,
						RequiresUAC:  "no",
					},
				},
			},
			"darwin": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@openai/codex"},
					UpdateArgv:   []string{"npm", "install", "-g", "@openai/codex@latest"},
					InstallCmd:   "npm install -g @openai/codex",
					UpdateCmd:    "npm install -g @openai/codex@latest",
					RollbackText: "npm install -g @openai/codex@<version>",
					SourceURL:    "https://github.com/openai/codex",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "no",
				},
			},
			"linux": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@openai/codex"},
					UpdateArgv:   []string{"npm", "install", "-g", "@openai/codex@latest"},
					InstallCmd:   "npm install -g @openai/codex",
					UpdateCmd:    "npm install -g @openai/codex@latest",
					RollbackText: "npm install -g @openai/codex@<version>",
					SourceURL:    "https://github.com/openai/codex",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
			},
		},
	},
	{
		ID:                 "antigravity",
		Name:               "Antigravity",
		AllowedDomains:     []string{"antigravity.google"},
		OfficialURL:        "https://antigravity.google/download",
		TestedVersionRange: "unverified-pending-ci",
		BinaryCandidates:   []string{"antigravity", "agy"},
		Platforms: map[string]ProgramPlatformRoutes{
			"windows": {
				Primary: ProgramInstallRoute{
					Label:        "Official download page",
					Method:       InstallMethodNative,
					Mode:         ProgramRouteModeBrowserURL,
					RollbackURL:  "https://antigravity.google/releases",
					SourceURL:    "https://antigravity.google/download",
					Verification: VerifyInstallerOS,
					RequiresUAC:  "determined_by_installer",
				},
			},
			"darwin": {
				Primary: ProgramInstallRoute{
					Label:        "Official download page",
					Method:       InstallMethodNative,
					Mode:         ProgramRouteModeBrowserURL,
					RollbackURL:  "https://antigravity.google/releases",
					SourceURL:    "https://antigravity.google/download",
					Verification: VerifyOfficialPage,
					RequiresUAC:  "no",
				},
			},
			"linux": {
				Primary: ProgramInstallRoute{
					Label:        "Official download page",
					Method:       InstallMethodNative,
					Mode:         ProgramRouteModeBrowserURL,
					RollbackURL:  "https://antigravity.google/releases",
					SourceURL:    "https://antigravity.google/download",
					Verification: VerifyOfficialPage,
					RequiresUAC:  "determined_by_package_manager",
				},
			},
		},
	},
	{
		ID:                 "cursor",
		Name:               "Cursor",
		AllowedDomains:     []string{"cursor.com", "www.cursor.com"},
		OfficialURL:        "https://cursor.com/download",
		TestedVersionRange: "unverified-pending-ci",
		BinaryCandidates:   []string{"cursor"},
		Platforms: map[string]ProgramPlatformRoutes{
			"windows": {
				Primary: ProgramInstallRoute{
					Label:        "WinGet",
					Method:       InstallMethodWinget,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"winget.exe", "install", "--source", "winget", "--id", "Anysphere.Cursor", "-e"},
					UpdateArgv:   []string{"winget.exe", "upgrade", "--source", "winget", "--id", "Anysphere.Cursor", "-e"},
					InstallCmd:   "winget install --source winget --id Anysphere.Cursor -e",
					UpdateCmd:    "winget upgrade --source winget --id Anysphere.Cursor -e",
					RollbackText: "winget install --source winget --id Anysphere.Cursor -e --version <version>",
					SourceURL:    "https://cursor.com/download",
					Verification: VerifyWingetSHA256,
					RequiresUAC:  "only_if_system_scope",
				},
				Alternatives: []ProgramInstallRoute{
					{
						Label:        "Official download page",
						Method:       InstallMethodNative,
						Mode:         ProgramRouteModeBrowserURL,
						SourceURL:    "https://cursor.com/download",
						Verification: VerifyInstallerOS,
						RequiresUAC:  "determined_by_installer",
					},
				},
			},
			"darwin": {
				Primary: ProgramInstallRoute{
					Label:        "Official download page",
					Method:       InstallMethodNative,
					Mode:         ProgramRouteModeBrowserURL,
					SourceURL:    "https://cursor.com/download",
					Verification: VerifyOfficialPage,
					RequiresUAC:  "no",
				},
			},
			"linux": {
				Primary: ProgramInstallRoute{
					Label:        "Official download page",
					Method:       InstallMethodNative,
					Mode:         ProgramRouteModeBrowserURL,
					SourceURL:    "https://cursor.com/download",
					Verification: VerifyTLSNoChecksum,
					RequiresUAC:  "no",
				},
			},
		},
	},
	{
		ID:             "opencode",
		Name:           "OpenCode",
		AllowedDomains: []string{"opencode.ai", "github.com"},
		AllowedPathPrefixes: map[string][]string{
			"github.com": {"/anomalyco/opencode"},
		},
		OfficialURL:        "https://opencode.ai/product",
		TestedVersionRange: "unverified-pending-ci",
		BinaryCandidates:   []string{"opencode"},
		Platforms: map[string]ProgramPlatformRoutes{
			"windows": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm.cmd", "install", "-g", "@opencode/cli"},
					UpdateArgv:   []string{"npm.cmd", "update", "-g", "@opencode/cli"},
					InstallCmd:   "npm install -g @opencode/cli",
					UpdateCmd:    "npm update -g @opencode/cli",
					RollbackText: "npm install -g @opencode/cli@<version>",
					SourceURL:    "https://opencode.ai/product",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
				Alternatives: []ProgramInstallRoute{
					{
						Label:        "OpenCode self-updater",
						Method:       InstallMethodNative,
						Mode:         ProgramRouteModeTerminal,
						UpdateArgv:   []string{"opencode", "upgrade"},
						UpdateCmd:    "opencode upgrade",
						SourceURL:    "https://opencode.ai/product",
						Verification: VerifySelfUpdater,
						RequiresUAC:  "no",
					},
					{
						Label:        "Official OpenCode page",
						Method:       InstallMethodUnknown,
						Mode:         ProgramRouteModeBrowserURL,
						SourceURL:    "https://opencode.ai/product",
						Verification: VerifyOfficialPage,
						RequiresUAC:  "no",
					},
				},
			},
			"darwin": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@opencode/cli"},
					UpdateArgv:   []string{"npm", "update", "-g", "@opencode/cli"},
					InstallCmd:   "npm install -g @opencode/cli",
					UpdateCmd:    "npm update -g @opencode/cli",
					RollbackText: "npm install -g @opencode/cli@<version>",
					SourceURL:    "https://opencode.ai/product",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "no",
				},
			},
			"linux": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@opencode/cli"},
					UpdateArgv:   []string{"npm", "update", "-g", "@opencode/cli"},
					InstallCmd:   "npm install -g @opencode/cli",
					UpdateCmd:    "npm update -g @opencode/cli",
					RollbackText: "npm install -g @opencode/cli@<version>",
					SourceURL:    "https://opencode.ai/product",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
			},
		},
	},
	{
		ID:                 "grok",
		Name:               "Grok Build",
		AllowedDomains:     []string{"x.ai", "docs.x.ai"},
		OfficialURL:        "https://docs.x.ai",
		TestedVersionRange: "unverified-pending-ci",
		BinaryCandidates:   []string{"grok"},
		Platforms: map[string]ProgramPlatformRoutes{
			"windows": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm.cmd", "install", "-g", "@xai-official/grok"},
					UpdateArgv:   []string{"npm.cmd", "update", "-g", "@xai-official/grok"},
					InstallCmd:   "npm install -g @xai-official/grok",
					UpdateCmd:    "npm update -g @xai-official/grok",
					RollbackText: "npm install -g @xai-official/grok@<version>",
					SourceURL:    "https://docs.x.ai",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
				Alternatives: []ProgramInstallRoute{
					{
						Label:        "Grok self-updater",
						Method:       InstallMethodNative,
						Mode:         ProgramRouteModeTerminal,
						UpdateArgv:   []string{"grok", "update"},
						UpdateCmd:    "grok update",
						SourceURL:    "https://docs.x.ai",
						Verification: VerifySelfUpdater,
						RequiresUAC:  "no",
					},
					{
						Label:        "Official Grok docs",
						Method:       InstallMethodUnknown,
						Mode:         ProgramRouteModeBrowserURL,
						SourceURL:    "https://docs.x.ai",
						Verification: VerifyOfficialPage,
						RequiresUAC:  "no",
					},
				},
			},
			"darwin": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@xai-official/grok"},
					UpdateArgv:   []string{"npm", "update", "-g", "@xai-official/grok"},
					InstallCmd:   "npm install -g @xai-official/grok",
					UpdateCmd:    "npm update -g @xai-official/grok",
					RollbackText: "npm install -g @xai-official/grok@<version>",
					SourceURL:    "https://docs.x.ai",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "no",
				},
			},
			"linux": {
				Primary: ProgramInstallRoute{
					Label:        "npm global package",
					Method:       InstallMethodNPM,
					Mode:         ProgramRouteModeTerminal,
					InstallArgv:  []string{"npm", "install", "-g", "@xai-official/grok"},
					UpdateArgv:   []string{"npm", "update", "-g", "@xai-official/grok"},
					InstallCmd:   "npm install -g @xai-official/grok",
					UpdateCmd:    "npm update -g @xai-official/grok",
					RollbackText: "npm install -g @xai-official/grok@<version>",
					SourceURL:    "https://docs.x.ai",
					Verification: VerifyNPMChecksum,
					RequiresUAC:  "only_if_prefix_protected",
				},
			},
		},
	},
}

func lookupManifestEntry(programID string) (ProgramManifestEntry, bool) {
	norm := normalizeProgramID(programID)
	for _, e := range builtinProgramInstallManifest {
		if e.ID == norm {
			return e, true
		}
	}
	return ProgramManifestEntry{}, false
}

// ValidateOfficialHTTPSURL enforces strict HTTPS allowlist matching (A4):
// - Scheme must be https
// - Refuses userinfo (user:pass@) and any explicit port (even :443)
// - Hostname must match an exact allowed domain
// - Path prefix must match exact path or prefix + "/" (never "/openai/codex-other")
func ValidateOfficialHTTPSURL(entry ProgramManifestEntry, rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("refusing non-HTTPS URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("refusing URL with userinfo")
	}
	if u.Port() != "" {
		return fmt.Errorf("refusing URL with explicit port %q", u.Port())
	}
	host := strings.ToLower(u.Hostname())
	allowed := false
	for _, d := range entry.AllowedDomains {
		if strings.EqualFold(host, d) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("host %q is not in allowlist for %s", host, entry.ID)
	}
	if prefixes, ok := entry.AllowedPathPrefixes[host]; ok && len(prefixes) > 0 {
		if strings.Contains(u.Path, "..") {
			return fmt.Errorf("path %q is not allowed on host %q for %s", u.Path, host, entry.ID)
		}
		matched := false
		for _, p := range prefixes {
			norm := strings.TrimSuffix(p, "/")
			if norm == "" {
				continue
			}
			if u.Path == norm || strings.HasPrefix(u.Path, norm+"/") {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("path %q is not allowed on host %q for %s", u.Path, host, entry.ID)
		}
	}
	return nil
}

// DetectInstallMethod classifies how a program was installed from its detected binary path (B1).
func DetectInstallMethod(binPath string) string {
	low := strings.ToLower(strings.TrimSpace(binPath))
	if low == "" {
		return InstallMethodUnknown
	}
	slash := strings.ReplaceAll(low, "\\", "/")
	switch {
	case strings.Contains(slash, "/windowsapps/"):
		// Microsoft Store installs must open the maker's page instead of --source winget.
		return InstallMethodUnknown
	case strings.Contains(slash, "/microsoft/winget/") ||
		strings.Contains(slash, "/winget/packages/"):
		return InstallMethodWinget
	case strings.Contains(slash, "/npm/") ||
		strings.Contains(slash, "node_modules") ||
		strings.Contains(slash, ".npm-global") ||
		strings.Contains(slash, "/nvm/"):
		return InstallMethodNPM
	case strings.Contains(slash, "/.local/bin/") ||
		strings.Contains(slash, "/.claude/") ||
		strings.Contains(slash, "/.opencode/") ||
		strings.Contains(slash, "/.grok/") ||
		strings.Contains(slash, "/program files") ||
		strings.Contains(slash, "/applications/") ||
		strings.Contains(slash, "/opt/"):
		return InstallMethodNative
	default:
		return InstallMethodUnknown
	}
}

func detectProgramBinaryPath(entry ProgramManifestEntry) string {
	for _, bin := range entry.BinaryCandidates {
		if p, err := programLookPathFn(bin); err == nil && strings.TrimSpace(p) != "" {
			return p
		}
	}
	return ""
}

// selectRouteForAction selects the right route honoring B1 (match install method on update)
// and A1 (never return a terminal route with no runnable command).
func selectRouteForAction(entry ProgramManifestEntry, action, goos, binPath string) (ProgramInstallRoute, string, bool) {
	platform, ok := entry.Platforms[goos]
	if !ok {
		return ProgramInstallRoute{
			Label:        "Official page",
			Method:       InstallMethodUnknown,
			Mode:         ProgramRouteModeBrowserURL,
			SourceURL:    entry.OfficialURL,
			Verification: VerifyOfficialPage,
			RequiresUAC:  "no",
		}, InstallMethodUnknown, true
	}

	if action == ProgramActionInstall {
		if routeRunnable(platform.Primary, action) {
			return platform.Primary, platform.Primary.Method, true
		}
		for _, alt := range platform.Alternatives {
			if routeRunnable(alt, action) {
				return alt, alt.Method, true
			}
		}
		return ProgramInstallRoute{}, InstallMethodUnknown, false
	}

	// Update: detect install method and match the same method (B1).
	method := DetectInstallMethod(binPath)
	all := make([]ProgramInstallRoute, 0, 1+len(platform.Alternatives))
	all = append(all, platform.Primary)
	all = append(all, platform.Alternatives...)

	if method != InstallMethodUnknown {
		for _, r := range all {
			if r.Method == method && routeRunnable(r, action) {
				return r, method, true
			}
		}
	}

	// If install method is unclear or has no runnable update command, open the maker's page (B1).
	return ProgramInstallRoute{
		Label:        "Official page",
		Method:       method,
		Mode:         ProgramRouteModeBrowserURL,
		SourceURL:    entry.OfficialURL,
		Verification: VerifyOfficialPage,
		RequiresUAC:  "no",
	}, method, true
}

func routeRunnable(r ProgramInstallRoute, action string) bool {
	if r.IsPipedScript {
		return false
	}
	if r.Mode == ProgramRouteModeBrowserURL {
		return strings.TrimSpace(r.SourceURL) != ""
	}
	if r.Mode != ProgramRouteModeTerminal {
		return false
	}
	var argv []string
	var cmd string
	if action == ProgramActionUpdate {
		argv = r.UpdateArgv
		cmd = r.UpdateCmd
	} else {
		argv = r.InstallArgv
		cmd = r.InstallCmd
	}
	if len(argv) == 0 || strings.TrimSpace(cmd) == "" {
		return false
	}
	if containsPipedScript(cmd) || containsPipedScript(strings.Join(argv, " ")) {
		return false
	}
	if strings.Contains(cmd, "<version>") || strings.Contains(strings.Join(argv, " "), "<version>") {
		return false
	}
	return true
}

func containsPipedScript(s string) bool {
	low := strings.ToLower(s)
	for _, pat := range []string{"| iex", "|iex", "irm ", "invoke-expression", "| sh", "|sh", "| bash", "|bash"} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return false
}

func programInstallUpdateCapabilities(programID string, installed bool) (method string, canInstall bool, canUpdate bool) {
	entry, ok := lookupManifestEntry(programID)
	if !ok {
		return InstallMethodUnknown, false, false
	}
	goos := programGOOSFn()
	if !installed {
		_, m, ok := selectRouteForAction(entry, ProgramActionInstall, goos, "")
		return m, ok, false
	}
	binPath := detectProgramBinaryPath(entry)
	_, m, ok := selectRouteForAction(entry, ProgramActionUpdate, goos, binPath)
	return m, false, ok
}

// verificationHumanLabel returns the exact honest wording required by condition C.
func verificationHumanLabel(code, programName string) string {
	switch code {
	case VerifyWingetSHA256:
		return "WinGet compares the download with the SHA-256 in its package list."
	case VerifyNPMChecksum:
		return "npm compares the package with the checksum from the registry it is set to use. The package may run its own install steps."
	case VerifyInstallerOS:
		return "Windows may show the publisher when you open it. Check that it's the maker."
	case VerifySelfUpdater:
		name := strings.TrimSpace(programName)
		if name == "" {
			name = "This program"
		}
		return fmt.Sprintf("%s updates itself; a4sx doesn't check the download.", name)
	case VerifyOfficialPage:
		return "Opens the maker's official HTTPS page in your browser."
	case VerifyTLSNoChecksum:
		return "No separate checksum published by maker; HTTPS only."
	default:
		return ""
	}
}

// routePinsVersion reports whether argv/cmd explicitly pins targetVersion instead of installing latest.
func routePinsVersion(argv []string, cmd, targetVersion string) bool {
	ver := strings.TrimSpace(targetVersion)
	if ver == "" {
		return false
	}
	lowVer := strings.ToLower(ver)
	for i := 0; i < len(argv); i++ {
		arg := strings.ToLower(strings.TrimSpace(argv[i]))
		if arg == "--version" && i+1 < len(argv) && strings.ToLower(strings.TrimSpace(argv[i+1])) == lowVer {
			return true
		}
		if strings.HasSuffix(arg, "@"+lowVer) {
			return true
		}
	}
	lowCmd := strings.ToLower(cmd)
	return strings.Contains(lowCmd, "--version "+lowVer) || strings.Contains(lowCmd, "@"+lowVer)
}

// compareCompatibilityForPlan keeps a compatibility warning whenever the command installs
// latest instead of a pinned version (never claims unpinned "verified").
func compareCompatibilityForPlan(entry ProgramManifestEntry, targetVersion string, pinned bool) (statusCode, warning string) {
	if !pinned {
		if strings.TrimSpace(targetVersion) != "" {
			return "unknown", fmt.Sprintf("This command installs the latest version of %s rather than pinned version %s. a4sx has not been verified with the latest release yet. Update anyway?", entry.Name, strings.TrimSpace(targetVersion))
		}
		return "unknown", fmt.Sprintf("This command installs the latest version of %s. a4sx has not been verified with it yet. Update anyway?", entry.Name)
	}
	return compareCompatibility(entry, targetVersion)
}

// compareCompatibility checks targetVersion against entry.TestedVersionRange (A2).
// Empty or "unverified*" ranges always return "unknown" with a visible warning.
func compareCompatibility(entry ProgramManifestEntry, targetVersion string) (statusCode, warning string) {
	label := strings.TrimSpace(targetVersion)
	if label == "" {
		label = "the new version"
	}
	rng := strings.TrimSpace(entry.TestedVersionRange)
	if rng == "" || strings.HasPrefix(strings.ToLower(rng), "unverified") {
		return "unknown", fmt.Sprintf("a4sx has not been verified with %s of %s yet. Update anyway?", label, entry.Name)
	}
	if strings.TrimSpace(targetVersion) == "" {
		return "unknown", fmt.Sprintf("a4sx cannot verify compatibility for %s without a known version number (tested: %s). Update anyway?", entry.Name, rng)
	}
	ok, parsed := versionMatchesRange(targetVersion, rng)
	if !parsed {
		return "unknown", fmt.Sprintf("a4sx could not compare %s against tested range %s for %s. Update anyway?", targetVersion, rng, entry.Name)
	}
	if !ok {
		return "incompatible", fmt.Sprintf("%s version %s is outside the tested range (%s). Update anyway?", entry.Name, targetVersion, rng)
	}
	return "verified", ""
}

var semverRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)`)

func parseSemver(v string) ([3]int, bool) {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(v))
	if len(m) != 4 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func compareSemver(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func versionMatchesRange(version, rng string) (inRange bool, parsed bool) {
	v, ok := parseSemver(version)
	if !ok {
		return false, false
	}
	parts := strings.Split(strings.TrimSpace(rng), " ")
	if len(parts) == 0 {
		return false, false
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		switch {
		case strings.HasPrefix(p, ">="):
			bound, ok := parseSemver(strings.TrimPrefix(p, ">="))
			if !ok {
				return false, false
			}
			if compareSemver(v, bound) < 0 {
				return false, true
			}
		case strings.HasPrefix(p, "<="):
			bound, ok := parseSemver(strings.TrimPrefix(p, "<="))
			if !ok {
				return false, false
			}
			if compareSemver(v, bound) > 0 {
				return false, true
			}
		case strings.HasPrefix(p, "<"):
			bound, ok := parseSemver(strings.TrimPrefix(p, "<"))
			if !ok {
				return false, false
			}
			if compareSemver(v, bound) >= 0 {
				return false, true
			}
		case strings.HasPrefix(p, ">"):
			bound, ok := parseSemver(strings.TrimPrefix(p, ">"))
			if !ok {
				return false, false
			}
			if compareSemver(v, bound) <= 0 {
				return false, true
			}
		default:
			bound, ok := parseSemver(p)
			if !ok {
				return false, false
			}
			if compareSemver(v, bound) != 0 {
				return false, true
			}
		}
	}
	return true, true
}

func newSecurePlanToken() (string, error) {
	var b [16]byte
	n, err := programRandReadFn(b[:])
	if err != nil || n != len(b) {
		return "", fmt.Errorf("could not generate secure confirmation token")
	}
	return hex.EncodeToString(b[:]), nil
}

// windowsCmdMetachars lists characters that cmd.exe /d /k would interpret in paths.
const windowsCmdMetachars = "&<>()@^|%!,;=\""

// windowsCmdArgMetachars lists metacharacters forbidden in compiled-in args
// (excludes '@' so scoped npm packages like @openai/codex work as arguments to node.exe).
const windowsCmdArgMetachars = "&<>()^|%!\""

// hasCmdMetachar reports whether s contains any cmd.exe metacharacter or control newline/NUL.
func hasCmdMetachar(s string) bool {
	return strings.ContainsAny(s, windowsCmdMetachars+"\r\n\x00")
}

// hasCmdArgMetachar reports whether a fixed arg contains unsafe cmd.exe metacharacters.
func hasCmdArgMetachar(s string) bool {
	if strings.HasPrefix(s, "@") {
		// Scoped npm package names like @scope/pkg are safe as arguments to node.exe.
		if !strings.Contains(s, "/") {
			return true
		}
	}
	return strings.ContainsAny(s, windowsCmdArgMetachars+"\r\n\x00")
}

// resolveProgramCommand resolves the executable and args for status.OpenTerminal.
// On Windows:
// - status.OpenTerminal accepts only .exe files.
// - For npm, resolves node.exe beside npm.cmd and node_modules\npm\bin\npm-cli.js (both checked to exist).
// - Wraps with System32\cmd.exe /d /k to keep the terminal open ONLY if no path or arg has cmd metacharacters.
// If copyOnly is returned true, the caller must offer "Copy command" instead of "Open in terminal".
func resolveProgramCommand(argv []string) (exe string, args []string, copyOnly bool, err error) {
	if len(argv) == 0 {
		return "", nil, false, fmt.Errorf("empty command")
	}
	rawExe := strings.TrimSpace(argv[0])
	if rawExe == "" {
		return "", nil, false, fmt.Errorf("empty executable")
	}
	if strings.HasSuffix(strings.ToLower(rawExe), ".ps1") {
		return "", nil, false, fmt.Errorf("refusing PowerShell script executable %q", rawExe)
	}

	if programGOOSFn() != "windows" {
		full, err := resolveExecutablePath(rawExe)
		if err != nil {
			return "", nil, false, err
		}
		wrappedArgs := make([]string, 0, len(argv)+3)
		wrappedArgs = append(wrappedArgs, "-c", `"$@"; echo; echo "Press Enter to close."; read _`, "a4sx", full)
		wrappedArgs = append(wrappedArgs, argv[1:]...)
		return "/bin/sh", wrappedArgs, false, nil
	}

	npmDirOf := func(p string) string {
		if runtime.GOOS == "windows" {
			return filepath.Dir(p)
		}
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			return p[:i]
		}
		return "."
	}
	winJoin := func(base string, elems ...string) string {
		if runtime.GOOS == "windows" {
			return filepath.Join(append([]string{base}, elems...)...)
		}
		out := strings.TrimRight(base, `\/`)
		for _, e := range elems {
			out += `\` + strings.TrimLeft(e, `\/`)
		}
		return out
	}
	winExt := func(p string) string {
		if runtime.GOOS == "windows" {
			return filepath.Ext(p)
		}
		base := p
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			base = p[i+1:]
		}
		if dot := strings.LastIndexByte(base, '.'); dot >= 0 {
			return base[dot:]
		}
		return ""
	}
	winIsAbs := func(p string) bool {
		if runtime.GOOS == "windows" {
			return filepath.IsAbs(p)
		}
		return len(p) >= 3 &&
			((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) &&
			p[1] == ':' && (p[2] == '\\' || p[2] == '/')
	}

	low := strings.ToLower(rawExe)
	var targetExe string
	var targetArgs []string
	if low == "npm" || low == "npm.cmd" {
		npmCmd, err := resolveExecutablePath("npm.cmd")
		if err != nil {
			return "", nil, false, err
		}
		npmDir := npmDirOf(npmCmd)
		nodeExe := winJoin(npmDir, "node.exe")
		npmCLI := winJoin(npmDir, "node_modules", "npm", "bin", "npm-cli.js")
		if !programStatFileFn(nodeExe) || !programStatFileFn(npmCLI) {
			return "", nil, true, nil
		}
		targetExe = nodeExe
		targetArgs = make([]string, 0, len(argv))
		targetArgs = append(targetArgs, npmCLI)
		targetArgs = append(targetArgs, argv[1:]...)
	} else {
		full, err := resolveExecutablePath(rawExe)
		if err != nil {
			return "", nil, false, err
		}
		if !strings.EqualFold(winExt(full), ".exe") {
			return "", nil, true, nil
		}
		targetExe = full
		targetArgs = append([]string(nil), argv[1:]...)
	}

	cmdExe := winJoin(programSystem32DirFn(), "cmd.exe")
	if !programStatFileFn(cmdExe) || !winIsAbs(cmdExe) {
		return "", nil, true, nil
	}
	if hasCmdMetachar(cmdExe) || hasCmdMetachar(targetExe) {
		return "", nil, true, nil
	}
	for i, a := range targetArgs {
		if (low == "npm" || low == "npm.cmd") && i == 0 {
			// npm-cli.js is a path: reject all cmd metacharacters including '@'.
			if hasCmdMetachar(a) {
				return "", nil, true, nil
			}
			continue
		}
		if hasCmdArgMetachar(a) {
			return "", nil, true, nil
		}
	}
	wrappedArgs := make([]string, 0, len(targetArgs)+4)
	wrappedArgs = append(wrappedArgs, "/d", "/k", "call", targetExe)
	wrappedArgs = append(wrappedArgs, targetArgs...)
	return cmdExe, wrappedArgs, false, nil
}

// resolveExecutablePath pre-resolves full executable path and refuses .ps1 scripts (B2).
func resolveExecutablePath(exe string) (string, error) {
	trimmed := strings.TrimSpace(exe)
	if trimmed == "" {
		return "", fmt.Errorf("empty executable")
	}
	if strings.HasSuffix(strings.ToLower(trimmed), ".ps1") {
		return "", fmt.Errorf("refusing PowerShell script executable %q", trimmed)
	}
	if programGOOSFn() == "windows" {
		low := strings.ToLower(trimmed)
		if low == "npm" {
			trimmed = "npm.cmd"
		} else if low == "winget" {
			trimmed = "winget.exe"
		}
	}
	full, err := programLookPathFn(trimmed)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(strings.ToLower(full), ".ps1") {
		return "", fmt.Errorf("refusing PowerShell script executable %q", full)
	}
	return full, nil
}

// scrubA4SXEnv removes only a4sx's own env vars (A4SX* / AMDX*, case-insensitive)
// from child env while preserving the user's own keys, tokens, secrets, passwords,
// and credentials.
func scrubA4SXEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := strings.ToUpper(kv[:idx])
		if strings.HasPrefix(k, "A4SX") || strings.HasPrefix(k, "AMDX") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// PlanProgramAction builds a confirmation-dialog plan and stores it under a single-use
// short-lived crypto/rand token on the Go side (A3). UI-window-only (B5).
func (u *UI) PlanProgramAction(programID, action, targetVersion string) ProgramInstallPlan {
	if !programsInstallUpdateEnabledFn() {
		return ProgramInstallPlan{
			OK:        false,
			Enabled:   false,
			ProgramID: programID,
			Action:    action,
			Error:     "In-app install and update are disabled.",
		}
	}
	entry, ok := lookupManifestEntry(programID)
	if !ok {
		return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: programID, Action: action, Error: "Unknown program."}
	}
	if action != ProgramActionInstall && action != ProgramActionUpdate {
		return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "Unsupported action."}
	}

	var binPath string
	if action == ProgramActionUpdate {
		binPath = detectProgramBinaryPath(entry)
	}
	route, method, ok := selectRouteForAction(entry, action, programGOOSFn(), binPath)
	if !ok {
		return ProgramInstallPlan{
			OK:        false,
			Enabled:   true,
			ProgramID: entry.ID,
			Action:    action,
			Error:     "No supported install or update action for this program.",
		}
	}

	if route.AcceptsTermsAutomatically {
		return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "Auto-accepting terms is forbidden."}
	}
	if route.IsPipedScript {
		return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "Piped remote scripts are disabled."}
	}
	if err := ValidateOfficialHTTPSURL(entry, route.SourceURL); err != nil {
		return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: err.Error()}
	}

	var argv []string
	var cmd string
	if route.Mode == ProgramRouteModeTerminal {
		if action == ProgramActionUpdate {
			argv = append([]string(nil), route.UpdateArgv...)
			cmd = strings.TrimSpace(route.UpdateCmd)
		} else {
			argv = append([]string(nil), route.InstallArgv...)
			cmd = strings.TrimSpace(route.InstallCmd)
		}
		if len(argv) == 0 || cmd == "" {
			return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "No command available for this program."}
		}
		if containsPipedScript(cmd) || containsPipedScript(strings.Join(argv, " ")) {
			return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "Piped remote scripts are disabled."}
		}
		if strings.Contains(cmd, "<version>") || strings.Contains(strings.Join(argv, " "), "<version>") {
			return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "Placeholder version commands are not runnable."}
		}
	}

	label := verificationHumanLabel(route.Verification, entry.Name)
	if label == "" {
		return ProgramInstallPlan{OK: false, Enabled: true, ProgramID: entry.ID, Action: action, Error: "Missing verification label."}
	}

	token, err := newSecurePlanToken()
	if err != nil {
		return ProgramInstallPlan{
			OK:        false,
			Enabled:   true,
			ProgramID: entry.ID,
			Action:    action,
			Error:     "Could not create a secure confirmation token.",
		}
	}

	runningCells := 0
	if u != nil {
		liveCells, _ := u.countCellsByProgram()
		runningCells = liveCells[entry.ID]
	}

	elevated := programIsElevatedFn()
	copyOnly := elevated && route.Mode == ProgramRouteModeTerminal
	if !copyOnly && route.Mode == ProgramRouteModeTerminal && programGOOSFn() == "windows" {
		if _, _, unsafeForCmd, rerr := resolveProgramCommand(argv); rerr == nil && unsafeForCmd {
			copyOnly = true
		}
	}

	now := programNowFn()
	expiresAt := now.Add(PlanTokenTTL)

	plan := ProgramInstallPlan{
		OK:                   true,
		Enabled:              true,
		ProgramID:            entry.ID,
		ProgramName:          entry.Name,
		Action:               action,
		Mode:                 route.Mode,
		InstallMethod:        method,
		Command:              cmd,
		Argv:                 argv,
		SourceURL:            route.SourceURL,
		RollbackHint:         firstNonEmpty(route.RollbackText, route.RollbackURL),
		VerificationLabel:    label,
		IsPipedScript:        false,
		RunningCells:         runningCells,
		ElevationTermsNotice: ElevationTermsNoticeText,
		IsElevated:           elevated,
		CopyOnly:             copyOnly,
		ConfirmationToken:    token,
		ExpiresAt:            expiresAt.Format(time.RFC3339),
	}

	if copyOnly {
		if elevated {
			plan.ElevatedWarning = ElevatedWarningText
		} else {
			plan.ElevatedWarning = "a4sx can't open this command for you on this computer. Copy it and run it in a terminal window."
		}
	}
	if runningCells > 0 {
		noun := "cells are"
		if runningCells == 1 {
			noun = "cell is"
		}
		plan.RunningCellWarning = fmt.Sprintf(
			"%d %s currently running in %s. a4sx won't close them, but the installer may. Finish your work there first. The new version takes effect the next time you start %s.",
			runningCells, noun, entry.Name, entry.Name,
		)
	}
	if action == ProgramActionUpdate {
		pinned := routePinsVersion(argv, cmd, targetVersion)
		cStatus, cWarn := compareCompatibilityForPlan(entry, targetVersion, pinned)
		plan.CompatibilityStatus = cStatus
		plan.CompatibilityWarning = cWarn
	}

	if u != nil {
		u.storeProgramPlan(storedProgramPlan{
			Token:       token,
			ProgramID:   entry.ID,
			ProgramName: entry.Name,
			Action:      action,
			Route:       route,
			Mode:        route.Mode,
			Argv:        append([]string(nil), argv...),
			Command:     cmd,
			SourceURL:   route.SourceURL,
			CopyOnly:    copyOnly,
			ExpiresAt:   expiresAt,
		})
	}
	return plan
}

func (u *UI) storeProgramPlan(p storedProgramPlan) {
	u.programPlans.mu.Lock()
	defer u.programPlans.mu.Unlock()
	if u.programPlans.plans == nil {
		u.programPlans.plans = make(map[string]storedProgramPlan)
	}
	now := programNowFn()
	for k, v := range u.programPlans.plans {
		if now.After(v.ExpiresAt) {
			delete(u.programPlans.plans, k)
		}
	}
	u.programPlans.plans[p.Token] = p
}

// takeProgramPlan atomically retrieves and deletes a plan token (single-use, A3).
func (u *UI) takeProgramPlan(token string) (storedProgramPlan, bool) {
	u.programPlans.mu.Lock()
	defer u.programPlans.mu.Unlock()
	if u.programPlans.plans == nil {
		return storedProgramPlan{}, false
	}
	p, ok := u.programPlans.plans[token]
	if !ok {
		return storedProgramPlan{}, false
	}
	delete(u.programPlans.plans, token)
	return p, true
}

// RunConfirmedProgramAction executes ONLY the server-stored plan bound to the single-use
// confirmation token (A3). Tokens are deleted on first use; expired/unknown tokens are rejected.
// UI-window-only (B5).
func (u *UI) RunConfirmedProgramAction(token string) ProgramConfirmResult {
	if !programsInstallUpdateEnabledFn() {
		return ProgramConfirmResult{OK: false, Summary: "In-app install and update are disabled."}
	}
	tok := strings.TrimSpace(token)
	if tok == "" || u == nil {
		return ProgramConfirmResult{OK: false, Summary: "Missing or invalid confirmation token."}
	}
	stored, ok := u.takeProgramPlan(tok)
	if !ok {
		return ProgramConfirmResult{OK: false, Summary: "This confirmation has already been used or does not exist."}
	}
	if programNowFn().After(stored.ExpiresAt) {
		return ProgramConfirmResult{
			OK:        false,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Summary:   "This confirmation expired. Please try again.",
		}
	}

	entry, ok := lookupManifestEntry(stored.ProgramID)
	if !ok {
		return ProgramConfirmResult{OK: false, ProgramID: stored.ProgramID, Action: stored.Action, Summary: "Unknown program."}
	}
	if err := ValidateOfficialHTTPSURL(entry, stored.SourceURL); err != nil {
		return ProgramConfirmResult{OK: false, ProgramID: stored.ProgramID, Action: stored.Action, Summary: err.Error()}
	}

	if stored.Mode == ProgramRouteModeBrowserURL {
		if err := programExecutor.OpenOfficialURL(stored.SourceURL); err != nil {
			return ProgramConfirmResult{
				OK:        false,
				ProgramID: stored.ProgramID,
				Action:    stored.Action,
				Mode:      stored.Mode,
				Summary:   fmt.Sprintf("Could not open %s download page.", stored.ProgramName),
				Detail:    err.Error(),
			}
		}
		return ProgramConfirmResult{
			OK:        true,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Mode:      stored.Mode,
			Summary:   fmt.Sprintf("Opened official %s page in your browser.", stored.ProgramName),
			Detail:    stored.SourceURL,
		}
	}

	if stored.Mode != ProgramRouteModeTerminal || len(stored.Argv) == 0 {
		return ProgramConfirmResult{OK: false, ProgramID: stored.ProgramID, Action: stored.Action, Summary: "No runnable command for this plan."}
	}
	if stored.CopyOnly {
		return ProgramConfirmResult{
			OK:        false,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Mode:      stored.Mode,
			CopyOnly:  true,
			Command:   stored.Command,
			Summary:   "Copy this command and run it in a normal terminal window.",
			Detail:    ElevatedWarningText,
		}
	}

	exePath, termArgs, unsafeCopyOnly, err := resolveProgramCommand(stored.Argv)
	if err != nil {
		return ProgramConfirmResult{
			OK:        false,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Mode:      stored.Mode,
			Command:   stored.Command,
			Summary:   fmt.Sprintf("Could not find %s on this computer.", stored.Argv[0]),
			Detail:    err.Error(),
		}
	}
	if unsafeCopyOnly {
		return ProgramConfirmResult{
			OK:        false,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Mode:      stored.Mode,
			CopyOnly:  true,
			Command:   stored.Command,
			Summary:   "Copy this command and run it in a normal terminal window.",
			Detail:    "This command path contains special characters that cannot be opened safely in a terminal window.",
		}
	}

	cwd, err := programUserHomeDirFn()
	if err != nil || strings.TrimSpace(cwd) == "" {
		return ProgramConfirmResult{
			OK:        false,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Mode:      stored.Mode,
			Summary:   "Could not determine your home folder.",
		}
	}

	if err := programExecutor.OpenVisibleTerminal(cwd, exePath, termArgs); err != nil {
		return ProgramConfirmResult{
			OK:        false,
			ProgramID: stored.ProgramID,
			Action:    stored.Action,
			Mode:      stored.Mode,
			Command:   stored.Command,
			Summary:   fmt.Sprintf("Could not open terminal for %s.", stored.ProgramName),
			Detail:    err.Error(),
		}
	}
	return ProgramConfirmResult{
		OK:        true,
		ProgramID: stored.ProgramID,
		Action:    stored.Action,
		Mode:      stored.Mode,
		Command:   stored.Command,
		Summary:   fmt.Sprintf("Opened a terminal to %s %s.", stored.Action, stored.ProgramName),
		Detail:    stored.Command,
	}
}

type defaultProgramInstallExecutor struct{}

func (defaultProgramInstallExecutor) OpenOfficialURL(rawURL string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL).Start()
	case "darwin":
		return exec.Command("open", rawURL).Start()
	default:
		return exec.Command("xdg-open", rawURL).Start()
	}
}

func (defaultProgramInstallExecutor) OpenVisibleTerminal(dir, exe string, args []string) error {
	return status.OpenTerminalScrubbed(dir, exe, args)
}

// Helper kept small for unit test inspection of embedded manifest.
var urlInCmdRe = regexp.MustCompile(`https?://[^\s"'` + "`" + `)]+`)

func extractURLsFromText(s string) []string {
	return urlInCmdRe.FindAllString(s, -1)
}
