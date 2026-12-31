package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	supportPreviewTTL    = 10 * time.Minute
	supportActionBuild   = "build-support-bundle"
	supportActionSave    = "save-support-bundle"
	supportActionDiscard = "discard-support-bundle"
)

// Feature-flag and OS seams (overridable in unit tests).
var (
	helpMeBundleEnabledFn   = status.HelpMeBundleEnabled
	supportNowFn            = func() time.Time { return time.Now().UTC() }
	supportProbeFn          supportbundle.ProbeFunc
	supportBuildFn          = supportbundle.Build
	saveSupportFileDialogFn = defaultSaveSupportFileDialog
)

type storedSupportPreview struct {
	id        string
	createdAt time.Time
	fileName  string
	zip       []byte
}

func (p *storedSupportPreview) wipe() {
	if p == nil {
		return
	}
	clear(p.zip)
	p.zip = nil
	p.id = ""
}

// SupportBundlePreview is the JSON-safe preview payload returned to the window.
// It exposes 100% of the exact bytes that SaveSupportBundle will write.
type SupportBundlePreview struct {
	OK           bool                   `json:"ok"`
	Unavailable  bool                   `json:"unavailable,omitempty"`
	Refused      bool                   `json:"refused,omitempty"`
	PreviewID    string                 `json:"preview_id,omitempty"`
	CreatedUTC   string                 `json:"created_utc,omitempty"`
	ProbeEnabled bool                   `json:"probe_enabled,omitempty"`
	TotalBytes   int                    `json:"total_bytes,omitempty"`
	FileCount    int                    `json:"file_count,omitempty"`
	PrivacyScan  string                 `json:"privacy_scan,omitempty"`
	Summary      *supportbundle.Summary `json:"summary,omitempty"`
	Files        map[string]string      `json:"files,omitempty"`
	Message      string                 `json:"message,omitempty"`
	Error        string                 `json:"error,omitempty"`
}

func defaultSaveSupportFileDialog(u *UI, defaultName string) (string, error) {
	if u == nil || u.app == nil || u.app.Dialog == nil {
		return "", errors.New("save dialog unavailable")
	}
	return u.app.Dialog.SaveFile().
		SetFilename(defaultName).
		AddFilter("ZIP archive", "*.zip").
		SetMessage("Save support report").
		PromptForSingleSelection()
}

// BuildSupportBundle collects a privacy-first, default-deny support report into
// memory only (zero disk writes, zero auto-send). Gated behind A4SX_HELP_ME_BUNDLE.
func (u *UI) BuildSupportBundle(includeProbe bool) SupportBundlePreview {
	if !helpMeBundleEnabledFn() {
		return SupportBundlePreview{
			OK:          false,
			Unavailable: true,
			Message:     "Support reports are turned off in this build.",
		}
	}

	now := supportNowFn().UTC()
	facts, bl, logPaths := u.collectSupportFacts()
	defer bl.Clear()

	bundle, err := supportBuildFn(supportbundle.Options{
		Now:          now,
		IncludeProbe: includeProbe,
		ProbeFn:      supportProbeFn,
		Facts:        facts,
		LogPaths:     logPaths,
		Blocklist:    bl,
	})
	if err != nil {
		// Fail closed: drop any previous preview so stale bytes cannot be saved.
		u.clearSupportPreview()
		if errors.Is(err, supportbundle.ErrPrivacyRefused) {
			return SupportBundlePreview{
				OK:      false,
				Refused: true,
				Message: supportbundle.RefusalMessage,
			}
		}
		return SupportBundlePreview{
			OK:      false,
			Message: "Couldn't create a support report.",
			Error:   string(supportbundle.MapErrorClass(err.Error())),
		}
	}

	previewID, err := randomPreviewID()
	if err != nil {
		clear(bundle.ZIP)
		return SupportBundlePreview{
			OK:      false,
			Message: "Couldn't create a support report.",
		}
	}

	// Copy exact frozen ZIP bytes into the single in-memory preview slot.
	frozenZIP := make([]byte, len(bundle.ZIP))
	copy(frozenZIP, bundle.ZIP)
	defaultName := "a4sx-support-" + now.Format("20060102-1504") + ".zip"

	u.supportMu.Lock()
	if u.supportPreview != nil {
		u.supportPreview.wipe()
	}
	u.supportPreview = &storedSupportPreview{
		id:        previewID,
		createdAt: now,
		fileName:  defaultName,
		zip:       frozenZIP,
	}
	u.supportMu.Unlock()

	filesText := make(map[string]string, len(bundle.Files))
	for k, v := range bundle.Files {
		filesText[k] = string(v)
	}
	summaryCopy := bundle.Summary

	return SupportBundlePreview{
		OK:           true,
		PreviewID:    previewID,
		CreatedUTC:   bundle.CreatedUTC,
		ProbeEnabled: bundle.ProbeEnabled,
		TotalBytes:   bundle.TotalBytes,
		FileCount:    len(bundle.Files),
		PrivacyScan:  "passed",
		Summary:      &summaryCopy,
		Files:        filesText,
		Message:      "Nothing was sent. Save or copy it yourself only if you want to share it with support.",
	}
}

// SaveSupportBundle writes ONLY the exact reviewed frozen ZIP bytes for previewID.
// It never re-collects. On cancel, the preview stays alive. On success, the slot is cleared.
func (u *UI) SaveSupportBundle(previewID string) status.ActionResult {
	res := status.ActionResult{Action: supportActionSave, CLISource: u.amdx.Source()}
	if !helpMeBundleEnabledFn() {
		res.Status = status.ActionStatusUnavailable
		res.Unavailable = true
		res.Summary = "Support reports are turned off in this build."
		return res
	}
	if strings.TrimSpace(previewID) == "" {
		res.Status = status.ActionStatusError
		res.Summary = "No support report is ready to save."
		return res
	}

	now := supportNowFn().UTC()
	u.supportMu.Lock()
	p := u.supportPreview
	if p == nil || p.id != previewID {
		u.supportMu.Unlock()
		res.Status = status.ActionStatusError
		res.Summary = "That support report preview is no longer available. Create a new one to save."
		return res
	}
	if now.Sub(p.createdAt) > supportPreviewTTL {
		p.wipe()
		u.supportPreview = nil
		u.supportMu.Unlock()
		res.Status = status.ActionStatusTimeout
		res.Summary = "That support report preview expired. Create a new one to save."
		return res
	}
	defaultName := p.fileName
	data := make([]byte, len(p.zip))
	copy(data, p.zip)
	u.supportMu.Unlock()
	defer clear(data)

	dest, err := saveSupportFileDialogFn(u, defaultName)
	if err != nil {
		res.Status = status.ActionStatusError
		res.Summary = "Couldn't open the save dialog."
		return res
	}
	if strings.TrimSpace(dest) == "" {
		// User cancelled the dialog: preserve preview so they can Save or Copy again.
		res.Status = status.ActionStatusCancelled
		res.Summary = "Save cancelled. Nothing was written."
		return res
	}

	if err := writeSupportZipAtomic(dest, data); err != nil {
		res.Status = status.ActionStatusError
		res.Summary = "Couldn't save the support report."
		res.Error = string(supportbundle.MapErrorClass(err.Error()))
		return res
	}

	// Discard preview slot after successful save.
	u.DiscardSupportBundle(previewID)

	res.OK = true
	res.Status = status.ActionStatusOK
	res.Summary = "Support report saved."
	return res
}

// DiscardSupportBundle drops and zeroes the in-memory preview buffer for previewID.
func (u *UI) DiscardSupportBundle(previewID string) {
	u.supportMu.Lock()
	defer u.supportMu.Unlock()
	if u.supportPreview == nil {
		return
	}
	if previewID == "" || u.supportPreview.id == previewID {
		u.supportPreview.wipe()
		u.supportPreview = nil
	}
}

func (u *UI) clearSupportPreview() {
	u.supportMu.Lock()
	defer u.supportMu.Unlock()
	if u.supportPreview != nil {
		u.supportPreview.wipe()
		u.supportPreview = nil
	}
}

func (u *UI) collectSupportFacts() (supportbundle.Facts, *supportbundle.Blocklist, []string) {
	bl := &supportbundle.Blocklist{}
	a4sxDir := u.statePrefsDir()
	prefs := loadUIPrefs(a4sxDir)

	goos := runtime.GOOS
	if u.goosFn != nil {
		if g := strings.TrimSpace(u.goosFn()); g != "" {
			goos = g
		}
	}

	// WebView2 status (never emits registry paths).
	wvStatus := "not_applicable"
	wvVer := ""
	if goos == "windows" {
		if ver, ok := detectWebView2RuntimeFunc(); !ok {
			wvStatus = "missing"
		} else if ver != "" && !webView2VersionSupported(ver) {
			wvStatus = "unsupported"
			wvVer = supportbundle.SanitizeDottedQuad(ver)
		} else {
			wvStatus = "ok"
			wvVer = supportbundle.SanitizeDottedQuad(ver)
		}
	}

	// Autostart & sign-in entry (never emits exe paths).
	var (
		asEnabled   bool
		asSupported bool
		asErr       error
	)
	if u.installAutostartReadFn != nil {
		asEnabled, _, asSupported, asErr = u.installAutostartReadFn()
	} else {
		asEnabled, _, asSupported, asErr = status.ReadInstalledAutostartStatus()
	}
	installDir := u.installManifestDir
	if installDir == "" {
		installDir, _ = status.DefaultInstallDir()
	}
	if installDir != "" {
		bl.Add(installDir)
	}
	signIn := "fine"
	if entry, err := status.ReadSignInEntry(installDir); err == nil && entry != "" {
		signIn = string(entry)
	}
	asErrStr := ""
	if asErr != nil {
		asErrStr = asErr.Error()
	}

	// Manifest status enum only (never raw manifest text or exe paths).
	manifestStatus := "unknown"
	if installDir != "" {
		var exePath string
		exePath, manifestStatus = status.DetectManifestStatus(installDir)
		if exePath != "" {
			bl.Add(exePath)
		}
	}

	// Missing CLI notice & rollback notice.
	missingNotice := status.ReadMissingCLINotice(installDir, goos)
	if missingNotice != nil {
		bl.AddAll(missingNotice.InstallDir, missingNotice.ExePath)
	}

	// Path non-ASCII / space boolean only.
	pathHasNonASCIIOrSpace := hasNonASCIIOrSpace(a4sxDir) || hasNonASCIIOrSpace(installDir)

	// Extract allowlisted counts/enums/booleans from latest Snapshot — NEVER serialize Snapshot.
	snap := u.Snapshot()
	cells := supportbundle.CellsSummary{
		CellsJSONStatus: status.DetectCellsJSONStatus(a4sxDir),
		ManifestStatus:  manifestStatus,
		ByHarness:       map[string]supportbundle.HarnessSummary{},
	}
	wdSummary := supportbundle.WatchdogSummary{ErrorCode: supportbundle.ErrNone}
	rawSnapErrs := map[string]string{}
	rawWdErr := ""
	rollbackPresent := false
	configuredPublic := false
	if snap != nil {
		if snap.Host != "" {
			bl.Add(snap.Host)
		}
		if snap.CLI != nil && snap.CLI.Path != "" {
			bl.Add(snap.CLI.Path)
		}
		if snap.RollbackNotice != nil {
			rollbackPresent = true
		}
		if snap.MissingCLINotice != nil {
			missingNotice = snap.MissingCLINotice
			bl.AddAll(snap.MissingCLINotice.InstallDir, snap.MissingCLINotice.ExePath)
		}
		if baseURL := status.SnapshotWebBaseURL(snap); baseURL != "" {
			if pu, err := url.Parse(baseURL); err == nil {
				host := strings.ToLower(pu.Hostname())
				configuredPublic = host == supportbundle.PublicDomain
				if host != "" && host != supportbundle.PublicDomain {
					bl.Add(host)
				}
			}
		}
		for k, v := range snap.Errors {
			rawSnapErrs[k] = v
		}

		// Blocklist dynamic identity fields from Me, Cells, Meshes, MeshPeers.
		addIdentityFromMe(bl, snap.Me)
		cells.TotalCells = countMapSliceAndBlocklist(bl, snap.Cells, "cells", "name", "instance_id", "mesh_id", "mesh_name")
		cells.MeshCount = countMapSliceAndBlocklist(bl, snap.Meshes, "meshes", "name", "mesh_id")
		for mid, pv := range snap.MeshPeers {
			bl.Add(mid)
			countAnyPeersAndBlocklist(bl, pv)
		}
		cells.SessionCount = len(snap.Sessions)
		for _, s := range snap.Sessions {
			bl.AddAll(s.SessionID, s.Cell, s.InstanceID, s.Mesh, s.Name, s.Cwd, s.CwdShown, s.HostSessionID)
		}

		// Proxies — aggregate counts & counters only; blocklist names/IDs.
		for k, ps := range snap.Proxies {
			bl.AddAll(k, ps.Cell, ps.InstanceID, ps.MeshID, ps.MeshName, ps.ConversationID, ps.WaitingReplyPeer, ps.PendingSendDraftID)
			if ps.Reachable {
				cells.RunningProxies++
			} else {
				cells.UnreachableProxies++
			}
			if ps.Bound {
				cells.BoundCount++
			}
			if ps.Watching {
				cells.WatchingCount++
			}
			if ps.PushReady {
				cells.PushReadyCount++
			}
			if ps.PushEnvMissing {
				cells.PushEnvMissingCount++
			}
			if strings.EqualFold(ps.WakeMode, "pull") || strings.EqualFold(ps.WakeMode, "pull_only") {
				cells.PullOnlyCount++
			}
			if ps.Counters != nil {
				cells.AggregateTraffic.MsgsIn += max(ps.Counters.MsgsIn, 0)
				cells.AggregateTraffic.MsgsOut += max(ps.Counters.MsgsOut, 0)
				cells.AggregateTraffic.FramesIn += max(ps.Counters.FramesIn, 0)
				cells.AggregateTraffic.FramesOut += max(ps.Counters.FramesOut, 0)
				cells.AggregateTraffic.Dropped += max(ps.Counters.Dropped, 0)
			}
			hk := string(supportbundle.CanonicalHarness(ps.Harness))
			hs := cells.ByHarness[hk]
			hs.LocalCells++
			if ps.Reachable {
				hs.Running++
			}
			cells.ByHarness[hk] = hs
		}

		if snap.HostSetup != nil {
			wd := snap.HostSetup.Watchdog
			wdSummary.Supported = wd.Supported
			wdSummary.Enabled = wd.Enabled
			wdSummary.NeedsInstall = wd.NeedsInstall
			wdSummary.NoCLI = wd.NoCLI
			rawWdErr = wd.Error
			if wd.TaskName != "" {
				bl.Add(wd.TaskName)
			}
			for _, h := range snap.HostSetup.Harnesses {
				hk := string(supportbundle.CanonicalHarness(h.ID))
				hs := cells.ByHarness[hk]
				hs.Installed = h.Installed
				hs.PluginInstalled = h.PluginInstalled
				hs.Version = h.Version
				hs.WakeMode = normalizeWakeMode(h.WakeMode)
				cells.ByHarness[hk] = hs
			}
		}
	}

	proxyMode := cli.DetectSystemProxyMode()

	diskFreeMB := int64(-1)
	diskLow := false
	if freeMB, ok := diskFreeMBFn(a4sxDir); ok {
		diskFreeMB = (freeMB / 100) * 100
		diskLow = freeMB < status.LowDiskThresholdMB
	}

	facts := supportbundle.Facts{
		Versions: supportbundle.VersionsInfo{
			AppVersion:      resolvedAppVersion(),
			CLIVersion:      "unknown",
			CLISource:       u.amdx.Source(),
			CLIPresent:      u.amdx.Source() != "none",
			ProxyImpl:       "go",
			WebView2Status:  wvStatus,
			WebView2Version: wvVer,
		},
		Environment: supportbundle.EnvironmentInfo{
			OS:                     goos,
			Arch:                   runtime.GOARCH,
			OSVersionFamily:        osVersionFamily(goos),
			Locale:                 os.Getenv("LANG"),
			DiskFreeMBRounded:      diskFreeMB,
			DiskLow:                diskLow,
			PathHasNonASCIIOrSpace: pathHasNonASCIIOrSpace,
		},
		Switches: supportbundle.SwitchStates{
			ChatGPTAddChat:      status.ChatGPTAddChatEnabled(),
			CellsLifecycleUI:    status.CellsLifecycleEnabled(),
			HelpMeBundle:        helpMeBundleEnabledFn(),
			IPCProxyImplSetting: "auto",
			UIPrefs: supportbundle.UIPrefsInfo{
				StartHidden:    prefs.StartHidden,
				BackToLastGood: status.BackToLastGoodEnabled(a4sxDir),
			},
		},
		CellsSummary: cells,
		HostServices: supportbundle.HostServicesInfo{
			Watchdog: wdSummary,
			Autostart: supportbundle.AutostartSummary{
				Supported:   asSupported,
				Enabled:     asEnabled,
				SignInEntry: signIn,
			},
			RollbackNoticePresent:      rollbackPresent,
			MissingCLINoticePresent:    missingNotice != nil,
			MissingCLICanSelfReinstall: missingNotice != nil && missingNotice.CanInstallFromSelf,
			UpdateState:                "idle",
		},
		ConfiguredPublic:  configuredPublic,
		SystemProxyMode:   proxyMode,
		RawSnapshotErrors: rawSnapErrs,
		RawWatchdogError:  rawWdErr,
		RawAutostartError: asErrStr,
	}
	if rollbackPresent {
		facts.HostServices.UpdateState = "rolled_back"
	}

	return facts, bl, discoverProxyLogPaths(a4sxDir)
}

func discoverProxyLogPaths(a4sxDir string) []string {
	if strings.TrimSpace(a4sxDir) == "" {
		return nil
	}
	var out []string
	// <a4sxDir>/agents/<cell>/state/proxy.log
	if ents, err := os.ReadDir(filepath.Join(a4sxDir, "agents")); err == nil {
		for _, e := range ents {
			if len(out) >= supportbundle.MaxLogFiles {
				return out
			}
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(a4sxDir, "agents", e.Name(), "state", "proxy.log")
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				out = append(out, p)
			}
		}
	}
	// <a4sxDir>/attach/p/<hash>/proxy.log
	if ents, err := os.ReadDir(filepath.Join(a4sxDir, "attach", "p")); err == nil {
		for _, e := range ents {
			if len(out) >= supportbundle.MaxLogFiles {
				return out
			}
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(a4sxDir, "attach", "p", e.Name(), "proxy.log")
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
				out = append(out, p)
			}
		}
	}
	return out
}

func writeSupportZipAtomic(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".a4sx-support-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func randomPreviewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func hasNonASCIIOrSpace(s string) bool {
	for _, r := range s {
		if r == ' ' || r > 127 || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func osVersionFamily(goos string) string {
	switch goos {
	case "darwin":
		return "macos"
	case "linux":
		return "linux"
	case "windows":
		return "windows-10"
	default:
		return "unknown"
	}
}

func normalizeWakeMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "hook":
		return "hook"
	case "api":
		return "api"
	case "push":
		return "push"
	case "pull", "pull_only":
		return "pull"
	default:
		return "none"
	}
}

func addIdentityFromMe(bl *supportbundle.Blocklist, me any) {
	m, ok := me.(map[string]any)
	if !ok {
		return
	}
	for _, k := range []string{"email", "name", "display_name", "username", "handle", "user_id", "account_id"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			bl.Add(s)
		}
	}
}

func countMapSliceAndBlocklist(bl *supportbundle.Blocklist, v any, sliceKey string, keys ...string) int {
	m, ok := v.(map[string]any)
	if !ok {
		return 0
	}
	arr, ok := m[sliceKey].([]any)
	if !ok {
		return 0
	}
	for _, item := range arr {
		im, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, k := range keys {
			if s, ok := im[k].(string); ok && strings.TrimSpace(s) != "" {
				bl.Add(s)
			}
		}
	}
	return len(arr)
}

func countAnyPeersAndBlocklist(bl *supportbundle.Blocklist, v any) {
	arr, ok := v.([]any)
	if !ok {
		if m, ok := v.(map[string]any); ok {
			arr, _ = m["peers"].([]any)
		}
	}
	for _, item := range arr {
		pm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, k := range []string{"name", "peer", "owner", "instance_id", "agent_id", "mesh_id"} {
			if s, ok := pm[k].(string); ok && strings.TrimSpace(s) != "" {
				bl.Add(s)
			}
		}
	}
}
