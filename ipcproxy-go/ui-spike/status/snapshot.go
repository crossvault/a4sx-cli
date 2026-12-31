package status

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Snapshot is what the window shows, gathered off the UI thread (the prototype's snapshot()).
type Snapshot struct {
	At                    int64                      `json:"at"`
	Host                  string                     `json:"host"`
	CLISource             string                     `json:"cli_source,omitempty"`              // "a4sx" | "amdx" | "none"
	CLI                   *CLIResolution             `json:"cli,omitempty"`                     // structured CLI origin, path, and sibling warning/note
	StatusSource          string                     `json:"status_source,omitempty"`           // "v1/status" | "hybrid" | "proxy.log" | "none"
	Cells                 any                        `json:"cells"`                             // a4sx/amdx mesh cells --json
	Me                    any                        `json:"me"`                                // a4sx/amdx mesh me --json (nil: not signed in or unreachable)
	Usage                 any                        `json:"usage"`                             // a4sx/amdx mesh usage --json
	Meshes                any                        `json:"meshes"`                            // a4sx/amdx mesh list --json
	MeshPeers             map[string]any             `json:"mesh_peers,omitempty"`              // per-mesh `mesh peers <mesh_id> --json` peers
	MeshPeersIncomplete   map[string]string          `json:"mesh_peers_incomplete,omitempty"`   // per-mesh error when peers lookup failed
	MeshMembersIncomplete map[string]string          `json:"mesh_members_incomplete,omitempty"` // per-mesh error when only members (owner names) lookup failed
	Flows                 map[string]Flow            `json:"flows"`
	Proxies               map[string]ProxyStatus     `json:"proxies,omitempty"` // live per-cell GET /v1/status
	Sessions              []Session                  `json:"sessions"`
	HostSetup             *HostSetup                 `json:"host_setup,omitempty"`         // local installed harnesses + reboot watchdog
	RebootRecovery        map[string]string          `json:"reboot_recovery,omitempty"`    // per local cell: "yes" | "stopped_by_user" | "watchdog_off"
	WakePrompts           map[string]WakePromptState `json:"wake_prompts,omitempty"`       // per local cell: auto_wake & wake_prompt_dismissed from cells.json
	RollbackNotice        *RollbackNotice            `json:"rollback_notice,omitempty"`    // approved notice after automatic rollback (gated by back_to_last_good)
	UpdatedNotice         *UpdatedNotice             `json:"updated_notice,omitempty"`     // post-update confirmation + optional rollback action
	MissingCLINotice      *MissingCLINotice          `json:"missing_cli_notice,omitempty"` // notice when a4sx.exe is missing from an installed Windows folder
	Attention             *AttentionSummary          `json:"attention,omitempty"`          // single Go-computed attention summary shared by tray and #view-home
	Errors                map[string]string          `json:"errors"`
	ErrorDetails          map[string]string          `json:"error_details,omitempty"` // sanitized diagnostic detail (never shown as primary text)
	TookMS                int64                      `json:"took_ms"`
}

func isTimeoutLikeError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "timed out") || strings.Contains(low, "timeout")
}

func friendlySnapshotError(key string, err error) string {
	if errors.Is(err, ErrCLINotFound) || errors.Is(err, exec.ErrNotFound) {
		return TextA4sxNotFound
	}
	if err != nil && strings.Contains(err.Error(), cli.MeshTextInSession) {
		return cli.MeshTextInSession
	}
	timedOut := isTimeoutLikeError(err)
	switch {
	case key == "cells":
		if timedOut {
			return TextSnapshotCellsTimedOut
		}
		return TextSnapshotCellsFailed
	case key == "me":
		if timedOut {
			return TextSnapshotMeTimedOut
		}
		return TextSnapshotMeFailed
	case key == "usage":
		if timedOut {
			return TextSnapshotUsageTimedOut
		}
		return TextSnapshotUsageFailed
	case key == "meshes":
		if timedOut {
			return TextSnapshotMeshesTimedOut
		}
		return TextSnapshotMeshesFailed
	case key == "flows":
		if timedOut {
			return TextSnapshotFlowsTimedOut
		}
		return TextSnapshotFlowsFailed
	case strings.HasPrefix(key, "mesh_peers:"):
		if timedOut {
			return TextSnapshotPeersTimedOut
		}
		return TextSnapshotPeersFailed
	case strings.HasPrefix(key, "mesh_members:"):
		if timedOut {
			return TextSnapshotMembersTimedOut
		}
		return TextSnapshotMembersFailed
	default:
		if timedOut {
			return TextTookTooLong
		}
		return TextSnapshotGenericFailed
	}
}

func recordSnapshotError(s *Snapshot, key string, err error) {
	s.Errors[key] = friendlySnapshotError(key, err)
	if detail := SanitizeOutputWithLimit(err.Error(), 256); detail != "" {
		if s.ErrorDetails == nil {
			s.ErrorDetails = map[string]string{}
		}
		s.ErrorDetails[key] = detail
	}
}

// Take runs the CLI queries and local /v1/status polls in parallel and reads the local session files.
func Take(a Amdx) Snapshot {
	return takeInDirs(a, A4SX(), ClaudeSessionsDir(), AntigravityBrainDir(), defaultLoopbackClient)
}

// snapshotJSONFn runs CLI JSON queries for TakeInDir (overridable in isolated unit tests).
var snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
	return a.JSON(timeout, args...)
}

// snapshotHarnessesFn and snapshotWatchdogFn gather local host-setup state (overridable in isolated unit tests).
var (
	snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo {
		return DetectHarnesses(ctx, false)
	}
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus {
		return new(WatchdogManager).Status(ctx)
	}
)

const (
	maxMeshPeersFetch       = 16
	maxMeshPeersConcurrency = 4
)

var (
	lastGoodMeshPeersMu     sync.Mutex
	lastGoodMeshPeersByKey  = map[string]any{}
	lastGoodMeshOwnersByKey = map[string]map[string]string{}
)

// resetLastGoodMeshPeers clears the in-memory last-good peer cache (used by tests).
func resetLastGoodMeshPeers() {
	lastGoodMeshPeersMu.Lock()
	lastGoodMeshPeersByKey = map[string]any{}
	lastGoodMeshOwnersByKey = map[string]map[string]string{}
	lastGoodMeshPeersMu.Unlock()
}

func extractValidMeshIDs(meshes any, limit int) []string {
	m, ok := meshes.(map[string]any)
	if !ok {
		return nil
	}
	list, ok := m["meshes"].([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	for _, item := range list {
		mm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		mid, _ := mm["mesh_id"].(string)
		mid = strings.TrimSpace(mid)
		if mid == "" || seen[mid] || !validMeshIDRx.MatchString(mid) {
			continue
		}
		seen[mid] = true
		ids = append(ids, mid)
		if limit > 0 && len(ids) >= limit {
			break
		}
	}
	return ids
}

func resolveDisplayHost() string {
	raw := strings.TrimSpace(os.Getenv("A4SX_DISPLAY_HOST"))
	if raw != "" {
		var b strings.Builder
		for _, r := range raw {
			if r >= 0x20 && r != 0x7f {
				b.WriteRune(r)
			}
			if b.Len() >= 64 {
				break
			}
		}
		if s := strings.TrimSpace(b.String()); s != "" {
			return s
		}
	}
	host, _ := os.Hostname()
	return strings.ToLower(host)
}

// TakeInDir is Take with explicit state/session directories and HTTP client (used by isolated unit tests).
func TakeInDir(a Amdx, a4sxDir, claudeSessionsDir string, client *http.Client) Snapshot {
	return takeInDirs(a, a4sxDir, claudeSessionsDir, "", client)
}

func takeInDirs(a Amdx, a4sxDir, claudeSessionsDir, agyBrainDir string, client *http.Client) Snapshot {
	t0 := time.Now()
	cliRes := a.ResolutionInfo()
	s := Snapshot{
		At:        t0.Unix(),
		Host:      resolveDisplayHost(),
		CLISource: a.Source(),
		CLI:       &cliRes,
		Flows:     map[string]Flow{},
		Proxies:   map[string]ProxyStatus{},
		Errors:    map[string]string{},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Poll local cell proxies via GET /v1/status in parallel with CLI queries.
	wg.Add(2)
	go func() {
		defer wg.Done()
		proxies := PollProxyStatusesWithClient(a4sxDir, client)
		mu.Lock()
		s.Proxies = proxies
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		hCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var (
			hs []HarnessInfo
			wd WatchdogStatus
			hw sync.WaitGroup
		)
		hw.Add(2)
		go func() {
			defer hw.Done()
			hs = snapshotHarnessesFn(hCtx)
		}()
		go func() {
			defer hw.Done()
			wd = snapshotWatchdogFn(hCtx)
		}()
		hw.Wait()
		mu.Lock()
		s.HostSetup = &HostSetup{
			Harnesses: hs,
			Watchdog:  wd,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
		}
		mu.Unlock()
	}()

	q := func(key string, dst *any, args ...string) {
		defer wg.Done()
		v, err := snapshotJSONFn(a, 90*time.Second, args...)
		mu.Lock()
		defer mu.Unlock()
		*dst = v
		if err != nil {
			recordSnapshotError(&s, key, err)
		}
	}
	wg.Add(4)
	go q("cells", &s.Cells, "mesh", "cells", "--json")
	go q("me", &s.Me, "mesh", "me", "--json")
	go q("usage", &s.Usage, "mesh", "usage", "--json")
	go func() {
		defer wg.Done()
		v, err := snapshotJSONFn(a, 90*time.Second, "mesh", "list", "--json")
		mu.Lock()
		s.Meshes = v
		if err != nil {
			recordSnapshotError(&s, "meshes", err)
		}
		mu.Unlock()
		if err != nil || v == nil {
			return
		}
		allIDs := extractValidMeshIDs(v, 0)
		if len(allIDs) == 0 {
			return
		}
		ids := allIDs
		var skippedIDs []string
		if len(allIDs) > maxMeshPeersFetch {
			ids = allIDs[:maxMeshPeersFetch]
			skippedIDs = allIDs[maxMeshPeersFetch:]
		}
		peersByMesh := map[string]any{}
		incompleteByMesh := map[string]string{}
		for _, mid := range skippedIDs {
			incompleteByMesh[mid] = fmt.Sprintf(TextMeshPeersLimitSkipped, maxMeshPeersFetch)
		}
		membersIncompleteByMesh := map[string]string{}
		peerErrs := map[string]error{}
		var pmu sync.Mutex
		var pwg sync.WaitGroup
		sem := make(chan struct{}, maxMeshPeersConcurrency)
		for _, mid := range ids {
			pwg.Add(1)
			go func(meshID string) {
				defer pwg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				var pv, mv any
				var perr, merr error
				var subWG sync.WaitGroup
				subWG.Add(2)
				go func() {
					defer subWG.Done()
					pv, perr = snapshotJSONFn(a, 30*time.Second, "mesh", "peers", meshID, "--json")
				}()
				go func() {
					defer subWG.Done()
					mv, merr = snapshotJSONFn(a, 30*time.Second, "mesh", "members", meshID, "--json")
				}()
				subWG.Wait()

				cacheKey := a4sxDir + "|" + meshID
				ownerByIID := map[string]string{}
				if merr == nil && mv != nil {
					cleanM := SanitizeValue(mv)
					ownerByIID = meshCellOwners(cleanM)
					lastGoodMeshPeersMu.Lock()
					lastGoodMeshOwnersByKey[cacheKey] = ownerByIID
					lastGoodMeshPeersMu.Unlock()
				} else {
					lastGoodMeshPeersMu.Lock()
					if prevOwners, ok := lastGoodMeshOwnersByKey[cacheKey]; ok {
						ownerByIID = prevOwners
					}
					lastGoodMeshPeersMu.Unlock()
				}

				var stored any
				hasPeers := false
				if perr == nil && pv != nil {
					cleanP := SanitizeValue(pv)
					stored = cleanP
					if pm, ok := cleanP.(map[string]any); ok {
						if arr, ok := pm["peers"].([]any); ok {
							stored = arr
						}
					}
					if arr, ok := stored.([]any); ok && len(ownerByIID) > 0 {
						for _, item := range arr {
							if peerMap, ok := item.(map[string]any); ok {
								if iid, _ := peerMap["instance_id"].(string); iid != "" {
									if owner := ownerByIID[iid]; owner != "" {
										peerMap["owner"] = owner
									}
								}
							}
						}
					}
					hasPeers = true
					lastGoodMeshPeersMu.Lock()
					lastGoodMeshPeersByKey[cacheKey] = stored
					lastGoodMeshPeersMu.Unlock()
				} else if perr != nil {
					lastGoodMeshPeersMu.Lock()
					if prev, ok := lastGoodMeshPeersByKey[cacheKey]; ok && prev != nil {
						stored = prev
						hasPeers = true
					}
					lastGoodMeshPeersMu.Unlock()
				}

				pmu.Lock()
				if hasPeers {
					peersByMesh[meshID] = stored
				}
				if perr != nil {
					key := "mesh_peers:" + meshID
					peerErrs[key] = perr
					incompleteByMesh[meshID] = friendlySnapshotError(key, perr)
				}
				if merr != nil {
					key := "mesh_members:" + meshID
					peerErrs[key] = merr
					membersIncompleteByMesh[meshID] = friendlySnapshotError(key, merr)
				}
				pmu.Unlock()
			}(mid)
		}
		pwg.Wait()
		mu.Lock()
		if len(peersByMesh) > 0 {
			s.MeshPeers = peersByMesh
		}
		if len(incompleteByMesh) > 0 {
			s.MeshPeersIncomplete = incompleteByMesh
		}
		if len(membersIncompleteByMesh) > 0 {
			s.MeshMembersIncomplete = membersIncompleteByMesh
		}
		for k, v := range peerErrs {
			recordSnapshotError(&s, k, v)
		}
		mu.Unlock()
	}()

	// Native Go `a4sx` does not need `mesh flows --running` because /v1/status supplies live per-cell state.
	// When falling back to Python `amdx`, also run `mesh flows --running` to cover cells without /v1/status.
	var cliFlows map[string]Flow
	if !a.IsNative() && a.OK() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := a.Run(90*time.Second, "mesh", "flows", "--running")
			mu.Lock()
			defer mu.Unlock()
			cliFlows = ParseFlows(string(out))
			if err != nil {
				recordSnapshotError(&s, "flows", err)
			}
		}()
	}

	s.Sessions = SessionsInDirs(a4sxDir, claudeSessionsDir, agyBrainDir)
	wg.Wait()

	// Seed flows from CLI fallback (if any), then overlay authoritative /v1/status data.
	hadLiveFlow := len(cliFlows) > 0
	for cell, fl := range cliFlows {
		s.Flows[cell] = fl
	}
	reachable, withW4 := 0, 0
	proxyByIID := map[string]ProxyStatus{}
	for cell, ps := range s.Proxies {
		if ps.InstanceID != "" {
			proxyByIID[ps.InstanceID] = ps
		}
		if !ps.Reachable {
			continue
		}
		reachable++
		if ps.HasW4Metrics() || ps.HasW4Links() {
			withW4++
		}
		fl := s.Flows[cell]
		if ps.PID > 0 {
			fl.PID = ps.PID
		}
		if ps.Mesh == "stopped" {
			fl.State = "stopped"
		} else {
			fl.State = "running"
		}
		fl.Links = ps.LinkCount
		if ps.HasLinks {
			fl.Relay = ps.RelayLinkCount()
		}
		fl.Impl = ps.Impl
		fl.Version = ps.Version
		fl.Harness = ps.Harness
		fl.WakeMode = ps.WakeMode
		fl.AgyAttach = ps.AgyAttach
		fl.MCPAttach = ps.MCPAttach
		fl.Inbox = ps.Inbox
		fl.Mesh = ps.Mesh
		s.Flows[cell] = fl
	}

	// Enrich sessions with live /v1/status harness & inbox details (including agy-attach and mcp-attach).
	sessHarnessByCell := map[string]string{}
	sessHarnessByIID := map[string]string{}
	for i := range s.Sessions {
		sess := &s.Sessions[i]
		ps, ok := s.Proxies[sess.Cell]
		if !ok && sess.InstanceID != "" {
			ps, ok = proxyByIID[sess.InstanceID]
		}
		if ok {
			if sess.Cell == "" && ps.Cell != "" {
				sess.Cell = ps.Cell
			}
			if sess.Mesh == "" && ps.MeshName != "" {
				sess.Mesh = ps.MeshName
			}
			h := DetectHarnessFull(sess.Harness, ps.Harness, ps.AgyAttach, "", "")
			if h == "" {
				h = DetectHarnessFromCellName(sess.Cell)
			}
			if h != "" {
				sess.Harness = h
			}
			if sess.Entrypoint == "" && IsAgyHarness(sess.Harness) {
				sess.Entrypoint = "agy-attach"
			}
			if sess.Inbox == "" && ps.Reachable {
				switch {
				case ps.AgyAttach && ps.PushReady && ps.Inbox:
					sess.Inbox = "push"
				case ps.AgyAttach || ps.MCPAttach:
					sess.Inbox = "pull"
				case ps.Inbox:
					sess.Inbox = "pipe"
				}
			}
		}
		h := DetectHarnessFull(sess.Harness, sess.Entrypoint, false, "", "")
		if h != "" {
			if sess.Cell != "" && isGenericHarnessPlaceholder(sessHarnessByCell[sess.Cell]) {
				sessHarnessByCell[sess.Cell] = h
			}
			if sess.InstanceID != "" && isGenericHarnessPlaceholder(sessHarnessByIID[sess.InstanceID]) {
				sessHarnessByIID[sess.InstanceID] = h
			}
		}
	}

	// Populate local harness and reboot recovery for EVERY local cell in s.Cells (never fabricate for remote cells).
	liveSessByIID := map[string]Session{}
	liveSessByCell := map[string]Session{}
	for _, sess := range s.Sessions {
		if !sess.Live {
			continue
		}
		if sess.InstanceID != "" {
			if prev, exists := liveSessByIID[sess.InstanceID]; !exists || (!prev.A4SX && sess.A4SX) {
				liveSessByIID[sess.InstanceID] = sess
			}
		}
		if sess.Cell != "" {
			if prev, exists := liveSessByCell[sess.Cell]; !exists || (!prev.A4SX && sess.A4SX) {
				liveSessByCell[sess.Cell] = sess
			}
		}
	}
	claudePluginInstalled := isClaudeCodePluginInstalledInDir(a4sxDir, claudeSessionsDir)
	if !claudePluginInstalled && s.HostSetup != nil {
		for _, hi := range s.HostSetup.Harnesses {
			if IsClaudeHarness(hi.ID) && !strings.EqualFold(hi.ID, "claude-desktop") && hi.PluginInstalled {
				claudePluginInstalled = true
				break
			}
		}
	}
	var wdStatus WatchdogStatus
	if s.HostSetup != nil {
		wdStatus = s.HostSetup.Watchdog
	}
	rebootRec := map[string]string{}
	wakePrompts := map[string]WakePromptState{}
	if cellsMap, ok := s.Cells.(map[string]any); ok {
		if list, ok := cellsMap["cells"].([]any); ok {
			for _, item := range list {
				cm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				cell, _ := cm["name"].(string)
				if cell == "" {
					continue
				}
				fl := s.Flows[cell]
				iid, _ := cm["instance_id"].(string)
				cmMeshID, _ := cm["mesh_id"].(string)
				var ps ProxyStatus
				hasPS := false
				if iid != "" {
					ps, hasPS = proxyByIID[iid]
				}
				if !hasPS {
					if cand, ok := s.Proxies[cell]; ok {
						if (iid == "" || cand.InstanceID == "" || cand.InstanceID == iid) &&
							(cmMeshID == "" || cand.MeshID == "" || cand.MeshID == cmMeshID) {
							ps, hasPS = cand, true
						}
					}
				}
				rawHarness, _ := cm["harness"].(string)
				pid := fl.PID
				if pid == 0 {
					pid = ps.PID
				}
				stoppedByUser := false
				if iid != "" {
					stoppedByUser = IsCellStoppedByUser(a4sxDir, iid)
				} else if ps.InstanceID != "" {
					stoppedByUser = IsCellStoppedByUser(a4sxDir, ps.InstanceID)
				}
				if loc, ok := cm["local"].(map[string]any); ok {
					if pid == 0 {
						if p, ok := numField(loc, "pid"); ok && p > 0 {
							pid = int(p)
						}
					}
					if st, _ := loc["state"].(string); st == RebootRecoveryStoppedByUser {
						stoppedByUser = true
					}
				}
				cmdline := ""
				if pid > 0 {
					cmdline = procCmdlineFn(pid)
				}
				sessH := sessHarnessByCell[cell]
				if isGenericHarnessPlaceholder(sessH) && iid != "" && sessHarnessByIID[iid] != "" {
					sessH = sessHarnessByIID[iid]
				}
				// Authoritative sources first (live proxy / flow / cmdline -> binding / cell metadata),
				// and only then cell-name token heuristic, so a binding's explicit harness is never
				// overridden by a cell name containing another harness word.
				h := DetectHarnessFull(fl.Harness, ps.Harness, fl.AgyAttach || ps.AgyAttach, cmdline, "")
				if isGenericHarnessPlaceholder(h) {
					if cand := DetectHarnessFull(rawHarness, sessH, false, cmdline, ""); !isGenericHarnessPlaceholder(cand) {
						h = cand
					}
				}
				if isGenericHarnessPlaceholder(h) {
					if nh := DetectHarnessFromCellName(cell); nh != "" {
						h = nh
					}
				}
				if ps.MCPAttach {
					fl.MCPAttach = true
				}
				if h == "" {
					if fl.MCPAttach {
						h = "mcp-attach"
					} else {
						h = "claude-code"
					}
				}
				fl.Harness = h
				if IsAgyHarness(h) {
					fl.AgyAttach = true
				}
				if fl.WakeMode == "" && ps.WakeMode != "" {
					fl.WakeMode = ps.WakeMode
				}
				if fl.WakeMode == "" {
					fl.WakeMode = HarnessWakeMode(h)
				}
				if fl.WakeMode == "" && fl.MCPAttach {
					fl.WakeMode = WakeModePullOnly
				}
				if fl.WakeMode == WakeModePullOnly || fl.MCPAttach {
					if stoppedByUser {
						rebootRec[cell] = RebootRecoveryStoppedByUser
					} else {
						rebootRec[cell] = RebootRecoveryManual
					}
				} else {
					rebootRec[cell] = ComputeCellRebootRecoveryFromStatus(wdStatus, stoppedByUser)
				}
				if iid != "" {
					wakePrompts[cell] = ReadWakePromptState(a4sxDir, iid)
				} else if ps.InstanceID != "" {
					wakePrompts[cell] = ReadWakePromptState(a4sxDir, ps.InstanceID)
				}
				// Point 1 & Point 3 enrichment on local cell metadata.
				loc, _ := cm["local"].(map[string]any)
				locState := ""
				if loc != nil {
					locState, _ = loc["state"].(string)
				}
				cellRunning := strings.EqualFold(strings.TrimSpace(locState), "running") ||
					(hasPS && ps.Reachable && !strings.EqualFold(strings.TrimSpace(ps.Mesh), "stopped"))
				if cellRunning && IsClaudeHarness(h) && !strings.EqualFold(h, "claude-desktop") && !fl.AgyAttach && !fl.MCPAttach {
					if !(hasPS && ps.Reachable && (ps.Watchers > 0 || ps.Inbox)) {
						liveSess, hasLiveSess := liveSessByIID[iid]
						if !hasLiveSess && iid == "" {
							liveSess, hasLiveSess = liveSessByCell[cell]
						}
						attachedFlag := loc != nil && boolField(loc, "attached")
						if (hasLiveSess && !liveSess.A4SX) || (attachedFlag && !claudePluginInstalled) {
							if loc == nil {
								loc = map[string]any{}
								cm["local"] = loc
							}
							loc["plugin_inactive"] = true
							if !claudePluginInstalled {
								loc["plugin_note_code"] = AddChatNotePluginNotInstalled
							} else {
								loc["plugin_note_code"] = AddChatNoteNeedsRestart
							}
						}
					}
				}
				if !cellRunning {
					if startErr := readCellStartError(a4sxDir, iid, cell); startErr != "" {
						if loc == nil {
							loc = map[string]any{}
							cm["local"] = loc
						}
						if existing, _ := loc["start_error"].(string); strings.TrimSpace(existing) == "" {
							loc["start_error"] = startErr
						}
					}
				}
				s.Flows[cell] = fl
			}
		}
	}
	if len(rebootRec) > 0 {
		s.RebootRecovery = rebootRec
	}
	if len(wakePrompts) > 0 {
		s.WakePrompts = wakePrompts
	}

	switch {
	case reachable > 0 && withW4 == reachable:
		s.StatusSource = "v1/status"
	case reachable > 0:
		s.StatusSource = "hybrid"
	case hadLiveFlow:
		s.StatusSource = "proxy.log"
	default:
		s.StatusSource = "none"
	}

	s.RollbackNotice = ReadRollbackNotice(a4sxDir, BackToLastGoodEnabled(a4sxDir))
	s.MissingCLINotice = missingCLINoticeFn()
	attn := ComputeAttention(s, a4sxDir)
	s.Attention = &attn

	s.TookMS = time.Since(t0).Milliseconds()
	// Refresh CLI resolution info in case any CLI invocation detected a runtime sibling tamper.
	finalCLIRes := a.ResolutionInfo()
	s.CLI = &finalCLIRes
	return s
}

func boolField(m map[string]any, key string) bool {
	b, _ := m[key].(bool)
	return b
}

// readCellStartError reads the tail of a non-running cell's proxy.log (without following symlinks)
// to surface startup refusals such as "refusing to start: a live agent named ... already runs on island ...".
func readCellStartError(a4sxDir, instanceID, cellName string) string {
	dir := strings.TrimSpace(a4sxDir)
	if dir == "" {
		return ""
	}
	var paths []string
	if iid := strings.TrimSpace(instanceID); iid != "" {
		paths = append(paths, filepath.Join(ccattach.ProxyDirOf(filepath.Join(dir, "attach"), iid), "proxy.log"))
	}
	if name := strings.TrimSpace(cellName); name != "" && isCellName(name) {
		paths = append(paths, filepath.Join(dir, "agents", name, "state", "proxy.log"))
	}
	for _, p := range paths {
		if msg := extractRefusingToStartFromLog(p); msg != "" {
			return msg
		}
	}
	return ""
}

func extractRefusingToStartFromLog(path string) string {
	raw, _, err := readNoFollowTail(path, 8*1024)
	if err != nil || len(raw) == 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	// Only what a4sx's own part wrote since the last start. Without a start mark nobody knows how old a line is, and a
	// line with these words further in can be anything, a message too.
	const own = "ipc-proxy: "
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasSuffix(line, " a4sx-proxy-start") {
			for _, l := range lines[i+1:] {
				if strings.HasPrefix(l, own+"refusing to start:") {
					return SanitizeOutputWithLimit(strings.TrimSpace(plainChars(l[len(own):])), 256)
				}
			}
			return ""
		}
	}
	return ""
}

func memberDisplayName(m map[string]any) string {
	for _, k := range []string{"display_name", "name", "handle", "email"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func memberInstanceIDs(m map[string]any) []string {
	raw, ok := m["instances"].([]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	var out []string
	for _, item := range raw {
		switch x := item.(type) {
		case string:
			if id := strings.TrimSpace(x); id != "" {
				out = append(out, id)
			}
		case map[string]any:
			if id, _ := x["instance_id"].(string); strings.TrimSpace(id) != "" {
				out = append(out, strings.TrimSpace(id))
			}
		}
	}
	return out
}

// meshCellOwners is the display name of each cell's member, by instance id, from a mesh's member list.
func meshCellOwners(v any) map[string]string {
	ownerByIID := map[string]string{}
	var list []any
	switch x := v.(type) {
	case map[string]any:
		if arr, ok := x["members"].([]any); ok {
			list = arr
		}
	case []any:
		list = x
	}
	for _, item := range list {
		mm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		disp := memberDisplayName(mm)
		if disp == "" {
			continue
		}
		for _, iid := range memberInstanceIDs(mm) {
			ownerByIID[iid] = disp
		}
	}
	return ownerByIID
}
