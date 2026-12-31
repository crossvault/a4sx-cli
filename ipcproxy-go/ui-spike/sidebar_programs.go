package main

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// SidebarCarryOverNoteNewChat is the one-line grey note shown when carrying a chat over
// into a different installed program that starts a fresh chat with earlier messages.
const SidebarCarryOverNoteNewChat = "Starts a new chat with your earlier messages"

// LaunchProgramOption describes one installed program choice in a chat row's launch menu.
type LaunchProgramOption struct {
	Program        string `json:"program"`
	HarnessID      string `json:"harness_id"`
	HarnessKey     string `json:"harness_key"`
	Version        string `json:"version,omitempty"`
	IsOrigin       bool   `json:"is_origin"`
	CanCarryOver   bool   `json:"can_carry_over"`
	NativeImport   bool   `json:"native_import"`
	CarryOverNote  string `json:"carry_over_note,omitempty"`
	Disabled       bool   `json:"disabled,omitempty"`
	DisabledReason string `json:"disabled_reason,omitempty"`
}

// LaunchProgramList is returned by UI.ListLaunchProgramsForChat for a chat row's launch menu.
type LaunchProgramList struct {
	OriginProgram string                `json:"origin_program,omitempty"`
	Programs      []LaunchProgramOption `json:"programs"`
	Refreshing    bool                  `json:"refreshing"`
	CheckedAt     string                `json:"checked_at,omitempty"`
}

type sidebarProgramsState struct {
	mu         sync.Mutex
	hasCache   bool
	cached     []status.HarnessInfo
	checkedAt  time.Time
	refreshing bool
	freshReady bool
	refreshCh  chan struct{}
}

type supportedProgramSpec struct {
	program   string
	harnessID string
}

var sidebarSupportedPrograms = []supportedProgramSpec{
	{program: sessionbackup.ProgramClaudeCode, harnessID: "claude-code"},
	{program: sessionbackup.ProgramCodex, harnessID: "codex"},
	{program: sessionbackup.ProgramOpenCode, harnessID: "opencode"},
	{program: sessionbackup.ProgramGrok, harnessID: "grok"},
	{program: sessionbackup.ProgramAntigravity, harnessID: "antigravity"},
}

// ListLaunchProgramsForChat returns only the supported AI programs actually installed on this
// computer for a chat's launch/carry-over menu. The chat's origin program is always placed first
// (with IsOrigin=true and an empty CarryOverNote); other installed programs where the conversation
// can be carried over follow in canonical order with a one-line CarryOverNote.
//
// Every menu open triggers a fresh status.DetectHarnesses probe. When a cached harness list is
// already available, the cached list is returned immediately with Refreshing=true while the fresh
// probe runs in the background so the menu opens without stalling.
func (u *UI) ListLaunchProgramsForChat(originProgram string) LaunchProgramList {
	if u == nil {
		return LaunchProgramList{Programs: []LaunchProgramOption{}}
	}

	now := time.Now().UTC()
	var (
		harnesses  []status.HarnessInfo
		checkedAt  time.Time
		refreshing bool
		needSync   bool
		startBg    bool
		bgDone     chan struct{}
	)

	u.sidebarPrograms.mu.Lock()
	switch {
	case u.sidebarPrograms.hasCache && u.sidebarPrograms.freshReady:
		harnesses = cloneHarnessInfos(u.sidebarPrograms.cached)
		checkedAt = u.sidebarPrograms.checkedAt
		u.sidebarPrograms.freshReady = false
		refreshing = u.sidebarPrograms.refreshing
	case u.sidebarPrograms.hasCache:
		harnesses = cloneHarnessInfos(u.sidebarPrograms.cached)
		checkedAt = u.sidebarPrograms.checkedAt
		refreshing = true
		if !u.sidebarPrograms.refreshing {
			u.sidebarPrograms.refreshing = true
			bgDone = make(chan struct{})
			u.sidebarPrograms.refreshCh = bgDone
			startBg = true
		}
	default:
		if seeded := u.cachedSnapshotHarnesses(); len(seeded) > 0 {
			u.sidebarPrograms.hasCache = true
			u.sidebarPrograms.cached = cloneHarnessInfos(seeded)
			u.sidebarPrograms.checkedAt = now
			harnesses = seeded
			checkedAt = now
			refreshing = true
			if !u.sidebarPrograms.refreshing {
				u.sidebarPrograms.refreshing = true
				bgDone = make(chan struct{})
				u.sidebarPrograms.refreshCh = bgDone
				startBg = true
			}
		} else {
			needSync = true
		}
	}
	u.sidebarPrograms.mu.Unlock()

	if needSync {
		fresh := u.probeHarnessesFresh(context.Background())
		checkedAt = time.Now().UTC()
		u.sidebarPrograms.mu.Lock()
		u.sidebarPrograms.hasCache = true
		u.sidebarPrograms.cached = cloneHarnessInfos(fresh)
		u.sidebarPrograms.checkedAt = checkedAt
		u.sidebarPrograms.freshReady = false
		u.sidebarPrograms.mu.Unlock()
		harnesses = fresh
		refreshing = false
	} else if startBg {
		go func(done chan struct{}) {
			defer close(done)
			fresh := u.probeHarnessesFresh(context.Background())
			ts := time.Now().UTC()
			u.sidebarPrograms.mu.Lock()
			u.sidebarPrograms.hasCache = true
			u.sidebarPrograms.cached = cloneHarnessInfos(fresh)
			u.sidebarPrograms.checkedAt = ts
			u.sidebarPrograms.refreshing = false
			u.sidebarPrograms.freshReady = true
			u.sidebarPrograms.mu.Unlock()
		}(bgDone)
	}

	return buildLaunchProgramListWithReasons(originProgram, harnesses, refreshing, checkedAt, u.canLaunchCellProgram, u.cellLaunchDisabledReason)
}

func (u *UI) probeHarnessesFresh(ctx context.Context) []status.HarnessInfo {
	if u != nil && u.detectHarnessesFn != nil {
		return u.detectHarnessesFn(ctx, true)
	}
	if sidebarDetectHarnessesFn != nil {
		return sidebarDetectHarnessesFn(ctx, true)
	}
	return status.DetectHarnesses(ctx, true)
}

func (u *UI) cachedSnapshotHarnesses() []status.HarnessInfo {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.snap == nil || u.snap.HostSetup == nil || len(u.snap.HostSetup.Harnesses) == 0 {
		return nil
	}
	return cloneHarnessInfos(u.snap.HostSetup.Harnesses)
}

func cloneHarnessInfos(in []status.HarnessInfo) []status.HarnessInfo {
	if len(in) == 0 {
		return nil
	}
	out := make([]status.HarnessInfo, len(in))
	copy(out, in)
	return out
}

func buildLaunchProgramList(originProgram string, harnesses []status.HarnessInfo, refreshing bool, checkedAt time.Time, canLaunch func(harnessKey string) bool) LaunchProgramList {
	return buildLaunchProgramListWithReasons(originProgram, harnesses, refreshing, checkedAt, canLaunch, nil)
}

func buildLaunchProgramListWithReasons(originProgram string, harnesses []status.HarnessInfo, refreshing bool, checkedAt time.Time, canLaunch func(harnessKey string) bool, disabledReason func(harnessKey string) string) LaunchProgramList {
	normOrigin := ""
	if trimmed := strings.TrimSpace(originProgram); trimmed != "" {
		if p, err := sessionbackup.NormalizeProgram(trimmed); err == nil {
			normOrigin = p
		}
	}

	installedByID := make(map[string]status.HarnessInfo, len(harnesses))
	for _, h := range harnesses {
		if !h.Installed {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(h.ID))
		if id == "" && strings.TrimSpace(h.Name) != "" {
			if normProg, err := sessionbackup.NormalizeProgram(h.Name); err == nil {
				for _, spec := range sidebarSupportedPrograms {
					if spec.program == normProg {
						id = spec.harnessID
						break
					}
				}
			}
		}
		if id != "" {
			installedByID[id] = h
		}
	}

	var originOpt *LaunchProgramOption
	others := make([]LaunchProgramOption, 0, len(sidebarSupportedPrograms))

	for _, spec := range sidebarSupportedPrograms {
		info, ok := installedByID[spec.harnessID]
		if !ok {
			continue
		}
		capInfo, err := sessionbackup.ProgramCapabilityFor(spec.program)
		if err != nil {
			continue
		}
		disabled := false
		reason := ""
		if canLaunch != nil && !canLaunch(capInfo.HarnessKey) {
			if disabledReason != nil {
				reason = strings.TrimSpace(disabledReason(capInfo.HarnessKey))
			}
			if reason == "" {
				continue
			}
			disabled = true
		}
		isOrigin := normOrigin != "" && spec.program == normOrigin
		if !isOrigin && normOrigin == sessionbackup.ProgramAntigravity && spec.program == sessionbackup.ProgramCodex {
			// Cross-harness Antigravity -> Codex cannot restore the conversation verbatim.
			continue
		}
		canCarryOver := !disabled && (capInfo.SupportsProgram || capInfo.SupportsCell)
		if !disabled && !isOrigin && !canCarryOver {
			continue
		}

		opt := LaunchProgramOption{
			Program:        spec.program,
			HarnessID:      spec.harnessID,
			HarnessKey:     capInfo.HarnessKey,
			Version:        strings.TrimSpace(info.Version),
			IsOrigin:       isOrigin,
			CanCarryOver:   canCarryOver,
			NativeImport:   capInfo.NativeImport,
			Disabled:       disabled,
			DisabledReason: reason,
		}
		if !isOrigin && !disabled {
			opt.CarryOverNote = carryOverNoteForProgram(capInfo, normOrigin)
		}

		if isOrigin {
			optCopy := opt
			originOpt = &optCopy
		} else {
			others = append(others, opt)
		}
	}

	programs := make([]LaunchProgramOption, 0, len(others)+1)
	if originOpt != nil {
		programs = append(programs, *originOpt)
	}
	programs = append(programs, others...)

	checkedAtStr := ""
	if !checkedAt.IsZero() {
		checkedAtStr = checkedAt.UTC().Format(time.RFC3339)
	}

	return LaunchProgramList{
		OriginProgram: normOrigin,
		Programs:      programs,
		Refreshing:    refreshing,
		CheckedAt:     checkedAtStr,
	}
}

func carryOverNoteForProgram(capInfo sessionbackup.ProgramCapability, originProgram string) string {
	if note := strings.TrimSpace(capInfo.LimitationNote); note != "" {
		if strings.Contains(note, "Your conversation comes back") && originProgram != capInfo.Program {
			return SidebarCarryOverNoteNewChat
		}
		return note
	}
	return SidebarCarryOverNoteNewChat
}
