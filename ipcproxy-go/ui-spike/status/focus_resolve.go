package status

import (
	"strings"
)

const (
	maxAncestorHops = 32
	minFocusScore   = 30
)

var guiRootExes = map[string]bool{
	"antigravity.exe":     true,
	"chatgpt.exe":         true,
	"claude.exe":          true,
	"code.exe":            true,
	"code - insiders.exe": true,
	"codex.exe":           true,
	"cursor.exe":          true,
	"opencode.exe":        true,
	"windowsterminal.exe": true,
	"wt.exe":              true,
}

type visibleWindow struct {
	hwnd  uintptr
	pid   uint32
	exe   string
	title string
}

func exeBaseName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// buildProcessTargets walks startPID's parent chain up to maxAncestorHops (stopping at PID 0,
// System PID 4, explorer.exe, or any cycle) and returns:
//   - ranks: exact ancestor PID -> hop distance from startPID (0 = startPID itself)
//   - siblings: PIDs sharing the outermost GUI root executable in the ancestor chain.
//
// At hop 0, claude.exe is NOT treated as a GUI root for sibling matching because the Claude Code
// CLI shares the claude.exe image name with Claude Desktop. If startPID itself owns a visible
// window (Claude Desktop main), ranks[startPID] matches it directly in Tier 1; if startPID is a
// headless CLI child inside VS Code or Windows Terminal, the outermost ancestor GUI root
// (code.exe / windowsterminal.exe) wins instead of pulling Claude Desktop into siblings.
func buildProcessTargets(startPID uint32, parentByPID map[uint32]uint32, exeByPID map[uint32]string) (map[uint32]int, map[uint32]bool) {
	ranks := map[uint32]int{}
	siblings := map[uint32]bool{}
	if startPID == 0 {
		return ranks, siblings
	}

	outermostGUIExe := ""
	cur := startPID
	for hop := 0; hop < maxAncestorHops && cur != 0 && cur != 4; hop++ {
		if _, seen := ranks[cur]; seen {
			break
		}
		exeLow := exeBaseName(exeByPID[cur])
		if exeLow == "explorer.exe" {
			break
		}
		ranks[cur] = hop
		if guiRootExes[exeLow] && (hop > 0 || exeLow != "claude.exe") {
			outermostGUIExe = exeLow
		}
		parent, ok := parentByPID[cur]
		if !ok {
			break
		}
		cur = parent
	}

	if outermostGUIExe != "" {
		for p, exe := range exeByPID {
			if exeBaseName(exe) == outermostGUIExe {
				siblings[p] = true
			}
		}
	}
	return ranks, siblings
}

// selectFocusWindow picks the best visible top-level window for a session in strict priority order:
//  1. Nearest ancestor PID in startPID's parent chain owning a visible titled window (ties broken by title/harness score).
//  2. A visible window owned by a sibling process of the outermost ancestor GUI root executable.
//  3. Harness + title/folder scored fallback when startPID is 0/dead or no ancestor/sibling window is visible.
func selectFocusWindow(
	wins []visibleWindow,
	startPID uint32,
	parentByPID map[uint32]uint32,
	exeByPID map[uint32]string,
	cellName, harness, folderBase string,
) uintptr {
	var ranks map[uint32]int
	var siblings map[uint32]bool
	if startPID > 0 {
		ranks, siblings = buildProcessTargets(startPID, parentByPID, exeByPID)
	}

	bestAncRank := maxAncestorHops + 1
	bestAncScore := -1
	var bestAncHWND uintptr

	bestSiblingScore := -1
	var bestSiblingHWND uintptr

	bestFallbackScore := 0
	var bestFallbackHWND uintptr

	for _, w := range wins {
		if w.hwnd == 0 || w.pid == 0 || strings.TrimSpace(w.title) == "" {
			continue
		}
		exeBase := exeBaseName(w.exe)
		if exeBase == "" {
			exeBase = exeBaseName(exeByPID[w.pid])
		}
		score := scoreFocusWindow(exeBase, w.title, cellName, harness, folderBase)

		// Tier 1: exact ancestor-chain PID match (nearest ancestor wins; score breaks ties).
		if rank, ok := ranks[w.pid]; ok {
			if bestAncHWND == 0 || rank < bestAncRank || (rank == bestAncRank && score > bestAncScore) {
				bestAncRank = rank
				bestAncScore = score
				bestAncHWND = w.hwnd
			}
		}

		// Tier 2: sibling process of the outermost ancestor GUI root executable.
		if siblings[w.pid] {
			if bestSiblingHWND == 0 || score > bestSiblingScore {
				bestSiblingScore = score
				bestSiblingHWND = w.hwnd
			}
		}

		// Tier 3: harness + title/folder fallback.
		if score >= minFocusScore && score > bestFallbackScore {
			bestFallbackScore = score
			bestFallbackHWND = w.hwnd
		}
	}

	if bestAncHWND != 0 {
		return bestAncHWND
	}
	if bestSiblingHWND != 0 {
		return bestSiblingHWND
	}
	return bestFallbackHWND
}
