package cli

import (
	"regexp"
	"strings"
	"testing"
)

func TestHelpTextForGoReplacesDriftedLines(t *testing.T) {
	harnesses := []string{
		"claude-code", "antigravity", "claude-desktop", "codex",
		"cursor", "opencode", "grok", "chatgpt",
	}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		out := HelpTextForGo(goos)
		if strings.Contains(out, pyPluginHelpLine) {
			t.Errorf("goos=%s: plugin line was not updated from Python HelpText", goos)
		}
		if strings.Contains(out, pyUpdateHelpLine) {
			t.Errorf("goos=%s: update line still advertises legacy server self-update", goos)
		}
		for _, cmd := range []string{"install", "orchestrate", "host-status"} {
			re := regexp.MustCompile(`(?m)^\s{4}` + regexp.QuoteMeta(cmd) + `\s{2,}`)
			if !re.MatchString(out) {
				t.Errorf("goos=%s: missing top-level help entry for %q", goos, cmd)
			}
		}
		for _, cmd := range []string{"backup", "backups", "restore"} {
			re := regexp.MustCompile(`(?m)^\s{4}` + regexp.QuoteMeta(cmd) + `\s{2,}`)
			if n := len(re.FindAllString(out, -1)); n != 0 { // off until they are ready
				t.Errorf("goos=%s: expected no top-level help entry for %q, got %d", goos, cmd, n)
			}
		}
		for _, h := range harnesses {
			if !strings.Contains(out, h) {
				t.Errorf("goos=%s: plugin help missing harness %q", goos, h)
			}
		}
		if !strings.Contains(out, "orchestrate           run the background host orchestrator (internal, outside 1.x SemVer)") {
			t.Errorf("goos=%s: orchestrate missing Gate 7 label", goos)
		}
		if !strings.Contains(out, "host-status           show read-only status of the background host orchestrator (internal, outside 1.x SemVer)") {
			t.Errorf("goos=%s: host-status missing Gate 7 label", goos)
		}
		if goos == "windows" {
			if !strings.Contains(out, "desktop app") || !strings.Contains(out, "Check for updates") {
				t.Errorf("goos=windows: update line should direct users to the desktop app: %q", out)
			}
			if strings.Contains(out, `eval "$(a4sx completion bash)"`) || !strings.Contains(out, GoCompletionHelpLineWin) {
				t.Errorf("goos=windows: completion line should not advertise bash eval on Windows: %q", out)
			}
		} else {
			if !strings.Contains(out, "signed release") {
				t.Errorf("goos=%s: update line should describe signed release updates: %q", goos, out)
			}
			if strings.Contains(out, "on Windows, update through the desktop app") {
				t.Errorf("goos=%s: update line should not describe Windows desktop-app updates", goos)
			}
		}
	}
}

func TestSubHelpUpdateForGo(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		out := SubHelpUpdateForGo(goos)
		if !strings.Contains(out, "usage: a4sx update") {
			t.Errorf("goos=%s: missing usage line in %q", goos, out)
		}
		if goos == "windows" {
			if strings.Contains(out, subHelpUpdateSummary) {
				t.Errorf("goos=windows: still contains signed-release summary: %q", out)
			}
			if !strings.Contains(out, subHelpUpdateSummaryWin) {
				t.Errorf("goos=windows: missing Windows desktop-app summary: %q", out)
			}
			continue
		}
		if out != SubHelpUpdate {
			t.Errorf("goos=%s: expected SubHelpUpdate verbatim, got %q", goos, out)
		}
	}
}
