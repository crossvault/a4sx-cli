package sessionbackup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacClicks0005_Small3_StripSystemReminderFromChatPreview(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "claude-chat.jsonl")
	lines := []string{
		`{"type":"user","timestamp":"2026-12-29T22:10:00Z","message":{"role":"user","content":"<system-reminder>\nInternal Claude Code reminder that the user never typed\n</system-reminder>"}}`,
		`{"type":"user","timestamp":"2026-12-29T22:10:05Z","message":{"role":"user","content":[{"type":"text","text":"<system-reminder>Hook injected note</system-reminder>"},{"type":"text","text":"Please check the deployment logs."}]}}`,
		`{"type":"assistant","timestamp":"2026-12-29T22:10:10Z","message":{"role":"assistant","content":"Everything looks green."}}`,
		`{"type":"user","timestamp":"2026-12-29T22:10:15Z","message":{"role":"user","content":"Thanks!\n<system-reminder>\nTrailing reminder block\n</system-reminder>"}}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write jsonl: %v", err)
	}

	// 1. Live sidebar preview tail (ReadChatPreviewTail -> parseFullTurnLine)
	tail, err := ReadChatPreviewTail(path, 256*1024, 40, 0)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail: %v", err)
	}
	if len(tail.Turns) != 3 {
		t.Fatalf("ReadChatPreviewTail turns = %d (%+v), want 3 (pure <system-reminder> turn must be skipped)", len(tail.Turns), tail.Turns)
	}
	for i, turn := range tail.Turns {
		low := strings.ToLower(turn.Text)
		if strings.Contains(low, "system-reminder") || strings.Contains(low, "internal claude code reminder") || strings.Contains(low, "hook injected note") || strings.Contains(low, "trailing reminder block") {
			t.Errorf("ReadChatPreviewTail turn[%d] leaked system-reminder text: %q", i, turn.Text)
		}
	}
	if tail.Turns[0].Role != "user" || tail.Turns[0].Text != "Please check the deployment logs." {
		t.Errorf("ReadChatPreviewTail turn[0] = %+v, want user 'Please check the deployment logs.'", tail.Turns[0])
	}
	if tail.Turns[2].Role != "user" || tail.Turns[2].Text != "Thanks!" {
		t.Errorf("ReadChatPreviewTail turn[2] = %+v, want user 'Thanks!'", tail.Turns[2])
	}

	// 2. Saved snapshot preview (readPreviewTurns -> parseTurnLine)
	savedTurns, note := readPreviewTurns(path)
	if note != "" {
		t.Fatalf("readPreviewTurns unexpected note: %q", note)
	}
	if len(savedTurns) != 3 {
		t.Fatalf("readPreviewTurns turns = %d (%+v), want 3 (pure <system-reminder> turn must be skipped)", len(savedTurns), savedTurns)
	}
	for i, turn := range savedTurns {
		low := strings.ToLower(turn.Text)
		if strings.Contains(low, "system-reminder") || strings.Contains(low, "internal claude code reminder") || strings.Contains(low, "hook injected note") || strings.Contains(low, "trailing reminder block") {
			t.Errorf("readPreviewTurns turn[%d] leaked system-reminder text: %q", i, turn.Text)
		}
	}
	if savedTurns[0].Role != "You" || savedTurns[0].Text != "Please check the deployment logs." {
		t.Errorf("readPreviewTurns turn[0] = %+v, want You 'Please check the deployment logs.'", savedTurns[0])
	}
}

// Another person's message is in these texts too: letters that get longer in lower case, or a tag nobody closes, must
// neither break the preview nor hide what follows.
func TestStripSystemRemindersWithOddText(t *testing.T) {
	long := strings.Repeat("\u023a", 40) // two bytes, three in lower case
	for in, want := range map[string]string{
		long + "<system-reminder>x</system-reminder> end":              long + " end",
		"a <SYSTEM-Reminder kind=\"x\">x</System-Reminder>b":           "a b",
		"before <system-reminder> after":                               "before  after",
		"<system-reminders> stay <system-reminder>x</system-reminder>": "<system-reminders> stay",
		"open <system-reminder":                                        "open <system-reminder",
		"":                                                             "",
	} {
		if got := stripSystemReminders(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
