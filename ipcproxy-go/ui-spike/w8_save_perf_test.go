package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW8_StreamingSaveProgressAndRedaction(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	root := t.TempDir()
	sid := "w8-stream-redact-0001"
	srcPath := filepath.Join(root, sid+".jsonl")

	// Include multiple secret formats (API token, Bearer, a4sx_mpc, KV secret, obfuscated ZWSP)
	// plus an incomplete trailing JSON line that must be trimmed cleanly.
	lines := []string{
		`{"type":"custom-title","customTitle":"W8 Stream Check","sessionId":"` + sid + `"}`,
		`{"type":"user","sessionId":"` + sid + `","message":{"role":"user","content":"here is sk-ant-api03-SECRETTOKEN1234567890 and Bearer mytok999 and a4sx_mpc_supersecretvalue"}}`,
		`{"type":"assistant","sessionId":"` + sid + `","message":{"role":"assistant","content":"api_key=\"shhh123456\" and obf a4` + "\u200b" + `sx_rt_hidden999"}}`,
		`{"type":"user","sessionId":"` + sid + `","message":{"role":"user","content":"final clean message for exact verification"}}`,
	}
	content := strings.Join(lines, "\n") + "\n" + `{"type":"assistant","partial":` // incomplete tail
	if err := os.WriteFile(srcPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}

	u := &UI{
		prefsDir: filepath.Join(root, "state"),
		snap: &status.Snapshot{
			Host: "test-host",
			Sessions: []status.Session{
				{SessionID: sid, Name: "W8 Stream Check", Harness: "claude", Live: true, Cwd: root},
			},
		},
	}
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{srcPath} }

	var mu sync.Mutex
	var events []sessionbackup.SaveProgress
	u.setSaveProgressListener(func(p sessionbackup.SaveProgress) {
		mu.Lock()
		events = append(events, p)
		mu.Unlock()
	})

	res := u.SaveChat(sid)
	if !res.OK {
		t.Fatalf("SaveChat failed: %+v", res)
	}

	// Verify progress phases fired in order.
	mu.Lock()
	defer mu.Unlock()
	seenPhase := make(map[string]bool)
	for _, ev := range events {
		seenPhase[ev.Phase] = true
	}
	for _, wantPhase := range []string{"preparing", "writing", "verifying", "done"} {
		if !seenPhase[wantPhase] {
			t.Fatalf("missing progress phase %q in events: %+v", wantPhase, events)
		}
	}
	if last := events[len(events)-1]; last.Phase != "done" || last.Percent != 100 {
		t.Fatalf("expected final progress done/100, got %+v", last)
	}

	// Verify saved file stripped all secrets and trimmed the partial trailing line.
	sv, err := u.savedCatalogRef().Get(res.SnapshotID)
	if err != nil {
		t.Fatalf("catalog.Get: %v", err)
	}
	savedBytes, err := os.ReadFile(sv.SnapshotPath)
	if err != nil {
		t.Fatalf("read saved snapshot: %v", err)
	}
	savedText := string(savedBytes)
	for _, leaked := range []string{"SECRETTOKEN1234567890", "mytok999", "a4sx_mpc_supersecretvalue", "shhh123456", "hidden999", `"partial":`} {
		if strings.Contains(savedText, leaked) {
			t.Fatalf("saved snapshot leaked or failed to trim %q:\n%s", leaked, savedText)
		}
	}

	// Verify exact turn count and last message via streaming summary.
	sum, err := sessionbackup.LoadTurnSummaryFromSnapshot(sv.SnapshotPath)
	if err != nil {
		t.Fatalf("LoadTurnSummaryFromSnapshot: %v", err)
	}
	if sum.Count != 3 || sum.LastText != "final clean message for exact verification" {
		t.Fatalf("unexpected summary: got count=%d last=%q", sum.Count, sum.LastText)
	}
}

func TestW8_LoadTurnSummaryMatchesLargeChat(t *testing.T) {
	// Verify streaming LoadTurnSummaryFromSnapshot handles > 1000 turns cleanly with no truncation.
	root := t.TempDir()
	sid := "w8-large-summary-0001"
	srcPath := filepath.Join(root, sid+".jsonl")
	pad := strings.Repeat("architecture review notes and testing code paths ", 80)
	const wantTurns = 1200
	var b strings.Builder
	b.WriteString(`{"type":"custom-title","customTitle":"W8 Large","sessionId":"` + sid + `"}` + "\n")
	var lastText string
	for i := 1; i <= wantTurns; i++ {
		role := "user"
		if i%2 == 0 {
			role = "assistant"
		}
		lastText = fmt.Sprintf("turn-%d %s", i, pad)
		fmt.Fprintf(&b, `{"type":"%s","sessionId":"%s","message":{"role":"%s","content":"%s"}}`+"\n", role, sid, role, lastText)
	}
	if err := os.WriteFile(srcPath, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	start := time.Now()
	sum, err := sessionbackup.LoadTurnSummaryFromSnapshot(srcPath)
	if err != nil {
		t.Fatalf("LoadTurnSummaryFromSnapshot: %v", err)
	}
	if sum.Count != wantTurns || sum.LastText != strings.TrimSpace(lastText) {
		t.Fatalf("mismatch: got count=%d want=%d lastMatch=%v", sum.Count, wantTurns, sum.LastText == strings.TrimSpace(lastText))
	}
	t.Logf("verified %d turns (%d bytes) in %dms", sum.Count, b.Len(), time.Since(start).Milliseconds())
}
