package sessionbackup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadChatPreviewTail_500MB_Under300ms(t *testing.T) {
	dir := `D:\t\g15`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, "bench-500mb.jsonl")
	defer func() {
		_ = os.Remove(p)
	}()

	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %s: %v", p, err)
	}
	const targetSize = int64(500 * 1024 * 1024)
	chunk := bytes.Repeat([]byte(`{"type":"user","message":{"role":"user","content":"filler padding line for huge chat benchmark test"}}`+"\n"), 1024)
	var written int64
	for written < targetSize-4096 {
		rem := (targetSize - 4096) - written
		toWrite := chunk
		if int64(len(toWrite)) > rem {
			toWrite = toWrite[:rem]
		}
		n, werr := f.Write(toWrite)
		if werr != nil {
			f.Close()
			t.Fatalf("write filler: %v", werr)
		}
		written += int64(n)
	}
	// Ensure clean newline boundary before the final 50 numbered turns.
	_, _ = f.Write([]byte("\n"))
	for i := 1; i <= 50; i++ {
		line := fmt.Sprintf(`{"type":"user","message":{"role":"user","content":"tail-msg-%02d"}}`+"\n", i)
		if _, werr := f.WriteString(line); werr != nil {
			f.Close()
			t.Fatalf("write tail: %v", werr)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	start := time.Now()
	tail, err := ReadChatPreviewTail(p, 256*1024, 40, 0)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail failed: %v", err)
	}
	t.Logf("BENCH 500MB ReadChatPreviewTail elapsed=%v turns=%d hasOlder=%v atStart=%v nextBefore=%d", elapsed, len(tail.Turns), tail.HasOlder, tail.AtStart, tail.NextBeforeOffset)
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("500MB preview too slow: %v (want < 300ms)", elapsed)
	}
	if len(tail.Turns) != 40 {
		t.Fatalf("got %d turns, want 40", len(tail.Turns))
	}
	if !tail.HasOlder || tail.AtStart {
		t.Fatalf("expected HasOlder=true AtStart=false, got HasOlder=%v AtStart=%v", tail.HasOlder, tail.AtStart)
	}
	if tail.Turns[len(tail.Turns)-1].Text != "tail-msg-50" {
		t.Fatalf("last turn = %q, want tail-msg-50", tail.Turns[len(tail.Turns)-1].Text)
	}

	older, err := ReadChatPreviewTail(p, 256*1024, 10, tail.NextBeforeOffset)
	if err != nil {
		t.Fatalf("older page failed: %v", err)
	}
	if len(older.Turns) != 10 {
		t.Fatalf("older page got %d turns, want 10", len(older.Turns))
	}
	if older.Turns[len(older.Turns)-1].Text != "tail-msg-10" {
		t.Fatalf("older page last turn = %q, want tail-msg-10", older.Turns[len(older.Turns)-1].Text)
	}
}

func TestReadChatPreviewTail_20MBSingleLine_Under300ms(t *testing.T) {
	dir := `D:\t\g15`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, "bench-20mb-single-line.jsonl")
	defer func() {
		_ = os.Remove(p)
	}()

	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %s: %v", p, err)
	}
	payload := strings.Repeat("x", 1024*1024)
	if _, err := f.WriteString(`{"type":"user","message":{"role":"user","content":"`); err != nil {
		f.Close()
		t.Fatalf("write prefix: %v", err)
	}
	for i := 0; i < 20; i++ {
		if _, err := f.WriteString(payload); err != nil {
			f.Close()
			t.Fatalf("write payload chunk %d: %v", i, err)
		}
	}
	if _, err := f.WriteString(`"}}`); err != nil {
		f.Close()
		t.Fatalf("write suffix: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	start := time.Now()
	tail, err := ReadChatPreviewTail(p, 256*1024, 40, 0)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail 20MB single line failed: %v", err)
	}
	t.Logf("BENCH 20MB_SINGLE_LINE ReadChatPreviewTail elapsed=%v turns=%d hasOlder=%v atStart=%v", elapsed, len(tail.Turns), tail.HasOlder, tail.AtStart)
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("20MB single line preview too slow: %v (want < 300ms)", elapsed)
	}
}

func TestReadChatPreviewTail_1GB_Under300ms(t *testing.T) {
	dir := `D:\t\g15`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, "bench-1gb.jsonl")
	defer func() {
		_ = os.Remove(p)
	}()

	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %s: %v", p, err)
	}
	// Sparse seek to 1 GiB - 4 KiB so creation is instant and disk impact is minimal.
	const tailOffset = int64(1024*1024*1024) - 4096
	if _, err := f.Seek(tailOffset, 0); err != nil {
		f.Close()
		t.Fatalf("seek 1GB: %v", err)
	}
	_, _ = f.Write([]byte("\n"))
	for i := 1; i <= 10; i++ {
		line := fmt.Sprintf(`{"type":"user","message":{"role":"user","content":"gb-tail-%02d"}}`+"\n", i)
		if _, werr := f.WriteString(line); werr != nil {
			f.Close()
			t.Fatalf("write 1GB tail: %v", werr)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	start := time.Now()
	tail, err := ReadChatPreviewTail(p, 256*1024, 40, 0)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail 1GB failed: %v", err)
	}
	t.Logf("BENCH 1GB ReadChatPreviewTail elapsed=%v turns=%d hasOlder=%v atStart=%v", elapsed, len(tail.Turns), tail.HasOlder, tail.AtStart)
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("1GB preview too slow: %v (want < 300ms)", elapsed)
	}
	if len(tail.Turns) == 0 || tail.Turns[len(tail.Turns)-1].Text != "gb-tail-10" {
		t.Fatalf("unexpected 1GB tail turns: %+v", tail.Turns)
	}
}

func TestParseChatHeadTail_LatestCwdWins(t *testing.T) {
	headClaude := []byte(`{"type":"user","sessionId":"s1","cwd":"D:\\old-folder","message":{"role":"user","content":"hello"}}` + "\n")
	tailClaude := []byte(`{"type":"user","sessionId":"s1","cwd":"D:\\new-folder","message":{"role":"user","content":"latest"}}` + "\n")
	ch := parseClaudeChatHeadTail(headClaude, tailClaude, scanCandidate{
		path:      "s1.jsonl",
		sessionID: "s1",
		mtime:     time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC),
	})
	if ch.FolderPath != `D:\new-folder` {
		t.Fatalf("claude latest cwd = %q, want D:\\new-folder", ch.FolderPath)
	}

	headCodex := []byte(strings.Join([]string{
		`{"type":"session_meta","payload":{"id":"11111111-1111-1111-1111-111111111111","cwd":"D:\\first-cwd"}}`,
		`{"type":"response_item","payload":{"role":"user","content":"first real prompt"}}`,
	}, "\n") + "\n")
	tailCodex := []byte(`{"type":"session_meta","payload":{"id":"11111111-1111-1111-1111-111111111111","cwd":"D:\\latest-cwd"}}` + "\n")
	cx := parseCodexChatHeadTail(headCodex, tailCodex, scanCandidate{
		path:      "rollout-11111111-1111-1111-1111-111111111111.jsonl",
		sessionID: "11111111-1111-1111-1111-111111111111",
		mtime:     time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC),
	}, nil)
	if cx.FolderPath != `D:\latest-cwd` {
		t.Fatalf("codex latest cwd = %q, want D:\\latest-cwd", cx.FolderPath)
	}
}

func TestParseCodexChatHeadTail_NoBareChatTitle(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "rollout-22222222-2222-2222-2222-222222222222.jsonl")
	boiler := `{"type":"response_item","payload":{"role":"user","content":"<environment_context>test</environment_context>"}}` + "\n"
	if err := os.WriteFile(p, []byte(boiler), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Zero c.mtime must fall back to os.Stat ModTime -> "Chat of <D Mon, HH:MM>", never bare "Chat".
	cx := parseCodexChatHeadTail([]byte(boiler), nil, scanCandidate{
		path:      p,
		sessionID: "22222222-2222-2222-2222-222222222222",
	}, nil)
	if cx.Title == "Chat" || !strings.HasPrefix(cx.Title, "Chat of ") {
		t.Fatalf("codex fallback title = %q, want prefix 'Chat of '", cx.Title)
	}

	// Tail non-boilerplate user turn wins when head is all boilerplate.
	tail := `{"type":"event_msg","payload":{"type":"user_message","message":"Tail user prompt"}}` + "\n"
	cx2 := parseCodexChatHeadTail([]byte(boiler), []byte(tail), scanCandidate{
		path:      p,
		sessionID: "22222222-2222-2222-2222-222222222222",
	}, nil)
	if cx2.Title != "Tail user prompt" {
		t.Fatalf("codex tail turn title = %q, want 'Tail user prompt'", cx2.Title)
	}
}

func TestScanLocalChats_CacheHit(t *testing.T) {
	tmp := t.TempDir()
	projDir := filepath.Join(tmp, "projects", "-tmp-demo")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	chatPath := filepath.Join(projDir, "cache-test-1.jsonl")
	rec, _ := json.Marshal(map[string]any{
		"type":      "user",
		"sessionId": "cache-test-1",
		"cwd":       "/tmp/demo",
		"message":   map[string]any{"role": "user", "content": "Initial cached title"},
	})
	if err := os.WriteFile(chatPath, append(rec, '\n'), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	opts := ScanLocalChatsOptions{
		Env:       func(string) string { return "" },
		ClaudeDir: tmp,
		Programs:  []string{ProgramClaudeCode},
	}
	first, err := ScanLocalChats(opts)
	if err != nil || len(first) != 1 {
		t.Fatalf("first scan failed: err=%v len=%d", err, len(first))
	}
	if first[0].Title != "Initial cached title" {
		t.Fatalf("first title = %q", first[0].Title)
	}

	// Second scan should hit cache and return identical entry.
	second, err := ScanLocalChats(opts)
	if err != nil || len(second) != 1 {
		t.Fatalf("second scan failed: err=%v len=%d", err, len(second))
	}
	if second[0].Title != "Initial cached title" {
		t.Fatalf("second title = %q", second[0].Title)
	}
}
