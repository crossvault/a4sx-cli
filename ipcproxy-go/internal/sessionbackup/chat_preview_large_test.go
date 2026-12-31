package sessionbackup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadChatPreviewTail_AdvancesPastOversizedLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "transcript.jsonl")

	var sb strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&sb, "{\"role\":\"user\",\"text\":\"early turn %d\"}\n", i)
	}
	// Oversized line (> 4 MiB step-back cap, > 1 MiB line cap) immediately before the final turns
	// so page1 hits the cap with the 3 final turns and subsequent pages must strictly advance past it.
	fmt.Fprintf(&sb, "{\"role\":\"assistant\",\"text\":\"%s\"}\n", strings.Repeat("A", 5*1024*1024))
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&sb, "{\"role\":\"assistant\",\"text\":\"final turn %d\"}\n", i)
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	page1, err := ReadChatPreviewTail(p, 256*1024, 40, 0)
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if len(page1.Turns) != 3 {
		t.Fatalf("page1 turns = %d, want 3", len(page1.Turns))
	}
	if !page1.HasOlder || page1.AtStart {
		t.Fatalf("page1 expected HasOlder=true AtStart=false, got %+v", page1)
	}

	// Repeatedly page backward and verify NextBeforeOffset strictly decreases on every step
	// until AtStart is reached (never stuck on the >1 MiB line).
	cursor := page1.NextBeforeOffset
	sawEarly := false
	for steps := 0; steps < 32; steps++ {
		pg, err := ReadChatPreviewTail(p, 256*1024, 40, cursor)
		if err != nil {
			t.Fatalf("step %d: %v", steps, err)
		}
		for _, tr := range pg.Turns {
			if strings.Contains(tr.Text, "early turn 0") {
				sawEarly = true
			}
		}
		if pg.AtStart || !pg.HasOlder {
			break
		}
		if pg.NextBeforeOffset >= cursor {
			t.Fatalf("step %d: cursor did not decrease: prev=%d next=%d", steps, cursor, pg.NextBeforeOffset)
		}
		cursor = pg.NextBeforeOffset
	}
	if !sawEarly {
		t.Fatal("expected paging backward over >1 MiB line to reach early turn 0")
	}
}

func TestBinaryPB_GracefulPreviewAndLoadRefusal(t *testing.T) {
	dir := t.TempDir()
	pbData := []byte{0x0a, 0x10, 0x80, 0xff, 0x00, 'h', 'e', 'l', 'l', 'o', '\n', 0x00, 0x12, 0x04, 0xfe, 0xed}
	pbPath := filepath.Join(dir, "chat.pb")
	if err := os.WriteFile(pbPath, pbData, 0o600); err != nil {
		t.Fatalf("write pb: %v", err)
	}

	tail, err := ReadChatPreviewTail(pbPath, 256*1024, 40, 0)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail(.pb): %v", err)
	}
	if !tail.IsBinary || tail.HasOlder || !tail.AtStart || len(tail.Turns) != 0 {
		t.Fatalf("unexpected .pb tail: %+v", tail)
	}

	if _, err := LoadTurnsFromSnapshot(pbPath); !errors.Is(err, ErrBinaryChatFormat) {
		t.Fatalf("LoadTurnsFromSnapshot(.pb) err = %v, want ErrBinaryChatFormat", err)
	}
	errLower := strings.ToLower(ErrBinaryChatFormat.Error())
	if strings.Contains(errLower, ".pb") || strings.Contains(errLower, "format") {
		t.Fatalf("ErrBinaryChatFormat should not mention .pb or format: %q", ErrBinaryChatFormat.Error())
	}

	// Also verify binary sample detection when extension is not .pb.
	binNoExt := filepath.Join(dir, "chat.dat")
	if err := os.WriteFile(binNoExt, pbData, 0o600); err != nil {
		t.Fatalf("write binNoExt: %v", err)
	}
	tail2, err := ReadChatPreviewTail(binNoExt, 256*1024, 40, 0)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail(binNoExt): %v", err)
	}
	if !tail2.IsBinary || tail2.HasOlder || !tail2.AtStart || len(tail2.Turns) != 0 {
		t.Fatalf("unexpected binNoExt tail: %+v", tail2)
	}
	if _, err := LoadTurnsFromSnapshot(binNoExt); !errors.Is(err, ErrBinaryChatFormat) {
		t.Fatalf("LoadTurnsFromSnapshot(binNoExt) err = %v, want ErrBinaryChatFormat", err)
	}
}

func TestReadChatPreviewTail_StepsBackAcrossToolOnlyWindows(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool_tail.jsonl")

	var sb strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&sb, "{\"role\":\"user\",\"text\":\"message %d\"}\n", i)
	}
	// Trailing ~640 KB of tool-only lines (no user/assistant messages in the last 256 KB).
	toolPayload := strings.Repeat("t", 4000)
	for i := 0; i < 160; i++ {
		fmt.Fprintf(&sb, "{\"type\":\"tool_result\",\"output\":\"%s\"}\n", toolPayload)
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	tail, err := ReadChatPreviewTail(p, 256*1024, 40, 0)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail: %v", err)
	}
	if len(tail.Turns) < 10 {
		t.Fatalf("expected step-back to find >= 10 messages, got %d (hasOlder=%v atStart=%v)", len(tail.Turns), tail.HasOlder, tail.AtStart)
	}
	if !strings.Contains(tail.Turns[len(tail.Turns)-1].Text, "message 11") {
		t.Fatalf("expected newest turn to be message 11, got %q", tail.Turns[len(tail.Turns)-1].Text)
	}
}

func TestReadChatPreviewTail_RespectsStepBackByteCap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "huge_tool_tail.jsonl")

	var sb strings.Builder
	sb.WriteString("{\"role\":\"user\",\"text\":\"very old message\"}\n")
	// ~4.6 MiB of tool-only lines after the single message (exceeds 4 MiB step-back cap).
	toolPayload := strings.Repeat("x", 4000)
	for i := 0; i < 1180; i++ {
		fmt.Fprintf(&sb, "{\"type\":\"tool_result\",\"output\":\"%s\"}\n", toolPayload)
	}
	data := []byte(sb.String())
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	tail, err := ReadChatPreviewTail(p, 256*1024, 40, 0)
	if err != nil {
		t.Fatalf("ReadChatPreviewTail: %v", err)
	}
	if len(tail.Turns) != 0 {
		t.Fatalf("expected 0 turns when >4 MiB tool tail precedes message, got %d", len(tail.Turns))
	}
	if !tail.HasOlder || tail.AtStart {
		t.Fatalf("expected HasOlder=true and AtStart=false when capped, got %+v", tail)
	}
	bytesStepped := int64(len(data)) - tail.NextBeforeOffset
	if bytesStepped > maxPreviewStepBackBytes {
		t.Fatalf("stepped back %d bytes, exceeds cap %d", bytesStepped, maxPreviewStepBackBytes)
	}
}
