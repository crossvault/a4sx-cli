package mesh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlTickIntervalAdaptive(t *testing.T) {
	// Completely idle published production cell -> 10s
	mIdle := &Mode{Cfg: Config{Timing: map[string]float64{}}, published: true}
	if got := mIdle.controlTickInterval(); got != 10*time.Second {
		t.Fatalf("idle production timing: got %v, want 10s", got)
	}

	// Unpublished or active direct links or pending backoff -> 2s
	mUnpub := &Mode{Cfg: Config{Timing: map[string]float64{}}}
	if got := mUnpub.controlTickInterval(); got != 2*time.Second {
		t.Fatalf("unpublished production timing: got %v, want 2s", got)
	}
	mDirect := &Mode{Cfg: Config{Timing: map[string]float64{}}, published: true, direct: map[string]*MeshLink{"p1": {}}}
	if got := mDirect.controlTickInterval(); got != 2*time.Second {
		t.Fatalf("active direct link timing: got %v, want 2s", got)
	}
	mBackoff := &Mode{Cfg: Config{Timing: map[string]float64{}}, published: true, backoff: map[string]backoffEnt{"p1": {}}}
	if got := mBackoff.controlTickInterval(); got != 2*time.Second {
		t.Fatalf("active backoff timing: got %v, want 2s", got)
	}

	mFastPing := &Mode{Cfg: Config{Timing: map[string]float64{"ping_s": 1.0}}, published: true}
	if got := mFastPing.controlTickInterval(); got != 500*time.Millisecond {
		t.Fatalf("fast ping_s: got %v, want 500ms", got)
	}

	mFastTok := &Mode{Cfg: Config{Timing: map[string]float64{"token_refresh_s": 10.0}}, published: true}
	if got := mFastTok.controlTickInterval(); got != 500*time.Millisecond {
		t.Fatalf("fast token_refresh_s: got %v, want 500ms", got)
	}
}

func TestWritePeerViewSkipsUnchangedListAtChurn(t *testing.T) {
	dir := t.TempDir()
	m := &Mode{
		MeshID: "msh_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		IID:    "ins_" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Ident:  &Identity{Dir: dir},
		lists: map[string]*RevocationList{
			"msh_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
				MeshStatus: "active",
				Exp:        time.Now().Unix() + 3600,
			},
		},
		listAt: time.Unix(1700000000, 0),
	}
	p := filepath.Join(dir, "peers.json")

	m.writePeerView()
	fi1, err := os.Stat(p)
	if err != nil {
		t.Fatalf("initial peers.json missing: %v", err)
	}
	b1, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read initial peers.json: %v", err)
	}
	var doc1 map[string]any
	if err := json.Unmarshal(b1, &doc1); err != nil {
		t.Fatalf("unmarshal initial peers.json: %v", err)
	}
	if int64(doc1["list_at"].(float64)) != 1700000000 {
		t.Fatalf("initial list_at = %v, want 1700000000", doc1["list_at"])
	}

	// Advancing listAt alone (unchanged revocation list poll) must NOT rewrite peers.json.
	// Backdate mtime deterministically so any rewrite is detectable regardless of FS timestamp granularity.
	past := fi1.ModTime().Add(-10 * time.Second)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatalf("chtimes peers.json: %v", err)
	}
	fi1, err = os.Stat(p)
	if err != nil {
		t.Fatalf("re-stat peers.json: %v", err)
	}
	m.mu.Lock()
	m.listAt = time.Unix(1700000020, 0)
	m.mu.Unlock()
	m.writePeerView()
	fi2, err := os.Stat(p)
	if err != nil {
		t.Fatalf("second stat peers.json: %v", err)
	}
	if !fi2.ModTime().Equal(fi1.ModTime()) {
		t.Fatalf("peers.json rewritten on unchanged listAt advance: %v != %v", fi2.ModTime(), fi1.ModTime())
	}

	// A real state change (published=true) MUST rewrite peers.json immediately with the latest list_at.
	m.mu.Lock()
	m.published = true
	m.mu.Unlock()
	m.writePeerView()
	b3, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read updated peers.json: %v", err)
	}
	var doc3 map[string]any
	if err := json.Unmarshal(b3, &doc3); err != nil {
		t.Fatalf("unmarshal updated peers.json: %v", err)
	}
	if int64(doc3["list_at"].(float64)) != 1700000020 {
		t.Fatalf("updated list_at = %v, want 1700000020", doc3["list_at"])
	}
}

func TestWSReaderShrinksIdleBuffer(t *testing.T) {
	r := NewWSReader(RelayRecvMax)
	// Build an unmasked server binary frame with 8192-byte payload (forces cap > 4096).
	payload := make([]byte, 8192)
	frame := make([]byte, 0, 4+len(payload))
	frame = append(frame, 0x80|WSOpBinary, 126, byte(len(payload)>>8), byte(len(payload)))
	frame = append(frame, payload...)
	r.Feed(frame)
	msgs, err := r.Messages()
	if err != nil {
		t.Fatalf("Messages: %v", err)
	}
	if len(msgs) != 1 || len(msgs[0].Payload) != 8192 {
		t.Fatalf("unexpected msgs: len=%d", len(msgs))
	}
	if cap(r.buf) > 4096 {
		t.Fatalf("expected idle WSReader buffer to shrink, cap=%d", cap(r.buf))
	}
}
