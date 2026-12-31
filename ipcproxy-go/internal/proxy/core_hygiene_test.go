package proxy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNextSeqPersistsBlockWithoutTempLeftover(t *testing.T) {
	dir := t.TempDir()
	p1 := &Proxy{State: dir, seqNext: 1}
	s1 := p1.NextSeq()
	if s1 <= 0 {
		t.Fatalf("NextSeq() = %d, want > 0", s1)
	}
	seqPath := filepath.Join(dir, "seq")
	raw, err := os.ReadFile(seqPath)
	if err != nil {
		t.Fatalf("read seq file: %v", err)
	}
	hi, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		t.Fatalf("parse seq file %q: %v", string(raw), err)
	}
	if hi < s1 {
		t.Fatalf("persisted seqHi = %d < first seq %d", hi, s1)
	}
	if _, err := os.Stat(seqPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("expected no leftover seq.tmp, got err=%v", err)
	}
	p2 := &Proxy{State: dir, seqNext: 1}
	s2 := p2.NextSeq()
	if s2 <= hi {
		t.Fatalf("second Proxy NextSeq() = %d, want > persisted seqHi %d", s2, hi)
	}
}

func TestEnsureIdentityWritesCleanlyAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.json")
	id1 := EnsureIdentity(path, "cell-test", "")
	if id1 == nil {
		t.Fatal("EnsureIdentity returned nil")
	}
	aid1, _ := id1["aid"].(string)
	if aid1 == "" {
		t.Fatalf("EnsureIdentity produced empty aid: %v", id1)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}
	id2 := EnsureIdentity(path, "cell-test", "")
	if id2 == nil {
		t.Fatal("second EnsureIdentity returned nil")
	}
	if got, _ := id2["aid"].(string); got != aid1 {
		t.Fatalf("second EnsureIdentity aid = %q, want %q", got, aid1)
	}
}
