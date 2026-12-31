package proxy

import (
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestDedupSoftCompactFailureDoesNotFailMessageAndCapsGrowth(t *testing.T) {
	state := t.TempDir()
	d := NewDedup(state)
	defer d.dropFH()

	var replaceCalls int
	d.replaceFn = func(tmp, dst string) error {
		replaceCalls++
		// Verify the append handle was closed before attempting the rename (#3188 / #2990).
		if d.fh != nil {
			t.Errorf("append handle must be closed before rename")
		}
		return errors.New("simulated rename failure")
	}

	// Push d.lines past the compaction threshold (4*seen + 1024) by adding and removing ids.
	d.lines = 4*(d.seen.Len()+1) + 1025
	if !d.Add("msg-1") {
		t.Fatalf("Add(msg-1) returned false, expected true")
	}
	if !d.Has("msg-1") {
		t.Fatalf("msg-1 should be recorded in memory even when compaction fails")
	}
	if d.Add("msg-1") {
		t.Fatalf("duplicate msg-1 must be rejected")
	}
	if replaceCalls != DedupReplaceTries {
		t.Fatalf("expected %d rename tries on soft compaction, got %d", DedupReplaceTries, replaceCalls)
	}
	if !d.compactFailing {
		t.Fatalf("expected compactFailing=true after failed soft compaction")
	}

	// Subsequent Add within DedupCompactRetryS must not retry compaction immediately.
	if !d.Add("msg-2") {
		t.Fatalf("Add(msg-2) returned false")
	}
	if replaceCalls != DedupReplaceTries {
		t.Fatalf("compaction retried too early: calls=%d want=%d", replaceCalls, DedupReplaceTries)
	}

	// Beyond the growth cap (DedupLogGrowthX * threshold), ids stay in memory only (unlogged) and log stops growing.
	d.lines = DedupLogGrowthX*(4*(d.seen.Len()+10)+1024) + 10
	linesBefore := d.lines
	for i := 0; i < 5; i++ {
		mid := fmt.Sprintf("capped-%d", i)
		if !d.Add(mid) {
			t.Fatalf("Add(%s) returned false", mid)
		}
		if !d.Has(mid) {
			t.Fatalf("%s missing from memory", mid)
		}
	}
	if d.lines != linesBefore {
		t.Fatalf("log grew past cap: before=%d after=%d", linesBefore, d.lines)
	}
	// Removing an unlogged id must not append a tombstone line.
	d.Remove("capped-0")
	if d.Has("capped-0") {
		t.Fatalf("capped-0 still present after Remove")
	}
	if d.lines != linesBefore {
		t.Fatalf("Remove of unlogged id grew log: before=%d after=%d", linesBefore, d.lines)
	}

	// Once compaction succeeds again, compactFailing clears and unlogged ids are persisted.
	d.replaceFn = os.Rename
	d.compactAt = 0
	if !d.Add("msg-recover") {
		t.Fatalf("Add(msg-recover) returned false")
	}
	if d.compactFailing {
		t.Fatalf("expected compactFailing=false after successful compaction")
	}
	if len(d.unlogged) != 0 {
		t.Fatalf("expected unlogged to be cleared after successful compaction, got %d", len(d.unlogged))
	}
	d.dropFH()

	// Reloading from disk must still see the previously unlogged ids that were compacted.
	d2 := NewDedup(state)
	defer d2.dropFH()
	if !d2.Has("capped-1") || !d2.Has("msg-recover") {
		t.Fatalf("reloaded Dedup missing compacted ids")
	}
	if d2.Has("capped-0") {
		t.Fatalf("reloaded Dedup resurrected removed id capped-0")
	}
}
