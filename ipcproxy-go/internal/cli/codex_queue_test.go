package cli

import (
	"path/filepath"
	"testing"
)

func TestReadCellCodexQueueWakePolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cells.json")
	iid := "ins_codexqueue01"

	// Missing file -> strictly default OFF (false, nil).
	on, err := ReadCellCodexQueueWakePolicy(path, iid)
	if err != nil || on {
		t.Fatalf("missing file: got on=%v err=%v, want false, nil", on, err)
	}

	write := func(body string) {
		t.Helper()
		if err := WritePrivate(path, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	// Present without key -> default OFF.
	write(`{"cells":[]}`)
	if on, err := ReadCellCodexQueueWakePolicy(path, iid); err != nil || on {
		t.Fatalf("absent key: got on=%v err=%v, want false, nil", on, err)
	}

	// Opted in -> ON.
	write(`{"cells":[],"codex_queue_wake":["ins_codexqueue01"]}`)
	if on, err := ReadCellCodexQueueWakePolicy(path, iid); err != nil || !on {
		t.Fatalf("opted in: got on=%v err=%v, want true, nil", on, err)
	}

	// Other cell opted in -> still OFF for iid.
	write(`{"cells":[],"codex_queue_wake":["ins_othercell001"]}`)
	if on, err := ReadCellCodexQueueWakePolicy(path, iid); err != nil || on {
		t.Fatalf("other cell: got on=%v err=%v, want false, nil", on, err)
	}

	// codex_queue_wake_off ALWAYS wins over codex_queue_wake.
	write(`{"cells":[],"codex_queue_wake":["ins_codexqueue01"],"codex_queue_wake_off":["ins_codexqueue01"]}`)
	if on, err := ReadCellCodexQueueWakePolicy(path, iid); err != nil || on {
		t.Fatalf("off wins: got on=%v err=%v, want false, nil", on, err)
	}

	// Fail-closed on malformed JSON.
	write(`{not valid json`)
	if on, err := ReadCellCodexQueueWakePolicy(path, iid); err == nil || on {
		t.Fatalf("malformed json: got on=%v err=%v, want false, non-nil err", on, err)
	}

	// Fail-closed on wrong key type.
	write(`{"cells":[],"codex_queue_wake":"ins_codexqueue01"}`)
	if on, err := ReadCellCodexQueueWakePolicy(path, iid); err == nil || on {
		t.Fatalf("wrong type: got on=%v err=%v, want false, non-nil err", on, err)
	}
}
