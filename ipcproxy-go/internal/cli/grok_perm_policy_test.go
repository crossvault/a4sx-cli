package cli

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGrokPermPolicyPersistenceAndIsolation(t *testing.T) {
	cellsEnv(t)
	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iidA   = "ins_11111111111111111111111111111111"
		iidB   = "ins_22222222222222222222222222222222"
	)
	seedPolicyCell(t, meshID, "grok-a", iidA)
	seedPolicyCell(t, meshID, "grok-b", iidB)

	// Missing keys default to all-false and omit empty lists from cells.json.
	if _, err := CellsList(Streams{Out: io.Discard, Err: io.Discard}); err != nil {
		t.Fatal(err)
	}
	pa, err := ReadCellGrokPermPolicy(CellsListPath(), iidA)
	if err != nil || pa.AllowRead || pa.AllowSend || pa.Declined {
		t.Fatalf("expected all-false default for grok-a, got %+v err=%v", pa, err)
	}
	raw, broken := readCellsList()
	if broken || raw == nil {
		t.Fatalf("readCellsList broken=%v raw=%v", broken, raw)
	}
	for _, k := range []string{"grok_allow_read", "grok_allow_send", "grok_perm_declined"} {
		if _, has := raw.Get(k); has {
			t.Fatalf("empty list %q must be omitted from cells.json", k)
		}
	}

	// Per-cell isolation: grok-a gets read=true, send=false; grok-b gets declined=true.
	if _, err := CellsListSet(Streams{Out: io.Discard, Err: io.Discard}, func(l *CellList) {
		for i := range l.Cells {
			switch l.Cells[i].InstanceID {
			case iidA:
				l.Cells[i].AutoWake = true
				l.Cells[i].GrokAllowRead = true
				l.Cells[i].GrokAllowSend = false
				l.Cells[i].GrokPermDeclined = false
			case iidB:
				l.Cells[i].GrokAllowRead = false
				l.Cells[i].GrokAllowSend = false
				l.Cells[i].GrokPermDeclined = true
			}
		}
	}); err != nil {
		t.Fatal(err)
	}

	pa, err = ReadCellGrokPermPolicy(CellsListPath(), iidA)
	if err != nil || !pa.AllowRead || pa.AllowSend || pa.Declined {
		t.Fatalf("unexpected grok-a policy: %+v err=%v", pa, err)
	}
	pb, err := ReadCellGrokPermPolicy(CellsListPath(), iidB)
	if err != nil || pb.AllowRead || pb.AllowSend || !pb.Declined {
		t.Fatalf("unexpected grok-b policy: %+v err=%v", pb, err)
	}
}

func TestReadCellGrokPermPolicyFailClosed(t *testing.T) {
	dir := t.TempDir()
	const iid = "ins_33333333333333333333333333333333"

	// Malformed JSON fails closed to all-false with error.
	bad := filepath.Join(dir, "bad.json")
	if err := WritePrivate(bad, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadCellGrokPermPolicy(bad, iid); err == nil || p.AllowRead || p.AllowSend || p.Declined {
		t.Fatalf("expected fail-closed error on malformed JSON, got %+v err=%v", p, err)
	}

	// Non-array key fails closed.
	wrongType := filepath.Join(dir, "wrongtype.json")
	if err := WritePrivate(wrongType, []byte(`{"v":1,"cells":[],"grok_allow_read":"yes"}`)); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadCellGrokPermPolicy(wrongType, iid); err == nil || p.AllowRead || p.AllowSend || p.Declined {
		t.Fatalf("expected fail-closed error on non-array key, got %+v err=%v", p, err)
	}

	// Symlink refusal on POSIX (and Windows when symlink creation is permitted).
	real := filepath.Join(dir, "real.json")
	if err := WritePrivate(real, []byte(`{"v":1,"cells":[],"grok_allow_read":["`+iid+`"],"grok_allow_send":["`+iid+`"]}`)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if p, err := ReadCellGrokPermPolicy(link, iid); err == nil || p.AllowRead || p.AllowSend || p.Declined {
		t.Fatalf("expected fail-closed symlink refusal, got %+v err=%v", p, err)
	}
}
