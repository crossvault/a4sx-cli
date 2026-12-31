package status

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzCodexSessionIndexJSONL fuzzes the $CODEX_HOME/session_index.jsonl reader.
// Invariants:
//   - never panics
//   - returns at most maxCodexUnattachedChats (50) entries
//   - every returned entry has a valid session ID (ValidateSessionID == nil), is not in boundSIDs,
//     and has no raw ASCII control chars (<0x20 or 0x7f) in ThreadName
//   - returned entries with HasUpdated==true are non-increasing in UpdatedAt
func FuzzCodexSessionIndexJSONL(f *testing.F) {
	f.Add([]byte(`{"id":"0194b7d2-7f53-7e41-9d2a-1234567890ab","thread_name":"Hello","updated_at":"2026-12-25T10:00:00Z"}` + "\n"))
	f.Add([]byte(`{"id":"sess-1","thread_name":"evil\r\n\x00\x1b[31mtitle","updated_at":"2026-12-25T10:00:00Z"}` + "\n" + `{"id":"half-written`))
	f.Add([]byte(`{"id":"../escape","thread_name":"bad"}` + "\n"))
	f.Add([]byte(`{"id":"sess-2","thread_name":12345}` + "\n"))
	f.Add([]byte(`null` + "\n"))
	f.Add([]byte(`[]` + "\n"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256*1024 {
			raw = raw[:256*1024]
		}
		dir := t.TempDir()
		idxPath := filepath.Join(dir, "session_index.jsonl")
		if err := os.WriteFile(idxPath, raw, 0o600); err != nil {
			t.Fatalf("write index: %v", err)
		}
		bound := map[string]bool{"bound-session-id": true}
		entries, _ := codexSessionsInDir(dir, bound)

		if len(entries) > 50 {
			t.Fatalf("codexSessionsInDir returned %d > 50 entries", len(entries))
		}
		seen := map[string]bool{}
		for i, e := range entries {
			if e.ID == "" || ValidateSessionID(e.ID) != nil {
				t.Fatalf("returned invalid session ID %q", e.ID)
			}
			if bound[e.ID] {
				t.Fatalf("returned already-bound session ID %q", e.ID)
			}
			if seen[e.ID] {
				t.Fatalf("duplicate session ID %q in output", e.ID)
			}
			seen[e.ID] = true
			for j := 0; j < len(e.ThreadName); j++ {
				if e.ThreadName[j] < 0x20 || e.ThreadName[j] == 0x7f {
					t.Fatalf("ThreadName leaked ASCII control byte 0x%02x: %q", e.ThreadName[j], e.ThreadName)
				}
			}
			if i > 0 && entries[i-1].HasUpdated && e.HasUpdated {
				if e.UpdatedAt.After(entries[i-1].UpdatedAt) {
					t.Fatalf("entries not sorted descending by UpdatedAt: [%d]=%v > [%d]=%v",
						i, e.UpdatedAt, i-1, entries[i-1].UpdatedAt)
				}
			}
		}
	})
}

func TestPropertyCodexSessionIndexSymlinkAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.jsonl")
	validLine := `{"id":"0194b7d2-7f53-7e41-9d2a-1234567890ab","thread_name":"Secret","updated_at":"2026-12-25T10:00:00Z"}` + "\n"
	if err := os.WriteFile(outside, []byte(validLine), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	sub := filepath.Join(dir, "codex")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(sub, "session_index.jsonl")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	entries, _ := codexSessionsInDir(sub, nil)
	if len(entries) != 0 {
		t.Fatalf("expected symlinked session_index.jsonl to be refused, got %+v", entries)
	}

	// Malformed inputs must fail closed (nil entries + unknown format notice).
	badInputs := []string{
		`{"id":"../traversal","thread_name":"x"}` + "\n",
		`{"id":"ok-1","thread_name":123}` + "\n",
		`{"id":"ok-1","updated_at":999}` + "\n",
		`not-json` + "\n",
	}
	for _, bad := range badInputs {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "session_index.jsonl"), []byte(bad), 0o600); err != nil {
			t.Fatalf("write bad: %v", err)
		}
		got, notice := codexSessionsInDir(d, nil)
		if len(got) != 0 || notice != TextCodexSessionIndexUnknownFormat {
			t.Fatalf("bad input %q did not fail closed: entries=%+v notice=%q", bad, got, notice)
		}
	}
}
