package updatejournal

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzUpdateJournalAndPrefs fuzzes v1/v2 update journal decoding, migration, ToV1 projection,
// ui-prefs.json parsing, and SHA-256 / path helpers.
// Invariants:
//   - never panics on arbitrary or corrupt v1/v2 journal JSON or ui-prefs.json
//   - IsValidSHA256 only returns true for exact 64-char lowercase hex strings
//   - whenever Store.Load succeeds, j.ToV1() produces a valid v1 journal state
//     (idle | pending_verify | committed | rolled_back) and V == 1
func FuzzUpdateJournalAndPrefs(f *testing.F) {
	f.Add(
		[]byte(`{"v":2,"state":"pending_verify","kind":"cli","install_dir":"/tmp/bin","target_version":"1.0.1","prev_version":"1.0.0","files":[{"rel_path":"a4sx","prev_rel_path":"a4sx.prev","prev_sha256":"`+string(make([]byte, 0))+`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","target_sha256":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}],"attempts":1,"max_attempts":3}`),
		[]byte(`{"v":1,"state":"idle","max_attempts":3}`),
		[]byte(`{"back_to_last_good":true}`),
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	)
	f.Add([]byte(`{"v":99,"state":"idle"}`), []byte(`{"v":1,"state":"committed","bad_versions":[{"version":"1.0.0"}]}`), []byte(`{"back_to_last_good":false}`), "ABCDEF")
	f.Add([]byte(`not json`), []byte(`{"unknown_field":1}`), []byte(`{"back_to_last_good":"yes"}`), "")
	f.Add([]byte{}, []byte{}, []byte{}, "deadbeef")

	dir := f.TempDir()
	v1Path := filepath.Join(dir, "update-state.json")
	v2Path := V2Path(v1Path)
	prefsDir := filepath.Join(dir, "prefs")
	if err := os.MkdirAll(prefsDir, 0o700); err != nil {
		f.Fatalf("mkdir prefs: %v", err)
	}
	prefsPath := filepath.Join(prefsDir, uiPrefsFileName)

	f.Fuzz(func(t *testing.T, v2Raw, v1Raw, prefsRaw []byte, hexCand string) {
		if len(v2Raw) > MaxJournalBytes+256 {
			v2Raw = v2Raw[:MaxJournalBytes+256]
		}
		if len(v1Raw) > MaxJournalBytes+256 {
			v1Raw = v1Raw[:MaxJournalBytes+256]
		}
		if len(prefsRaw) > uiPrefsMaxBytes+256 {
			prefsRaw = prefsRaw[:uiPrefsMaxBytes+256]
		}
		if len(hexCand) > 256 {
			hexCand = hexCand[:256]
		}

		// 1. IsValidSHA256 invariant
		if IsValidSHA256(hexCand) {
			if len(hexCand) != 64 {
				t.Fatalf("IsValidSHA256 accepted len=%d", len(hexCand))
			}
			for i := 0; i < 64; i++ {
				c := hexCand[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					t.Fatalf("IsValidSHA256 accepted non-lowercase-hex char %q", c)
				}
			}
		}

		// 2. V2Path / LockPath never panic
		_ = V2Path(hexCand)
		_ = LockPath(hexCand)

		// 3. Store.Load with v2 + v1 files
		if len(v2Raw) > 0 {
			if err := os.WriteFile(v2Path, v2Raw, 0o600); err != nil {
				t.Fatalf("write v2: %v", err)
			}
		} else {
			_ = os.Remove(v2Path)
		}
		if len(v1Raw) > 0 {
			if err := os.WriteFile(v1Path, v1Raw, 0o600); err != nil {
				t.Fatalf("write v1: %v", err)
			}
		} else {
			_ = os.Remove(v1Path)
		}

		j, err := defaultStore.Load(v1Path)
		if err == nil {
			if j == nil {
				t.Fatal("Load returned nil journal with nil error")
			}
			v1 := j.ToV1()
			if v1.V != JournalV1Version {
				t.Fatalf("ToV1().V = %d, want %d", v1.V, JournalV1Version)
			}
			switch v1.State {
			case string(StateIdle), string(StatePendingVerify), string(StateCommitted), string(StateRolledBack):
			default:
				t.Fatalf("ToV1() produced invalid v1 state %q", v1.State)
			}
			_ = j.CanCleanupPrev()
			_ = j.VerifyWindow()
			_ = j.HasBadVersion(hexCand)
		}

		// 4. BackToLastGoodPref on arbitrary ui-prefs.json
		if err := os.WriteFile(prefsPath, prefsRaw, 0o600); err != nil {
			t.Fatalf("write prefs: %v", err)
		}
		_, _ = BackToLastGoodPref(prefsDir)
	})
}
