package openagain

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func checkGoodCellsInvariant(t *testing.T, ids []string) {
	t.Helper()
	if len(ids) > maxCells {
		t.Fatalf("accepted %d cell IDs, exceeds maxCells=%d", len(ids), maxCells)
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !cli.MeshInsIDRE.MatchString(id) {
			t.Fatalf("accepted invalid cell ID %q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("accepted duplicate cell ID %q", id)
		}
		seen[id] = struct{}{}
	}
}

func FuzzOpenAgainJSONAndCellIDs(f *testing.F) {
	f.Add([]byte(`{"v":1,"on":true,"cells":["ins_aaaaaaaa","ins_bbbbbbbb"]}`), []byte(`{"v":1,"session":"s1","sign_in":true,"cells":["ins_aaaaaaaa"],"targets":{}}`), "ins_aaaaaaaa")
	f.Add([]byte(`{"v":2,"on":true,"cells":["ins_aaaaaaaa"]}`), []byte(`{"v":1,"session":"","cells":["ins_aaaaaaaa"]}`), "../x")
	f.Add([]byte(`{"v":0,"on":true,"cells":["ins_aaaaaaaa"]}`), []byte(`{"v":1,"session":"s1","targets":{"t":{"tries":-1}}}`), "ins_ no")
	f.Add([]byte(`{"v":1,"on":true,"cells":["ins_","../ins_abc","ins_abc\n","msh_aaaaaaaa"]}`), []byte(`{"v":1,"session":"s1","targets":{"t":null}}`), "ins_")
	f.Add([]byte(`{"v":1,"on":true,"cells":[`), []byte("\x00\x00\x00"), "ins_aaaaaaaa\x00")
	f.Add([]byte(`null`), []byte(`null`), "ins_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01")
	f.Add([]byte(`[]`), []byte(`[]`), "ins_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012")
	f.Add([]byte(`{"v":1,"on":false,"cells":null,"picks":null}`), []byte(`{"v":1,"session":"s1","targets":{"k":{"tries":1,"opens":[0,-1,9999999999999999999]}}}`), "")

	baseDir := f.TempDir()
	storeDir := filepath.Join(baseDir, "a4sx")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		f.Fatal(err)
	}
	fs := files{dir: storeDir, base: baseDir}

	f.Fuzz(func(t *testing.T, choiceJSON, runJSON []byte, rawCellID string) {
		// Direct validator invariant checks.
		rawList := make([]string, 0, maxCells+5)
		rawList = append(rawList, rawCellID, rawCellID, "ins_aaaaaaaa")
		for i := 0; i < maxCells+2; i++ {
			rawList = append(rawList, rawCellID)
		}
		checkGoodCellsInvariant(t, goodCells(rawList))

		// Direct JSON decode checks (fast path, arbitrary size).
		var c choice
		if err := json.Unmarshal(choiceJSON, &c); err == nil {
			checkGoodCellsInvariant(t, goodCells(c.Cells))
		}
		var r run
		if err := json.Unmarshal(runJSON, &r); err == nil {
			checkGoodCellsInvariant(t, goodCells(r.Cells))
		}

		// File loader round-trip checks (exercise ReadSmall + version checks + sanitization).
		if len(choiceJSON) <= 64*1024 {
			if err := os.WriteFile(filepath.Join(storeDir, choiceFile), choiceJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			gotC, err := fs.loadChoice()
			if err == nil {
				if gotC.V != version {
					t.Fatalf("loadChoice accepted wrong version %d", gotC.V)
				}
				if gotC.Picks == nil {
					t.Fatal("loadChoice returned nil Picks map")
				}
				checkGoodCellsInvariant(t, gotC.Cells)
			} else if errors.Is(err, ErrNewer) {
				if gotC.On || len(gotC.Cells) != 0 {
					t.Fatalf("loadChoice returned active state on ErrNewer: %+v", gotC)
				}
			}
		}

		if len(runJSON) <= 64*1024 {
			if err := os.WriteFile(filepath.Join(storeDir, runFile), runJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			gotR, err := fs.loadRun()
			if err == nil {
				if gotR.V != version || gotR.Session == "" {
					t.Fatalf("loadRun accepted invalid header: v=%d session=%q", gotR.V, gotR.Session)
				}
				checkGoodCellsInvariant(t, gotR.Cells)
				for k, n := range gotR.Targets {
					if n == nil || n.Tries < 0 {
						t.Fatalf("loadRun kept invalid target entry %q: %+v", k, n)
					}
				}
			}
		}
	})
}
