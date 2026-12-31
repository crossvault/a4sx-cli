package sessionbackup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// TestT13_ConcurrentCatalogWriters_NoLostUpdates hammers catalog.json from 24
// independent Catalog instances (simulating multiple app instances / processes
// that do NOT share an in-memory mutex) doing Upsert, Rename, List, and Delete
// at the exact same instant.
func TestT13_ConcurrentCatalogWriters_NoLostUpdates(t *testing.T) {
	stateRoot := t.TempDir()
	catDir := filepath.Join(stateRoot, "saved-sessions")

	const numWriters = 24
	const opsPerWriter = 4

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, numWriters*opsPerWriter*3)

	// Track IDs that MUST survive (created and never deleted) vs IDs that MUST be deleted.
	var mu sync.Mutex
	expectedFinalName := make(map[string]string)
	deletedIDs := make(map[string]bool)

	for w := 0; w < numWriters; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			// Separate Catalog instance per worker so c.mu does NOT serialize them.
			cat := NewCatalog(catDir)
			<-start

			for op := 0; op < opsPerWriter; op++ {
				id := fmt.Sprintf("w%02d-op%02d", worker, op)
				origName := fmt.Sprintf("Worker %d Op %d", worker, op)
				_, err := cat.Upsert(SavedItem{
					ID:           id,
					Name:         origName,
					Kind:         KindSession,
					Program:      ProgramClaudeCode,
					SizeBytes:    int64(1000 + worker*10 + op),
					ComputerName: "redteam-host",
				})
				if err != nil {
					errs <- fmt.Errorf("worker %d op %d Upsert: %w", worker, op, err)
					continue
				}

				if op%3 == 0 {
					// Rename this item.
					newName := fmt.Sprintf("Renamed W%d Op%d", worker, op)
					if _, err := cat.Rename(id, newName); err != nil {
						errs <- fmt.Errorf("worker %d op %d Rename: %w", worker, op, err)
						continue
					}
					mu.Lock()
					expectedFinalName[id] = newName
					mu.Unlock()
				} else if op%3 == 1 {
					// Delete this item.
					if err := cat.Delete(id, true); err != nil {
						errs <- fmt.Errorf("worker %d op %d Delete: %w", worker, op, err)
						continue
					}
					mu.Lock()
					deletedIDs[id] = true
					mu.Unlock()
				} else {
					mu.Lock()
					expectedFinalName[id] = origName
					mu.Unlock()
				}

				// Interleave concurrent List() reads.
				if _, err := cat.List(); err != nil {
					errs <- fmt.Errorf("worker %d op %d List: %w", worker, op, err)
				}
			}
		}(w)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent catalog op error: %v", err)
	}
	if t.Failed() {
		t.FailNow()
	}

	// Verify catalog.json is valid JSON and contains EVERY surviving item with its exact final name,
	// and ZERO deleted items.
	raw, err := os.ReadFile(filepath.Join(catDir, catalogFileName))
	if err != nil {
		t.Fatalf("read catalog.json: %v", err)
	}
	var doc catalogDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("catalog.json is corrupt JSON: %v", err)
	}

	got := make(map[string]SavedItem, len(doc.Items))
	for _, it := range doc.Items {
		if _, dup := got[it.ID]; dup {
			t.Errorf("duplicate item ID %q in catalog.json", it.ID)
		}
		got[it.ID] = it
	}

	for id, wantName := range expectedFinalName {
		it, ok := got[id]
		if !ok {
			t.Errorf("LOST UPDATE: expected item %q missing from catalog.json", id)
			continue
		}
		if it.Name != wantName {
			t.Errorf("LOST RENAME: item %q name=%q, want %q", id, it.Name, wantName)
		}
	}
	for id := range deletedIDs {
		if _, ok := got[id]; ok {
			t.Errorf("ZOMBIE ITEM: deleted item %q still present in catalog.json", id)
		}
	}

	assertNoLeftoverTmpFiles(t, catDir)
}

// TestT13_SaveCellSnapshot_DeleteAndRenameRace hammers SaveCellSnapshot concurrently
// with Rename, Delete, and List across separate Catalog instances sharing both
// saved-sessions/ and backups/ (the CLI bridge).
//
// Specifically tests:
//  1. A deleted snapshot NEVER resurrects in Catalog.List() or backup.List() due to
//     late syncSnapshotToCLIBackup() or unlocked os.Remove() in Delete().
//  2. A renamed snapshot has the updated name in BOTH catalog.json and backups/.
//  3. Zero lost saves among items that are NOT deleted.
func TestT13_SaveCellSnapshot_DeleteAndRenameRace(t *testing.T) {
	stateRoot := t.TempDir()
	catDir := filepath.Join(stateRoot, "saved-sessions")
	cliDir := backup.StoreDir(stateRoot)

	const numSavers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, numSavers*8)

	var savedIDsMu sync.Mutex
	savedIDs := make([]string, 0, numSavers)
	deletedIDs := make(map[string]bool)
	renamedIDs := make(map[string]string)

	// Track IDs as they are discovered by a racing deleter/renamer goroutine.
	stopRacers := make(chan struct{})
	var racersWG sync.WaitGroup

	// 4 racing listers hammering List() and backup.List() continuously.
	for l := 0; l < 4; l++ {
		racersWG.Add(1)
		go func() {
			defer racersWG.Done()
			cat := NewCatalog(catDir)
			<-start
			for {
				select {
				case <-stopRacers:
					return
				default:
				}
				if _, err := cat.List(); err != nil {
					errs <- fmt.Errorf("concurrent List: %w", err)
					return
				}
				if _, err := backup.List(cliDir, ""); err != nil {
					errs <- fmt.Errorf("concurrent backup.List: %w", err)
					return
				}
			}
		}()
	}

	// 2 racing deleters: as soon as any item with "ephemeral-" in its name appears in List(),
	// immediately Delete it while SaveCellSnapshot may still be finishing its CLI sync!
	for d := 0; d < 2; d++ {
		racersWG.Add(1)
		go func() {
			defer racersWG.Done()
			cat := NewCatalog(catDir)
			<-start
			for {
				select {
				case <-stopRacers:
					return
				default:
				}
				items, err := cat.List()
				if err != nil {
					errs <- fmt.Errorf("deleter List: %w", err)
					return
				}
				for _, it := range items {
					if strings.HasPrefix(it.Name, "ephemeral-") {
						err := cat.Delete(it.ID, true)
						if err == nil {
							savedIDsMu.Lock()
							deletedIDs[it.ID] = true
							savedIDsMu.Unlock()
						} else if !errors.Is(err, ErrNotFound) {
							errs <- fmt.Errorf("deleter Delete(%s): %w", it.ID, err)
						}
					} else if strings.HasPrefix(it.Name, "renameable-") {
						newName := "renamed-" + it.ID
						if _, err := cat.Rename(it.ID, newName); err == nil {
							savedIDsMu.Lock()
							renamedIDs[it.ID] = newName
							savedIDsMu.Unlock()
						} else if !errors.Is(err, ErrNotFound) {
							errs <- fmt.Errorf("renamer Rename(%s): %w", it.ID, err)
						}
					}
				}
			}
		}()
	}

	// 16 concurrent SaveCellSnapshot writers on separate Catalog instances.
	for i := 0; i < numSavers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cat := NewCatalog(catDir)
			<-start

			name := fmt.Sprintf("keeper-%02d", idx)
			if idx%3 == 0 {
				name = fmt.Sprintf("ephemeral-%02d", idx)
			} else if idx%3 == 1 {
				name = fmt.Sprintf("renameable-%02d", idx)
			}

			res, err := SaveCellSnapshot(CellSnapshotRequest{
				Catalog:   cat,
				OwnedByMe: true,
				Metadata: Metadata{
					Name:     name,
					CellName: fmt.Sprintf("cell-%02d", idx),
					Program:  ProgramClaudeCode,
					Mesh:     "redteam-mesh",
				},
				InlineHistory: []byte(fmt.Sprintf(`{"role":"user","text":"msg from saver %d"}`+"\n", idx)),
			})
			if err != nil {
				errs <- fmt.Errorf("SaveCellSnapshot %d (%s): %w", idx, name, err)
				return
			}
			savedIDsMu.Lock()
			if strings.HasPrefix(name, "keeper-") {
				savedIDs = append(savedIDs, res.ID)
			}
			savedIDsMu.Unlock()
		}(i)
	}

	close(start)
	wg.Wait()
	// Let racers run a brief moment after saves finish, then stop them.
	time.Sleep(50 * time.Millisecond)
	close(stopRacers)
	racersWG.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("race error: %v", err)
	}
	if t.Failed() {
		t.FailNow()
	}

	cat := NewCatalog(catDir)
	appItems, err := cat.List()
	if err != nil {
		t.Fatalf("final Catalog.List: %v", err)
	}
	cliItems, err := backup.List(cliDir, "")
	if err != nil {
		t.Fatalf("final backup.List: %v", err)
	}

	appByID := make(map[string]SavedItem, len(appItems))
	for _, it := range appItems {
		appByID[it.ID] = it
	}
	cliByID := make(map[string]backup.Summary, len(cliItems))
	for _, it := range cliItems {
		cliByID[it.ID] = it
	}

	// 1. Every keeper MUST be present in BOTH App and CLI.
	for _, id := range savedIDs {
		if _, ok := appByID[id]; !ok {
			t.Errorf("LOST SAVE in App catalog: keeper %q missing", id)
		}
		if _, ok := cliByID[id]; !ok {
			t.Errorf("LOST SAVE in CLI backups/: keeper %q missing", id)
		}
	}

	// 2. ZERO deleted items may resurrect in App OR CLI.
	for id := range deletedIDs {
		if _, ok := appByID[id]; ok {
			t.Errorf("RESURRECTED in App catalog: deleted item %q still present", id)
		}
		if _, ok := cliByID[id]; ok {
			t.Errorf("RESURRECTED in CLI backups/: deleted item %q still present", id)
		}
	}

	// 3. Every renamed item MUST have the renamed name in BOTH App AND CLI.
	for id, wantName := range renamedIDs {
		if it, ok := appByID[id]; !ok {
			t.Errorf("renamed item %q missing from App catalog", id)
		} else if it.Name != wantName {
			t.Errorf("App catalog name mismatch for %q: got %q, want %q", id, it.Name, wantName)
		}
		if it, ok := cliByID[id]; !ok {
			t.Errorf("renamed item %q missing from CLI backups/", id)
		} else if it.Name != wantName {
			t.Errorf("CLI backup name drift for %q: got %q, want %q (late syncSnapshotToCLIBackup overwrote rename!)", id, it.Name, wantName)
		}
	}

	assertNoLeftoverTmpFiles(t, catDir)
	assertNoLeftoverTmpFiles(t, cliDir)
}

// TestT13_DeleteNoResurrectionInConcurrentList verifies that Delete removes both the
// catalog.json entry and the synced CLI backup file atomically under the catalog lock,
// so a concurrent List() never observes a deleted item briefly resurrecting from backups/.
func TestT13_DeleteNoResurrectionInConcurrentList(t *testing.T) {
	stateRoot := t.TempDir()
	catDir := filepath.Join(stateRoot, "saved-sessions")
	cat := NewCatalog(catDir)

	const n = 20
	ids := make([]string, n)
	for i := 0; i < n; i++ {
		res, err := SaveCellSnapshot(CellSnapshotRequest{
			Catalog:   cat,
			OwnedByMe: true,
			Metadata: Metadata{
				Name:     fmt.Sprintf("item-%02d", i),
				CellName: fmt.Sprintf("cell-%02d", i),
				Program:  ProgramClaudeCode,
			},
			InlineHistory: []byte(`{"role":"user","text":"hello"}` + "\n"),
		})
		if err != nil {
			t.Fatalf("seed SaveCellSnapshot %d: %v", i, err)
		}
		ids[i] = res.ID
	}

	var deletedMu sync.Mutex
	deleted := make(map[string]bool)
	var resurrected atomic.Int32
	stop := make(chan struct{})

	var listerWG sync.WaitGroup
	for l := 0; l < 8; l++ {
		listerWG.Add(1)
		go func() {
			defer listerWG.Done()
			reader := NewCatalog(catDir)
			for {
				select {
				case <-stop:
					return
				default:
				}
				items, err := reader.List()
				if err != nil {
					t.Errorf("List failed during Delete: %v", err)
					return
				}
				deletedMu.Lock()
				for _, it := range items {
					if deleted[it.ID] {
						resurrected.Add(1)
					}
				}
				deletedMu.Unlock()
			}
		}()
	}

	for _, id := range ids {
		deleter := NewCatalog(catDir)
		if err := deleter.Delete(id, true); err != nil {
			t.Fatalf("Delete(%s): %v", id, err)
		}
		deletedMu.Lock()
		deleted[id] = true
		deletedMu.Unlock()
	}

	close(stop)
	listerWG.Wait()

	if c := resurrected.Load(); c > 0 {
		t.Fatalf("observed %d resurrection(s) of deleted items in concurrent List()", c)
	}
}

// TestT13_StaleLockfileRecovery verifies that a leftover catalog.lock file (e.g. from a
// crashed app process) does not block or break subsequent Catalog operations.
func TestT13_StaleLockfileRecovery(t *testing.T) {
	stateRoot := t.TempDir()
	catDir := filepath.Join(stateRoot, "saved-sessions")
	if err := os.MkdirAll(catDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Plant a stale lockfile with arbitrary leftover content.
	lockPath := filepath.Join(catDir, catalogLockName)
	if err := os.WriteFile(lockPath, []byte("stale-pid-999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Also spawn a helper subprocess that locks catalog.lock and crashes immediately.
	cmd := exec.Command(os.Args[0], "-test.run=^TestT13HelperCrashWithLock$")
	cmd.Env = append(os.Environ(),
		"T13_HELPER_MODE=crash_lock",
		"T13_LOCK_PATH="+lockPath,
	)
	_ = cmd.Run() // Expected non-zero exit (simulated crash)

	cat := NewCatalog(catDir)
	it, err := cat.Upsert(SavedItem{
		Name:         "After crash",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		ComputerName: "host",
	})
	if err != nil {
		t.Fatalf("Upsert after crashed lock holder failed: %v", err)
	}
	got, err := cat.Get(it.ID)
	if err != nil || got.Name != "After crash" {
		t.Fatalf("Get after crash mismatch: got=%+v err=%v", got, err)
	}
}

// TestT13HelperCrashWithLock is invoked as a subprocess by TestT13_StaleLockfileRecovery.
func TestT13HelperCrashWithLock(t *testing.T) {
	if os.Getenv("T13_HELPER_MODE") != "crash_lock" {
		return
	}
	lockPath := os.Getenv("T13_LOCK_PATH")
	f, err := pf.OpenNoFollow(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		os.Exit(2)
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		os.Exit(3)
	}
	// Exit abruptly without closing f or unlocking — OS must release flock.
	os.Exit(1)
}

// TestT13_MultiProcessGoAndPythonCLI spawns real OS subprocesses (Go Catalog/SaveCellSnapshot
// workers + Python cli/session_backup.py workers) hammering the exact same stateRoot at once.
func TestT13_MultiProcessGoAndPythonCLI(t *testing.T) {
	stateRoot := t.TempDir()
	catDir := filepath.Join(stateRoot, "saved-sessions")
	cliDir := backup.StoreDir(stateRoot)

	// Locate cli/session_backup.py relative to ipcproxy-go/internal/sessionbackup.
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	pyScript := filepath.Join(repoRoot, "cli", "session_backup.py")
	pythonBin, pyErr := exec.LookPath("python3")
	if pyErr != nil {
		pythonBin, pyErr = exec.LookPath("python")
	}

	const numGoProcs = 10
	const numPyProcs = 8

	// Seed a chat source file for Python CLI workers.
	srcChat := filepath.Join(t.TempDir(), "chat.jsonl")
	if err := os.WriteFile(srcChat, []byte(`{"role":"user","text":"hello from concurrent cli"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, numGoProcs+numPyProcs)

	// Launch Go subprocesses.
	for i := 0; i < numGoProcs; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestT13HelperGoWorker$")
			cmd.Env = append(os.Environ(),
				"T13_HELPER_MODE=go_worker",
				"T13_STATE_ROOT="+stateRoot,
				"T13_WORKER_ID="+strconv.Itoa(idx),
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				errs <- fmt.Errorf("go worker %d failed: %v\n%s", idx, err, string(out))
			}
		}(i)
	}

	// Launch Python CLI subprocesses if python3 and cli/session_backup.py are available.
	pyRan := 0
	if pyErr == nil {
		if _, statErr := os.Stat(pyScript); statErr == nil {
			pyRan = numPyProcs
			pyCode := `
import sys, pathlib
sys.path.insert(0, sys.argv[1])
from cli import session_backup as sb
state_root = pathlib.Path(sys.argv[2])
store_root = sb.store_dir(state_root)
src_chat = pathlib.Path(sys.argv[3])
idx = int(sys.argv[4])
res = sb.create_backup(store_root=store_root, source_file=src_chat, name=f"py-cli-{idx:02d}")
snap_id = res["snapshot"]["id"]
items = sb.list_backups(store_root)
assert any(it["id"] == snap_id for it in items), f"missing own backup {snap_id}"
loaded, _ = sb.load_backup(store_root, snap_id)
assert loaded["id"] == snap_id
dest = state_root / "restored-test" / f"py-{idx:02d}"
r = sb.restore_backup(store_root=store_root, state_root=state_root, id_or_file=snap_id, dest_dir=dest, yes=True)
assert r["id"] == snap_id
`
			for i := 0; i < numPyProcs; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					cmd := exec.Command(pythonBin, "-c", pyCode, repoRoot, stateRoot, srcChat, strconv.Itoa(idx))
					out, err := cmd.CombinedOutput()
					if err != nil {
						errs <- fmt.Errorf("python worker %d failed: %v\n%s", idx, err, string(out))
					}
				}(i)
			}
		}
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("%v", err)
	}
	if t.Failed() {
		t.FailNow()
	}

	// Verify final state: every Go worker's keeper item + every Python CLI backup is visible,
	// valid JSON, zero duplicates, zero leftover .tmp files.
	cat := NewCatalog(catDir)
	appItems, err := cat.List()
	if err != nil {
		t.Fatalf("final Catalog.List: %v", err)
	}
	cliItems, err := backup.List(cliDir, "")
	if err != nil {
		t.Fatalf("final backup.List: %v", err)
	}

	wantTotal := numGoProcs + pyRan
	if len(appItems) != wantTotal {
		t.Errorf("App Catalog.List count = %d, want %d (lost update or duplicate!)", len(appItems), wantTotal)
	}
	if len(cliItems) != wantTotal {
		t.Errorf("CLI backup.List count = %d, want %d (lost update or duplicate!)", len(cliItems), wantTotal)
	}

	// Verify catalog.json parses cleanly.
	raw, err := os.ReadFile(filepath.Join(catDir, catalogFileName))
	if err != nil {
		t.Fatalf("read catalog.json: %v", err)
	}
	var doc catalogDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("catalog.json corrupt: %v", err)
	}

	assertNoLeftoverTmpFiles(t, catDir)
	assertNoLeftoverTmpFiles(t, cliDir)
}

// TestT13HelperGoWorker is invoked as a subprocess by TestT13_MultiProcessGoAndPythonCLI.
func TestT13HelperGoWorker(t *testing.T) {
	if os.Getenv("T13_HELPER_MODE") != "go_worker" {
		return
	}
	stateRoot := os.Getenv("T13_STATE_ROOT")
	workerID := os.Getenv("T13_WORKER_ID")
	cat := NewCatalog(filepath.Join(stateRoot, "saved-sessions"))

	// Save a keeper cell snapshot and rename it.
	res, err := SaveCellSnapshot(CellSnapshotRequest{
		Catalog:   cat,
		OwnedByMe: true,
		Metadata: Metadata{
			Name:     "go-proc-" + workerID,
			CellName: "cell-" + workerID,
			Program:  ProgramClaudeCode,
		},
		InlineHistory: []byte(fmt.Sprintf(`{"role":"user","text":"hello from go proc %s"}`+"\n", workerID)),
	})
	if err != nil {
		t.Fatalf("SaveCellSnapshot: %v", err)
	}
	if _, err := cat.Rename(res.ID, "go-proc-renamed-"+workerID); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	// Also save a temporary snapshot and immediately delete it.
	tmpRes, err := SaveCellSnapshot(CellSnapshotRequest{
		Catalog:   cat,
		OwnedByMe: true,
		Metadata: Metadata{
			Name:     "go-proc-tmp-" + workerID,
			CellName: "cell-tmp-" + workerID,
			Program:  ProgramClaudeCode,
		},
		InlineHistory: []byte(`{"role":"user","text":"ephemeral"}` + "\n"),
	})
	if err != nil {
		t.Fatalf("SaveCellSnapshot tmp: %v", err)
	}
	if err := cat.Delete(tmpRes.ID, true); err != nil {
		t.Fatalf("Delete tmp: %v", err)
	}

	if _, err := cat.List(); err != nil {
		t.Fatalf("List: %v", err)
	}
}

func assertNoLeftoverTmpFiles(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("leftover temp file in %s: %s", dir, e.Name())
		}
	}
}
