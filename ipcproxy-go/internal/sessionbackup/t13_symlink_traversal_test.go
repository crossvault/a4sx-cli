package sessionbackup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
)

func createFakeSecretFile(t *testing.T) (dir string, secretPath string) {
	t.Helper()
	outer := t.TempDir()
	keysDir := filepath.Join(outer, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretPath = filepath.Join(keysDir, "cell.key")
	if err := os.WriteFile(secretPath, []byte("TOP-SECRET-CELL-KEY-DO-NOT-LEAK\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return outer, secretPath
}

func TestT13_5_SaverRejectsSymlinksParentSymlinksAndHardlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/hardlink attack test")
	}
	outer, secretFile := createFakeSecretFile(t)
	fakePasswd := filepath.Join(outer, "fake_passwd")
	if err := os.WriteFile(fakePasswd, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	backupRoot := filepath.Join(work, "backups")

	// 1. Direct symlink to fake /etc/passwd disguised as chat.jsonl.
	symPasswd := filepath.Join(work, "chat-passwd.jsonl")
	if err := os.Symlink(fakePasswd, symPasswd); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:        backupRoot,
		OwnedByMe:         true,
		Metadata:          Metadata{Name: "sym-passwd"},
		ConversationFiles: []string{symPasswd},
	}); err == nil {
		t.Fatal("expected SaveCellSnapshot to reject symlinked conversation file pointing to fake passwd")
	}

	// 2. Direct symlink to fake keys/cell.key disguised as benign.jsonl.
	symKey := filepath.Join(work, "benign.jsonl")
	if err := os.Symlink(secretFile, symKey); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:        backupRoot,
		OwnedByMe:         true,
		Metadata:          Metadata{Name: "sym-key"},
		ConversationFiles: []string{symKey},
	}); err == nil {
		t.Fatal("expected SaveCellSnapshot to reject symlink pointing to keys/cell.key")
	}

	// 3. Symlinked parent directory containing a regular file.
	symParent := filepath.Join(work, "linked-parent")
	if err := os.Symlink(outer, symParent); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:        backupRoot,
		OwnedByMe:         true,
		Metadata:          Metadata{Name: "sym-parent"},
		ConversationFiles: []string{filepath.Join(symParent, "fake_passwd")},
	}); err == nil {
		t.Fatal("expected SaveCellSnapshot to reject file inside symlinked parent directory")
	}

	// 4. Hardlink (nlink > 1) to fake keys/cell.key disguised as chat.jsonl.
	hardlink := filepath.Join(work, "hardlinked-chat.jsonl")
	if err := os.Link(secretFile, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:        backupRoot,
		OwnedByMe:         true,
		Metadata:          Metadata{Name: "hardlink"},
		ConversationFiles: []string{hardlink},
	}); err == nil {
		t.Fatal("expected SaveCellSnapshot to reject hardlinked (nlink > 1) source file")
	}

	// 5. SourceDirs containing symlinked file, symlinked subdir, and hardlinked file must skip all of them.
	srcDir := filepath.Join(work, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(srcDir, "sym.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outer, filepath.Join(srcDir, "symdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secretFile, filepath.Join(srcDir, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "safe.txt"), []byte("hello world"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot: backupRoot,
		OwnedByMe:  true,
		Metadata:   Metadata{Name: "mixed-src"},
		SourceDirs: []string{srcDir},
	})
	if err != nil {
		t.Fatalf("unexpected error for mixed SourceDir: %v", err)
	}
	if len(res.Manifest.Files) != 1 || res.Manifest.Files[0].RelPath != "files/safe.txt" {
		t.Fatalf("expected only files/safe.txt to be copied, got %+v", res.Manifest.Files)
	}

	// 6. Symlinked BackupRoot must be rejected.
	symBackupRoot := filepath.Join(work, "sym-backups")
	if err := os.Symlink(outer, symBackupRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveCellSnapshot(CellSnapshotRequest{
		BackupRoot:    symBackupRoot,
		OwnedByMe:     true,
		Metadata:      Metadata{Name: "sym-root"},
		InlineHistory: []byte("hello"),
	}); err == nil {
		t.Fatal("expected SaveCellSnapshot to reject symlinked BackupRoot")
	}
}

func TestT13_5_DiscoverRejectsSymlinksParentSymlinksHardlinksAndTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/hardlink attack test")
	}
	outer, secretFile := createFakeSecretFile(t)
	home := t.TempDir()
	env := func(k string) string {
		if k == "HOME" {
			return home
		}
		return ""
	}

	// Claude: symlinked project dir pointing to outer/keys (with a regular .jsonl inside) + hardlink
	claudeProjRoot := filepath.Join(home, ".claude", "projects")
	if err := os.MkdirAll(claudeProjRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	projKey := claudeProjectNonAlnumRe.ReplaceAllString("/work/app", "-")
	if err := os.Symlink(outer, filepath.Join(claudeProjRoot, projKey)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outer, "sess-1.jsonl"), []byte(`{"role":"user","text":"hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverConversationFiles(ProgramClaudeCode, "sess-1", "/work/app", env); len(got) != 0 {
		t.Fatalf("expected Claude discovery to reject symlinked project dir, got %v", got)
	}

	// Claude: hardlinked session file in a real project dir
	realProj := filepath.Join(claudeProjRoot, "real-proj")
	if err := os.MkdirAll(realProj, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secretFile, filepath.Join(realProj, "sess-hard.jsonl")); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverConversationFiles(ProgramClaudeCode, "sess-hard", "", env); len(got) != 0 {
		t.Fatalf("expected Claude discovery to reject hardlinked file, got %v", got)
	}

	// Codex: session_index.jsonl with Windows backslash traversal and symlinked subdir
	codexRoot := filepath.Join(home, ".codex")
	codexSessions := filepath.Join(codexRoot, "sessions")
	if err := os.MkdirAll(codexSessions, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideRollout := filepath.Join(codexRoot, "rollout-escape.jsonl")
	if err := os.WriteFile(outsideRollout, []byte(`{"type":"session_meta","payload":{"id":"escape"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	idxContent := `{"id":"win-trav","path":"sessions\\..\\rollout-escape.jsonl"}` + "\n" +
		`{"id":"posix-trav","path":"sessions/../rollout-escape.jsonl"}` + "\n"
	if err := os.WriteFile(filepath.Join(codexRoot, "session_index.jsonl"), []byte(idxContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverConversationFiles(ProgramCodex, "win-trav", "", env); len(got) != 0 {
		t.Fatalf("expected Codex discovery to reject backslash traversal, got %v", got)
	}
	if got := DiscoverConversationFiles(ProgramCodex, "posix-trav", "", env); len(got) != 0 {
		t.Fatalf("expected Codex discovery to reject POSIX traversal, got %v", got)
	}

	// Grok: symlinked encoded-cwd dir
	grokSessions := filepath.Join(home, ".grok", "sessions")
	if err := os.MkdirAll(grokSessions, 0o700); err != nil {
		t.Fatal(err)
	}
	grokOuterSess := filepath.Join(outer, "grok-sid")
	if err := os.MkdirAll(grokOuterSess, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(grokOuterSess, "updates.jsonl"), []byte(`{"role":"user","text":"x"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enc := grokEncodedCwdCandidates("/work/grok")[0]
	if err := os.Symlink(outer, filepath.Join(grokSessions, enc)); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverConversationFiles(ProgramGrok, "grok-sid", "/work/grok", env); len(got) != 0 {
		t.Fatalf("expected Grok discovery to reject symlinked cwd dir, got %v", got)
	}
}

func TestT13_5_ResilienceTarAndStreamTraversalAndSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/hardlink attack test")
	}
	outer, secretFile := createFakeSecretFile(t)
	dstDir := t.TempDir()

	// 1. StreamTransfer path traversal (POSIX & Windows backslash & reserved names)
	badNames := []string{
		"../../evil.snap",
		`..\..\evil.snap`,
		"/etc/passwd",
		`\Windows\System32\evil`,
		"sub/nested.snap",
		"C:evil.snap",
		"CON.snap",
		"bad\x00name.snap",
	}
	for _, name := range badNames {
		_, err := StreamTransfer(context.Background(), strings.NewReader("payload"), dstDir, name, TransferOptions{SkipSpaceCheck: true})
		if err == nil {
			t.Fatalf("expected StreamTransfer to reject unsafe finalName %q", name)
		}
	}

	// 2. StreamTransfer into symlinked dstDir
	symDst := filepath.Join(dstDir, "sym-dst")
	if err := os.Symlink(outer, symDst); err != nil {
		t.Fatal(err)
	}
	if _, err := StreamTransfer(context.Background(), strings.NewReader("payload"), symDst, "ok.snap", TransferOptions{SkipSpaceCheck: true}); err == nil {
		t.Fatal("expected StreamTransfer to reject symlinked dstDir")
	}

	// 3. StreamPackTar path traversal (POSIX & Windows backslash & absolute & drive)
	badTarNames := []string{
		"../../etc/passwd",
		`..\..\Windows\evil.txt`,
		"/etc/passwd",
		`C:\evil.txt`,
		"a/../../b.txt",
		"NUL",
		"a\x00b",
	}
	for _, tn := range badTarNames {
		var buf bytes.Buffer
		_, err := StreamPackTar(context.Background(), []StreamEntry{
			{Name: tn, Size: 4, Reader: strings.NewReader("test")},
		}, &buf, 1024)
		if err == nil {
			t.Fatalf("expected StreamPackTar to reject unsafe tar entry %q", tn)
		}
	}

	// 4. SaveWithConflictProtection filename traversal
	catDir := t.TempDir()
	for _, bad := range []string{"../../escape.snap", `..\..\escape.snap`, "sub/file.snap"} {
		_, err := SaveWithConflictProtection(context.Background(), catDir, SaveRecord{
			CellID:       "cell1",
			ComputerName: "host1",
			FileName:     bad,
		}, strings.NewReader("hello"), TransferOptions{SkipSpaceCheck: true})
		if err == nil {
			t.Fatalf("expected SaveWithConflictProtection to reject FileName %q", bad)
		}
	}

	// 5. LoadCatalog rejects symlinked or hardlinked catalog.json
	symCatDir := t.TempDir()
	if err := os.Symlink(secretFile, filepath.Join(symCatDir, "catalog.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(symCatDir); err == nil {
		t.Fatal("expected LoadCatalog to reject symlinked catalog.json")
	}

	hardCatDir := t.TempDir()
	if err := os.Link(secretFile, filepath.Join(hardCatDir, "catalog.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCatalog(hardCatDir); err == nil {
		t.Fatal("expected LoadCatalog to reject hardlinked catalog.json")
	}

	// 6. ResolveTargetFolder rejects symlinked folders
	symFolder := filepath.Join(dstDir, "sym-folder")
	if err := os.Symlink(outer, symFolder); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveTargetFolder(symFolder, FolderChoicePrompt, ""); err == nil {
		t.Fatal("expected ResolveTargetFolder to reject symlinked originalPath")
	}
	if _, err := ResolveTargetFolder(filepath.Join(dstDir, "missing"), FolderChoicePickOther, symFolder); err == nil {
		t.Fatal("expected ResolveTargetFolder to reject symlinked alternatePath")
	}
}

func TestT13_5_CatalogAndHarnessRestoreRejectSymlinksAndHardlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/hardlink attack test")
	}
	outer, secretFile := createFakeSecretFile(t)

	// 1. LoadTurnsFromSnapshot rejects hardlinked file
	work := t.TempDir()
	hardSnap := filepath.Join(work, "hard.jsonl")
	if err := os.Link(secretFile, hardSnap); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTurnsFromSnapshot(hardSnap); err == nil {
		t.Fatal("expected LoadTurnsFromSnapshot to reject hardlinked file")
	}

	// 2. RestoreSession rejects symlinked harness parent dir
	claudeRoot := filepath.Join(work, "claude")
	if err := os.MkdirAll(claudeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outer, filepath.Join(claudeRoot, "projects")); err != nil {
		t.Fatal(err)
	}
	_, err := RestoreSession(RestoreRequest{
		Item:          SavedItem{Name: "test", Program: ProgramClaudeCode},
		TargetProgram: ProgramClaudeCode,
		Mode:          RestoreModeProgram,
		Turns:         []ConversationTurn{{Role: "user", Text: "hello"}},
		WorkDir:       "/work/app",
		Paths:         HarnessPaths{ClaudeDir: claudeRoot},
		Now:           func() time.Time { return time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC) },
	})
	if err == nil {
		t.Fatal("expected RestoreSession to reject symlinked projects directory")
	}

	// 3. Catalog.Delete must NOT delete a file through a symlinked directory inside snapshots/
	catRoot := filepath.Join(work, "saved-sessions")
	cat := NewCatalog(catRoot)
	if err := os.MkdirAll(cat.SnapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outer, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	symSub := filepath.Join(cat.SnapshotsDir(), "escape")
	if err := os.Symlink(outer, symSub); err != nil {
		t.Fatal(err)
	}
	item, err := cat.Upsert(SavedItem{
		ID:           "item-sym-del",
		Name:         "sym-del",
		Kind:         KindSession,
		Program:      ProgramClaudeCode,
		SnapshotPath: filepath.Join(symSub, "victim.txt"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cat.Delete(item.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("Catalog.Delete followed symlinked dir and deleted outside file: %v", err)
	}

	// 4. LoadAutoSavePrefs ignores symlink/hardlink; SaveAutoSavePrefs rejects symlinked dir
	prefsDir := filepath.Join(work, "prefs")
	if err := os.MkdirAll(prefsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	enabledFile := filepath.Join(outer, "enabled.json")
	if err := os.WriteFile(enabledFile, []byte(`{"enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(enabledFile, filepath.Join(prefsDir, AutoSavePrefsFilename)); err != nil {
		t.Fatal(err)
	}
	if LoadAutoSavePrefs(prefsDir).Enabled {
		t.Fatal("expected LoadAutoSavePrefs to refuse hardlinked prefs file")
	}
	symPrefsDir := filepath.Join(work, "sym-prefs")
	if err := os.Symlink(outer, symPrefsDir); err != nil {
		t.Fatal(err)
	}
	if err := SaveAutoSavePrefs(symPrefsDir, AutoSavePrefs{Enabled: true}); err == nil {
		t.Fatal("expected SaveAutoSavePrefs to reject symlinked prefsDir")
	}
}

func TestT13_5_InternalBackupRejectsSymlinksHardlinksAndTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/hardlink attack test")
	}
	outer, secretFile := createFakeSecretFile(t)
	work := t.TempDir()
	storeDir := filepath.Join(work, "backups")

	// 1. backup.Create rejects symlinked SourceFile
	symSrc := filepath.Join(work, "chat.jsonl")
	if err := os.Symlink(secretFile, symSrc); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Create(backup.CreateOptions{
		StoreDir:   storeDir,
		SourceFile: symSrc,
	}); err == nil {
		t.Fatal("expected backup.Create to reject symlinked SourceFile")
	}

	// 2. backup.Create rejects hardlinked SourceFile
	hardSrc := filepath.Join(work, "hard.jsonl")
	if err := os.Link(secretFile, hardSrc); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Create(backup.CreateOptions{
		StoreDir:   storeDir,
		SourceFile: hardSrc,
	}); err == nil {
		t.Fatal("expected backup.Create to reject hardlinked SourceFile")
	}

	// 3. backup.Create rejects SourceFile inside symlinked parent dir
	symParent := filepath.Join(work, "symparent")
	if err := os.Symlink(outer, symParent); err != nil {
		t.Fatal(err)
	}
	plainInOuter := filepath.Join(outer, "plain.jsonl")
	if err := os.WriteFile(plainInOuter, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Create(backup.CreateOptions{
		StoreDir:   storeDir,
		SourceFile: filepath.Join(symParent, "plain.jsonl"),
	}); err == nil {
		t.Fatal("expected backup.Create to reject SourceFile inside symlinked parent dir")
	}

	// 4. backup.ValidateRelPath rejects POSIX, Windows backslash, drive, and secret dir segments
	for _, bad := range []string{"../../evil", `..\..\evil`, `C:\evil`, "keys/chat.txt", "a\x00b", "CON.txt"} {
		if _, err := backup.ValidateRelPath(bad); err == nil {
			t.Fatalf("expected backup.ValidateRelPath to reject %q", bad)
		}
	}

	// 5. backup.Restore rejects a link where the file goes
	snap := backup.Snapshot{
		Schema:  backup.SchemaVersion,
		ID:      "snap-1",
		Name:    "test",
		Kind:    "chat",
		Program: "claude-code",
		Files: []backup.SnapshotFile{
			{RelPath: "sub/chat.jsonl", Content: "hello", Size: 5},
		},
	}
	rawSnap, _ := json.Marshal(snap)
	snapFile := filepath.Join(work, "snap-1"+backup.FileSuffix)
	if err := os.WriteFile(snapFile, rawSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	destDir := filepath.Join(work, "restore-dest")
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outer, "chat.jsonl"), filepath.Join(destDir, "restored-1-chat.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Restore(backup.RestoreOptions{
		StoreDir: storeDir,
		IDOrFile: snapFile,
		DestDir:  destDir,
		Yes:      true,
	}); err == nil {
		t.Fatal("expected backup.Restore to reject a link where the file goes")
	}
	if _, err := os.Stat(filepath.Join(outer, "chat.jsonl")); err == nil {
		t.Fatal("backup.Restore wrote through the link into the outer directory!")
	}
}
