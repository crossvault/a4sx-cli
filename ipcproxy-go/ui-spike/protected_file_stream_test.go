package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestProtectedFileRefusesOversizedBeforeWriting(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	t.Parallel()

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "big-chat.jsonl")
	const fileSize = 2 * 1024 * 1024 // 2 MiB
	if err := os.WriteFile(srcFile, make([]byte, fileSize), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(tmp, "should-not-exist", "out.a4sx-backup")

	u := &UI{
		prefsDir: filepath.Join(tmp, "prefs"),
		snap: &status.Snapshot{
			Host: "win-host",
			Me:   map[string]any{"account_id": "acct-alice"},
			Sessions: []status.Session{
				{
					SessionID: "sess-big-refuse",
					Name:      "Huge chat",
					Harness:   "Claude Code",
					Live:      true,
					Cwd:       tmp,
				},
			},
		},
	}
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{srcFile} }
	u.saveActionState().maxProtectedFileBytes = 1 << 20 // 1 MiB test limit

	res := u.SaveProtectedFile("chat", "sess-big-refuse", "strong-passphrase-1", outPath)
	if res.OK {
		t.Fatalf("expected refusal when file exceeds limit, got %+v", res)
	}
	wantSub1 := "2 MB"
	wantSub2 := "1 MB"
	if !strings.Contains(res.Error, wantSub1) || !strings.Contains(res.Error, wantSub2) {
		t.Fatalf("expected clear refusal sentence naming size (%q) and limit (%q), got %q", wantSub1, wantSub2, res.Error)
	}
	if _, err := os.Stat(filepath.Dir(outPath)); !os.IsNotExist(err) {
		t.Fatalf("expected no output folder or file to be created on refusal, got stat err=%v", err)
	}
	if _, err := os.Stat(outPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("expected no temp file to be created on refusal, got stat err=%v", err)
	}

	// Verify exact 2 GiB sentence formatting matches owner/reviewer expectation.
	msg := sessionbackup.FormatLocalCopyTooLargeError(int64(23*(1<<30)/10), sessionbackup.MaxLocalSavedCopyBytes)
	want := "This chat is 2.3 GB, which exceeds the 2 GB limit for local saved copies."
	if msg != want {
		t.Fatalf("FormatLocalCopyTooLargeError = %q, want %q", msg, want)
	}
	if sessionbackup.MaxLocalSavedCopyBytes != 2<<30 {
		t.Fatalf("MaxLocalSavedCopyBytes = %d, want %d", sessionbackup.MaxLocalSavedCopyBytes, 2<<30)
	}
	if sessionbackup.MaxServerSnapshotBytes != 100*1000*1000 {
		t.Fatalf("MaxServerSnapshotBytes = %d, want 100000000", sessionbackup.MaxServerSnapshotBytes)
	}
}

func TestProtectedFileLegacyV1StillDecrypts(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	const filePass = "legacy-pass-2026"
	rawJSON := []byte(`{"format":"a4sx.protected-file/1","kind":"session","saved_at":"2026-12-26T00:00:00Z","metadata":{"name":"Legacy chat","cwd":"/home/bob/work"},"files":[{"path":"chat.jsonl","content":"{\"role\":\"user\",\"text\":\"hello legacy\"}\n"}]}`)
	enc, err := encryptProtectedFilePayload(rawJSON, filePass)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(tmp, "legacy.a4sx-backup")
	if err := os.WriteFile(p, enc, 0o600); err != nil {
		t.Fatal(err)
	}

	var got []byte
	meta, err := decryptProtectedFileStream(p, filePass, func(origPath string, _ int64, r io.Reader) error {
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		got = b
		return nil
	})
	if err != nil {
		t.Fatalf("legacy v1 decrypt failed: %v", err)
	}
	if meta.Metadata.Name != "Legacy chat" {
		t.Fatalf("unexpected metadata: %+v", meta.Metadata)
	}
	if !strings.Contains(string(got), "hello legacy") {
		t.Fatalf("unexpected content: %q", string(got))
	}
}

func TestProtectedFile500MBRoundTrip(t *testing.T) {
	const runEnv = "G15C_RUN_500MB_TEST"
	if os.Getenv(runEnv) != "1" {
		t.Skip("set G15C_RUN_500MB_TEST=1 to run 500 MB round-trip verification")
	}

	baseDir := `D:\t\g15c`
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", baseDir, err)
	}
	defer func() {
		_ = os.RemoveAll(baseDir)
	}()

	const targetBytes = int64(500 * 1024 * 1024) // 500 MiB
	srcPath := filepath.Join(baseDir, "chat-500mb.jsonl")
	bakPath := filepath.Join(baseDir, "chat-500mb.a4sx-backup")

	// Write synthetic 500 MiB JSONL with varied non-trivial lines and compute source SHA-256 while writing.
	srcHash := sha256.New()
	f, err := os.OpenFile(srcPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	mw := io.MultiWriter(f, srcHash)
	var written int64
	lineIdx := 0
	// Build a deterministic 4 KiB block pattern per line index so compression is realistic
	// and any byte corruption/truncation immediately mismatches SHA-256.
	pad := strings.Repeat("abcdefghij0123456789", 200)
	for written < targetBytes {
		line := fmt.Sprintf(`{"role":"assistant","idx":%d,"ts":"2026-12-27T09:00:00Z","text":"turn %d %s"}`+"\n", lineIdx, lineIdx, pad)
		rem := targetBytes - written
		if int64(len(line)) > rem {
			line = line[:rem]
		}
		if _, err := io.WriteString(mw, line); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		written += int64(len(line))
		lineIdx++
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	wantSum := hex.EncodeToString(srcHash.Sum(nil))

	u := &UI{
		prefsDir: filepath.Join(baseDir, "prefs"),
		snap: &status.Snapshot{
			Host: "win-host",
			Me:   map[string]any{"account_id": "acct-alice"},
			Sessions: []status.Session{
				{
					SessionID: "sess-500mb",
					Name:      "500MB Chat",
					Harness:   "Claude Code",
					Live:      true,
					Cwd:       baseDir,
				},
			},
		},
	}
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{srcPath} }

	runtime.GC()
	var msBefore, msAfterSave, msAfterRestore runtime.MemStats
	runtime.ReadMemStats(&msBefore)

	const pass = "500mb-roundtrip-pass-2026"
	t0 := time.Now()
	saveRes := u.SaveProtectedFile("chat", "sess-500mb", pass, bakPath)
	saveDur := time.Since(t0)
	if !saveRes.OK {
		t.Fatalf("SaveProtectedFile 500MB failed: %+v", saveRes)
	}
	runtime.GC()
	runtime.ReadMemStats(&msAfterSave)

	// Restore by streaming directly into a SHA-256 hasher (no full-file buffer in memory).
	t1 := time.Now()
	var restoredBytes int64
	gotHash := sha256.New()
	meta, err := decryptProtectedFileStream(bakPath, pass, func(origPath string, size int64, r io.Reader) error {
		if origPath == "inline-state.jsonl" {
			return nil
		}
		if origPath != srcPath {
			return fmt.Errorf("unexpected restored path %q (want %q)", origPath, srcPath)
		}
		buf := make([]byte, 256<<10)
		n, err := io.CopyBuffer(gotHash, r, buf)
		restoredBytes += n
		return err
	})
	restoreDur := time.Since(t1)
	if err != nil {
		t.Fatalf("decryptProtectedFileStream 500MB failed: %v", err)
	}
	runtime.GC()
	runtime.ReadMemStats(&msAfterRestore)

	gotSum := hex.EncodeToString(gotHash.Sum(nil))
	if restoredBytes != targetBytes {
		t.Fatalf("restored bytes = %d, want %d", restoredBytes, targetBytes)
	}
	if gotSum != wantSum {
		t.Fatalf("SHA-256 mismatch: got %s, want %s", gotSum, wantSum)
	}
	if meta.Metadata.Name != "500MB Chat" {
		t.Fatalf("unexpected metadata name: %q", meta.Metadata.Name)
	}

	fi, _ := os.Stat(bakPath)
	t.Logf("500MB ROUND-TRIP OK: srcBytes=%d backupBytes=%d restoredBytes=%d saveDur=%s restoreDur=%s sha256=%s heapBefore=%.1fMB heapAfterSave=%.1fMB heapAfterRestore=%.1fMB sys=%.1fMB",
		targetBytes, fi.Size(), restoredBytes, saveDur.Round(time.Millisecond), restoreDur.Round(time.Millisecond),
		gotSum,
		float64(msBefore.HeapAlloc)/(1<<20),
		float64(msAfterSave.HeapAlloc)/(1<<20),
		float64(msAfterRestore.HeapAlloc)/(1<<20),
		float64(msAfterRestore.Sys)/(1<<20),
	)
}

func writeFakeV2Header(t *testing.T, iters int) string {
	t.Helper()
	hdr := protectedFileV2Header{
		Format:       protectedFileFormatV2,
		KDF:          protectedFileKDF,
		Iterations:   iters,
		SaltB64:      "AAAAAAAAAAAAAAAAAAAAAA==",
		BaseNonceB64: "AAAAAAAAAAAAAAAA",
		ChunkSize:    protectedFileChunkSize,
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString(protectedFileMagicV2)
	var len4 [4]byte
	binary.BigEndian.PutUint32(len4[:], uint32(len(hb)))
	buf.Write(len4[:])
	buf.Write(hb)
	p := filepath.Join(t.TempDir(), fmt.Sprintf("iters-%d.a4sx-backup", iters))
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProtectedFileIterationsValidationAndDefault(t *testing.T) {
	if !SavedBackupUIEnabled { t.Skip("switched off in 0.1.8") }
	t.Parallel()

	if protectedFileIterations != 600000 {
		t.Fatalf("protectedFileIterations = %d, want 600000", protectedFileIterations)
	}

	// Out-of-range iterations must be rejected immediately before PBKDF2 runs.
	for _, bad := range []int{-1, 0, 1000, 99999, 5000001, 50000000} {
		p := writeFakeV2Header(t, bad)
		t0 := time.Now()
		_, err := decryptProtectedFileStream(p, "any-pass", nil)
		elapsed := time.Since(t0)
		if err == nil {
			t.Fatalf("expected error for iterations=%d, got nil", bad)
		}
		if !strings.Contains(err.Error(), "outside the allowed range") {
			t.Fatalf("unexpected error for iterations=%d: %v", bad, err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("iterations=%d took %s (looks like PBKDF2 ran instead of early rejection)", bad, elapsed)
		}
	}

	// New v2 file header must write 600,000 iterations.
	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "chat.jsonl")
	if err := os.WriteFile(srcFile, []byte(`{"role":"user","text":"hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bakPath := filepath.Join(tmp, "out.a4sx-backup")
	preexistingTmp := bakPath + ".tmp"
	if err := os.WriteFile(preexistingTmp, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}

	u := &UI{
		prefsDir: filepath.Join(tmp, "prefs"),
		snap: &status.Snapshot{
			Host: "win-host",
			Me:   map[string]any{"account_id": "acct-alice"},
			Sessions: []status.Session{
				{SessionID: "sess-iters", Name: "Iter check", Harness: "Claude Code", Live: true, Cwd: tmp},
			},
		},
	}
	u.saveActionState().historyFilesFn = func(_, _, _ string) []string { return []string{srcFile} }

	res := u.SaveProtectedFile("chat", "sess-iters", "strong-pass-600k", bakPath)
	if !res.OK {
		t.Fatalf("SaveProtectedFile failed: %+v", res)
	}
	// Item (e): SaveProtectedFile must never overwrite a pre-existing dest+".tmp" file.
	gotTmp, err := os.ReadFile(preexistingTmp)
	if err != nil || string(gotTmp) != "keep-me" {
		t.Fatalf("pre-existing .tmp file was modified or removed: content=%q err=%v", string(gotTmp), err)
	}

	// Inspect v2 header iterations.
	f, err := os.Open(bakPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	magic := make([]byte, len(protectedFileMagicV2))
	if _, err := io.ReadFull(f, magic); err != nil {
		t.Fatal(err)
	}
	var len4 [4]byte
	if _, err := io.ReadFull(f, len4[:]); err != nil {
		t.Fatal(err)
	}
	hb := make([]byte, binary.BigEndian.Uint32(len4[:]))
	if _, err := io.ReadFull(f, hb); err != nil {
		t.Fatal(err)
	}
	var hdr protectedFileV2Header
	if err := json.Unmarshal(hb, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr.Iterations != 600000 {
		t.Fatalf("v2 header iterations = %d, want 600000", hdr.Iterations)
	}

	// Item (b): RestoreProtectedFile extracts safely into a new private folder and cleans up on wrong password.
	restoreRoot := filepath.Join(tmp, "restored")
	badRestore := u.restoreProtectedFile(bakPath, "wrong-password", restoreRoot)
	if badRestore.OK {
		t.Fatalf("expected wrong password restore to fail, got %+v", badRestore)
	}
	if entries, err := os.ReadDir(restoreRoot); err == nil && len(entries) != 0 {
		t.Fatalf("failed restore left temp files behind: %+v", entries)
	}

	okRestore := u.restoreProtectedFile(bakPath, "strong-pass-600k", restoreRoot)
	if !okRestore.OK || len(okRestore.Files) == 0 {
		t.Fatalf("RestoreProtectedFile failed: %+v", okRestore)
	}
	if !strings.HasPrefix(okRestore.OutputDir, restoreRoot) {
		t.Fatalf("restore output dir %q escaped restoreRoot %q", okRestore.OutputDir, restoreRoot)
	}
	for _, fn := range okRestore.Files {
		if strings.Contains(fn, "/") || strings.Contains(fn, `\`) || strings.Contains(fn, "..") {
			t.Fatalf("unsafe extracted filename: %q", fn)
		}
	}

	// Check sanitizeProtectedExtractName strips traversal and absolute Windows/POSIX paths.
	for in, want := range map[string]string{
		`C:\Users\alice\evil.jsonl`: "evil.jsonl",
		`/etc/passwd`:               "passwd",
		`../../escape.jsonl`:        "escape.jsonl",
		`..`:                        "recovered-file",
		``:                          "recovered-file",
	} {
		if got := sanitizeProtectedExtractName(in); got != want {
			t.Errorf("sanitizeProtectedExtractName(%q) = %q, want %q", in, got, want)
		}
	}
}
