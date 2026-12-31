package sessionbackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// assertNoStagingLeftovers fails the test if any hidden staging temp files or
// directories remain inside dir.
func assertNoStagingLeftovers(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover staging artifact found in %s: %s", dir, e.Name())
		}
	}
}

type fakeSpaceChecker struct {
	avail uint64
	err   error
}

func (f fakeSpaceChecker) AvailableBytes(string) (uint64, error) {
	return f.avail, f.err
}

type failingWriter struct {
	dst       io.Writer
	failAfter int64
	written   int64
	err       error
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.written >= w.failAfter {
		return 0, w.err
	}
	rem := w.failAfter - w.written
	if int64(len(p)) > rem {
		n, err := w.dst.Write(p[:rem])
		w.written += int64(n)
		if err != nil {
			return n, err
		}
		return n, w.err
	}
	n, err := w.dst.Write(p)
	w.written += int64(n)
	return n, err
}

type failingReader struct {
	data      []byte
	offset    int
	failAfter int
	err       error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.offset >= r.failAfter {
		return 0, r.err
	}
	rem := r.failAfter - r.offset
	if len(p) > rem {
		p = p[:rem]
	}
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}

// ---------------------------------------------------------------------------
// Scenario 1: No room (disk full / ENOSPC)
// ---------------------------------------------------------------------------

func TestScenario1_NoRoom_PreFlightAndMidWriteENOSPC(t *testing.T) {
	t.Run("preflight_insufficient_space_leaves_zero_files", func(t *testing.T) {
		dstDir := t.TempDir()
		payload := bytes.Repeat([]byte("a"), 16*1024)

		_, err := StreamTransfer(context.Background(), bytes.NewReader(payload), dstDir, "session.snap", TransferOptions{
			ExpectedBytes:    int64(len(payload)),
			SpaceMarginBytes: 1024,
			SpaceChecker:     fakeSpaceChecker{avail: 4096},
		})
		if err == nil {
			t.Fatalf("expected FailureNoRoom error, got nil")
		}
		var fe *FailureError
		if !errors.As(err, &fe) || fe.Kind != FailureNoRoom {
			t.Fatalf("expected *FailureError with Kind=%s, got %T (%v)", FailureNoRoom, err, err)
		}
		if !strings.Contains(fe.Message, "Not enough free space on this drive") {
			t.Fatalf("unexpected human message: %q", fe.Message)
		}
		entries, err := os.ReadDir(dstDir)
		if err != nil {
			t.Fatalf("readdir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected zero files in dstDir, found %d", len(entries))
		}
	})

	t.Run("mid_write_ENOSPC_cleans_up_temp_and_preserves_existing", func(t *testing.T) {
		dstDir := t.TempDir()
		existingPath := filepath.Join(dstDir, "session.snap")
		originalBytes := []byte("previous-good-snapshot")
		if err := os.WriteFile(existingPath, originalBytes, 0o600); err != nil {
			t.Fatalf("seed existing file: %v", err)
		}

		payload := bytes.Repeat([]byte("x"), 128*1024)
		_, err := StreamTransfer(context.Background(), bytes.NewReader(payload), dstDir, "session.snap", TransferOptions{
			ExpectedBytes:  int64(len(payload)),
			SkipSpaceCheck: true,
			ChunkSize:      8 * 1024,
			WrapWriter: func(w io.Writer) io.Writer {
				return &failingWriter{dst: w, failAfter: 24 * 1024, err: syscall.ENOSPC}
			},
		})
		if err == nil {
			t.Fatalf("expected ENOSPC failure, got nil")
		}
		var fe *FailureError
		if !errors.As(err, &fe) || fe.Kind != FailureNoRoom {
			t.Fatalf("expected FailureNoRoom, got %T (%v)", err, err)
		}
		if !strings.Contains(fe.Message, "Not enough free space on this drive") {
			t.Fatalf("unexpected human message: %q", fe.Message)
		}
		assertNoStagingLeftovers(t, dstDir)

		got, err := os.ReadFile(existingPath)
		if err != nil {
			t.Fatalf("read existing file: %v", err)
		}
		if !bytes.Equal(got, originalBytes) {
			t.Fatalf("existing file was modified on ENOSPC failure")
		}
	})
}

// ---------------------------------------------------------------------------
// Scenario 2: Connection gone halfway (mid-transfer EOF / timeout / reset)
// ---------------------------------------------------------------------------

func TestScenario2_ConnectionGoneHalfway(t *testing.T) {
	payload := bytes.Repeat([]byte("hello-session-data-"), 4096) // ~76 KiB
	sum := sha256.Sum256(payload)
	goodHash := hex.EncodeToString(sum[:])

	cases := []struct {
		name         string
		makeReader   func() io.Reader
		ctxFn        func() (context.Context, context.CancelFunc)
		expectedLen  int64
		expectedHash string
		wantKind     FailureKind
		wantSubstr   string
	}{
		{
			name: "unexpected_eof_halfway",
			makeReader: func() io.Reader {
				return &failingReader{data: payload, failAfter: len(payload) / 2, err: io.ErrUnexpectedEOF}
			},
			expectedLen:  int64(len(payload)),
			expectedHash: goodHash,
			wantKind:     FailureConnectionLost,
			wantSubstr:   "connection dropped before the transfer finished",
		},
		{
			name: "connection_reset_halfway",
			makeReader: func() io.Reader {
				return &failingReader{data: payload, failAfter: len(payload) / 3, err: syscall.ECONNRESET}
			},
			expectedLen:  int64(len(payload)),
			expectedHash: goodHash,
			wantKind:     FailureConnectionLost,
			wantSubstr:   "connection dropped before the transfer finished",
		},
		{
			name: "timeout_mid_transfer",
			makeReader: func() io.Reader {
				return &failingReader{data: payload, failAfter: len(payload) / 4, err: context.DeadlineExceeded}
			},
			expectedLen:  int64(len(payload)),
			expectedHash: goodHash,
			wantKind:     FailureConnectionLost,
			wantSubstr:   "connection dropped before the transfer finished",
		},
		{
			name: "truncated_clean_eof",
			makeReader: func() io.Reader {
				return bytes.NewReader(payload[:len(payload)/2])
			},
			expectedLen:  int64(len(payload)),
			expectedHash: goodHash,
			wantKind:     FailureConnectionLost,
			wantSubstr:   "connection dropped before the transfer finished",
		},
		{
			name: "checksum_mismatch_corrupt_stream",
			makeReader: func() io.Reader {
				corrupt := append([]byte(nil), payload...)
				corrupt[len(corrupt)/2] ^= 0xff
				return bytes.NewReader(corrupt)
			},
			expectedLen:  int64(len(payload)),
			expectedHash: goodHash,
			wantKind:     FailureChecksumInvalid,
			wantSubstr:   "did not arrive intact",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dstDir := t.TempDir()
			ctx := context.Background()
			if tc.ctxFn != nil {
				var cancel context.CancelFunc
				ctx, cancel = tc.ctxFn()
				defer cancel()
			}

			_, err := StreamTransfer(ctx, tc.makeReader(), dstDir, "incoming.snap", TransferOptions{
				ChunkSize:      4 * 1024,
				ExpectedBytes:  tc.expectedLen,
				ExpectedSHA256: tc.expectedHash,
				SkipSpaceCheck: true,
			})
			if err == nil {
				t.Fatalf("expected failure, got nil")
			}
			var fe *FailureError
			if !errors.As(err, &fe) || fe.Kind != tc.wantKind {
				t.Fatalf("expected FailureError kind=%s, got %T (%v)", tc.wantKind, err, err)
			}
			if !strings.Contains(strings.ToLower(fe.Message), strings.ToLower(tc.wantSubstr)) {
				t.Fatalf("message %q does not contain %q", fe.Message, tc.wantSubstr)
			}
			assertNoStagingLeftovers(t, dstDir)
			if _, statErr := os.Stat(filepath.Join(dstDir, "incoming.snap")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("corrupt or partial target file should not exist, stat err=%v", statErr)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Scenario 3: 480 MB large session (streaming chunked copy/hash/pack, bounded RAM)
// ---------------------------------------------------------------------------

// patternStreamReader generates a deterministic N-byte stream on the fly with
// zero large allocations.
type patternStreamReader struct {
	remaining int64
	pos       int64
}

func (p *patternStreamReader) Read(buf []byte) (int, error) {
	if p.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(buf)
	if int64(n) > p.remaining {
		n = int(p.remaining)
	}
	// Fill quickly with a deterministic non-zero repeating byte per chunk so
	// SHA-256 hashes real data while keeping CPU cost tiny.
	b := byte((p.pos / 4096) & 0xff)
	for i := 0; i < n; i += 64 {
		buf[i] = b
	}
	p.remaining -= int64(n)
	p.pos += int64(n)
	return n, nil
}

func TestScenario3_LargeSession480MB_StreamingBoundedRAM(t *testing.T) {
	const size480MB int64 = 480 * 1024 * 1024 // 503,316,480 bytes

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	var progressCalls int
	var lastProgress int64

	res, err := StreamTransferToWriter(
		context.Background(),
		&patternStreamReader{remaining: size480MB},
		io.Discard,
		TransferOptions{
			ChunkSize:     DefaultChunkSize,
			ExpectedBytes: size480MB,
			OnProgress: func(written int64) {
				progressCalls++
				lastProgress = written
			},
		},
	)
	if err != nil {
		t.Fatalf("480 MB streaming transfer failed: %v", err)
	}
	if res.BytesWritten != size480MB {
		t.Fatalf("expected %d bytes written, got %d", size480MB, res.BytesWritten)
	}
	if lastProgress != size480MB || progressCalls < 1000 {
		t.Fatalf("unexpected progress tracking: calls=%d last=%d", progressCalls, lastProgress)
	}
	if len(res.SHA256) != 64 {
		t.Fatalf("expected 64-char hex sha256, got %q", res.SHA256)
	}

	// Verify streaming tar packing of a 480 MB entry also stays constant-RAM.
	tarRes, err := StreamPackTar(
		context.Background(),
		[]StreamEntry{
			{
				Name:   "conversation.jsonl",
				Size:   size480MB,
				Mode:   0o600,
				Reader: &patternStreamReader{remaining: size480MB},
			},
		},
		io.Discard,
		DefaultChunkSize,
	)
	if err != nil {
		t.Fatalf("480 MB streaming tar pack failed: %v", err)
	}
	if tarRes.BytesWritten < size480MB {
		t.Fatalf("expected tar archive >= %d bytes, got %d", size480MB, tarRes.BytesWritten)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	// Live heap delta must remain tiny (<< 480 MB). Allow a generous 32 MiB
	// ceiling for Go runtime/test overhead while still proving we never buffered
	// 480 MB in memory.
	const maxHeapDelta = 32 * 1024 * 1024
	if after.HeapAlloc > before.HeapAlloc && (after.HeapAlloc-before.HeapAlloc) > maxHeapDelta {
		t.Fatalf("heap grew by %s during 480 MB stream (limit %s)",
			FormatBytes(after.HeapAlloc-before.HeapAlloc), FormatBytes(maxHeapDelta))
	}

	// Also verify end-to-end atomic file write + rename for a multi-MB payload on disk.
	dstDir := t.TempDir()
	const diskSize int64 = 4 * 1024 * 1024
	diskRes, err := StreamTransfer(
		context.Background(),
		&patternStreamReader{remaining: diskSize},
		dstDir,
		"large.snap",
		TransferOptions{
			ChunkSize:     DefaultChunkSize,
			ExpectedBytes: diskSize,
		},
	)
	if err != nil {
		t.Fatalf("atomic disk stream failed: %v", err)
	}
	if diskRes.BytesWritten != diskSize {
		t.Fatalf("expected %d bytes on disk, got %d", diskSize, diskRes.BytesWritten)
	}
	assertNoStagingLeftovers(t, dstDir)
}

// ---------------------------------------------------------------------------
// Scenario 4: Another version of the program (schema/format version mismatch)
// ---------------------------------------------------------------------------

func TestScenario4_VersionMismatchNegotiation(t *testing.T) {
	policy := VersionPolicy{
		Current:         2,
		MinSupported:    1,
		MaxForwardDelta: 5,
		CurrentAppLabel: "a4sx 2.0",
	}

	t.Run("exact_version_full_restore", func(t *testing.T) {
		dec, err := GuardSnapshotRestore(SnapshotHeader{FormatVersion: 2, AppVersion: "a4sx 2.0"}, policy)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
		if dec.Mode != VersionModeFull || !dec.CanRestore || dec.ReadOnly || dec.Warning != "" {
			t.Fatalf("unexpected decision: %+v", dec)
		}
	})

	t.Run("older_supported_version_warns_and_allows_safe_restore", func(t *testing.T) {
		dec, err := GuardSnapshotRestore(SnapshotHeader{FormatVersion: 1, AppVersion: "a4sx 1.0"}, policy)
		if err != nil {
			t.Fatalf("expected older supported version to be restorable, got %v", err)
		}
		if dec.Mode != VersionModeMigrateSuggested || !dec.CanRestore {
			t.Fatalf("unexpected decision: %+v", dec)
		}
		if !strings.Contains(dec.Warning, "older version of the app") || !strings.Contains(dec.Warning, "without changing your original save") {
			t.Fatalf("unexpected warning: %q", dec.Warning)
		}
	})

	t.Run("newer_version_readonly_fallback_no_corruption", func(t *testing.T) {
		dir := t.TempDir()
		snapPath := filepath.Join(dir, "future.snap")
		raw := []byte(`{"format_version":4,"app_version":"a4sx 4.0"}`)
		if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}

		dec, err := GuardSnapshotRestore(SnapshotHeader{FormatVersion: 4, AppVersion: "a4sx 4.0"}, policy)
		if err == nil {
			t.Fatalf("expected FailureVersionMismatch error for newer snapshot")
		}
		var fe *FailureError
		if !errors.As(err, &fe) || fe.Kind != FailureVersionMismatch {
			t.Fatalf("expected FailureVersionMismatch, got %T (%v)", err, err)
		}
		if dec.Mode != VersionModeReadOnlyFallback || dec.CanRestore || !dec.ReadOnly || dec.CanWrite {
			t.Fatalf("expected read-only fallback, got %+v", dec)
		}
		if !strings.Contains(fe.Message, "newer version of the app") || !strings.Contains(fe.Message, "read-only") {
			t.Fatalf("unexpected message: %q", fe.Message)
		}
		after, _ := os.ReadFile(snapPath)
		if !bytes.Equal(after, raw) {
			t.Fatalf("snapshot file was modified during version check")
		}
	})

	t.Run("unsupported_too_old_or_too_new", func(t *testing.T) {
		for _, hdr := range []SnapshotHeader{
			{FormatVersion: 0, AppVersion: "unknown"},
			{FormatVersion: 99, AppVersion: "a4sx 99.0"},
		} {
			dec, err := GuardSnapshotRestore(hdr, policy)
			if err == nil {
				t.Fatalf("expected error for %+v", hdr)
			}
			if dec.Mode != VersionModeUnsupported || dec.CanRestore || !dec.ReadOnly {
				t.Fatalf("expected unsupported read-only for %+v, got %+v", hdr, dec)
			}
			if !strings.Contains(HumanMessage(err), "not changed") {
				t.Fatalf("expected reassurance that file was not changed, got %q", HumanMessage(err))
			}
		}
	})
}

// ---------------------------------------------------------------------------
// Scenario 5: Folder missing (original project folder doesn't exist)
// ---------------------------------------------------------------------------

func TestScenario5_FolderMissing(t *testing.T) {
	base := t.TempDir()
	missingPath := filepath.Join(base, "projects", "never-existed")
	altPath := filepath.Join(base, "alt-project")
	if err := os.MkdirAll(altPath, 0o755); err != nil {
		t.Fatalf("mkdir alt: %v", err)
	}

	t.Run("prompt_reports_missing_and_creates_nothing", func(t *testing.T) {
		_, err := ResolveTargetFolder(missingPath, FolderChoicePrompt, "")
		if err == nil {
			t.Fatalf("expected FailureFolderMissing, got nil")
		}
		var fe *FailureError
		if !errors.As(err, &fe) || fe.Kind != FailureFolderMissing {
			t.Fatalf("expected FailureFolderMissing, got %T (%v)", err, err)
		}
		if !strings.Contains(fe.Message, "does not exist on this computer") || !strings.Contains(fe.Message, "create it now or pick another folder") {
			t.Fatalf("unexpected message: %q", fe.Message)
		}
		if _, statErr := os.Stat(missingPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("missing folder should NOT have been created on prompt")
		}
	})

	t.Run("cancel_leaves_zero_half_state", func(t *testing.T) {
		res, err := ResolveTargetFolder(missingPath, FolderChoiceCancel, "")
		if err != nil {
			t.Fatalf("cancel should not error, got %v", err)
		}
		if !res.Cancelled || res.Ready {
			t.Fatalf("expected Cancelled=true Ready=false, got %+v", res)
		}
		if _, statErr := os.Stat(filepath.Join(base, "projects")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("parent dir should not exist after cancel")
		}
	})

	t.Run("pick_other_uses_alternate_and_leaves_original_absent", func(t *testing.T) {
		res, err := ResolveTargetFolder(missingPath, FolderChoicePickOther, altPath)
		if err != nil {
			t.Fatalf("pick other failed: %v", err)
		}
		if !res.Ready || res.ResolvedPath != altPath {
			t.Fatalf("unexpected resolution: %+v", res)
		}
		if _, statErr := os.Stat(missingPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("original missing path should still not exist")
		}
	})

	t.Run("create_creates_folder_cleanly", func(t *testing.T) {
		res, err := ResolveTargetFolder(missingPath, FolderChoiceCreate, "")
		if err != nil {
			t.Fatalf("create failed: %v", err)
		}
		if !res.Ready || !res.Created || res.ResolvedPath != missingPath {
			t.Fatalf("unexpected resolution: %+v", res)
		}
		fi, err := os.Stat(missingPath)
		if err != nil || !fi.IsDir() {
			t.Fatalf("expected directory at %s", missingPath)
		}
	})
}

// ---------------------------------------------------------------------------
// Scenario 6: The same cell saved on two computers (concurrent conflict)
// ---------------------------------------------------------------------------

func TestScenario6_SameCellTwoComputers_KeepsBothIntact(t *testing.T) {
	catalogDir := t.TempDir()
	t1 := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	t2 := t1.Add(3 * time.Minute)

	payloadA := []byte("conversation state from laptop-home: turn 1..5")
	payloadB := []byte("conversation state from work-desktop: turn 1..4 + different branch")

	// First computer saves cell-alpha.
	out1, err := SaveWithConflictProtection(
		context.Background(),
		catalogDir,
		SaveRecord{
			CellID:       "cell-alpha",
			CellName:     "Design Helper",
			ComputerName: "laptop-home",
			SavedAt:      t1,
		},
		bytes.NewReader(payloadA),
		TransferOptions{SkipSpaceCheck: true},
	)
	if err != nil {
		t.Fatalf("first save failed: %v", err)
	}
	if out1.Conflict != nil || out1.KeptBoth {
		t.Fatalf("first save should not conflict: %+v", out1)
	}

	// Second computer saves the same cell with divergent content.
	out2, err := SaveWithConflictProtection(
		context.Background(),
		catalogDir,
		SaveRecord{
			CellID:       "cell-alpha",
			CellName:     "Design Helper",
			ComputerName: "work-desktop",
			SavedAt:      t2,
		},
		bytes.NewReader(payloadB),
		TransferOptions{SkipSpaceCheck: true},
	)
	if err != nil {
		t.Fatalf("second save failed: %v", err)
	}
	if out2.Conflict == nil || !out2.KeptBoth {
		t.Fatalf("expected conflict with KeptBoth=true, got %+v", out2)
	}
	if !strings.Contains(out2.Conflict.Message, "laptop-home") || !strings.Contains(out2.Conflict.Message, "work-desktop") {
		t.Fatalf("conflict sentence should name both computers: %q", out2.Conflict.Message)
	}
	if !strings.Contains(out2.Conflict.Message, "Both copies have been kept safely") {
		t.Fatalf("conflict sentence should reassure both copies are kept: %q", out2.Conflict.Message)
	}
	if len(out2.Conflict.Choices) < 3 {
		t.Fatalf("expected clear human choices, got %v", out2.Conflict.Choices)
	}

	// Verify BOTH files exist on disk with exact original contents (no silent overwrite).
	gotA, err := os.ReadFile(filepath.Join(catalogDir, out1.SavedRecord.FileName))
	if err != nil || !bytes.Equal(gotA, payloadA) {
		t.Fatalf("first computer's save was altered or lost: err=%v got=%q", err, gotA)
	}
	gotB, err := os.ReadFile(filepath.Join(catalogDir, out2.SavedRecord.FileName))
	if err != nil || !bytes.Equal(gotB, payloadB) {
		t.Fatalf("second computer's save was altered or lost: err=%v got=%q", err, gotB)
	}

	// Verify catalog.json contains both records intact.
	idx, err := LoadCatalog(catalogDir)
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	if len(idx.Records) != 2 {
		t.Fatalf("expected 2 records in catalog, got %d", len(idx.Records))
	}

	// Identical content from another computer deduplicates cleanly without conflict.
	outDup, err := SaveWithConflictProtection(
		context.Background(),
		catalogDir,
		SaveRecord{
			CellID:       "cell-alpha",
			CellName:     "Design Helper",
			ComputerName: "travel-mac",
			SavedAt:      t2.Add(time.Minute),
		},
		bytes.NewReader(payloadA),
		TransferOptions{SkipSpaceCheck: true},
	)
	if err != nil {
		t.Fatalf("dedup save failed: %v", err)
	}
	if !outDup.Deduplicated || outDup.Conflict != nil {
		t.Fatalf("expected deduplication without conflict, got %+v", outDup)
	}

	// Failed mid-transfer from a third computer leaves catalog and existing saves untouched.
	_, err = SaveWithConflictProtection(
		context.Background(),
		catalogDir,
		SaveRecord{
			CellID:       "cell-alpha",
			CellName:     "Design Helper",
			ComputerName: "broken-net-pc",
			SavedAt:      t2.Add(2 * time.Minute),
		},
		&failingReader{data: payloadB, failAfter: 10, err: io.ErrUnexpectedEOF},
		TransferOptions{SkipSpaceCheck: true},
	)
	if err == nil {
		t.Fatalf("expected mid-transfer failure, got nil")
	}

	idxAfter, err := LoadCatalog(catalogDir)
	if err != nil {
		t.Fatalf("load catalog after failed save: %v", err)
	}
	if len(idxAfter.Records) != 2 {
		t.Fatalf("catalog should still have exactly 2 records after failed save, got %d", len(idxAfter.Records))
	}
	assertNoStagingLeftovers(t, catalogDir)
}

func TestCheckFreeSpaceAndEstimateSnapshotBytes(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "chat.jsonl")
	if err := os.WriteFile(f, []byte(`{"role":"user","text":"hello"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	est := EstimateSnapshotBytes([]string{f}, nil, []byte("inline"))
	if est < 4096 {
		t.Fatalf("expected EstimateSnapshotBytes >= 4096, got %d", est)
	}

	low := fakeSpaceChecker{avail: 1024}
	err := CheckFreeSpace(dir, est, low)
	if err == nil {
		t.Fatal("expected CheckFreeSpace to fail when drive has only 1024 bytes free")
	}
	var fe *FailureError
	if !errors.As(err, &fe) || fe.Kind != FailureNoRoom {
		t.Fatalf("expected FailureNoRoom, got %v", err)
	}
	if !strings.Contains(strings.ToLower(HumanMessage(err)), "not enough free space") {
		t.Fatalf("unexpected plain-English message: %q", HumanMessage(err))
	}

	plenty := fakeSpaceChecker{avail: 100 * 1024 * 1024}
	if err := CheckFreeSpace(dir, est, plenty); err != nil {
		t.Fatalf("expected CheckFreeSpace to succeed, got %v", err)
	}
}

func TestCheckTargetFolderAndCheckFormatVersion(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := CheckTargetFolder(missing); err == nil {
		t.Fatal("expected CheckTargetFolder to fail for missing directory")
	} else {
		var fe *FailureError
		if !errors.As(err, &fe) || fe.Kind != FailureFolderMissing {
			t.Fatalf("expected FailureFolderMissing, got %v", err)
		}
		if _, statErr := os.Stat(missing); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("CheckTargetFolder must not create missing folder")
		}
	}

	existing := t.TempDir()
	res, err := CheckTargetFolder(existing)
	if err != nil || !res.Ready || res.ResolvedPath != existing {
		t.Fatalf("expected existing folder ready, got res=%+v err=%v", res, err)
	}

	// Newer format version in sibling manifest.json is detected cleanly without crashing.
	snapDir := filepath.Join(t.TempDir(), "snap-newer")
	histDir := filepath.Join(snapDir, "history")
	if err := os.MkdirAll(histDir, 0o700); err != nil {
		t.Fatal(err)
	}
	histPath := filepath.Join(histDir, "chat.jsonl")
	if err := os.WriteFile(histPath, []byte(`{"role":"user","text":"hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(snapDir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{"format_version":3,"app_version":"a4sx 3.0","cwd":"/missing/proj"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	hdr, dec := InspectSnapshotFormatVersion(histPath)
	if hdr.FormatVersion != 3 || dec.CanRestore || dec.Mode != VersionModeReadOnlyFallback {
		t.Fatalf("unexpected newer version inspection: hdr=%+v dec=%+v", hdr, dec)
	}
	if !strings.Contains(dec.Warning, "newer version") {
		t.Fatalf("expected newer version warning, got %q", dec.Warning)
	}
	if cwd := ReadSnapshotManifestCwd(histPath); cwd != "/missing/proj" {
		t.Fatalf("ReadSnapshotManifestCwd=%q, want /missing/proj", cwd)
	}
	if CheckFormatVersion(SnapshotHeader{FormatVersion: CurrentFormatVersion}).Mode != VersionModeFull {
		t.Fatal("expected CurrentFormatVersion to yield VersionModeFull")
	}
}

func TestDetectDivergentSavesAcrossTwoComputers(t *testing.T) {
	dir := t.TempDir()
	snapA := filepath.Join(dir, "a.jsonl")
	snapB := filepath.Join(dir, "b.jsonl")
	snapSame := filepath.Join(dir, "same.jsonl")
	if err := os.WriteFile(snapA, []byte(`{"role":"user","text":"laptop branch"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapB, []byte(`{"role":"user","text":"desktop branch"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapSame, []byte(`{"role":"user","text":"laptop branch"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	items := []SavedItem{
		{ID: "id-a", Name: "alpha-cell", Kind: KindCell, Program: ProgramClaudeCode, ComputerName: "office-laptop", SavedAt: now.Add(-time.Hour), SnapshotPath: snapA},
		{ID: "id-b", Name: "alpha-cell", Kind: KindCell, Program: ProgramClaudeCode, ComputerName: "home-pc", SavedAt: now, SnapshotPath: snapB},
		// Identical save across two computers must NOT conflict.
		{ID: "id-s1", Name: "clean-cell", Kind: KindCell, Program: ProgramClaudeCode, ComputerName: "office-laptop", SavedAt: now.Add(-time.Hour), SnapshotPath: snapA},
		{ID: "id-s2", Name: "clean-cell", Kind: KindCell, Program: ProgramClaudeCode, ComputerName: "home-pc", SavedAt: now, SnapshotPath: snapSame},
		// Two different saves on the SAME computer must NOT conflict.
		{ID: "id-m1", Name: "local-cell", Kind: KindCell, Program: ProgramClaudeCode, ComputerName: "office-laptop", SavedAt: now.Add(-time.Hour), SnapshotPath: snapA},
		{ID: "id-m2", Name: "local-cell", Kind: KindCell, Program: ProgramClaudeCode, ComputerName: "office-laptop", SavedAt: now, SnapshotPath: snapB},
	}

	conflicts := DetectDivergentSaves(items)
	if len(conflicts) != 2 {
		t.Fatalf("expected exactly 2 conflicting IDs, got %d (%+v)", len(conflicts), conflicts)
	}
	if conflicts["id-a"] == nil || conflicts["id-b"] == nil {
		t.Fatalf("expected both id-a and id-b flagged, got %+v", conflicts)
	}
	if !strings.Contains(conflicts["id-a"].Message, "two different computers") || !strings.Contains(conflicts["id-a"].Message, "Both copies have been kept safely") {
		t.Fatalf("unexpected conflict sentence: %q", conflicts["id-a"].Message)
	}
	if conflicts["id-s1"] != nil || conflicts["id-m1"] != nil {
		t.Fatalf("unexpected false conflict: %+v", conflicts)
	}
}

func TestForeignOSPathDetectionAndNoCreateFolder(t *testing.T) {
	// 1. Cross-OS path detection for both POSIX and Windows targets.
	if !isForeignOSPathForGOOS(`C:\Users\alice\repo`, "linux") {
		t.Fatal("expected Windows drive path to be foreign on linux")
	}
	if !isForeignOSPathForGOOS(`C:/Users/alice/repo`, "darwin") {
		t.Fatal("expected Windows slash drive path to be foreign on darwin")
	}
	if !isForeignOSPathForGOOS(`\\fileserver\share\repo`, "linux") {
		t.Fatal("expected Windows UNC path to be foreign on linux")
	}
	if isForeignOSPathForGOOS(`/home/alice/repo`, "linux") {
		t.Fatal("expected POSIX path not to be foreign on linux")
	}
	if !isForeignOSPathForGOOS(`/home/alice/repo`, "windows") {
		t.Fatal("expected /home/... POSIX path to be foreign on windows")
	}
	if !isForeignOSPathForGOOS(`/Users/alice/repo`, "windows") {
		t.Fatal("expected /Users/... POSIX path to be foreign on windows")
	}
	if isForeignOSPathForGOOS(`C:\Users\alice\repo`, "windows") {
		t.Fatal("expected Windows drive path not to be foreign on windows")
	}

	// 2. Prompting a Windows path on Linux offers ONLY "Pick another folder" and "Cancel" (never "Create folder").
	_, err := resolveTargetFolderForGOOS(`C:\Users\alice\repo`, FolderChoicePrompt, "", "linux")
	var fe *FailureError
	if !errors.As(err, &fe) || fe.Kind != FailureFolderMissing {
		t.Fatalf("expected FailureFolderMissing, got %v", err)
	}
	for _, act := range fe.Actions {
		if strings.EqualFold(act, "Create folder") {
			t.Fatalf("foreign-OS path must NEVER offer Create folder, got actions=%v", fe.Actions)
		}
	}
	if len(fe.Actions) != 2 || fe.Actions[0] != "Pick another folder" {
		t.Fatalf("expected [Pick another folder, Cancel], got %v", fe.Actions)
	}

	// 3. Attempting FolderChoiceCreate on a foreign-OS path is refused and never creates a literal C:\... dir.
	wd := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(wd); err == nil {
		t.Cleanup(func() { _ = os.Chdir(origWD) })
	}
	_, createErr := resolveTargetFolderForGOOS(`C:\Users\alice\repo`, FolderChoiceCreate, "", "linux")
	if !errors.As(createErr, &fe) || fe.Kind != FailureFolderMissing {
		t.Fatalf("expected FolderChoiceCreate on foreign path to fail, got %v", createErr)
	}
	if ents, _ := os.ReadDir(wd); len(ents) != 0 {
		t.Fatalf("foreign FolderChoiceCreate created unexpected entries on disk: %v", ents)
	}

	// 4. POSIX path on Windows also refuses Create folder and offers Pick another folder.
	_, winErr := resolveTargetFolderForGOOS(`/home/alice/repo`, FolderChoicePrompt, "", "windows")
	if !errors.As(winErr, &fe) || fe.Kind != FailureFolderMissing {
		t.Fatalf("expected FailureFolderMissing on windows for /home path, got %v", winErr)
	}
	for _, act := range fe.Actions {
		if strings.EqualFold(act, "Create folder") {
			t.Fatalf("POSIX path on Windows must NEVER offer Create folder, got actions=%v", fe.Actions)
		}
	}

	// 5. Picking a valid native alternate folder succeeds cleanly.
	altDir := t.TempDir()
	foreign := `C:\Users\alice\repo`
	if runtime.GOOS == "windows" {
		foreign = "/home/alice/repo"
	}
	res, pickErr := resolveTargetFolderForGOOS(foreign, FolderChoicePickOther, altDir, runtime.GOOS)
	if pickErr != nil || res == nil || !res.Ready || res.ResolvedPath != altDir {
		t.Fatalf("expected FolderChoicePickOther to succeed with altDir=%q, got res=%+v err=%v", altDir, res, pickErr)
	}
}
