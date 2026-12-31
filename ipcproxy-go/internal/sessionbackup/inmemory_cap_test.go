package sessionbackup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInMemoryReadCapsStay512MiB(t *testing.T) {
	if MaxInMemoryReadBytes != 512<<20 {
		t.Fatalf("MaxInMemoryReadBytes = %d, want %d (512 MiB)", MaxInMemoryReadBytes, 512<<20)
	}
	if MaxLocalSavedCopyBytes != 2<<30 {
		t.Fatalf("MaxLocalSavedCopyBytes = %d, want %d (2 GiB)", MaxLocalSavedCopyBytes, 2<<30)
	}

	orig := maxInMemoryReadBytes
	maxInMemoryReadBytes = 64
	t.Cleanup(func() { maxInMemoryReadBytes = orig })

	tmp := t.TempDir()
	oversized := strings.Repeat("x", 128)

	// 1. readSnapshotFile enforces maxInMemoryReadBytes.
	snapFile := filepath.Join(tmp, "big.txt")
	if err := os.WriteFile(snapFile, []byte(oversized), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSnapshotFile(snapFile); err == nil {
		t.Fatal("expected readSnapshotFile to reject file exceeding maxInMemoryReadBytes")
	}

	// 2. Catalog.readDocLocked enforces maxInMemoryReadBytes.
	catDir := filepath.Join(tmp, "cat")
	if err := os.MkdirAll(catDir, 0o700); err != nil {
		t.Fatal(err)
	}
	catPath := filepath.Join(catDir, catalogFileName)
	if err := os.WriteFile(catPath, []byte(`{"version":1,"items":[{"name":"`+oversized+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cat := NewCatalog(catDir)
	if _, err := cat.readDocLocked(); err == nil {
		t.Fatal("expected Catalog.readDocLocked to reject catalog exceeding maxInMemoryReadBytes")
	}

	// 3. LoadCatalog enforces maxInMemoryReadBytes.
	if _, err := LoadCatalog(catDir); err == nil {
		t.Fatal("expected LoadCatalog to reject catalog exceeding maxInMemoryReadBytes")
	}
}
