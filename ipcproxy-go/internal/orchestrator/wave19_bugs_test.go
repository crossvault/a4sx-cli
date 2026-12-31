package orchestrator

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func TestCleanupV2BackupsMatchesDifferentCaseOnWindows(t *testing.T) {
	dir := t.TempDir()
	prevFile := filepath.Join(dir, "a4sx.exe.prev.0123456789abcdef")
	if err := os.WriteFile(prevFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	altPath := prevFile
	if runtime.GOOS == "windows" {
		upper := strings.ToUpper(dir)
		if upper == dir {
			upper = strings.ToLower(dir)
		}
		altPath = filepath.Join(upper, filepath.Base(prevFile))
	}

	cleanupV2Backups(dir, updatejournal.KindCLI, []string{altPath})

	if _, err := os.Lstat(prevFile); !os.IsNotExist(err) {
		t.Fatalf("expected backup %s to be removed (altPath=%s), stat err=%v", prevFile, altPath, err)
	}
}

func TestEnsurePrivateDirChainAcceptsExistingDirAndRefusesFile(t *testing.T) {
	base := t.TempDir()
	filePath := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDirChain(filepath.Join(filePath, "child")); err == nil {
		t.Fatal("expected error when parent component is a regular file")
	}

	nested := filepath.Join(base, "a", "b", "c")
	if err := EnsurePrivateDirChain(nested); err != nil {
		t.Fatalf("EnsurePrivateDirChain(%s): %v", nested, err)
	}
	fi, err := os.Stat(nested)
	if err != nil || !fi.IsDir() {
		t.Fatalf("expected directory %s, err=%v", nested, err)
	}
}
