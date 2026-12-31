//go:build windows

package pf

import (
	"fmt"
	"testing"
)

func TestSecureDirCrossDriveError(t *testing.T) {
	err := SecureDir(`D:\some\path`, `C:\other\base`)
	if err == nil {
		t.Fatal("expected error for cross-drive SecureDir")
	}
	want := fmt.Sprintf(NotRealDirTextPf, `D:\some\path`)
	if err.Error() != want {
		t.Fatalf("SecureDir cross-drive error = %q, want %q", err.Error(), want)
	}
}
