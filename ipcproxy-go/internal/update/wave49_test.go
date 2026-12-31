//go:build windows

package update

import "testing"

func TestSameResolvedPathWindows(t *testing.T) {
	if !sameResolvedPath(`C:\Program Files\a4sx\current`, `c:\program files\a4sx\current\`) {
		t.Fatal("expected case-variant cleaned paths to match on Windows")
	}
	if sameResolvedPath(`C:\Program Files\a4sx\v1`, `C:\Program Files\a4sx\v2`) {
		t.Fatal("expected distinct paths not to match")
	}
}
