//go:build linux

package install

import (
	"errors"
	"testing"
)

func TestScheduleIdleRestartRejectsTraversalCellName(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	err := (linuxSystemdRunner{}).ScheduleIdleRestart("a4sx-cell-foo.service", t.TempDir(), "../../escape")
	if !errors.Is(err, ErrUnsafeSystemdUnit) {
		t.Fatalf("expected ErrUnsafeSystemdUnit for traversal cellName, got %v", err)
	}
}
