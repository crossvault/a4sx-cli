package install

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopyFileToWriterNoFollowRegularAndRejectsDir(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "payload.bin")
	want := []byte("hello-watchdog-hygiene")
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := copyFileToWriter(src, &buf); err != nil {
		t.Fatalf("copyFileToWriter regular file: %v", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("copyFileToWriter got %q, want %q", buf.Bytes(), want)
	}

	dir := filepath.Join(tmp, "subdir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	err := copyFileToWriter(dir, &buf)
	if err == nil {
		t.Fatal("copyFileToWriter must reject a directory")
	}
	if errors.Is(err, ErrInvalidPackageInput) {
		return
	}
	// On Windows OpenNoFollow on a directory may return an OS error before Stat; either refusal is acceptable.
}

func TestRebindLinuxCellUnitsMeshFullRead(t *testing.T) {
	cfgHome := t.TempDir()
	unitDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(unitDir, "a4sx-cell-alpha.service")
	pad := strings.Repeat("# comment line for size check\n", 10)
	body := "[Unit]\nDescription=a4sx cell alpha\n" + pad +
		"[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"alpha\" \"--mesh\" \"old-mesh\"\n"
	if err := os.WriteFile(unitPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	updated, err := RebindLinuxCellUnitsMesh(cfgHome, "alpha", "old-mesh", "new-mesh", noopSystemdRunner165{})
	if err != nil {
		t.Fatalf("RebindLinuxCellUnitsMesh: %v", err)
	}
	if len(updated) != 1 || updated[0] != unitPath {
		t.Fatalf("updated = %v, want [%s]", updated, unitPath)
	}
	gotRaw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotRaw)
	if !strings.Contains(got, `"new-mesh"`) || strings.Contains(got, `"old-mesh"`) {
		t.Fatalf("unexpected rewritten unit:\n%s", got)
	}
	if !strings.Contains(got, pad) {
		t.Fatal("rewritten unit lost content")
	}
}

type noopSystemdRunner165 struct{}

func (noopSystemdRunner165) DaemonReload() error              { return nil }
func (noopSystemdRunner165) EnableNow(string) error           { return nil }
func (noopSystemdRunner165) DisableNow(string) error          { return nil }
func (noopSystemdRunner165) TryRestart(string) error          { return nil }
func (noopSystemdRunner165) IsActive(string) (bool, error)    { return false, nil }
func (noopSystemdRunner165) CheckLinger(string) (bool, error) { return true, nil }
