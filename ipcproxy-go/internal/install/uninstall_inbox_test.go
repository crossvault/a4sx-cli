package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

func TestUninstallPurgesMCPInboxes(t *testing.T) {
	base := t.TempDir()
	installDir := filepath.Join(base, "bin")
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatalf("mkdir installDir: %v", err)
	}
	exePath := filepath.Join(installDir, ExeName())
	if err := os.WriteFile(exePath, []byte("exe"), 0o700); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	m := &Manifest{
		V:          ManifestVersion,
		InstallDir: installDir,
		ExePath:    exePath,
		Files:      []string{exePath},
	}
	if err := WriteManifest(filepath.Join(installDir, ManifestFileName), m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	inboxDir := proxy.MCPInboxDir(stateDir)
	box, err := proxy.NewMCPInbox(inboxDir, "ins_UninstInbox01")
	if err != nil {
		t.Fatalf("NewMCPInbox: %v", err)
	}
	if err := box.Append(proxy.MCPInboxMessage{MsgID: "m-1", From: "peer1", Body: "hello"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if _, err := os.Lstat(box.Path()); err != nil {
		t.Fatalf("expected inbox present before uninstall: %v", err)
	}

	started := filepath.Join(stateDir, cli.BrandSlug, "agents", "a", "state", cli.CellLastStartFile)
	if err := os.MkdirAll(filepath.Dir(started), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(started, []byte(`{"v":1,"cells":{"ins_1":{}}}`)); err != nil {
		t.Fatal(err)
	}

	_, err = Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		KeepPlugin:      true,
		Reg:             newMemReg(),
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Lstat(box.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected inbox purged by Uninstall, stat err=%v", err)
	}
	if _, err := os.Lstat(started); !os.IsNotExist(err) {
		t.Errorf("how a cell was started last stays after Uninstall, stat err=%v", err)
	}
}

func TestUninstallPurgesAgyAttachStores(t *testing.T) {
	base := t.TempDir()
	installDir := filepath.Join(base, "bin")
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatalf("mkdir installDir: %v", err)
	}
	exePath := filepath.Join(installDir, ExeName())
	if err := os.WriteFile(exePath, []byte("exe"), 0o700); err != nil {
		t.Fatalf("write exe: %v", err)
	}
	m := &Manifest{
		V:          ManifestVersion,
		InstallDir: installDir,
		ExePath:    exePath,
		Files:      []string{exePath},
	}
	if err := WriteManifest(filepath.Join(installDir, ManifestFileName), m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}

	attachDir := filepath.Join(stateDir, cli.BrandSlug, "attach")
	st := agyattach.NewStore(attachDir, "ins_UninstAgy01")
	if _, err := st.Put(agyattach.StoredMessage{MsgID: "m-agy-1", From: "peer1", Body: "hello"}); err != nil {
		t.Fatalf("st.Put: %v", err)
	}
	if _, err := os.Lstat(st.Path()); err != nil {
		t.Fatalf("expected agy-attach store present before uninstall: %v", err)
	}

	_, err := Uninstall(UninstallOptions{
		InstallDir:      installDir,
		StateDir:        stateDir,
		SkipStopProxies: true,
		KeepPlugin:      true,
		Reg:             newMemReg(),
	})
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Lstat(st.Path()); !os.IsNotExist(err) {
		t.Fatalf("expected agy-attach store purged by Uninstall, stat err=%v", err)
	}
}
