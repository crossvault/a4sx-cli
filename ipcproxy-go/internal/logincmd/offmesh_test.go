package logincmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A running cell whose mesh never started has no key folder and no peer view: the code comes from its log.
func TestCellOffMeshFromItsLog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	d := filepath.Join(home, cli.BrandSlug, "agents", "erin", "state")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	line := `{"t": 5, "ev": "mesh_stopped", "code": "openssl_unusable", "source": "proxy"}` + "\n"
	if err := os.WriteFile(filepath.Join(d, "proxy.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	const mid = "msh_00000000000000000000000000000001"
	c := cli.StoredCell{Name: "erin", MeshID: mid, InstanceID: "ins_1"}
	if got := meshStopped(c); got != "openssl_unusable" {
		t.Fatalf("%q", got)
	}
	c.Name = "other"
	if got := meshStopped(c); got != "" {
		t.Fatalf("another cell: %q", got)
	}
}
