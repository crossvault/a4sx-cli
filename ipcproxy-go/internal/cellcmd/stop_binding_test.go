package cellcmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A cell that isn't running was bound to chats of two programs. `mesh cell stop` goes by the newer binding, not by the
// higher session id: the stopped mark is written only for a program whose start can clear it.
func TestStopOfADownCellGoesByTheNewerBinding(t *testing.T) {
	const iid, name = "ins_newerbinding01", "newerbinding"
	kd := filepath.Join(cli.CellsRoot(), "msh_0123456789abcdef")
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	for f, s := range map[string]string{".key": "k", ".json": `{"name":"` + name + `","scopes":["mesh:join"],"meshes":["msh_0123456789abcdef"],"instance_id":"` + iid + `","cells":["` + iid + `"]}`} {
		if err := cli.WritePrivate(filepath.Join(kd, name+f), []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	bindings := filepath.Join(d, "bindings.json")
	t.Cleanup(func() { _ = os.Remove(bindings); ccattach.StopMark(iid, false) })
	for _, c := range []struct {
		cell, newer, older string
		mark               bool
	}{{iid, "claude-attach", "unknown-harness", true}, {iid, "unknown-harness", "claude-attach", false},
		{"ins_anothercell01", "claude-attach", "claude-attach", false}} { // never bound: refused, no mark
		ccattach.StopMark(iid, false)
		doc := `{"v":1,"seq":10,"sessions":{"sess-a":{"instance_id":"` + c.cell + `","harness":"` + c.newer + `","seq":10},"sess-z":{"instance_id":"` + c.cell + `","harness":"` + c.older + `","seq":9}}}`
		if err := cli.WritePrivate(bindings, []byte(doc)); err != nil {
			t.Fatal(err)
		}
		_, err := MeshCellStop(cli.Streams{Out: io.Discard, Err: io.Discard}, []string{name})
		if got := ccattach.Stopped(iid); got != c.mark || (err == nil) != c.mark {
			t.Errorf("%s, newer %s, older %s: stopped mark %v, want %v (%v)", c.cell, c.newer, c.older, got, c.mark, err)
		}
		if err != nil && !strings.Contains(err.Error(), "running") {
			t.Fatal(err)
		}
	}
}
