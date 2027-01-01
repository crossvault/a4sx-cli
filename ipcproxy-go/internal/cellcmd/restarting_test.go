package cellcmd

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A part of the mesh connection that is started again is named, and never next to "messages flow".
func TestDiagnoseNamesThePartThatIsStartedAgain(t *testing.T) {
	pub := diagPublish(cli.Obj{{K: "published", V: true}, {K: "restarting", V: []any{"lists", "relay"}}})
	o, _ := pub.(cli.Obj)
	if l, _ := get(o, "restarting").([]any); len(l) != 2 {
		t.Fatalf("publish keeps %v", pub)
	}
	if !errorEvents["mesh_part_failed"] || !strings.Contains(cli.CellTextDiagRestarting, "{parts}") {
		t.Fatal("the event or the text is missing")
	}
	rep := func(pub cli.Obj) string {
		m := cli.Obj{{K: "mesh_id", V: "msh_" + strings.Repeat("1", 32)}, {K: "instance_id", V: "ins_" + strings.Repeat("2", 32)},
			{K: "peers", V: []any{}}, {K: "deliveries", V: []any{}}, {K: "list_fresh", V: true}, {K: "list_at", V: int64(1)},
			{K: "registry", V: "ok"}, {K: "registered", V: true}, {K: "publish", V: pub}}
		return strings.Join(report(cli.Obj{{K: "v", V: int64(1)}, {K: "agent", V: "a"}, {K: "launch", V: cli.Obj{{K: "cell", V: "a"}}},
			{K: "meshes", V: []any{m}}}, nil, true), "\n")
	}
	if s := rep(cli.Obj{}); !strings.Contains(s, cli.CellTextDiagFlowing) {
		t.Fatalf("without a failed part:\n%s", s)
	}
	s := rep(cli.Obj{{K: "restarting", V: []any{"relay"}}, {K: "restarting_since", V: int64(38520)}, {K: "restarting_why", V: "disk_full"}})
	if strings.Contains(s, cli.CellTextDiagFlowing) || !strings.Contains(s, "not fully connected to the mesh since 10:42Z (relay: disk full)") {
		t.Fatalf("with the relay part down:\n%s", s)
	}
}
