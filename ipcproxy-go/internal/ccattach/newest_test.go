package ccattach

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestNewestBinding(t *testing.T) {
	for _, c := range []struct{ name, doc, want string }{
		{"the higher number, not the higher id", `{"a":{"instance_id":"ins_1","seq":10},"z":{"instance_id":"ins_1","seq":9}}`, "a"},
		{"the same, read in the other order", `{"z":{"instance_id":"ins_1","seq":9},"a":{"instance_id":"ins_1","seq":10}}`, "a"},
		{"equal numbers: the higher id", `{"a":{"instance_id":"ins_1","seq":3},"z":{"instance_id":"ins_1","seq":3},"m":{"instance_id":"ins_1","seq":3}}`, "z"},
		{"another cell's doesn't count", `{"a":{"instance_id":"ins_1","seq":1},"z":{"instance_id":"ins_2","seq":9},"x":3}`, "a"},
		{"no number counts as 0", `{"a":{"instance_id":"ins_1","seq":1},"z":{"instance_id":"ins_1"},"y":{"instance_id":"ins_1","seq":2.5}}`, "a"},
		{"none", `{"z":{"instance_id":"ins_2","seq":9}}`, ""},
	} {
		v, err := cli.LoadsOrdered([]byte(c.doc))
		if err != nil {
			t.Fatal(err)
		}
		sid, b := NewestBinding(v.(cli.Obj), "ins_1")
		if sid != c.want || (b == nil) != (c.want == "") {
			t.Errorf("%s: got %q, want %q", c.name, sid, c.want)
		}
	}
}
