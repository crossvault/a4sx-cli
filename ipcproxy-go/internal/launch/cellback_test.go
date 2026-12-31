package launch

import (
	"slices"
	"testing"
)

// The click on "Open" starts a cell with options that launch knows, and names no mode.
func TestOpenByClickArgs(t *testing.T) {
	for _, local := range []bool{false, true} {
		args := OpenByClickArgs("worker", "msh_0123456789abcdef", local)
		o, err := ParseFlags(args[1:])
		if err != nil || args[0] != "launch" {
			t.Fatalf("%q %v", args, err)
		}
		if o.Cell != "worker" || !o.HoldWindow || o.LocalLogin != local || len(o.Passthrough) != 0 || !slices.Contains(args, "--mesh") {
			t.Errorf("%q: %+v", args, o)
		}
	}
}
