package proxy

import (
	"reflect"
	"testing"
)

// mesh-capabilities' "tiers" are mesh_capabilities' per OS: only reduced on Windows and macOS (where
// meshConfFromArgs refuses every other tier), sandbox and reduced elsewhere.
func TestMeshCapabilitiesTiersPerOS(t *testing.T) {
	old := meshGOOS
	defer func() { meshGOOS = old }()
	for goos, want := range map[string][]any{"windows": {"reduced"}, "darwin": {"reduced"},
		"linux": {"sandbox", "reduced"}, "freebsd": {"sandbox", "reduced"}} {
		meshGOOS = goos
		var got any
		for _, kv := range MeshCapabilities() {
			if kv.K == "tiers" {
				got = kv.V
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: tiers %v, want %v", goos, got, want)
		}
	}
}
