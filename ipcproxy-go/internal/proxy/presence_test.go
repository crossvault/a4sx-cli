package proxy

import "testing"

func TestMeshPresenceAgyAttach(t *testing.T) {
	// 1. agy-attach with nil endpoint -> "away"
	pNil := bareProxy(t)
	pNil.conf["harness"] = AgyAttachHarness
	if got := pNil.MeshPresence(); got != "away" {
		t.Fatalf("agy-attach with nil endpoint: got %q, want %q", got, "away")
	}

	// 2. agy-attach with endpoint but no active binding -> "away"
	fUnbound := newAgyFixture(t, false)
	if got := fUnbound.p.MeshPresence(); got != "away" {
		t.Fatalf("agy-attach unbound: got %q, want %q", got, "away")
	}

	// 3. agy-attach with live active binding -> "online"
	fBound := newAgyFixture(t, true)
	if got := fBound.p.MeshPresence(); got != "online" {
		t.Fatalf("agy-attach bound: got %q, want %q", got, "online")
	}

	// 4. agy-attach after binding moves to a different cell -> "away"
	bindTo(t, fBound.dir, agyTestConvID, "ins_OtherCell99", 99)
	if got := fBound.p.MeshPresence(); got != "away" {
		t.Fatalf("agy-attach rebound to other cell: got %q, want %q", got, "away")
	}

	// 5. mcp-attach remains "online" as before
	pMCP := bareProxy(t)
	pMCP.conf["harness"] = MCPAttachHarness
	if got := pMCP.MeshPresence(); got != "online" {
		t.Fatalf("mcp-attach: got %q, want %q", got, "online")
	}
}
