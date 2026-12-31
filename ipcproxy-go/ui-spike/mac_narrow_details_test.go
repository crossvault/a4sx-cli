package main

import "testing"

// In a narrow window the details lie over the page: their × closes them, like Esc. It used to show the computer's
// details instead, which have no ×. Beside the page it still goes back to this computer.
func TestDetailsOverThePageCloseWithTheirX(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "closeOverlayDrawers")+`
let overlaySidebarOpen = false, overlayInspectorOpen = false, selectedItem = null, laidOut = 0, drawn = 0;
function applyPaneLayout() { laidOut++; }
function renderInspector() { drawn++; }
function renderSidebarTree() {}
function press(act) {
`+jsPart(t, src, "  const act = btn.dataset.insp;\n", "\n  else if (act === \"new-cell\")")[len("  const act = btn.dataset.insp;\n"):]+`
}
`, `
selectedItem = { kind: "cell", id: "alice" };
overlayInspectorOpen = true;
press("clear");
assert.strictEqual(overlayInspectorOpen, false, "over the page: closed");
assert.strictEqual(laidOut, 1);
assert.strictEqual(drawn, 0, "over the page: not the computer's details instead");

press("clear"); // wide window, beside the page
assert.strictEqual(selectedItem, null);
assert.strictEqual(drawn, 1);
assert.strictEqual(laidOut, 1);
`)
}
