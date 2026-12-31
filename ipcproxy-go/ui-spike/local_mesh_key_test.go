package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalCellNullLCGuardAndCrossMeshContract(t *testing.T) {
	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsRaw)

	if strings.Contains(js, "localByName") {
		t.Errorf("assets/app.js must not use name-only localByName; key local lookups by (mesh_id, name) via meshCellKey")
	}

	for _, want := range []string{
		`function meshCellKey(meshID, name)`,
		`const localByMeshName = new Map(cellsOf(s).map((c) => [meshCellKey(c.mesh_id, c.name), c]));`,
		`const lc = sameLocalCell(localByMeshName.get(meshCellKey(merged.mesh_id || meshID, merged.name)), merged);`,
		`const localByMeshName = new Map(localCells.map((c) => [meshCellKey(c.mesh_id, c.name), c]));`,
		`const lc = sameLocalCell(localByMeshName.get(meshCellKey(c.mesh_id || mid, c.name)), c);`,
		`lc ? (presSnap.localStates.get(meshCellKey(lc.mesh_id, lc.name)) || localCellState(lc, s)) : localCellState(null, s)`,
		`const lc = sameLocalCell(localByMeshName.get(meshCellKey(resolvedMeshID, name)), c);`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
}

func TestLocalCellRuntimeBehavior(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatalf("no Node.js available: %v", err)
		}
		t.Skip("no Node.js available")
	}

	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsRaw)

	// Extract real functions from app.js.
	findByName := jsPart(t, js, "function findByNameCI(", "function localCellState(")
	localCellStateFn := jsPart(t, js, "function localCellState(", "function isLocalCellRunning(")
	meshCellKeyAndAll := jsPart(t, js, "function meshCellKey(", "function allCellsAcrossMeshes(")
	presenceFn := jsPart(t, js, "function isPresenceUnavailable(", "async function loadLive()")
	renderSidebarTreeFn := jsPart(t, js, "function renderSidebarTree()", "// Standalone local cells")
	// Close the if (activeMesh) block and renderSidebarTree function cleanly by taking full function.
	fullSidebarTree := jsPart(t, js, "function renderSidebarTree()", "$(\"#sidebar-search\").oninput =")
	if !strings.Contains(renderSidebarTreeFn, "presSnap.localStates.get") {
		t.Fatalf("expected presSnap.localStates.get inside renderSidebarTree")
	}
	renderSidebarScopesFn := jsPart(t, js, "function renderSidebarScopes(", "function trafficQueuedCount(")
	trafficScopeInfoFn := jsPart(t, js, "function trafficScopeInfo()", "function trafficNodeKey(")

	harness := `
const assert = require("assert");

function makeEl(tag, attrs = {}, ...children) {
  const flat = [];
  for (const ch of children.flat()) {
    if (ch == null || ch === false) continue;
    flat.push(ch);
  }
  const el = {
    tag,
    attrs: { ...attrs },
    dataset: { ...(attrs.dataset || {}) },
    textContent: attrs.text != null ? String(attrs.text) : "",
    children: flat,
    replaceChildren(...next) { this.children = next.filter((x) => x != null && x !== false); },
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
  };
  return el;
}

const domNodes = {
  "#sidebar-tree": makeEl("div"),
  "#sidebar-scopes": makeEl("div"),
  "#sidebar-tab-cells": makeEl("button"),
};
function $(sel) { return domNodes[sel] || null; }
function domEl(tag, attrs, ...children) { return makeEl(tag, attrs || {}, ...children); }
function svgEl(tag, attrs, ...children) { return makeEl(tag, attrs || {}, ...children); }
function plusSVG() { return makeEl("svg"); }
function chevSVG() { return makeEl("svg"); }
function meshCellGroupIconSVG() { return makeEl("svg"); }
function cellTrouble() { return ""; }
function meshDisplayName(m) { return (m && (m.name || m.mesh_id)) || ""; }
function meshCellStatus(item) {
  if (item.presenceUnavailable) return { kind: "unknown", label: "Status unavailable", dotClass: "cell-dot is-unknown" };
  return item.online ? { kind: "online", label: "Online", dotClass: "cell-dot is-online" } : { kind: "offline", label: "Offline", dotClass: "cell-dot is-offline" };
}
function isMeshPeersDeferred() { return false; }
function isDeadProxyError() { return false; }
function computeAttention() { return { items: [] }; }
function isSignedIn() { return true; }
function applySidebarListVisibility() {}
function saveCollapsedTreeGroups() {}
function isOfflineFoldExpanded() { return true; }
function offlineFoldKey(m, g) { return m + ":" + g; }
function cellsOf(s) { return (s && s.cells) || []; }
function meCells(s) { return (s && s.me && s.me.cells) || []; }
function meshesOf(s) { return (s && s.meshes && s.meshes.meshes) || []; }

const MESH_CELL_GROUPS = [
  { key: "this_computer", label: "This computer", cls: "is-this" },
  { key: "my_other", label: "My other computers", cls: "is-other-own" },
  { key: "other_members", label: "Other people", cls: "is-other-member" },
  { key: "owner_unknown", label: "Owner unknown", cls: "is-owner-unknown" },
];
function meshCellGroupKey(item) {
  if (item.local) return "this_computer";
  if (item.owner_unknown === true || item.own === null) return "owner_unknown";
  return item.own === false ? "other_members" : "my_other";
}
function currentSidebarScopeMesh() { return meshSel || null; }
function updateSidebarCellsTabCount(n) { domNodes["#sidebar-tab-cells"].textContent = "Cells · " + n; }

const peerLiveCache = new Map();
const collapsedTreeGroups = new Set();
const layout4Enabled = () => true, syncLayout4RailCellsHeader = () => {};
let lastAutoOpenedSelKey = "";
let sidebarFilter = "";
let selectedItem = null;
let currentView = "mesh";
let meshSel = "mesh-a";
let trafficScopeMesh = null;
let trafficScopeCell = null;
let liveFetchFailed = false;
let snap = null;
let live = { source: "live", proxies: {} };

` + strings.Join([]string{
		findByName,
		localCellStateFn,
		meshCellKeyAndAll,
		jsPart(t, js, "function stoppedByYou(", "function cellDisplayStatePill("),
		presenceFn,
		fullSidebarTree,
		renderSidebarScopesFn,
		trafficScopeInfoFn,
	}, "\n") + `

function collectText(el) {
  if (!el) return "";
  if (typeof el === "string") return el;
  return [el.textContent || "", ...(el.children || []).map(collectText)].join(" ");
}
function findRows(el, out = []) {
  if (!el || typeof el !== "object") return out;
  if (el.dataset && el.dataset.selectId) out.push(el);
  for (const ch of el.children || []) findRows(ch, out);
  return out;
}
function findScopeButtons(el, out = []) {
  if (!el || typeof el !== "object") return out;
  if (el.dataset && el.dataset.scopeMesh) out.push(el);
  for (const ch of el.children || []) findScopeButtons(ch, out);
  return out;
}

// Case 1: two peer names sharing the same instance_id where the first name is also a local cell.
// They are one cell, under the name this computer knows.
// renderSidebarTree must NOT throw reading lc.name and must render the sidebar cleanly.
snap = {
  host: "my-box",
  meshes: { meshes: [{ mesh_id: "mesh-dup", name: "Dup Mesh" }] },
  cells: [
    { name: "orig-name", mesh_id: "mesh-dup", instance_id: "iid-1", local: { state: "running" } },
  ],
  mesh_peers: {
    "mesh-dup": {
      peers: [
        { name: "orig-name", instance_id: "iid-1", mesh_id: "mesh-dup", own: true, presence: "online" },
        { name: "alias-name", instance_id: "iid-1", mesh_id: "mesh-dup", own: true, presence: "online" },
      ],
    },
  },
  proxies: {},
  flows: {},
  errors: [],
};
live = { source: "live", proxies: { "orig-name": { reachable: true, mesh: "running" } } };
meshSel = "mesh-dup";
currentView = "mesh";

const dupRoster = allMeshCells("mesh-dup", snap);
assert.strictEqual(dupRoster.length, 1, "expected deduplicated roster of 1");
assert.strictEqual(dupRoster[0].name, "orig-name"); // the name this computer knows
assert.strictEqual(dupRoster[0].local, true);

renderSidebarTree(); // must not throw on lc.name
const dupRows = findRows(domNodes["#sidebar-tree"]);
assert.strictEqual(dupRows.length, 1, "expected 1 rendered row for deduplicated alias cell");
assert.strictEqual(dupRows[0].dataset.selectId, "orig-name");
assert.strictEqual(dupRows[0].dataset.cellGroup, "this_computer");

// Case 2: cross-mesh namesake collision.
// Local cell "alpha" is in mesh-a (running/online).
// Remote cell "alpha" is in mesh-b (offline, own: false).
// mesh-b must NOT treat its remote "alpha" as local or count it as online.
snap = {
  host: "my-box",
  meshes: {
    meshes: [
      { mesh_id: "mesh-a", name: "Mesh A" },
      { mesh_id: "mesh-b", name: "Mesh B" },
    ],
  },
  cells: [
    { name: "alpha", mesh_id: "mesh-a", instance_id: "iid-a", local: { state: "running" } },
  ],
  mesh_peers: {
    "mesh-a": {
      peers: [
        { name: "alpha", instance_id: "iid-a", mesh_id: "mesh-a", own: true, presence: "online" },
      ],
    },
    "mesh-b": {
      peers: [
        { name: "alpha", instance_id: "iid-b", mesh_id: "mesh-b", own: false, presence: "offline" },
      ],
    },
  },
  proxies: {},
  flows: {},
  errors: [],
};
live = { source: "live", proxies: { alpha: { reachable: true, mesh: "running" } } };

const bRoster = allMeshCells("mesh-b", snap);
assert.strictEqual(bRoster.length, 1);
assert.strictEqual(bRoster[0].local, false, "remote namesake in mesh-b must not be marked local");
assert.strictEqual(bRoster[0].own, false, "remote namesake in mesh-b must keep own=false");

meshSel = "mesh-b";
currentView = "mesh";
renderSidebarTree();

const bRows = findRows(domNodes["#sidebar-tree"]);
assert.strictEqual(bRows.length, 1);
assert.strictEqual(bRows[0].dataset.selectKind, "peer", "remote namesake must render as peer, not local cell");
assert.strictEqual(bRows[0].dataset.cellGroup, "other_members", "remote namesake must be in other_members, not this_computer");
assert.strictEqual(bRows[0].dataset.cellStatus, "offline", "remote namesake must remain offline");

const scopeBtns = findScopeButtons(domNodes["#sidebar-scopes"]);
const meshABtn = scopeBtns.find((b) => b.dataset.scopeMesh === "mesh-a");
const meshBBtn = scopeBtns.find((b) => b.dataset.scopeMesh === "mesh-b");
assert(meshABtn && collectText(meshABtn).includes("1 / 1"), "mesh-a count should be 1 / 1, got: " + collectText(meshABtn));
assert(meshBBtn && collectText(meshBBtn).includes("0 / 1"), "mesh-b count should be 0 / 1, got: " + collectText(meshBBtn));

trafficScopeMesh = "mesh-b";
trafficScopeCell = null;
const tScopeB = trafficScopeInfo();
assert.strictEqual(tScopeB.allCells.length, 1);
assert.strictEqual(tScopeB.allCells[0].local, false, "trafficScopeInfo must not mark mesh-b alpha as local");
assert.strictEqual(tScopeB.allCells[0].online, false, "trafficScopeInfo must not mark mesh-b alpha as online");
assert.strictEqual(tScopeB.onlineCount, 0, "trafficScopeInfo onlineCount for mesh-b must be 0");

// Case 3: another member's cell has the same name in the SAME mesh. It is listed under "Other members", offline, and
// counts as offline: only its own id decides, not the name.
const mineOf = { name: "alpha", mesh_id: "mesh-a", instance_id: "iid-a", local: { state: "running" } };
snap = {
  ...snap,
  meshes: { meshes: [{ mesh_id: "mesh-a", name: "Mesh A" }] },
  cells: [mineOf],
  mesh_peers: { "mesh-a": { peers: [
    { name: "alpha", instance_id: "iid-a", mesh_id: "mesh-a", own: true, presence: "online" },
    { name: "alpha", instance_id: "iid-other", mesh_id: "mesh-a", own: false, presence: "offline" },
  ] } },
};
meshSel = trafficScopeMesh = "mesh-a";
for (const id of ["iid-a", undefined]) { // the local list may not know its own id yet
  mineOf.instance_id = id;
  renderSidebarTree();
  assert.deepStrictEqual(findRows(domNodes["#sidebar-tree"]).map((r) => [r.dataset.instanceId, r.dataset.selectKind, r.dataset.cellGroup, r.dataset.cellStatus]),
    [["iid-a", "cell", "this_computer", "online"], ["iid-other", "peer", "other_members", "offline"]]);
  const text = collectText(findScopeButtons(domNodes["#sidebar-scopes"]).find((b) => b.dataset.scopeMesh === "mesh-a"));
  assert(text.includes("1 / 2"), "mesh-a count should be 1 / 2, got: " + text);
  assert.deepStrictEqual(trafficScopeInfo().allCells.map((c) => [c.local, c.online]), [[true, true], [false, false]]);
}

console.log("OK");
`

	file := filepath.Join(t.TempDir(), "local_mesh_key_test.js")
	if err := os.WriteFile(file, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, file).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
