// The new view: a set filter stays visible, the open list of join requests isn't thrown away, "Show on This computer"
// doesn't narrow the chats.
"use strict";
const assert = require("node:assert");
const els = {};
const el = () => ({ hidden: false, classList: { toggle() {}, remove() {} }, setAttribute() {}, dataset: {} });
for (const id of ["#peer-filter-bar", "#l4-peer-filter-toggle", "#l4-peer-filter-drawer", "#peer-count-meta"]) els[id] = el();
const $ = (s) => els[s] || null;
const layout4Enabled = () => true;
const L4_PEER_FILTER_MIN_CELLS = 10;
let l4PeerFilterMeshID = "", l4PeerFiltersExpanded = false;
let peerFilter = "", peerStatusFilter = "all", peerOwnerFilter = "all";
let meshSubTab = "members";
let meshRequestsCache = new Map([["msh_a", {}]]);
/*APP*/

syncLayout4PeerFilterBar(3, "msh_a");
assert.strictEqual(els["#peer-filter-bar"].hidden, true, "a small mesh needs no filter");
for (const set of [() => { peerStatusFilter = "offline"; }, () => { peerStatusFilter = "all"; peerOwnerFilter = "others"; }, () => { peerOwnerFilter = "all"; peerFilter = "x"; }]) {
  set();
  syncLayout4PeerFilterBar(3, "msh_a");
  assert.strictEqual(els["#peer-filter-bar"].hidden, false, "a filter is set, but nothing shows it");
  assert.strictEqual(els["#peer-count-meta"].hidden, false, "0 of 3 shown must stay");
}

pruneStaleMeshRequestsCache({ me: null });
assert.strictEqual(meshRequestsCache.size, 1, "People is open: its requests must stay");
meshSubTab = "overview";
pruneStaleMeshRequestsCache({ me: null });
assert.strictEqual(meshRequestsCache.size, 0, "elsewhere old requests go");
