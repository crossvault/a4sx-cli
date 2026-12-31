// Behavioral test for populateMeshSelect single-mesh auto-select & hide.
// Verifies:
// 1. 0 meshes: select hidden, manual input shown, field wrapper visible.
// 2. 1 mesh: select shown with sole mesh auto-selected (even without preferredMeshID/meshSel),
//    manual input hidden, field wrapper hidden (don't ask when only one mesh exists).
// 3. 2 meshes: select shown, field wrapper visible, preferredMeshID or meshSel respected.
const failures = [];
const assert = (ok, msg) => { if (!ok) failures.push(msg); };

const mk = (o = {}) => Object.assign({
  hidden: false,
  value: "",
  children: [],
  replaceChildren(...kids) { this.children = kids; },
}, o);

let snap = { meshes: { meshes: [] } };
let meshSel = "";
const meshesOf = (s) => (s && s.meshes && Array.isArray(s.meshes.meshes)) ? s.meshes.meshes : [];
const formatMeshOptionLabel = (m) => (m && m.name) || (m && m.mesh_id) || "";
const domEl = (tag, attrs = {}) => ({
  tagName: String(tag).toUpperCase(),
  value: attrs.value || "",
  textContent: attrs.text || "",
});

/*POPULATE*/

(() => {
  const sel = mk();
  const inp = mk();
  const field = mk();

  // 0 meshes
  snap = { meshes: { meshes: [] } };
  meshSel = "";
  const has0 = populateMeshSelect(sel, inp, "msh_manual", field);
  assert(has0 === false, "0 meshes must return false");
  assert(sel.hidden === true, "0 meshes must hide select");
  assert(inp.hidden === false, "0 meshes must show manual input");
  assert(field.hidden === false, "0 meshes must keep field visible for manual input");
  assert(inp.value === "msh_manual", "0 meshes must populate preferredMeshID into input");

  // 1 mesh, no preferredMeshID or meshSel
  snap = { meshes: { meshes: [{ mesh_id: "msh_only1", name: "Home" }] } };
  meshSel = "";
  const has1 = populateMeshSelect(sel, inp, "", field);
  assert(has1 === true, "1 mesh must return true");
  assert(sel.hidden === false, "1 mesh must keep select unhidden so value submits");
  assert(inp.hidden === true, "1 mesh must hide manual input");
  assert(field.hidden === true, "1 mesh must hide mesh field wrapper");
  assert(sel.value === "msh_only1", `1 mesh must auto-select sole mesh, got ${sel.value}`);

  // 2 meshes, preferredMeshID respected
  snap = { meshes: { meshes: [{ mesh_id: "msh_a", name: "Work" }, { mesh_id: "msh_b", name: "Home" }] } };
  meshSel = "msh_a";
  const has2 = populateMeshSelect(sel, inp, "msh_b", field);
  assert(has2 === true, "2 meshes must return true");
  assert(sel.hidden === false, "2 meshes must show select");
  assert(inp.hidden === true, "2 meshes must hide manual input");
  assert(field.hidden === false, "2 meshes must keep mesh field visible");
  assert(sel.value === "msh_b", `2 meshes must respect preferredMeshID, got ${sel.value}`);

  if (failures.length) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
})();
