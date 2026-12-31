const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const appJs = fs.readFileSync(path.join(__dirname, "..", "assets", "app.js"), "utf8");
const m = appJs.match(/function meshDisplayName\(m\) \{[\s\S]*?\n\}\nfunction formatMeshOptionLabel\(m, list\) \{[\s\S]*?\n\}/);
assert.ok(m, "meshDisplayName and formatMeshOptionLabel must exist in app.js");

const ctx = {};
vm.runInNewContext(m[0], ctx);

assert.equal(ctx.meshDisplayName({ mesh_id: "msh_1", name: "alpha" }), "alpha");
assert.equal(ctx.meshDisplayName({ mesh_id: "msh_2", name: "   \t  " }), "msh_2");
assert.equal(ctx.meshDisplayName({ mesh_id: "msh_3", name: "" }), "msh_3");
assert.equal(ctx.meshDisplayName({ mesh_id: "msh_4" }), "msh_4");
assert.equal(ctx.meshDisplayName(null), "");

const list = [
  { mesh_id: "msh_a", name: "team" },
  { mesh_id: "msh_b", name: " team " },
  { mesh_id: "msh_c", name: "   " },
];
assert.equal(ctx.formatMeshOptionLabel(list[0], list), "team (msh_a)");
assert.equal(ctx.formatMeshOptionLabel(list[1], list), "team (msh_b)");
assert.equal(ctx.formatMeshOptionLabel(list[2], list), "msh_c");
console.log("ok");
