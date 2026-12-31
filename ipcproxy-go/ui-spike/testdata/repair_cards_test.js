// Unit checks for H7 repair card actions in assets/app.js.
// Ensures no repair button silently switches tabs or opens an unrelated settings page.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const appJS = fs.readFileSync(path.join(__dirname, "..", "assets", "app.js"), "utf8");
const start = appJS.indexOf("async function runRepairAction(act)");
assert(start >= 0, "runRepairAction not found in app.js");
const end = appJS.indexOf("async function loadRepairCards()", start);
assert(end > start, "loadRepairCards boundary not found in app.js");
const body = appJS.slice(start, end);

// Honest actions: never silently switch to home or open settings("host") instead of the state folder.
assert(!body.includes('switchView("home")'), "runRepairAction must not silently switch to home view");
assert(!body.includes('openSettings("host")'), "runRepairAction must not silently open host settings for OpenStateFolder");
assert(body.includes('case "OpenStateFolder":'), "runRepairAction must handle OpenStateFolder");
assert(body.includes('call("OpenStateFolder")'), "runRepairAction must invoke OpenStateFolder RPC");
assert(body.includes('case "BuildSupportBundle":'), "runRepairAction must handle Check again (BuildSupportBundle)");
assert(body.includes("Checked local status again."), "Check again must report honest toast");
assert(body.includes('act.kind === "copy"'), "runRepairAction must support copy actions");

// A look at the cards that finds the same ones leaves their buttons alone; a changed one, or a chosen cell, draws them anew.
const loadEnd = appJS.indexOf('if ($("#settings-open-help-me"))', end);
assert(loadEnd > end, "end of loadRepairCards not found in app.js");
(async () => {
  const src = appJS.slice(end, loadEnd).replace(/\nif \(\$\("#settings-refresh-repair"\)\)[^\n]*/g, "");
  let drawn = 0, cards = [{ fault_id: "crash_loop", title: "t", message: "m", actions: [{ id: "restart-cell", target: "RestartCell", label: "Restart cell" }] }], chosen = null;
  const panel = { dataset: {}, hidden: true, kids: [], replaceChildren(...k) { this.kids = k; drawn++; }, querySelector(s) { return s === "[data-fault-id]" ? this.kids.find((k) => k.dataset && k.dataset.faultId) || null : null; } };
  const load = new Function("$", "info", "call", "domEl", "resolveRepairCellTarget", "lastRepairActionStatus", "setRepairActionStatus", "openConfirmModal", "runRepairAction", src + "; return loadRepairCards;")(
    () => panel, { self_repair_enabled: true }, async () => cards, (tag, props) => ({ tag, ...props }), () => chosen, null, () => {}, () => {}, () => {});
  await load(); await load(); await load();
  assert.strictEqual(drawn, 1, "the same cards were drawn again");
  chosen = { cell: "a" }; await load();
  assert.strictEqual(drawn, 2, "a chosen cell must enable the button");
  cards = []; await load();
  cards = [{ fault_id: "crash_loop", title: "t", message: "m", actions: [{ id: "restart-cell", target: "RestartCell", label: "Restart cell" }] }]; await load();
  assert.strictEqual(drawn, 4, "cards that come back must be drawn");
  console.log("repair_cards_test.js: OK");
})().catch((err) => { console.error(err); process.exit(1); });
