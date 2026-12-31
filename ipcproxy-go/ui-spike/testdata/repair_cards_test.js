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

console.log("repair_cards_test.js: OK");
