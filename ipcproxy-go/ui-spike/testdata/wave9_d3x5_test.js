// Standalone verification tests for Wave 9 D3/X5 UI fixes in assets/index.html and assets/app.js.
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const assetsDir = path.join(__dirname, "..", "assets");
const html = fs.readFileSync(path.join(assetsDir, "index.html"), "utf8");
const js = fs.readFileSync(path.join(assetsDir, "app.js"), "utf8");

// 1. MODAL_STACK order must match Escape dismissal order.
const stackMatch = js.match(/const MODAL_STACK = \[([\s\S]*?)\];/);
assert(stackMatch, "MODAL_STACK not found in app.js");
const stackIds = [...stackMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);

const escMatch = js.match(/if \(e\.key === "Escape"\) \{([\s\S]*?)closeOverlayDrawers\(\);/);
assert(escMatch, "Escape handler not found in app.js");
const escIds = [...new Set([...escMatch[1].matchAll(/\$\("#([^"]+)"\)/g)].map((m) => m[1]))]
  .filter((id) => stackIds.includes(id));

assert.deepStrictEqual(
  escIds,
  stackIds,
  `Escape modal dismissal order must match MODAL_STACK.\n  Escape:      ${escIds.join(", ")}\n  MODAL_STACK: ${stackIds.join(", ")}`
);

// 2. Re-opening #action-drawer in showBulkActionDrawer and showActionDrawer resets aria-expanded="true".
for (const fnName of ["showBulkActionDrawer", "showActionDrawer"]) {
  const start = js.indexOf(`function ${fnName}(`);
  assert(start >= 0, `${fnName} not found`);
  const end = js.indexOf("\n}\n", start);
  const body = js.slice(start, end > start ? end : start + 2000);
  assert(body.includes('classList.remove("collapsed")'), `${fnName} should remove collapsed class`);
  assert(
    body.includes('setAttribute("aria-expanded", "true")'),
    `${fnName} must reset #drawer-toggle-body aria-expanded="true" when opening`
  );
}

// 3. #sidebar-search, #peer-search, and #matrix-search handle Escape to clear filter and stopPropagation.
for (const [id, varName] of [
  ["sidebar-search", "sidebarFilter"],
  ["peer-search", "peerFilter"],
  ["matrix-search", "matrixFilter"],
]) {
  const re = new RegExp(
    `\\$\\("#${id}"\\)\\.addEventListener\\("keydown",\\s*\\(e\\)\\s*=>\\s*\\{[\\s\\S]*?e\\.key === "Escape"[\\s\\S]*?e\\.stopPropagation\\(\\);[\\s\\S]*?e\\.target\\.value = "";[\\s\\S]*?${varName} = "";`
  );
  assert(re.test(js), `#${id} must clear ${varName} and stopPropagation on Escape`);
}

// 4. #rules-view-seg and #rules-preset-seg expose aria-pressed in index.html and keep it synced in app.js.
assert(
  /<button[^>]*data-rmode="matrix"[^>]*aria-pressed="true"/.test(html),
  "#rules-view-seg matrix button must default to aria-pressed=\"true\""
);
assert(
  /<button[^>]*data-rmode="editor"[^>]*aria-pressed="false"/.test(html),
  "#rules-view-seg editor button must default to aria-pressed=\"false\""
);
for (const preset of ["own", "open", "closed"]) {
  assert(
    new RegExp(`<button[^>]*data-preset="${preset}"[^>]*aria-pressed="false"`).test(html),
    `#rules-preset-seg ${preset} button must declare aria-pressed`
  );
}
const rmodeSyncs = [...js.matchAll(/rules-view-seg \.seg-btn[\s\S]{0,200}aria-pressed/g)];
assert(rmodeSyncs.length >= 2, "both #rules-view-seg toggle sites must update aria-pressed");
assert(
  /rules-preset-seg \.seg-btn[\s\S]{0,200}aria-pressed/.test(js),
  "#rules-preset-seg render loop must update aria-pressed"
);

// 5. #settings-nav exposes aria-current="page" on the active section in index.html and selectSettingsSection().
assert(
  /<button[^>]*class="snav-item on"[^>]*data-ssec="account"[^>]*aria-current="page"/.test(html),
  "#settings-nav default active item must have aria-current=\"page\""
);
const selSecStart = js.indexOf("function selectSettingsSection(");
assert(selSecStart >= 0, "selectSettingsSection not found");
const selSecBody = js.slice(selSecStart, selSecStart + 700);
assert(
  selSecBody.includes('setAttribute("aria-current", "page")') &&
    selSecBody.includes('removeAttribute("aria-current")'),
  "selectSettingsSection must update aria-current=\"page\" on active #settings-nav item"
);

console.log("wave9_d3x5_test.js: OK");
