const assert = require("assert");

const calls = [];
let consents = [];
let rendered = 0;
let cellsBackLoaded = 0;
let toasts = [];
let lastModal = null;

function call(method, ...args) {
  calls.push([method, ...args]);
  if (method === "ListMacReducedIsolationConsents") return Promise.resolve([...consents]);
  if (method === "AcceptMacReducedIsolationConsent") {
    const key = `${args[0]}/${args[1]}`;
    if (!consents.includes(key)) consents.push(key);
    return Promise.resolve(null);
  }
  if (method === "RevokeMacReducedIsolationConsent") {
    const key = `${args[0]}/${args[1]}`;
    consents = consents.filter((k) => k !== key);
    return Promise.resolve(null);
  }
  return Promise.resolve(null);
}
function render() { rendered++; }
async function loadCellsBack() { cellsBackLoaded++; }
function showToast(msg, stay) { toasts.push({ msg, stay }); }
function safeErrorText(x) { return String(x || ""); }
function openConfirmModal(opts) { lastModal = opts; }
const AGAIN_APPS = {};
function harnessLabel(x, d) { return d || x; }
global.window = { addEventListener() {}, A4SXSidebarMenu: { refresh() {} } };

/*MAC_CONSENT*/
/*CELL_BACK*/
/*AGAIN_SAID*/

(async () => {
  // 1. Copy surfaces needs_mac_reduced_consent clearly.
  const back = cellBackText({
    name: "worker",
    mesh_id: "msh_team1",
    kind: "terminal",
    state: "closed",
    folder: "/tmp/proj",
    command: "a4sx launch --cell worker",
    needs_mac_reduced_consent: true,
  }, { mesh_id: "msh_team1" });
  assert.ok(back.macReducedConsentNote && back.macReducedConsentNote.includes("until you allow reduced isolation"));
  assert.deepStrictEqual(back.macReducedConsent, { meshID: "msh_team1", cellName: "worker" });

  // 1b. Side-panel "Allow reduced isolation…" (no onAccepted) labels the confirm button "Allow".
  confirmMacReducedIsolation("msh_team1", "worker");
  assert.strictEqual(lastModal.confirmLabel, "Allow");

  // 2. Open / Open again consent prompt uses exact approved wording and Start button.
  let retried = 0;
  confirmMacReducedIsolation("msh_team1", "worker", async () => { retried++; });
  assert.strictEqual(lastModal.title, "Start this cell with reduced isolation?");
  assert.strictEqual(
    lastModal.body,
    "a4sx can't sandbox an agent on macOS yet. The agent in this cell runs as you, so it could read this cell's mesh key and your files. a4sx remembers your yes for this cell. You can take it back in the cell's menu."
  );
  assert.strictEqual(lastModal.confirmLabel, "Start");

  // 3. Cancel does not accept or retry; Start accepts, records consent, and retries.
  assert.strictEqual(hasMacReducedIsolationConsentFor("msh_team1", "worker"), false);
  await lastModal.onConfirm();
  assert.strictEqual(retried, 1);
  assert.strictEqual(hasMacReducedIsolationConsentFor("msh_team1", "worker"), true);

  // 4. Revoke from the cell's menu clears consent.
  await revokeMacReducedIsolationFor("msh_team1", "worker");
  assert.strictEqual(hasMacReducedIsolationConsentFor("msh_team1", "worker"), false);

  // 5. againSaid maps mac_reduced_isolation_required cleanly.
  assert.ok(againSaid("mac_reduced_isolation_required").includes("macOS"));
  console.log("mac_reduced_isolation_ui_test.js PASS");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
