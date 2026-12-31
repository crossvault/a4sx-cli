// Runs the mesh settings part of app.js in place of APP (app_script_test.go).
const page = {};
const $ = (s) => (page[s] ||= { value: "", hidden: true, disabled: false, addEventListener() {} });
const seg = ["queue", "drop"].map((offline) => ({ dataset: { offline }, on: false, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, classList: { toggle(_, v) { this.b.on = v; } } }));
for (const b of seg) b.classList.b = b;
const $$ = () => seg;
const document = { activeElement: null };
const meshSettingsCache = new Map(), meshSel = "msh_1", snap = null;
const meshesOf = () => [], copyText = () => {}, showToast = () => {}, loadSnap = () => {};
const formatModalErrorPayload = (e, fallback) => ({ message: String(e || fallback || ""), detail: "" });
const renderInlineErrorBox = () => {}, makeActionBtn = () => ({});
let answer = null, sent = [];
let saved = { ok: true }, loads = 0;
const call = async (name, ...args) => {
  if (name === "GetMeshSettings") { loads++; return answer; }
  sent.push([name, ...args]);
  return saved;
};
/*CHANGED*/
let msetLoadedForMesh = "";
let msetOfflineVal = "", msetShown = { ttl: "", offline: "" }, msetBusy = false;
/*APP*/
const failures = [];
const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
const marked = () => seg.filter((b) => b.on).map((b) => b.dataset.offline).join();
const none = { ttl: "", offline: "" };
for (const [what, data, ttl, offline] of [
  ["all there", { delivery: { ttl_s: 86400, offline: "queue" } }, "24h", "queue"],
  ["minutes", { delivery: { ttl_s: 900, offline: "drop" } }, "15m", "drop"],
  ["seconds, no offline", { delivery: { ttl_s: 90 } }, "90s", "drop"],
  ["no delivery", { mesh_id: "msh_1", delivery: null }, "", ""],
  ["other shape", { delivery_ttl: "1h", offline_mode: "queue" }, "", ""],
  ["nothing", undefined, "", ""],
]) {
  fillMeshSettings(meshDeliveryOf(data));
  want(what, [$("#mset-ttl").value, marked()], [ttl, offline]);
  want(what + ", untouched", [changedMeshSettings(), $("#mset-save").disabled], [none, true]);
  $("#mset-ttl").value = "2h"; updateMeshSettingsSave();
  want(what + ", new time", [changedMeshSettings(), $("#mset-save").disabled], [{ ttl: "2h", offline: "" }, false]);
}
fillMeshSettings(meshDeliveryOf({ delivery: { ttl_s: 900, offline: "drop" } }));
setOfflineSegUI("queue");
want("only the mode", changedMeshSettings(), { ttl: "", offline: "queue" });
setOfflineSegUI("drop");
want("and back", $("#mset-save").disabled, true);

(async () => {
  const save = $("#mset-save").onclick;
  answer = { ok: true, data: { mesh_id: "msh_1", delivery: { ttl_s: 900, offline: "drop" }, local: {} } };
  await loadMeshSettings("msh_1");
  $("#mset-ttl").value = "2h"; updateMeshSettingsSave();
  await save();
  want("only the time is sent", sent, [["SetMeshSettings", "msh_1", "2h", ""]]);
  for (const a of [{ ok: false, error: "no" }, { ok: true, data: { mesh_id: "msh_1", delivery: null } }]) {
    sent = []; answer = a;
    await loadMeshSettings("msh_1");
    want("unreadable: nothing marked", [$("#mset-ttl").value, marked()], ["", ""]);
    await save();
    want("unreadable: Save sends nothing", sent, []);
  }
  // after a timeout the page shows what a4sx says now; after a plain "no" the person's input stays
  for (const [status, n] of [["timeout", 1], ["error", 0]]) {
    answer = { ok: true, data: { mesh_id: "msh_1", delivery: { ttl_s: 900, offline: "drop" } } };
    await loadMeshSettings("msh_1");
    $("#mset-ttl").value = "2h"; updateMeshSettingsSave();
    saved = { ok: false, status }; loads = 0;
    await save();
    await new Promise((r) => setTimeout(r));
    want("loaded again after " + status, [loads, $("#mset-ttl").value], [n, n ? "15m" : "2h"]);
  }
  if (failures.length) throw new Error(failures.join("; "));
})().catch((e) => { console.error(String(e)); process.exit(1); });
