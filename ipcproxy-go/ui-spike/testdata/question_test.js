// Runs the question dialog of app.js in place of APP, with a browser's way of turning keys into clicks.
const page = {};
let focused = null, active = null, confirmModalAction = null, confirmModalBusy = false;
const el = (id) => ({ id, tagName: /input/.test(id) ? "INPUT" : "BUTTON", hidden: id === "#modal-confirm", disabled: false, value: "", on: {},
  focus() { focused = this; active = null; }, addEventListener(type, f) { (this.on[type] ||= []).push(f); } });
const $ = (s) => (page[s] ||= el(s));
const opener = el("#opener");
function rememberModalTrigger() {}
function restoreModalFocus() {}
/*APP*/
const click = (b) => { if (b.onclick && !b.disabled) b.onclick({ target: b }); };
const send = (type, key, repeat = false) => {
  const target = focused, e = { type, key, repeat, target, prevented: false, preventDefault() { this.prevented = true; } };
  if (target !== opener) for (const f of $("#modal-confirm").on[type] || []) f(e);
  if (target.tagName !== "BUTTON") return;
  if (type === "keydown" && !e.prevented) { if (key === "Enter") click(target); else if (key === " ") active = target; }
  if (type === "keyup" && key === " ") { const a = active; active = null; if (!e.prevented && a === target) click(target); }
};
const failures = [];
const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
let done = 0;
const ask = (more) => { opener.onclick = () => openConfirmModal({ title: "t", body: "b", onConfirm: () => { done++; }, ...more }); done = 0; opener.focus(); };
const state = () => [done, !$("#modal-confirm").hidden, focused.id];
const settle = () => new Promise((r) => setTimeout(r));
(async () => {
  for (const [name, more, start] of [["removes", {}, "#confirm-cancel"], ["removes, with a reason", { showReason: true }, "#confirm-cancel"], ["installs", { confirmClass: "btn-primary" }, "#confirm-submit"]]) {
    ask(more); send("keydown", "Enter");
    want(name + ": starts", state(), [0, true, start]);
    for (let i = 0; i < 5; i++) send("keydown", "Enter", true);
    want(name + ": Enter held", state(), [0, true, start]);
    $("#confirm-submit").focus();
    for (let i = 0; i < 5; i++) send("keydown", "Enter", true);
    send("keyup", "Enter"); await settle();
    want(name + ": Enter held on Confirm", state(), [0, true, "#confirm-submit"]);
    send("keydown", " ", true); send("keyup", " "); await settle();
    want(name + ": Space down before", state(), [0, true, "#confirm-submit"]);
    send("keydown", "Enter"); send("keyup", "Enter"); await settle();
    want(name + ": Enter pressed", state().slice(0, 2), [1, false]);
    ask(more); click(opener); $("#confirm-submit").focus();
    send("keydown", " "); send("keydown", " ", true); send("keyup", " "); await settle();
    want(name + ": Space pressed", state().slice(0, 2), [1, false]);
    ask(more); click(opener); $("#confirm-cancel").focus(); send("keydown", "Enter"); send("keyup", "Enter"); await settle();
    want(name + ": Cancel", state().slice(0, 2), [0, false]);
    ask(more); click(opener); click($("#confirm-submit")); await settle();
    want(name + ": mouse", state().slice(0, 2), [1, false]);
  }
  if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
})();
