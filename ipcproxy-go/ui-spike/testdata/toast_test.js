// Runs the messages part of app.js (app_script_test.go puts it in place of APP) on a small stand-in for the page.
class El {
  constructor(tag) { this.tag = tag; this.children = []; this.hidden = false; this.className = ""; this.textContent = ""; this.attrs = {}; this.parent = null; }
  setAttribute(k, v) { this.attrs[k] = v; }
  appendChild(c) { c.parent = this; this.children.push(c); return c; }
  remove() { this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; }
  get lastElementChild() { return this.children[this.children.length - 1] || null; }
  querySelector(tag) {
    for (const c of this.children) { const f = c.tag === tag ? c : c.querySelector(tag); if (f) return f; }
    return null;
  }
  all() { return this.textContent + this.children.map((c) => c.all()).join(""); }
}
const page = {};
const $ = (s) => (page[s] ||= new El("div"));
const document = { createElement: (t) => new El(t) };
let timers = [];
const setTimeout = (f, ms) => { const t = { f, ms }; timers.push(t); return t; };
const clearTimeout = (t) => { timers = timers.filter((x) => x !== t); };
let toastTimer = null, lastActionResult = null, openedDrawerWith = null, switchedViewTo = null;
const switchView = (v) => { switchedViewTo = v; }, showActionDrawer = (r) => { openedDrawerWith = r; };
const statusPillMeta = (r) => ["", "", r.ok ? "toast-ok" : "toast-bad"];
let copiedText = "", copiedWhat = "", loginCalled = 0, settingsTab = "";
const copyText = (txt, what) => { copiedText = txt; copiedWhat = what; };
const beginLogin = () => { loginCalled++; };
const openSettings = (tab) => { settingsTab = tab; };
const classifyErrorReason = (raw) => {
  const lo = String(raw || "").toLowerCase();
  if (/not[_ ]signed[_ ]in|401/.test(lo)) return { kind: "auth", message: "You are not signed in to a4sx on this computer." };
  if (/a4sx.*not found/.test(lo)) return { kind: "missing_cli", message: "a4sx is not installed or this app cannot find it." };
  return { kind: "other", message: "" };
};
const isPlainErrorSentence = (t) => !/\b(exit status|panic:|schtasks)\b/i.test(String(t || "")) && !/^[a-z]+_[a-z0-9_]+$/.test(String(t || ""));
/*DOMEL*/
/*APP*/
const failures = [];
const want = (ok, what) => { if (!ok) failures.push(what); };
const staying = () => $("#toasts-staying").children.map((c) => c.all());
const reset = () => { timers = []; $("#toasts-staying").children = []; hideToast(); };
const cell = (n) => ({ ok: true, stays: true, summary: "cell " + n });
const opened = { ok: true, summary: "Opened in browser" };
const failed = { ok: false, summary: "Couldn't open link", error: "why" };

for (const next of [opened, failed]) {
  reset(); showToast(cell(1), false); showToast(next, false);
  want(staying().join() === "cell 1×", next.summary + " after a staying message: it is gone: " + staying());
  want(!$("#toast").hidden && $("#toast-msg").textContent === next.summary, next.summary + " after a staying message: not shown");
  want($("#toast-sub").textContent === (next.error || ""), next.summary + ": its reason is missing");
  reset(); showToast(next, false); showToast(cell(1), false);
  want(staying().join() === "cell 1×" && !$("#toast").hidden && $("#toast-msg").textContent === next.summary, "a staying message after " + next.summary);
  for (const t of timers.splice(0)) t.f();
  want($("#toast").hidden && staying().length === 1, "after the time only the staying message is left");
}
// A sentence of the app's own that names a folder is shown as it is, without its code.
for (const code of ["no_folder", "no_program"]) {
  reset(); showToast({ ok: false, summary: "The chat's folder no longer exists on this computer. (/Users/x/exit status)", error: code }, false);
  want($("#toast-msg").textContent.endsWith("(/Users/x/exit status)") && !$("#toast-sub").textContent, code + ": " + $("#toast-msg").textContent + " | " + $("#toast-sub").textContent);
}
reset(); showToast(cell(1), false); showToast(cell(2), false);
want(staying().join() === "cell 1×,cell 2×", "two staying messages: " + staying());
want(timers.length === 0, "a staying message has a timer");
want(closeStayingToast() && staying().join() === "cell 1×", "Esc closes the newest one");
const x = $("#toasts-staying").children[0].querySelector("button");
want(x.attrs["aria-label"] === "Dismiss", "the button to close has no name");
x.onclick();
want(staying().length === 0 && !closeStayingToast(), "the button closes it");
// Staying warning toast with Output button (G1)
reset(); openedDrawerWith = null; switchedViewTo = null;
const warn = { ok: true, stays: true, warning: true, summary: "Removed — hooks.json note", output: "full hooks.json output" };
showToast(warn, true);
const warnEl = $("#toasts-staying").children[0];
want(warnEl.className === "toast toast-warn", "warning toast class: " + warnEl.className);
const outBtn = warnEl.querySelector("button");
want(outBtn.textContent === "Output", "expected Output button first, got: " + outBtn.textContent);
outBtn.onclick();
want(openedDrawerWith === warn && switchedViewTo === "home" && staying().length === 0, "Output button opens drawer with warning result and dismisses toast");
// D2: toast action buttons (Copy details / Sign in again / Open Settings) and plain error filtering
reset();
showToast({ ok: false, summary: "Couldn't save", error: "exit status 1" }, false);
want($("#toast-sub").textContent === "", "raw exit status leaked into toast-sub: " + $("#toast-sub").textContent);
want(!$("#toast-action").hidden && $("#toast-action").textContent === "Copy details", "expected Copy details action button");
$("#toast-action").onclick();
want(copiedText === "exit status 1" && copiedWhat === "error details", "Copy details copied wrong text: " + copiedText);
reset();
showToast({ ok: false, summary: "Couldn't load", error: "not_signed_in" }, false);
want(!$("#toast-action").hidden && $("#toast-action").textContent === "Sign in again", "expected Sign in again button");
$("#toast-action").onclick();
want(loginCalled === 1 && $("#toast").hidden, "Sign in again should call beginLogin and hide toast");
reset();
showToast({ ok: false, summary: "Couldn't start", error: "a4sx binary not found" }, false);
want(!$("#toast-action").hidden && $("#toast-action").textContent === "Open Settings", "expected Open Settings button");
$("#toast-action").onclick();
want(settingsTab === "host" && $("#toast").hidden, "Open Settings should open host settings and hide toast");
if (failures.length) throw new Error(failures.join("; "));
