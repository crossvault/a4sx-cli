// Runs the D2 friendly error helpers part of app.js (app_script_test.go puts it in place of APP).
class El {
  constructor(tag) { this.tag = tag; this.children = []; this.hidden = false; this.className = ""; this.textContent = ""; this.attrs = {}; this.style = {}; this.dataset = {}; }
  setAttribute(k, v) { this.attrs[k] = v; }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren(...cs) { this.children = cs.slice(); }
  text() { return this.textContent + this.children.map((c) => (typeof c === "string" ? c : c.text())).join(""); }
  buttons() {
    const out = [];
    if (this.tag === "button") out.push(this);
    for (const c of this.children) if (c && typeof c.buttons === "function") out.push(...c.buttons());
    return out;
  }
}
const document = {
  createElement: (t) => new El(t),
  createTextNode: (s) => String(s),
};
let copied = [], loginCount = 0, settingsTarget = "";
const copyText = (t, w) => { copied.push([t, w]); };
const beginLogin = () => { loginCount++; };
const openSettings = (tab) => { settingsTarget = tab; };
const meshNameById = () => "";
const formatBrowserConfirmError = (res, fb) => res.summary || fb;
/*DOMEL*/
/*APP*/
const failures = [];
const want = (ok, what) => { if (!ok) failures.push(what); };

want(safeErrorText(null) === "" && safeErrorText("undefined") === "" && safeErrorText(" ok ") === "ok", "safeErrorText");
want(classifyErrorReason("401 unauthorized").kind === "auth", "classify auth");
want(classifyErrorReason("request timed out").kind === "timeout", "classify timeout");
want(classifyErrorReason("invalid json reply").kind === "bad_reply", "classify bad_reply");
want(classifyErrorReason("a4sx binary not found").kind === "missing_cli", "classify missing_cli");
want(!isPlainErrorSentence("exit status 1"), "raw exit status must not be plain");
want(!isPlainErrorSentence("not_signed_in"), "raw snake_case code must not be plain");
want(!isPlainErrorSentence("C:\\Users\\alice\\a4sx.exe"), "raw path must not be plain");
want(isPlainErrorSentence("Couldn't turn on waking."), "plain sentence should pass");

const authBox = new El("div");
showModalError(authBox, { ok: false, error: "not_signed_in", summary: "" }, { fallback: "Could not load." });
want(authBox.buttons().some((b) => b.textContent === "Sign in again"), "auth error should show Sign in again button");
want(authBox.buttons().some((b) => b.textContent === "Copy details"), "raw error should show Copy details button");
want(authBox.text().includes("not signed in"), "auth error should show plain message");
authBox.buttons().find((b) => b.textContent === "Sign in again").onclick();
want(loginCount === 1, "Sign in again should call beginLogin");

const cliBox = new El("div");
showModalError(cliBox, { ok: false, error: "executable file not found: a4sx" }, { fallback: "Failed." });
want(cliBox.buttons().some((b) => b.textContent === "Open Settings"), "missing_cli should show Open Settings button");
cliBox.buttons().find((b) => b.textContent === "Open Settings").onclick();
want(settingsTarget === "host", "Open Settings should target host");

let retried = 0;
const retryBox = new El("div");
showModalError(retryBox, { ok: false, error: "exit status 2" }, { fallback: "Couldn't turn on waking.", onRetry: () => { retried++; } });
want(retryBox.text().includes("Couldn't turn on waking."), "raw exit status should fall back to plain sentence");
want(retryBox.buttons().some((b) => b.textContent === "Try again"), "retry error should show Try again button");
retryBox.buttons().find((b) => b.textContent === "Try again").onclick();
want(retried === 1, "Try again should invoke onRetry");

if (failures.length) throw new Error(failures.join("; "));
