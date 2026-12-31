// Runs cellTrouble and cellStatePill of app.js in place of APP.
const failures = [], document = { createElement: () => ({ appendChild() {} }) };
/*DOMEL*/
/*APP*/
const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
const pill = (local, run, f = {}) => { const p = cellStatePill(run, cellTrouble({ local }), f, local); return [p.className, p.textContent, p.title || ""]; };
const off = "running, off the mesh: restart to accept the new sign-in", exp = "its Claude sign-in has expired or was revoked";
want("healthy", pill({ state: "running" }, true), ["pill pill-ok", "running", ""]);
want("off its mesh", pill({ state: "running", state_text: off }, true), ["pill pill-warn", "needs attention", off]);
want("sign-in expired, stopped", pill({ state: "stored", state_text: exp }, false), ["pill pill-warn", "needs attention", exp]);
want("stored", pill({ state: "stored" }, false), ["pill pill-dim", "stopped", ""]);
want("stale", pill({}, false, { state: "stale" }), ["pill pill-dim", "stopped", ""]);
want("nothing known", pill({}, false), ["pill pill-dim", "stopped", ""]);
want("no text", [cellTrouble(null), cellTrouble({}), cellTrouble({ local: { state_text: 5 } })], ["", "", ""]);
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
