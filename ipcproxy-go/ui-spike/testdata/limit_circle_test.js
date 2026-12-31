// Runs primaryQuotaSummary and renderAccountPill of app.js in place of APP.
let snap = null, accountsSnap = null;
const page = {}, failures = [], C = { accent: "accent", dim: "dim" };
const el = () => ({ textContent: "", title: "", hidden: false, kids: [], setAttribute() {}, classList: { add() {}, remove() {} }, replaceChildren(...kids) { this.kids = kids; } });
const $ = (s) => (page[s] ||= el());
const accountIdentity = () => "", personSVG = () => "person", resetIn = (t) => (t ? "Resets in 2h" : ""), ringSVG = (pct) => `circle ${pct}`;
/*APP*/
const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
const inn = { v: 1, cells: [] }, out = { signed_in: false }, relay = { bytes_today: { used: 25, limit: 100 } };
const look = (me, usage, accounts) => {
  snap = me && { me, usage }; accountsSnap = accounts && { accounts };
  renderAccountPill();
  return [!$("#account-ring-btn").hidden, $("#account-pill-ring").kids, $("#popover-usage-hint").textContent];
};
const none = [false, [], ""], limit = (pct) => [{ provider: "claude", limits: [{ label: "5h", remaining_pct: pct, resets_at: 1 }] }];
want("checking", look(null), none);
want("signed in, accounts not read yet", look(inn, {}, null), none);
want("signed in without limits", look(inn, {}, [{ provider: "claude" }, { provider: "codex", limits: [] }]), none);
want("only relay numbers", look(inn, relay, [{ provider: "a4sx-router", details: "25 B / 100 B relay today" }]), none);
want("signed out", look(out, {}, []), none);
want("a limit arrives", look(inn, relay, limit(40)), [true, ["circle 40"], "40% left · 2h"]);
want("its words", $("#account-ring-btn").title, "5h: 40% left · Resets in 2h");
want("nothing left is a limit too", look(inn, relay, limit(0)), [true, ["circle 0"], "0% left · 2h"]);
want("the lowest of several", look(out, {}, [...limit(70), ...limit(12)]), [true, ["circle 12"], "12% left · 2h"]);
want("the limit disappears", look(inn, relay, []), none);
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
