// Runs the parts of app.js that show the account in place of APP.
let snap = null, accountsSnap = null, loginState = null, logoutBusy = false;
const page = {};
const el = () => {
  const classes = new Set(), e = { text: "", kids: [], title: "", className: "", hidden: false, classes, addEventListener() {}, setAttribute() {}, classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), toggle: (c, f) => { const on = f === undefined ? !classes.has(c) : !!f; on ? classes.add(c) : classes.delete(c); return on; } } };
  e.replaceChildren = (...kids) => { e.text = ""; e.kids = kids; };
  Object.defineProperty(e, "textContent", { get: () => e.text, set: (v) => { e.text = v; e.kids = []; } });
  return e;
};
const $ = (s) => (page[s] ||= el()), $$ = () => [], C = {}, domEl = (tag, attrs) => ({ tag, ...attrs }), svgEl = (tag) => tag, ringSVG = el, primaryQuotaSummary = () => null;
const document = { querySelector: () => null };
const currentView = "home";
const meshesOf = (s) => (s && s.meshes && s.meshes.meshes) || [], cellsOf = (s) => (s && s.cells && s.cells.cells) || [];
const allCellsAcrossMeshes = (s) => [...cellsOf(s), ...Object.values((s && s.mesh_peers) || {}).flat()];
const applySidebarListVisibility = () => {}, renderLayout4AccountInline = () => {}, layout4Enabled = () => true;
/*APP*/
const failures = [];
const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
// everything the window says about the account
const shown = (s, accounts) => {
  snap = { host: "computer-7.example", me: { v: 1, cells: [] }, usage: { v: 1, plan: "free" }, ...s };
  accountsSnap = { accounts: accounts || [] };
  renderAuthUI();
  return [page["#account-avatar"], page["#account-pill-name"], page["#popover-email"], page["#settings-account-label"]].map((e) => e.hidden ? "" : (e.kids[0] || e.textContent))
    .concat([browserConfirmWaitingHint(), approveInBrowserWaitingHint(), formatBrowserConfirmError({ status: "timeout" }, "")]);
};
const same = "your browser is signed in with the same a4sx account as this app. Click Cancel to stop waiting.";
const none = ["svg", "Signed in", "", "",
  "Waiting for browser confirmation… Make sure " + same, "Waiting for approval in your browser… Make sure " + same,
  "Browser confirmation timed out. If your browser is signed in with a different a4sx account than this app, switch to the same account in your browser and try again."];

want("no name reported", shown({}), none);
want("no name from cells", shown({ mesh_peers: { msh_1: [{ instance_id: "ins_1", name: "c1", own: true, owner: "Name One" }, { instance_id: "ins_2", name: "c2", owner_name: "Name Two" }] } }), none);
want("no name from the snapshot", shown({ account_name: "Name One" }), none);
want("no name from the usage", shown({ usage: { v: 1, plan: "free", name: "Name One", account: { email: "one@example.com" } } }), none);
want("no name from other fields", shown({ me: { v: 1, cells: [], name: "Name One", owner: "Name One", member: { display_name: "Name One" } } }), none);
want("no name from other accounts", shown({}, [{ provider: "claude", account: "one@example.com · Max" }]), none);
want("no name from the router's account", shown({}, [{ provider: "a4sx-router", account: "Name One" }]), none);
for (const [account, name] of [[{ display_name: "Name One", email: "one@example.com" }, "Name One"], [{ email: "one@example.com" }, "one@example.com"], ["Name One", "Name One"]]) {
  const got = shown({ me: { v: 1, cells: [], account } });
  want("reported name is shown", got.slice(0, 4), [name[0].toUpperCase(), name, name, name]);
  want("reported name in the hints", got.slice(4).map((t) => t.includes(`signed in as ${name}.`) || t.includes(`account than ${name}, switch to ${name} in`)), [true, true, true]);
}
// signed in without a name, signed out and not known yet: each looks different
const looks = (me) => {
  snap = me === null ? null : { me, usage: { v: 1, plan: "free" } };
  renderAuthUI();
  const [av, nm, pl, email, btn, pill, lbl, act] = ["#account-avatar", "#account-pill-name", "#account-pill-plan", "#popover-email", "#popover-auth-btn", "#settings-account-pill", "#settings-account-label", "#settings-account-actions"].map($);
  return { avatar: av.kids[0] || av.textContent, off: av.classes.has("signed-out"), name: nm.textContent, plan: pl.textContent, email: email.hidden ? "" : email.textContent,
    danger: btn.classes.has("danger"), menu: $("#popover-auth-label").textContent, pill: [pill.textContent, pill.className], label: lbl.hidden ? "" : lbl.textContent, action: act.kids.map((k) => k.text) };
};
const inOut = [{ v: 1, cells: [] }, { signed_in: false }, { v: 1, cells: [] }].map(looks);
want("signed in without a name", inOut[0], { avatar: "svg", off: false, name: "Signed in", plan: "· free", email: "", danger: true, menu: "Sign out", pill: ["Signed in", "pill pill-ok"], label: "", action: ["Sign out"] });
want("signed out", inOut[1], { avatar: "?", off: true, name: "Not signed in", plan: "", email: "Not signed in", danger: false, menu: "Sign in to a4sx", pill: ["Signed out", "pill pill-warn"], label: "Not signed in", action: ["Sign in to a4sx"] });
want("signed in again", inOut[2], inOut[0]);
const { avatar, off, name: checking, email, pill, label, action } = looks(null);
want("not known yet", { avatar, off, checking, email, pill, label, action }, { avatar: "…", off: true, checking: "Checking…", email: "Checking a4sx…", pill: ["Checking…", "pill pill-dim"], label: "Checking a4sx…", action: [] });

snap = { account_name: "Name One" };
want("owner of a cell", [ownerDisplayOf(null, true), ownerDisplayOf({ own: true }, true), ownerDisplayOf({ own: true }, false), ownerDisplayOf({ own: false }, false), ownerDisplayOf({ owner: "Name Two" }, false)],
  ["This computer", "This computer", "Remote", "Member", "Name they use: “Name Two”"]);
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
