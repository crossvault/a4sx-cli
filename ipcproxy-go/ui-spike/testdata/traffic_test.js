// Runs the traffic pairs part of app.js in place of APP on a4sx's own answers (testdata/policy_answers.json).
/*APP*/
const A = /*ANSWERS*/;
const failures = [];
const want = (what, got, exp) => { if (JSON.stringify(got) !== JSON.stringify(exp)) failures.push(`${what}: ${JSON.stringify(got)}, want ${JSON.stringify(exp)}`); };
const states = (matrix) => {
  const { cells, pair } = trafficTable(matrix), out = {};
  const sorted = [...cells].sort((x, y) => (x.name < y.name ? -1 : 1));
  for (const x of sorted) for (const y of sorted) if (x !== y) {
    const p = pair(x.instance_id, y.instance_id);
    out[`${x.name} ${y.name}`] = p.state + (p.origin ? ", " + p.origin : "") + (p.replies ? ", replies" : "");
  }
  return out;
};
const every = (s) => ({ "al bo": s, "al ca": s, "bo al": s, "bo ca": s, "ca al": s, "ca bo": s });
want("open", states(A.open.matrix), every("both, preset"));
want("own", states(A.own.matrix), every("none"));
want("closed", states(A.closed.matrix), every("none"));
want("rules of its own", states(A["cell-rules"].matrix), {
  "al bo": "one_way, set by admin", "al ca": "blocked, set by admin", "bo al": "blocked, set by admin",
  "bo ca": "both, preset", "ca al": "blocked, set by admin", "ca bo": "both, preset",
});
// the server's own cut (by r1, no set_by) is no block of the mesh's rules
want("a rule for a tag", states(A["tag-rule"].matrix), { ...every("none"), "ca bo": "blocked, set by admin" });
want("a member", states(A.member.matrix), { "al bo": "unknown", "al ca": "none", "bo al": "unknown", "bo ca": "both", "ca al": "none", "ca bo": "both" });
want("a member, own", states(A["member-own"].matrix), { "al bo": "unknown", "al ca": "none", "bo al": "unknown", "bo ca": "none", "ca al": "none", "ca bo": "none" });

const names = Object.keys(A).filter((n) => n !== "about");
want("preset", names.map((n) => trafficPreset({ ...A[n].policy, matrix: A[n].matrix }, null)), ["open", "own", "closed", "open", "closed", "open", "own"]);
want("rules of its own next to the preset", [A["cell-rules"].policy.policy_mode, trafficPreset(A["cell-rules"].policy, null)], ["grants", "open"]);
want("no preset said", trafficPreset({ policy_mode: "grants" }, null), "");

const m = A["cell-rules"].matrix, al = m.cells.find((c) => c.name === "al");
want("ends of rules", A["cell-rules"].policy.document.grants.map((g) => [g.src, g.dst].map((r) => ruleEndName(r, m.cells))), [["al", "bo"]]);
want("other ends", ["tag:ci", "*", "", "cell:ins_x"].map((r) => ruleEndName(r, m.cells)), ["tag:ci", "*", "", "cell:ins_x"]);

// what a4sx leaves out is never taken as said
const no = (f) => { const c = JSON.parse(JSON.stringify(A.member.matrix)); f(c); return c; };
const noOwn = no((c) => c.cells.forEach((x) => delete x.own));
want("own missing", states(noOwn), { ...every("unknown"), "bo ca": "both", "ca bo": "both" });
const noRow = no((c) => { c.rows = c.rows.filter((r) => r.src !== al.instance_id); });
const right = (caps) => { const c = no((x) => { x.rows.find((r) => r.src !== al.instance_id && r.out.length).out[0].caps = caps; }); return Object.entries(states(c)).filter(([k, v]) => v !== states(A.member.matrix)[k]).map(([, v]) => v); };
want("a right the app doesn't know", [["call"], ["reply", "call"], [], undefined, ["message", "call"]].map((c) => right(c).join("|")), ["unknown", "unknown", "unknown", "unknown", ""]);
want("a right to reply only", right(["reply"]), ["one_way_in, replies"]);
want("no such row", trafficTable(noRow).pair("ins_x", al.instance_id).state, "unknown");
want("complete", names.map((n) => trafficTable(A[n].matrix).partial), names.map(() => false));
const unnamed = no((c) => { c.cells = c.cells.filter((x) => x.name !== "al"); });
const id = A.member.matrix.cells.find((x) => x.name === "al").instance_id;
want("a cell without a name", [trafficTable(unnamed).cells.some((c) => c.name === id && !c.own), trafficTable(unnamed).partial], [true, true]);
const rows = (n) => ({ cells: Array.from({ length: n }, (_, i) => ({ instance_id: "ins_" + i, name: "c" + i })), rows: Array.from({ length: n }, (_, i) => ({ src: "ins_" + i, out: [] })) });
want("5,000 rows", [4999, 5000].map((n) => trafficTable(rows(n)).partial), [false, true]);
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
