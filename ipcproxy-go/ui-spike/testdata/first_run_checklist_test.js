const assert = require("assert");

/*CELLS_OF*/
/*MESHES_OF*/
/*IS_SIGNED_IN*/
/*FIRST_RUN_CHECKLIST*/

// 0/4: Signed out (even if dismissed=true, stays visible and not dismissible).
{
  const got = computeFirstRunChecklist({}, null, true);
  assert.strictEqual(got.done_count, 0);
  assert.strictEqual(got.total, 4);
  assert.strictEqual(got.next_step, "signed_in");
  assert.strictEqual(got.complete, false);
  assert.strictEqual(got.dismissible, false);
  assert.strictEqual(got.dismissed, false);
  assert.strictEqual(got.visible, true);
}

// 1/4: Signed in, no mesh created yet.
{
  const snap = { me: { signed_in: true }, meshes: { meshes: [] }, cells: { cells: [] } };
  const got = computeFirstRunChecklist(snap, null, false);
  assert.strictEqual(got.done_count, 1);
  assert.strictEqual(got.next_step, "mesh_created");
  assert.strictEqual(got.steps[0].done, true);
  assert.strictEqual(got.steps[1].done, false);
  assert.strictEqual(got.complete, false);
  assert.strictEqual(got.visible, true);
}

// 2/4: Signed in + mesh created, 1 cell connected.
{
  const snap = {
    me: { signed_in: true },
    meshes: { meshes: [{ id: "m1", name: "Home" }] },
    cells: { cells: [{ name: "alpha", mesh_id: "m1" }] },
  };
  const got = computeFirstRunChecklist(snap, null, false);
  assert.strictEqual(got.done_count, 2);
  assert.strictEqual(got.next_step, "two_cells_connected");
  assert.strictEqual(got.steps[1].done, true);
  assert.strictEqual(got.steps[2].done, false);
  assert.strictEqual(got.complete, false);
  assert.strictEqual(got.visible, true);
}

// 3/4: 2 cells connected (1 local + 1 peer), no reply received yet.
{
  const snap = {
    me: { signed_in: true },
    meshes: { meshes: [{ id: "m1", name: "Team" }] },
    cells: { cells: [{ name: "alpha", mesh_id: "m1" }] },
    mesh_peers: { m1: { peers: [{ name: "alpha", mesh_id: "m1" }, { name: "beta", mesh_id: "m1" }] } },
  };
  const got = computeFirstRunChecklist(snap, { hour: { sent: 1 } }, false);
  assert.strictEqual(got.done_count, 3);
  assert.strictEqual(got.next_step, "first_reply_received");
  assert.strictEqual(got.steps[2].done, true);
  assert.strictEqual(got.steps[3].done, false);
  assert.strictEqual(got.complete, false);
  assert.strictEqual(got.visible, true);
}

// 4/4: Complete (not dismissed) via live.hour.delivered.
{
  const snap = {
    me: { signed_in: true },
    meshes: { meshes: [{ id: "m1", name: "Home" }] },
    cells: { cells: [{ name: "alpha", mesh_id: "m1" }, { name: "beta", mesh_id: "m1" }] },
  };
  const got = computeFirstRunChecklist(snap, { hour: { delivered: 1 } }, false);
  assert.strictEqual(got.done_count, 4);
  assert.strictEqual(got.next_step, "");
  assert.strictEqual(got.complete, true);
  assert.strictEqual(got.dismissible, true);
  assert.strictEqual(got.dismissed, false);
  assert.strictEqual(got.visible, true);
}

// 4/4: Complete & dismissed via snap.proxies counters.
{
  const snap = {
    me: { signed_in: true },
    meshes: { meshes: [{ id: "m1", name: "Home" }] },
    cells: { cells: [{ name: "alpha", mesh_id: "m1" }, { name: "beta", mesh_id: "m1" }] },
    proxies: { alpha: { counters: { msgs_in: 1 } } },
  };
  const got = computeFirstRunChecklist(snap, null, true);
  assert.strictEqual(got.done_count, 4);
  assert.strictEqual(got.complete, true);
  assert.strictEqual(got.dismissible, true);
  assert.strictEqual(got.dismissed, true);
  assert.strictEqual(got.visible, false);
}
