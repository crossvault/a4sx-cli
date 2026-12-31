// Standalone Node behavioral test for Part 2 safe Restart modal in assets/programs_live.js
// (behind A4SX_APP_PROGRAMS_LIVE=1 && A4SX_APP_PROGRAMS_RESTART=1).
// Verifies:
//   1. Restart button appears ONLY on running Antigravity rows in v1 (never Claude Code,
//      Cursor, Codex, ChatGPT, OpenCode, Grok, or non-running rows; ZERO Update buttons; ZERO "coming soon").
//   2. Disabled Restart button with clear reason when all_cells_named === false.
//   3. Clicking Restart calls PrepareProgramRestart and opens accessible alertdialog with:
//      - exact server-provided Title ("Antigravity uses 14 GB and has 2 cells at work. Restart it?")
//      - named cell chips ("build-box", "docs-bot")
//      - What happens, What could be lost (explicit unknown-unsaved & unknown-turn disclosures),
//        How your cells come back ("Open again")
//      - Frozen button order: Cancel on LEFT (initial focus), Restart Antigravity on RIGHT (.btn-danger)
//   4. Key safety: Escape cancels; held/repeating Enter (ev.repeat === true) is blocked!
//   5. Second question modal on graceful timeout (still_running_needs_second_question):
//      Cancel left-focused, "End anyway" right (.btn-danger), calls ForceEndProgramRestart ONLY on click.
"use strict";

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const assetsDir = path.join(__dirname, "..", "assets");
const src = fs.readFileSync(path.join(assetsDir, "programs_live.js"), "utf8");
const pageDOMSrc = fs.readFileSync(path.join(__dirname, "page_dom.js"), "utf8");

assert.strictEqual(/coming\s+soon/i.test(src), false, "programs_live.js must not contain 'coming soon'");
assert.strictEqual(src.includes("innerHTML"), false, "programs_live.js must not use innerHTML");

const runnableSrc = src.replace(/^\s*import\s+[^;]+;\s*/m, "");

function buildEnv(rpcHandler) {
  const sandbox = {
    console,
    require,
    setTimeout,
    clearTimeout,
    setImmediate,
    Promise,
    Map,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Math,
    JSON,
    Call: {
      ByName: (name, ...args) => Promise.resolve(rpcHandler(name, ...args)),
    },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(pageDOMSrc, sandbox);
  vm.runInContext(`
    El.prototype.insertBefore = function (node, ref) {
      if (node.parentNode) node.remove();
      node.parentNode = this;
      const idx = ref ? this.childNodes.indexOf(ref) : -1;
      if (idx < 0) this.childNodes.push(node);
      else this.childNodes.splice(idx, 0, node);
      return node;
    };
    const docListeners = {};
    document.addEventListener = function (type, fn) {
      (docListeners[type] ||= []).push(fn);
    };
    document.removeEventListener = function (type, fn) {
      if (!docListeners[type]) return;
      docListeners[type] = docListeners[type].filter((x) => x !== fn);
    };
    document.dispatchKeydown = function (ev) {
      for (const fn of [...(docListeners.keydown || [])]) fn(ev);
    };
    El.prototype.dispatchKeydown = function (ev) {
      for (const fn of [...(this.listeners.keydown || [])]) fn(ev);
    };
    document.readyState = "complete";
    const sec = document.createElement("section");
    sec.className = "ssec";
    sec.setAttribute("data-ssec", "programs");
    const lookBtn = document.createElement("button");
    lookBtn.id = "programs-look-again";
    const legacyList = document.createElement("div");
    legacyList.id = "programs-list";
    sec.appendChild(lookBtn);
    sec.appendChild(legacyList);
    document.body.appendChild(sec);
    globalThis.__doc = document;
  `, sandbox);
  return sandbox;
}

const GiB = 1024 * 1024 * 1024;
const MiB = 1024 * 1024;

function makeSnapshot(overrides) {
  return {
    enabled: true,
    os: "darwin",
    cells_readable: true,
    running_count: 3,
    programs: [
      {
        id: "antigravity",
        name: "Antigravity",
        kind: "desktop",
        installed: true,
        version: "2.43.1",
        running: true,
        memory_bytes: 14 * GiB,
        cells: [
          { name: "build-box", state: "running", busy: true },
          { name: "docs-bot", state: "running", busy: true },
        ],
        cells_at_work: 2,
        all_cells_named: true,
        ...(overrides && overrides.antigravity),
      },
      {
        id: "claude-code",
        name: "Claude Code",
        kind: "cli",
        installed: true,
        version: "2.1.358",
        running: true,
        memory_bytes: 420 * MiB,
        cells: [{ name: "Design review", state: "running", busy: true }],
        cells_at_work: 1,
        all_cells_named: true,
        ...(overrides && overrides.claude),
      },
      {
        id: "cursor",
        name: "Cursor",
        kind: "desktop",
        installed: true,
        version: "3.36.19",
        running: true,
        memory_bytes: 2 * GiB,
        cells_at_work: 0,
        all_cells_named: true,
      },
      {
        id: "codex",
        name: "Codex",
        kind: "cli",
        installed: true,
        version: "0.180.0",
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
      },
      {
        id: "chatgpt",
        name: "ChatGPT",
        kind: "desktop",
        installed: true,
        version: "1.2026.110",
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
      },
      {
        id: "opencode",
        name: "OpenCode",
        kind: "cli",
        installed: false,
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
      },
      {
        id: "grok",
        name: "Grok",
        kind: "cli",
        installed: false,
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
      },
    ],
  };
}

const antigravityPlan = {
  ok: true,
  code: "ready",
  plan_id: "rpl_test_1234",
  program_id: "antigravity",
  program_name: "Antigravity",
  memory_bytes: 14 * GiB,
  memory_label: "14 GB",
  cells_at_work: 2,
  named_cells: ["build-box", "docs-bot"],
  all_cells_named: true,
  running_turn_status: "unknown",
  unsaved_work_status: "unknown",
  title: "Antigravity uses 14 GB and has 2 cells at work. Restart it?",
  what_happens:
    "Closes all Antigravity windows, waits until the program has really ended, and opens it again.",
  what_could_be_lost: [
    "a4sx can't tell whether a window has unsaved files. Save them first, to be sure.",
    "a4sx can't tell whether an answer is being written right now. It would be cut off.",
  ],
  how_cells_come_back: "By themselves, as soon as Antigravity is open again.",
  confirm_label: "Restart Antigravity",
  cancel_label: "Cancel",
};

async function flush() {
  for (let i = 0; i < 6; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

(async () => {
  // ---- TEST 1: Switch ON -> Restart button ONLY on running Antigravity in v1, ZERO Update buttons ----
  {
    const calls = [];
    const sb = buildEnv((name, ...args) => {
      calls.push([name, ...args]);
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true };
      if (name === "main.UI.GetProgramsLiveStatus") return makeSnapshot();
      if (name === "main.UI.PrepareProgramRestart") return antigravityPlan;
      if (name === "main.UI.ExecuteProgramRestart") {
        return { ok: true, code: "restarted", summary: "Antigravity restarted." };
      }
      throw new Error("unexpected RPC: " + name);
    });

    vm.runInContext(runnableSrc, sb);
    await flush();

    const panel = sb.__doc.getElementById("programs-live-panel");
    assert(panel, "panel must mount");

    const buttons = [...panel.querySelectorAll("button")];
    assert.strictEqual(buttons.length, 1, "must render exactly 1 Restart button (Antigravity ONLY in v1), got: " + buttons.length);
    assert.deepStrictEqual(
      buttons.map((b) => b.dataset.programRestartId),
      ["antigravity"],
      "Restart button must ONLY appear on running antigravity (never claude-code in v1)"
    );
    for (const b of buttons) {
      assert.strictEqual(b.textContent, "Restart", "button label must be 'Restart'");
      assert.strictEqual(b.disabled, false, "button must be enabled when all_cells_named is true");
    }
    assert.strictEqual(/\bUpdate\b/.test(buttons.map((b) => b.textContent).join(" ")), false, "no Update button in Part 2");

    // ---- Open confirmation modal for Antigravity ----
    buttons[0].click();
    await flush();

    const modal = sb.__doc.getElementById("programs-live-restart-modal");
    assert(modal, "confirmation modal must open");
    const dialog = modal.querySelector('[role="alertdialog"]');
    assert(dialog, "modal must use role=alertdialog");
    assert.strictEqual(dialog.getAttribute("aria-modal"), "true", "aria-modal must be true");

    // Exact title, named cells, sections, unknown disclosures
    const titleEl = sb.__doc.getElementById("programs-live-modal-title");
    assert.strictEqual(
      titleEl.textContent,
      "Antigravity uses 14 GB and has 2 cells at work. Restart it?",
      "modal title must match server-provided Title exactly"
    );
    const chips = [...modal.querySelectorAll(".programs-live-cell-chip")].map((c) => c.textContent);
    assert.deepStrictEqual(chips, ["build-box", "docs-bot"], "must render named cell chips");

    const modalText = modal.textContent;
    assert(modalText.includes("What happens"), "must show What happens section");
    assert(
      modalText.includes("Closes all Antigravity windows, waits until the program has really ended, and opens it again."),
      "must show approved Antigravity what_happens copy"
    );
    assert(modalText.includes("What could be lost"), "must show What could be lost section");
    assert(
      modalText.includes("a4sx can't tell whether a window has unsaved files. Save them first, to be sure."),
      "must disclose unknown unsaved files with approved copy"
    );
    assert(
      modalText.includes("a4sx can't tell whether an answer is being written right now. It would be cut off."),
      "must disclose unknown running turn with approved copy"
    );
    assert(modalText.includes("How your cells come back"), "must show How your cells come back section");
    assert(
      modalText.includes("By themselves, as soon as Antigravity is open again."),
      "must show approved how_cells_come_back copy"
    );

    // Frozen button order: Cancel on LEFT (initial focus), Restart Antigravity on RIGHT (.btn-danger)
    const actions = modal.querySelector(".programs-live-modal-actions");
    const actionBtns = [...actions.children];
    assert.strictEqual(actionBtns.length, 2, "must have exactly 2 modal action buttons");
    assert.strictEqual(actionBtns[0].textContent, "Cancel", "LEFT button must be Cancel");
    assert.strictEqual(actionBtns[1].textContent, "Restart Antigravity", "RIGHT button must be Restart Antigravity");
    assert(actionBtns[1].classList.contains("btn-danger"), "RIGHT Restart button must have .btn-danger");
    assert.strictEqual(sb.__doc.activeElement, actionBtns[0], "Cancel button must receive initial focus");

    // Key safety 1: held/repeating Enter is blocked (preventDefault called, no Execute RPC sent!)
    let prevented = false;
    let stopped = false;
    sb.__doc.dispatchKeydown({
      key: "Enter",
      repeat: true,
      preventDefault() { prevented = true; },
      stopPropagation() { stopped = true; },
    });
    assert.strictEqual(prevented, true, "held/repeating Enter must be prevented");
    assert.strictEqual(stopped, true, "held/repeating Enter must stop propagation");
    assert.strictEqual(
      calls.filter((c) => c[0] === "main.UI.ExecuteProgramRestart").length,
      0,
      "held/repeating Enter must never trigger ExecuteProgramRestart"
    );

    // Key safety 2: Escape cancels modal cleanly
    sb.__doc.dispatchKeydown({
      key: "Escape",
      repeat: false,
      preventDefault() {},
      stopPropagation() {},
    });
    assert.strictEqual(sb.__doc.getElementById("programs-live-restart-modal"), null, "Escape must close modal");
    assert.strictEqual(
      calls.filter((c) => c[0] === "main.UI.ExecuteProgramRestart").length,
      0,
      "Escape must not trigger ExecuteProgramRestart"
    );
  }

  // ---- TEST 2: Unnamed cells -> Restart button disabled with clear reason ----
  {
    const calls = [];
    const sb = buildEnv((name, ...args) => {
      calls.push([name, ...args]);
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true };
      if (name === "main.UI.GetProgramsLiveStatus") {
        return makeSnapshot({ antigravity: { all_cells_named: false } });
      }
      throw new Error("unexpected RPC: " + name);
    });
    vm.runInContext(runnableSrc, sb);
    await flush();

    const agyBtn = sb.__doc.querySelector('button[data-program-restart-id="antigravity"]');
    assert(agyBtn, "Antigravity Restart button should exist");
    assert.strictEqual(agyBtn.disabled, true, "Restart button must be disabled when all_cells_named is false");
    assert(
      (agyBtn.getAttribute("title") || "").includes("couldn't be named"),
      "disabled button must explain why via title"
    );
    agyBtn.click();
    await flush();
    assert.strictEqual(
      calls.filter((c) => c[0] === "main.UI.PrepareProgramRestart").length,
      0,
      "clicking disabled Restart button must not call PrepareProgramRestart"
    );
  }

  // ---- TEST 3: Graceful timeout -> Second question modal -> ForceEnd ONLY on explicit user click ----
  {
    const calls = [];
    const sb = buildEnv((name, ...args) => {
      calls.push([name, ...args]);
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true };
      if (name === "main.UI.GetProgramsLiveStatus") return makeSnapshot();
      if (name === "main.UI.PrepareProgramRestart") return antigravityPlan;
      if (name === "main.UI.ExecuteProgramRestart") {
        return {
          ok: false,
          code: "still_running_needs_second_question",
          program_id: "antigravity",
          program_name: "Antigravity",
          needs_second_question: true,
          force_plan_id: "fpl_test_9999",
          second_question_title: "Antigravity didn't close on its own. End it anyway?",
          second_question_warning:
            "Ending Antigravity this way also stops everything running under it \u2014 including its terminals and whatever is running in them. Unsaved files will be lost.",
          force_confirm_label: "End anyway",
          cancel_label: "Cancel",
        };
      }
      if (name === "main.UI.ForceEndProgramRestart") {
        return {
          ok: true,
          code: "restarted_after_force",
          summary: "Antigravity ended and opened again.",
        };
      }
      throw new Error("unexpected RPC: " + name);
    });

    vm.runInContext(runnableSrc, sb);
    await flush();

    // Click Restart -> click Restart Antigravity
    sb.__doc.querySelector('button[data-program-restart-id="antigravity"]').click();
    await flush();
    sb.__doc.querySelector('button[data-modal-action="confirm"]').click();
    await flush();

    // Verify ExecuteProgramRestart was called with plan_id and confirmed=true
    const execCalls = calls.filter((c) => c[0] === "main.UI.ExecuteProgramRestart");
    assert.strictEqual(execCalls.length, 1);
    assert.deepStrictEqual(execCalls[0], ["main.UI.ExecuteProgramRestart", "rpl_test_1234", true]);

    // Verify ForceEndProgramRestart has NOT been called yet!
    assert.strictEqual(
      calls.filter((c) => c[0] === "main.UI.ForceEndProgramRestart").length,
      0,
      "ForceEndProgramRestart must NEVER fire automatically on timeout"
    );

    // Verify Second Question modal is now open
    const modal = sb.__doc.getElementById("programs-live-restart-modal");
    assert(modal, "second confirmation modal must be open");
    assert.strictEqual(modal.dataset.modalStage, "force", "modal stage must be 'force'");
    assert.strictEqual(
      sb.__doc.getElementById("programs-live-modal-title").textContent,
      "Antigravity didn't close on its own. End it anyway?"
    );
    assert(
      modal.textContent.includes("including its terminals and whatever is running in them. Unsaved files will be lost."),
      "second modal must warn about terminals and processes running under Antigravity"
    );

    const actionBtns = [...modal.querySelector(".programs-live-modal-actions").children];
    assert.strictEqual(actionBtns[0].textContent, "Cancel", "second modal LEFT button must be Cancel");
    assert.strictEqual(actionBtns[1].textContent, "End anyway", "second modal RIGHT button must be End anyway");
    assert(actionBtns[1].classList.contains("btn-danger"), "End anyway button must have .btn-danger");
    assert.strictEqual(sb.__doc.activeElement, actionBtns[0], "second modal Cancel must receive initial focus");

    // Held Enter on second modal must also be blocked!
    let forcePrevented = false;
    actionBtns[1].dispatchKeydown({
      key: "Enter",
      repeat: true,
      preventDefault() { forcePrevented = true; },
      stopPropagation() {},
    });
    assert.strictEqual(forcePrevented, true, "held Enter on End anyway button must be prevented");

    // Explicit click on "End anyway" calls ForceEndProgramRestart(force_plan_id, true)
    actionBtns[1].click();
    await flush();

    const forceCalls = calls.filter((c) => c[0] === "main.UI.ForceEndProgramRestart");
    assert.strictEqual(forceCalls.length, 1, "explicit End anyway click must call ForceEndProgramRestart");
    assert.deepStrictEqual(forceCalls[0], ["main.UI.ForceEndProgramRestart", "fpl_test_9999", true]);
    assert.strictEqual(sb.__doc.getElementById("programs-live-restart-modal"), null, "modal must close after force-end");
  }

  console.log("programs_restart_test.js: ALL PASS");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
