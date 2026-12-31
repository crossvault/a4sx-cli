// Standalone Node behavioral test for Part 3 safe Update flow in assets/programs_live.js
// (behind A4SX_APP_PROGRAMS_LIVE=1 && A4SX_APP_PROGRAMS_UPDATE=1).
// Verifies:
//   1. Switch OFF (programs_update: false/unset): ZERO Update buttons rendered.
//   2. Switch ON (programs_live: true, programs_restart: true, programs_update: true):
//      - Eligible installed CLIs with newer available_version (Claude Code native/winget,
//        Codex standalone, Grok standalone, OpenCode native — all writable_by_user: true)
//        show version badge ("2.1.332 → 2.1.356 available") and primary "Update" button.
//      - Non-eligible CLIs (homebrew, npm, writable_by_user: false) NEVER show "Update".
//      - Desktop apps (Antigravity, Cursor, ChatGPT) NEVER show "Update"; ONLY when
//        staged_update_version is non-empty do they show "An update is ready. Restart to finish it.".
//      - ZERO "coming soon" anywhere, ZERO innerHTML.
//   3. Clicking Update opens accessible alertdialog modal with Title, old->new versions,
//      named cell chips, Command, What happens, If the update fails, Cancel LEFT-focused,
//      Update <Name> RIGHT primary; Escape cancels; held Enter (ev.repeat) blocked;
//      double-click disabled immediately so ExecuteProgramUpdate fires at most once.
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
    os: "windows",
    cells_readable: true,
    running_count: 2,
    programs: [
      {
        id: "antigravity",
        name: "Antigravity",
        kind: "desktop",
        installed: true,
        version: "2.43.1",
        available_version: "2.44.0", // desktop must STILL never show Update!
        staged_update_version: "2.44.0",
        install_method: "native",
        writable_by_user: true,
        running: true,
        memory_bytes: Math.round(3.1 * GiB),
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
        version: "2.1.332",
        available_version: "2.1.356",
        install_method: "winget",
        writable_by_user: true,
        running: true,
        memory_bytes: 420 * MiB,
        cells: [{ name: "studio-runner", state: "running", busy: true }],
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
        staged_update_version: "",
        install_method: "native",
        writable_by_user: true,
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
        ...(overrides && overrides.cursor),
      },
      {
        id: "codex",
        name: "Codex",
        kind: "cli",
        installed: true,
        version: "0.180.0",
        available_version: "0.185.0",
        install_method: "npm", // npm MUST NOT show Update button!
        writable_by_user: true,
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
        ...(overrides && overrides.codex),
      },
      {
        id: "chatgpt",
        name: "ChatGPT",
        kind: "desktop",
        installed: false,
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
      },
      {
        id: "opencode",
        name: "OpenCode",
        kind: "cli",
        installed: true,
        version: "1.2.0",
        available_version: "1.3.0",
        install_method: "native",
        writable_by_user: false, // non-writable MUST NOT show Update button!
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
        ...(overrides && overrides.opencode),
      },
      {
        id: "grok",
        name: "Grok",
        kind: "cli",
        installed: true,
        version: "0.9.0",
        available_version: "0.10.0",
        install_method: "standalone",
        writable_by_user: true,
        running: false,
        cells_at_work: 0,
        all_cells_named: true,
        ...(overrides && overrides.grok),
      },
    ],
  };
}

const claudeUpdatePlan = {
  ok: true,
  code: "ready",
  update_plan_id: "upl_test_5678",
  program_id: "claude-code",
  program_name: "Claude Code",
  install_method: "winget",
  old_version: "2.1.332",
  new_version: "2.1.356",
  command_display: "winget upgrade --id Anthropic.ClaudeCode --exact",
  cell_names: ["studio-runner"],
  all_cells_named: true,
  title: "Update Claude Code from 2.1.332 to 2.1.356?",
  what_happens:
    "a4sx ends its own cells in order, runs this command, checks the version and starts your cells again.",
  extra_notes: [
    "Downloaded from WinGet (Anthropic). This can take some minutes.",
    "What your cells are working on right now is cut off.",
    "There's no way back to the old version from here.",
    "By going on, you accept the maker's licence.",
  ],
  if_update_fails:
    "Your cells come back all the same, with the old version (2.1.332).",
  confirm_label: "Update Claude Code",
  cancel_label: "Cancel",
};

async function flush() {
  for (let i = 0; i < 6; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

(async () => {
  // ---- TEST 1: programs_update OFF -> ZERO Update buttons ----
  {
    const sb = buildEnv((name) => {
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true, programs_update: false };
      if (name === "main.UI.GetProgramsLiveStatus") return makeSnapshot();
      throw new Error("unexpected RPC: " + name);
    });
    vm.runInContext(runnableSrc, sb);
    await flush();

    const panel = sb.__doc.getElementById("programs-live-panel");
    const updateBtns = [...panel.querySelectorAll("button[data-program-update-id]")];
    assert.strictEqual(updateBtns.length, 0, "OFF: must render zero Update buttons");
  }

  // ---- TEST 1b: a known newest version is "Up to date"; without a version the page says so and claims nothing ----
  {
    const sb = buildEnv((name) => {
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true, programs_update: true };
      if (name === "main.UI.GetPendingProgramUpdate") return { pending: false };
      if (name === "main.UI.GetProgramsLiveStatus")
        return makeSnapshot({ grok: { available_version: "0.9.0" }, codex: { version: "", available_version: "" } });
      throw new Error("unexpected RPC: " + name);
    });
    vm.runInContext(runnableSrc, sb);
    await flush();
    const row = (id) => sb.__doc.getElementById("programs-live-panel").querySelector('[data-program-id="' + id + '"]').textContent;
    assert(row("grok").includes("0.9.0") && row("grok").includes("Up to date"), "newest version known: " + row("grok"));
    assert(!row("grok").includes("Version unknown"), "a known version isn't unknown: " + row("grok"));
    assert(row("codex").includes("Version unknown") && !row("codex").includes("Up to date"), "no version: " + row("codex"));
    assert(!row("chatgpt").includes("Version unknown"), "not installed has no version to know: " + row("chatgpt"));
  }

  // ---- TEST 2: programs_update ON -> Allowlist, desktop staged copy, modal, key safety, double-click guard ----
  {
    const calls = [];
    const sb = buildEnv((name, ...args) => {
      calls.push([name, ...args]);
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true, programs_update: true };
      if (name === "main.UI.GetPendingProgramUpdate") return { pending: false };
      if (name === "main.UI.GetProgramsLiveStatus") return makeSnapshot();
      if (name === "main.UI.PrepareProgramUpdate") return claudeUpdatePlan;
      if (name === "main.UI.ExecuteProgramUpdate") {
        return {
          ok: true,
          code: "updated",
          summary: "Claude Code updated from 2.1.332 to 2.1.356. Your cells are back.",
        };
      }
      throw new Error("unexpected RPC: " + name);
    });

    vm.runInContext(runnableSrc, sb);
    await flush();

    const panel = sb.__doc.getElementById("programs-live-panel");
    assert(panel, "panel must mount");
    assert.strictEqual(/coming\s+soon/i.test(panel.textContent), false, "must never render 'coming soon'");

    // Only claude-code (winget, writable) and grok (standalone, writable) get Update buttons.
    // Antigravity (desktop), Cursor (desktop), Codex (npm), OpenCode (non-writable) MUST NOT get Update!
    const updateBtns = [...panel.querySelectorAll("button[data-program-update-id]")];
    assert.deepStrictEqual(
      updateBtns.map((b) => b.dataset.programUpdateId),
      ["claude-code", "grok"],
      "Update button must appear ONLY for allowlisted writable CLIs with newer available_version"
    );

    // Claude Code row shows version badge "2.1.332 → 2.1.356 available" and primary Update (NO Restart in v1!)
    const ccRow = panel.querySelector('[data-program-id="claude-code"]');
    assert(ccRow.textContent.includes("2.1.332 \u2192 2.1.356 available"), "must show version arrow available badge");
    assert(ccRow.querySelector("button[data-program-update-id='claude-code']").classList.contains("btn-primary"), "Update must be primary button");
    assert.strictEqual(ccRow.querySelector("button[data-program-restart-id='claude-code']"), null, "v1 Restart must NOT render on Claude Code");

    // Antigravity (desktop with staged_update_version) shows "An update is ready. Restart to finish it.", Restart button, and NO Update button
    const agyRow = panel.querySelector('[data-program-id="antigravity"]');
    assert(agyRow.querySelector("button[data-program-restart-id='antigravity']"), "running Antigravity keeps Restart button");
    assert(
      agyRow.textContent.includes("An update is ready. Restart to finish it."),
      "desktop app with staged update must show 'An update is ready. Restart to finish it.'"
    );
    assert.strictEqual(agyRow.querySelector("button[data-program-update-id]"), null, "desktop app must NEVER have Update button");

    // Cursor (desktop WITHOUT staged_update_version) must NOT show the staged-update notice
    const cursorRow = panel.querySelector('[data-program-id="cursor"]');
    assert.strictEqual(
      cursorRow.textContent.includes("An update is ready. Restart to finish it."),
      false,
      "desktop app without staged update must not show staged-update text"
    );

    // Open Update confirmation modal for Claude Code
    updateBtns[0].click();
    await flush();

    const modal = sb.__doc.getElementById("programs-live-update-modal");
    assert(modal, "Update confirmation modal must open");
    const dialog = modal.querySelector('[role="alertdialog"]');
    assert(dialog, "modal must use role=alertdialog");
    assert.strictEqual(dialog.getAttribute("aria-modal"), "true", "aria-modal must be true");

    assert.strictEqual(
      sb.__doc.getElementById("programs-live-modal-title").textContent,
      "Update Claude Code from 2.1.332 to 2.1.356?"
    );
    const chips = [...modal.querySelectorAll(".programs-live-cell-chip")].map((c) => c.textContent);
    assert.deepStrictEqual(chips, ["studio-runner"], "must show named cell chip");

    const text = modal.textContent;
    assert(text.includes("2.1.332") && text.includes("2.1.356"), "must display old and new versions");
    assert(text.includes("winget upgrade --id Anthropic.ClaudeCode --exact"), "must display maker command");
    assert(text.includes("What happens"), "must show What happens");
    assert(
      text.includes("a4sx ends its own cells in order, runs this command, checks the version and starts your cells again."),
      "must display approved what_happens copy"
    );
    assert(text.includes("Downloaded from WinGet (Anthropic). This can take some minutes."), "must display download source and duration");
    assert(text.includes("What your cells are working on right now is cut off."), "must warn running work is cut off");
    assert(text.includes("There's no way back to the old version from here."), "must warn no way back");
    assert(text.includes("By going on, you accept the maker's licence."), "must note winget licence acceptance");
    assert(text.includes("If the update fails"), "must show If the update fails");
    assert(
      text.includes("Your cells come back all the same, with the old version (2.1.332)."),
      "must display approved if_update_fails copy"
    );

    // Frozen button order: Cancel LEFT (initial focus), Update Claude Code RIGHT (.btn-primary)
    const actions = modal.querySelector(".programs-live-modal-actions");
    const actionBtns = [...actions.children];
    assert.strictEqual(actionBtns.length, 2);
    assert.strictEqual(actionBtns[0].textContent, "Cancel", "LEFT button must be Cancel");
    assert.strictEqual(actionBtns[1].textContent, "Update Claude Code", "RIGHT button must be Update Claude Code");
    assert(actionBtns[1].classList.contains("btn-primary"), "Update confirm button must be primary");
    assert.strictEqual(sb.__doc.activeElement, actionBtns[0], "Cancel must receive initial focus");

    // Held Enter (ev.repeat) blocked
    let prevented = false;
    sb.__doc.dispatchKeydown({
      key: "Enter",
      repeat: true,
      preventDefault() { prevented = true; },
      stopPropagation() {},
    });
    assert.strictEqual(prevented, true, "held Enter must be blocked");
    assert.strictEqual(calls.filter((c) => c[0] === "main.UI.ExecuteProgramUpdate").length, 0);

    // Escape cancels cleanly
    sb.__doc.dispatchKeydown({
      key: "Escape",
      repeat: false,
      preventDefault() {},
      stopPropagation() {},
    });
    assert.strictEqual(sb.__doc.getElementById("programs-live-update-modal"), null, "Escape must close modal");

    // Re-open modal and verify double-click disables button immediately and fires ExecuteProgramUpdate ONCE
    updateBtns[0].click();
    await flush();
    const confirmBtn = sb.__doc.querySelector('button[data-modal-action="update-confirm"]');
    confirmBtn.click();
    assert.strictEqual(confirmBtn.disabled, true, "confirm button must disable immediately on first click");
    confirmBtn.click(); // duplicate click!
    await flush();

    const execCalls = calls.filter((c) => c[0] === "main.UI.ExecuteProgramUpdate");
    assert.strictEqual(execCalls.length, 1, "double-click must only invoke ExecuteProgramUpdate once");
    assert.deepStrictEqual(execCalls[0], ["main.UI.ExecuteProgramUpdate", "upl_test_5678", true]);
  }

  // ---- TEST 3 (Update Reading #1 & #3): unknown available_version != Up to date, startup pending recovery banner ----
  {
    const calls = [];
    const sb = buildEnv((name, ...args) => {
      calls.push([name, ...args]);
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true, programs_update: true };
      if (name === "main.UI.GetPendingProgramUpdate") {
        return {
          pending: true,
          program_id: "claude-code",
          program_name: "Claude Code",
          missing_cells: ["build-box", "docs-bot"],
          message: "An update of Claude Code stopped before your cells came back (build-box, docs-bot). Bring them back?",
          action_label: "Bring cells back",
          dismiss_label: "Not now",
          leave_stopped_label: "Leave them stopped",
        };
      }
      if (name === "main.UI.RecoverPendingProgramUpdates") {
        return {
          ok: true,
          code: "recovered",
          pending: true,
          journal_cleared: true,
          summary: "Brought 2 cell(s) back for Claude Code after an interrupted update.",
        };
      }
      if (name === "main.UI.GetProgramsLiveStatus") {
        return makeSnapshot({
          claude: { available_version: "" }, // unknown latest version
        });
      }
      throw new Error("unexpected RPC: " + name);
    });

    vm.runInContext(runnableSrc, sb);
    await flush();

    // Update #1: unknown available version must NOT render "Up to date"
    const panel = sb.__doc.getElementById("programs-live-panel");
    const ccRow = panel.querySelector('[data-program-id="claude-code"]');
    assert.strictEqual(
      ccRow.textContent.includes("Up to date"),
      false,
      "unknown available_version must NEVER show 'Up to date'"
    );
    assert(
      ccRow.textContent.includes("Latest version unknown"),
      "unknown available_version must say latest version is unknown"
    );

    // Update #3: startup banner shown immediately naming missing cells; clicking "Bring cells back" recovers!
    const banner = sb.__doc.getElementById("programs-update-recovery-banner");
    assert(banner, "startup recovery banner must appear when pending update exists");
    assert(banner.textContent.includes("build-box") && banner.textContent.includes("docs-bot"), "banner must name missing cells");
    const leaveBtn = banner.querySelector('button[data-update-recovery-action="leave-stopped"]');
    assert(leaveBtn && leaveBtn.textContent === "Leave them stopped", "banner must have 'Leave them stopped' button");
    const recoverBtn = banner.querySelector('button[data-update-recovery-action="recover"]');
    assert(recoverBtn && recoverBtn.textContent === "Bring cells back", "banner must have 'Bring cells back' button");
    recoverBtn.click();
    await flush();

    const recCalls = calls.filter((c) => c[0] === "main.UI.RecoverPendingProgramUpdates");
    assert.strictEqual(recCalls.length, 1, "clicking Bring cells back must invoke RecoverPendingProgramUpdates");
    assert.strictEqual(sb.__doc.getElementById("programs-update-recovery-banner"), null, "banner must clear after successful recovery");
  }

  // ---- TEST 4 (Patch 0011 #3): "Leave them stopped" clears journal via DismissPendingProgramUpdate ----
  {
    const calls = [];
    const sb = buildEnv((name, ...args) => {
      calls.push([name, ...args]);
      if (name === "main.UI.Info") return { programs_live: true, programs_restart: true, programs_update: true };
      if (name === "main.UI.GetPendingProgramUpdate") {
        return {
          pending: true,
          program_id: "claude-code",
          program_name: "Claude Code",
          missing_cells: ["build-box", "docs-bot"],
          message: "An update of Claude Code stopped before your cells came back (build-box, docs-bot). Bring them back?",
          action_label: "Bring cells back",
          dismiss_label: "Not now",
          leave_stopped_label: "Leave them stopped",
        };
      }
      if (name === "main.UI.DismissPendingProgramUpdate") {
        return {
          ok: true,
          code: "left_stopped",
          pending: false,
          journal_cleared: true,
          summary: "Left stopped: build-box, docs-bot. You can update Claude Code again.",
        };
      }
      if (name === "main.UI.GetProgramsLiveStatus") {
        return makeSnapshot();
      }
      throw new Error("unexpected RPC: " + name);
    });

    vm.runInContext(runnableSrc, sb);
    await flush();

    const banner = sb.__doc.getElementById("programs-update-recovery-banner");
    assert(banner, "startup recovery banner must appear");
    const leaveBtn = banner.querySelector('button[data-update-recovery-action="leave-stopped"]');
    assert(leaveBtn && leaveBtn.textContent === "Leave them stopped", "banner must have 'Leave them stopped' button");
    leaveBtn.click();
    leaveBtn.click(); // double-click guard
    await flush();

    const dismissCalls = calls.filter((c) => c[0] === "main.UI.DismissPendingProgramUpdate");
    assert.strictEqual(dismissCalls.length, 1, "clicking Leave them stopped must invoke DismissPendingProgramUpdate once");
    assert.strictEqual(sb.__doc.getElementById("programs-update-recovery-banner"), null, "banner must clear after Leave them stopped");
    const status = sb.__doc.getElementById("programs-live-status");
    assert(
      status && status.textContent === "Left stopped: build-box, docs-bot. You can update Claude Code again.",
      "must show approved Left stopped summary, got: " + (status && status.textContent)
    );
  }

  console.log("programs_update_test.js: ALL PASS");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
