// Standalone Node behavioral test for assets/programs_live.js (Part 1, A4SX_APP_PROGRAMS_LIVE=1).
// Verifies:
//   1. Switch OFF (default): zero DOM mutations and zero GetProgramsLiveStatus calls.
//   2. Switch ON: renders all 7 harnesses (Installed vs Not installed), formatted whole-tree
//      memory ("14.2 GB", "420 MB"), active cell names, companion CLI badge, "Restart to use ..."
//      and shared service notes, ZERO Update/Restart buttons, ZERO "coming soon".
"use strict";

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const assetsDir = path.join(__dirname, "..", "assets");
const src = fs.readFileSync(path.join(assetsDir, "programs_live.js"), "utf8");
const pageDOMSrc = fs.readFileSync(path.join(__dirname, "page_dom.js"), "utf8");

// Static guards.
assert.strictEqual(/coming\s+soon/i.test(src), false, "programs_live.js must not contain 'coming soon'");
assert.strictEqual(src.includes("innerHTML"), false, "programs_live.js must not use innerHTML");

// Strip ESM import line so the IIFE can run inside vm with a mocked Call.ByName.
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

(async () => {
  // ---- TEST 1: Switch OFF (default) -> zero DOM mutations, zero GetProgramsLiveStatus calls ----
  {
    const calls = [];
    const sb = buildEnv((name) => {
      calls.push(name);
      if (name === "main.UI.Info") return { programs_live: false };
      throw new Error("unexpected RPC when switch is off: " + name);
    });
    vm.runInContext(runnableSrc, sb);
    await new Promise((r) => setImmediate(r));

    assert.deepStrictEqual(calls, ["main.UI.Info"], "OFF: must only read Info()");
    assert.strictEqual(sb.__doc.getElementById("programs-live-panel"), null, "OFF: must not mount #programs-live-panel");
  }

  // ---- TEST 2: Switch ON -> renders all 7 harnesses, memory, cells, CLI, notes, NO Update/Restart buttons ----
  {
    const GiB = 1024 * 1024 * 1024;
    const MiB = 1024 * 1024;
    const fakeSnapshot = {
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
          memory_bytes: Math.round(14.2 * GiB),
          memory_metric: "phys_footprint",
          companion_cli: { name: "agy", installed: true, version: "1.6.5", supports_resume: false },
          cells: [
            { name: "build-box", state: "running", busy: true },
            { name: "docs-bot", state: "running", busy: true },
          ],
          cells_at_work: 2,
          all_cells_named: true,
        },
        {
          id: "claude-code",
          name: "Claude Code",
          kind: "cli",
          installed: true,
          version: "2.1.358",
          running: true,
          running_version: "2.1.332",
          restart_to_use_version: "2.1.358",
          memory_bytes: 420 * MiB,
          memory_metric: "phys_footprint",
          cells: [{ name: "Design review", state: "running", busy: true }],
          cells_at_work: 1,
          all_cells_named: true,
          notes: ["Restart to use 2.1.358"],
        },
        {
          id: "cursor",
          name: "Cursor",
          kind: "desktop",
          installed: true,
          version: "3.36.19",
          running: true,
          memory_bytes: Math.round(2.1 * GiB),
          memory_metric: "phys_footprint",
          companion_cli: { name: "cursor-agent", installed: true, version: "2026.12.23", supports_resume: true },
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

    const calls = [];
    const sb = buildEnv((name) => {
      calls.push(name);
      if (name === "main.UI.Info") return { programs_live: true };
      if (name === "main.UI.GetProgramsLiveStatus") return fakeSnapshot;
      throw new Error("unexpected RPC: " + name);
    });

    vm.runInContext(runnableSrc, sb);
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));

    assert(calls.includes("main.UI.GetProgramsLiveStatus"), "ON: must fetch GetProgramsLiveStatus");

    const panel = sb.__doc.getElementById("programs-live-panel");
    assert(panel, "ON: #programs-live-panel must be mounted");
    const fullText = panel.textContent;

    assert(fullText.includes("This computer \u00b7 3 running"), "summary line must say 'This computer · 3 running', got: " + fullText);

    // Verify all 7 harnesses rendered in Installed (5) vs Not installed (2)
    const installedRows = [...panel.querySelectorAll(".programs-live-row.is-installed")];
    const notInstalledRows = [...panel.querySelectorAll(".programs-live-row.is-not-installed")];
    assert.strictEqual(installedRows.length, 5, "must render 5 installed rows");
    assert.strictEqual(notInstalledRows.length, 2, "must render 2 not-installed rows");

    // Formatted whole-tree memory ("14.2 GB", "420 MB", "2.1 GB")
    assert(fullText.includes("14.2 GB"), "must format 14.2 GB memory badge");
    assert(fullText.includes("420 MB"), "must format 420 MB memory badge");
    assert(fullText.includes("2.1 GB"), "must format 2.1 GB memory badge");

    // Active cell names
    assert(fullText.includes("2 cells at work (build-box, docs-bot)"), "must list active cells for Antigravity");
    assert(fullText.includes("1 cell at work (Design review)"), "must list active cell for Claude Code");
    assert(fullText.includes("No cells"), "must show 'No cells' for running Cursor with 0 cells");
    assert.strictEqual(/\bIdle\b/.test(fullText), false, "must use 'No cells', never 'Idle'");
    assert(fullText.includes("No active cells"), "must show No active cells for non-running Codex/ChatGPT");

    // Companion CLI badges
    assert(fullText.includes("agy 1.6.5"), "must render agy companion CLI badge");
    assert(fullText.includes("cursor-agent 2026.12.23"), "must render cursor-agent companion CLI badge");

    // Factual notes
    assert(fullText.includes("Restart to use 2.1.358"), "must render Restart to use note");

    // Not installed rows
    assert(notInstalledRows.some((r) => r.textContent.includes("OpenCode") && r.textContent.includes("Not installed")));
    assert(notInstalledRows.some((r) => r.textContent.includes("Grok") && r.textContent.includes("Not installed")));

    // STRICT PART 1 GUARANTEES: ZERO buttons (no Update / no Restart), ZERO "coming soon"!
    const buttons = [...panel.querySelectorAll("button")];
    assert.strictEqual(buttons.length, 0, "Part 1 MUST NOT render any Update/Restart action buttons, found: " + buttons.map((b) => b.textContent).join(", "));
    assert.strictEqual(/coming\s+soon/i.test(fullText), false, "Part 1 MUST NOT render 'coming soon'");
  }

  // ---- TEST 3: Unified list hides legacy #programs-list -> ZERO duplicates & ZERO contradictions ----
  {
    const GiB = 1024 * 1024 * 1024;
    const sb = buildEnv((name) => {
      if (name === "main.UI.Info") return { programs_live: true };
      if (name === "main.UI.GetProgramsLiveStatus") {
        return {
          enabled: true,
          os: "windows",
          cells_readable: true,
          running_count: 1,
          programs: [
            {
              id: "antigravity",
              name: "Antigravity",
              kind: "desktop",
              installed: true,
              version: "1.23.2",
              running: true,
              memory_bytes: Math.round(6.0 * GiB),
              cells_at_work: 0,
              all_cells_named: true,
            },
            {
              id: "claude-code",
              name: "Claude Code",
              kind: "cli",
              installed: true,
              version: "2.1.358",
              running: false,
              cells_at_work: 0,
              all_cells_named: true,
            },
            {
              id: "cursor",
              name: "Cursor",
              kind: "desktop",
              installed: false,
              running: false,
              cells_at_work: 0,
              all_cells_named: true,
            },
          ],
        };
      }
      throw new Error("unexpected RPC: " + name);
    });

    // Populate legacy #programs-list with contradicting/duplicate rows BEFORE programs_live renders:
    // - Antigravity falsely listed as "Not installed" in legacy list, with a Connect button
    // - Claude Code listed as "Connected" in legacy list
    // - Cursor listed as "Not installed" in legacy list (duplicate!)
    let connectClicked = 0;
    sb.__onConnect = () => { connectClicked++; };
    vm.runInContext(`
      const legacy = document.getElementById("programs-list");
      function addLegacyRow(id, pillClass, pillText, withConnect) {
        const row = document.createElement("div");
        row.className = "prog-row";
        row.setAttribute("data-program-id", id);
        const pill = document.createElement("span");
        pill.className = "prog-pill " + pillClass;
        pill.textContent = pillText;
        row.appendChild(pill);
        const acts = document.createElement("div");
        acts.className = "prog-actions";
        if (withConnect) {
          const btn = document.createElement("button");
          btn.className = "btn btn-sm btn-primary";
          btn.textContent = "Connect";
          btn.addEventListener("click", () => globalThis.__onConnect());
          acts.appendChild(btn);
        }
        row.appendChild(acts);
        legacy.appendChild(row);
      }
      addLegacyRow("antigravity", "prog-pill-off", "Not installed", true);
      addLegacyRow("claude-code", "prog-pill-ok", "Connected", false);
      addLegacyRow("cursor", "prog-pill-off", "Not installed", false);
    `, sb);

    vm.runInContext(runnableSrc, sb);
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));

    const legacy = sb.__doc.getElementById("programs-list");
    assert.strictEqual(legacy.hidden, true, "legacy #programs-list must be hidden when programs_live is ON");
    assert.strictEqual(legacy.dataset.programsLiveHidden, "true");

    // Collect ONLY visible rows across the entire programs section
    const sec = sb.__doc.querySelector('section.ssec[data-ssec="programs"]');
    const visibleProgramRows = [...sec.querySelectorAll("[data-program-id]")].filter((el) => {
      let cur = el;
      while (cur) {
        if (cur.hidden) return false;
        cur = cur.parentNode;
      }
      return true;
    });
    const ids = visibleProgramRows.map((el) => (el.dataset && el.dataset.programId) || el.getAttribute("data-program-id"));
    assert.strictEqual(
      new Set(ids).size,
      ids.length,
      "no program may appear twice across visible rows; got ids: " + JSON.stringify(ids)
    );
    assert.deepStrictEqual(ids, ["antigravity", "claude-code", "cursor"]);

    // Antigravity is running -> must show Running, 6.0 GB, No cells, Connect, and NEVER "Not installed"
    const agyRow = visibleProgramRows[0];
    assert(agyRow.textContent.includes("Running"), "Antigravity must show Running");
    assert(agyRow.textContent.includes("6.0 GB"), "Antigravity must show 6.0 GB");
    assert(agyRow.textContent.includes("No cells"), "Antigravity with 0 cells must show 'No cells'");
    assert.strictEqual(agyRow.textContent.includes("Not installed"), false, "running Antigravity must never show 'Not installed'");
    const unifiedConnect = agyRow.querySelector('button[data-legacy-action="connect"]');
    assert(unifiedConnect, "unified Antigravity row must preserve pulled Connect button");
    unifiedConnect.click();
    assert.strictEqual(connectClicked, 1, "clicking pulled Connect button must forward to legacy Connect handler");

    // Claude Code preserves "Connected" badge on the unified row
    const ccRow = visibleProgramRows[1];
    assert(ccRow.textContent.includes("Connected"), "unified Claude Code row must preserve Connected badge");

    // Cursor appears strictly once with "Not installed"
    const notInstalledMatches = visibleProgramRows.filter((r) => r.textContent.includes("Not installed"));
    assert.strictEqual(notInstalledMatches.length, 1, "only Cursor should show 'Not installed', strictly once");
    assert.strictEqual(
      (notInstalledMatches[0].dataset && notInstalledMatches[0].dataset.programId) ||
        notInstalledMatches[0].getAttribute("data-program-id"),
      "cursor"
    );
  }

  console.log("programs_live_test.js: ALL PASS");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
