// More > Programs live panel (Part 1, A4SX_APP_PROGRAMS_LIVE=1), safe Restart flow
// (Part 2, A4SX_APP_PROGRAMS_RESTART=1, Antigravity only in v1), and safe
// Update flow (Part 3, A4SX_APP_PROGRAMS_UPDATE=1, strict non-admin CLI allowlist).
// Pure DOM construction (no raw HTML injection), zero mutations when switches are OFF,
// and no placeholder copy.
import { Call } from "/wails/runtime.js";

(function () {
  "use strict";

  const SVC = "main.UI.";
  const RESTART_SUPPORTED = new Set(["antigravity"]);
  const DESKTOP_PROGRAMS = new Set(["antigravity", "cursor", "chatgpt"]);
  const UNNAMED_CELLS_REASON =
    "Can't restart right now because the cells in this program couldn't be named.";
  const UNNAMED_UPDATE_REASON =
    "Can't update right now because the cells in this program couldn't be named.";
  const DESKTOP_STAGED_UPDATE_TEXT = "An update is ready. Restart to finish it.";

  let enabled = false;
  let restartEnabled = false;
  let updateEnabled = false;
  let inFlight = false;
  let readFailed = false;
  let lastSnapshot = null;
  let lastStatusText = "";
  let lastStatusKind = "";
  let activeModalCleanup = null;
  let pendingRestartInfo = null;
  let restartWatchTimer = null;
  let legacyListObserver = null;
  let hooksWired = false;

  function callUI(method, ...args) {
    return Call.ByName(SVC + method, ...args);
  }

  function makeEl(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "disabled") {
          node.disabled = !!v;
          if (v) node.setAttribute("disabled", "");
          continue;
        }
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
        else if (k === "hidden") node.hidden = !!v;
        else if (k === "dataset") {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
          }
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, v === true ? "" : String(v));
        }
      }
    }
    for (const c of children) {
      if (c !== null && c !== undefined && c !== false) {
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  function formatLiveMemory(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "";
    const GiB = 1024 * 1024 * 1024;
    const MiB = 1024 * 1024;
    const KiB = 1024;
    if (n >= GiB) {
      return (n / GiB).toFixed(1) + " GB";
    }
    if (n >= MiB) {
      return Math.round(n / MiB) + " MB";
    }
    return Math.max(1, Math.round(n / KiB)) + " KB";
  }

  function formatLiveCellsLine(entry) {
    if (!entry) return "";
    if (entry.all_cells_named === false) {
      return "Cells status unavailable";
    }
    const atWork = Number(entry.cells_at_work) || 0;
    if (atWork > 0) {
      const cells = Array.isArray(entry.cells) ? entry.cells : [];
      const activeNames = cells
        .filter((c) => c && (c.busy || isBusyState(c.state)) && c.name)
        .map((c) => String(c.name).trim())
        .filter(Boolean);
      const label = atWork === 1 ? "1 cell at work" : atWork + " cells at work";
      if (activeNames.length > 0) {
        return label + " (" + activeNames.join(", ") + ")";
      }
      return label;
    }
    return entry.running ? "No cells" : "No active cells";
  }

  function isBusyState(state) {
    const s = String(state || "").toLowerCase().trim();
    return s === "running" || s === "working" || s === "busy" || s === "active" || s === "live" || s === "online";
  }

  function compareVersionStrings(a, b) {
    const parse = (v) =>
      String(v || "")
        .trim()
        .replace(/^[vV]/, "")
        .split(/[-+\s]/)[0]
        .split(".")
        .map((n) => parseInt(n, 10))
        .filter((n) => !Number.isNaN(n));
    const pa = parse(a);
    const pb = parse(b);
    const len = Math.max(pa.length, pb.length);
    for (let i = 0; i < len; i++) {
      const va = i < pa.length ? pa[i] : 0;
      const vb = i < pb.length ? pb[i] : 0;
      if (va > vb) return 1;
      if (va < vb) return -1;
    }
    return 0;
  }

  function hasNewerAvailableVersion(entry) {
    if (!entry || !entry.available_version) return false;
    const avail = String(entry.available_version).trim();
    if (!avail) return false;
    if (!entry.version) return true;
    return compareVersionStrings(avail, entry.version) > 0;
  }

  function isUpdateEligible(entry, snapOS) {
    if (!entry || !entry.installed) return false;
    const id = String(entry.id || "").toLowerCase().trim();
    if (DESKTOP_PROGRAMS.has(id) || entry.kind === "desktop") return false;
    if (entry.writable_by_user !== true) return false;
    const method = String(entry.install_method || "").toLowerCase().trim();
    if (id === "claude-code") {
      if (method === "native") return true;
      if (method === "winget") {
        const osName = String(snapOS || "").toLowerCase().trim();
        return !osName || osName === "windows";
      }
      return false;
    }
    if (id === "codex" || id === "grok" || id === "opencode") {
      return method === "standalone" || method === "native";
    }
    return false;
  }

  function formatInstallMethodLabel(method) {
    switch (String(method || "").toLowerCase().trim()) {
      case "winget":
        return "WinGet";
      case "homebrew":
        return "Homebrew";
      case "npm":
        return "npm";
      default:
        return "";
    }
  }

  function collectDisplayNotes(entry) {
    const seen = new Set();
    const out = [];
    const push = (txt) => {
      const s = String(txt || "").trim();
      if (!s || seen.has(s.toLowerCase())) return;
      seen.add(s.toLowerCase());
      out.push(s);
    };
    const isDesktop = DESKTOP_PROGRAMS.has(String(entry.id || "").toLowerCase().trim()) || entry.kind === "desktop";
    if (Array.isArray(entry.notes)) {
      for (const n of entry.notes) {
        if (updateEnabled && isDesktop && entry.staged_update_version && String(n || "").includes(entry.staged_update_version)) {
          continue;
        }
        push(n);
      }
    }
    if (entry.restart_to_use_version) {
      push("Restart to use " + entry.restart_to_use_version);
    }
    if (entry.shared_service_running && !out.some((x) => x.toLowerCase().includes("shared"))) {
      push("Shared background service running");
    }
    if (entry.staged_update_version) {
      if (updateEnabled && isDesktop) {
        push(DESKTOP_STAGED_UPDATE_TEXT);
      } else if (!out.some((x) => x.includes(entry.staged_update_version))) {
        push("Update " + entry.staged_update_version + " ready");
      }
    }
    return out;
  }

  function setLegacyProgramsListHidden(hide) {
    const legacyList = document.getElementById("programs-list");
    if (!legacyList) return;
    if (hide) {
      legacyList.hidden = true;
      legacyList.setAttribute("data-programs-live-hidden", "true");
    } else {
      legacyList.hidden = false;
      legacyList.removeAttribute("data-programs-live-hidden");
    }
  }

  function collectLegacyProgramControls() {
    const map = new Map();
    const legacyList = document.getElementById("programs-list");
    if (!legacyList || typeof legacyList.querySelectorAll !== "function") return map;
    const rows = legacyList.querySelectorAll(".prog-row[data-program-id]");
    for (const row of rows) {
      const rawID = (row.dataset && row.dataset.programId) || row.getAttribute("data-program-id") || "";
      const id = String(rawID).toLowerCase().trim();
      if (!id) continue;
      let connStatus = "";
      let connLabel = "";
      const okPill = row.querySelector(".prog-pill-ok");
      const warnPill = row.querySelector(".prog-pill-warn");
      if (okPill) {
        connStatus = "connected";
        connLabel = String(okPill.textContent || "").trim();
      } else if (warnPill) {
        connStatus = "connection_lost";
        connLabel = String(warnPill.textContent || "").trim();
      }
      const actions = [];
      const actWrap = row.querySelector(".prog-actions");
      if (actWrap && typeof actWrap.querySelectorAll === "function") {
        for (const origBtn of actWrap.querySelectorAll("button")) {
          const txt = String(origBtn.textContent || "").trim();
          const aria = String(origBtn.getAttribute("aria-label") || "").trim();
          const isMore = origBtn.classList && origBtn.classList.contains("prog-more-btn");
          const isConnectOrRepair = txt === "Connect" || txt === "Repair";
          if (!isMore && !isConnectOrRepair) continue;
          actions.push({
            text: txt,
            ariaLabel: aria,
            className: origBtn.className || "btn btn-sm",
            isMore,
            isPrimary: origBtn.classList && origBtn.classList.contains("btn-primary"),
            origBtn,
          });
        }
      }
      map.set(id, { connStatus, connLabel, actions });
    }
    return map;
  }

  function appendPulledLegacyActions(container, legacyMeta, includePrimaryConnect, markNotInstalled) {
    if (!legacyMeta || !Array.isArray(legacyMeta.actions)) return;
    for (const act of legacyMeta.actions) {
      if (!includePrimaryConnect && !act.isMore) continue;
      const attrs = {
        type: "button",
        class: act.isMore ? "btn btn-sm btn-ghost prog-more-btn" : act.className,
        text: act.text,
        dataset: { legacyAction: act.isMore ? "more" : act.text.toLowerCase() },
      };
      if (act.ariaLabel) attrs["aria-label"] = act.ariaLabel;
      if (act.isMore) attrs["aria-haspopup"] = "menu";
      const proxyBtn = makeEl("button", attrs);
      proxyBtn.addEventListener("click", (ev) => {
        if (ev && typeof ev.stopPropagation === "function") ev.stopPropagation();
        if (act.origBtn && typeof act.origBtn.click === "function") {
          act.origBtn.shownAs = proxyBtn; // the original is hidden: its menu opens at the button that was clicked
          act.origBtn.notInstalled = markNotInstalled;
          act.origBtn.click();
        }
      });
      container.appendChild(proxyBtn);
    }
  }

  function ensureProgramsLivePanel() {
    let panel = document.getElementById("programs-live-panel");
    if (panel) return panel;
    const sec = document.querySelector('section.ssec[data-ssec="programs"]');
    if (!sec) return null;
    panel = makeEl("div", {
      id: "programs-live-panel",
      class: "programs-live-panel",
      role: "region",
      "aria-label": "Supported programs status",
    });
    const legacyList = document.getElementById("programs-list");
    if (legacyList && legacyList.parentNode === sec && typeof sec.insertBefore === "function") {
      sec.insertBefore(panel, legacyList);
    } else {
      sec.appendChild(panel);
    }
    return panel;
  }

  function setPanelStatus(text, kind) {
    lastStatusText = String(text || "").trim();
    lastStatusKind = kind || "info";
    const panel = document.getElementById("programs-live-panel");
    if (!panel) return;
    let banner = document.getElementById("programs-live-status");
    if (!lastStatusText) {
      if (banner) banner.remove();
      return;
    }
    if (!banner) {
      banner = makeEl("div", {
        id: "programs-live-status",
        class: "programs-live-status",
        role: "status",
        "aria-live": "polite",
      });
      if (panel.childNodes && panel.childNodes.length > 0 && typeof panel.insertBefore === "function") {
        panel.insertBefore(banner, panel.childNodes[0]);
      } else {
        panel.appendChild(banner);
      }
    }
    banner.className = "programs-live-status" + (lastStatusKind === "error" ? " is-error" : " is-ok");
    banner.textContent = lastStatusText;
  }

  function clearRestartWatchTimer() {
    if (restartWatchTimer) {
      clearInterval(restartWatchTimer);
      restartWatchTimer = null;
    }
  }

  function removePendingRestartBanner() {
    const existing = document.getElementById("programs-restart-pending-banner");
    if (existing) existing.remove();
  }

  function renderPendingRestartBanner(info) {
    removePendingRestartBanner();
    pendingRestartInfo = info && info.has_pending ? info : null;
    if (!pendingRestartInfo) return null;

    const textEl = makeEl("span", {
      class: "programs-restart-pending-text",
      text: pendingRestartInfo.summary || "",
    });
    const actions = makeEl("div", { class: "programs-restart-pending-actions" });

    if (pendingRestartInfo.can_reopen !== false) {
      const reopenBtn = makeEl("button", {
        type: "button",
        class: "btn btn-sm btn-primary programs-restart-pending-reopen",
        text: pendingRestartInfo.reopen_label || "Open " + (pendingRestartInfo.program_name || "Antigravity"),
        dataset: { pendingRestartAction: "reopen" },
      });
      reopenBtn.addEventListener("click", async () => {
        reopenBtn.disabled = true;
        try {
          const res = await callUI("ResolvePendingProgramRestart", "reopen");
          if (res && res.ok) {
            pendingRestartInfo = null;
            removePendingRestartBanner();
            setPanelStatus(res.summary || "Opened again.", "ok");
            await refreshProgramsLive();
          } else {
            reopenBtn.disabled = false;
            setPanelStatus((res && res.summary) || "Couldn't open again.", "error");
          }
        } catch (_) {
          reopenBtn.disabled = false;
          setPanelStatus("Couldn't open again.", "error");
        }
      });
      actions.appendChild(reopenBtn);
    }

    const dismissBtn = makeEl("button", {
      type: "button",
      class: "btn btn-sm btn-ghost programs-restart-pending-dismiss",
      text: pendingRestartInfo.dismiss_label || "Dismiss",
      dataset: { pendingRestartAction: "dismiss" },
    });
    dismissBtn.addEventListener("click", async () => {
      dismissBtn.disabled = true;
      try {
        await callUI("ResolvePendingProgramRestart", "dismiss");
      } catch (_) {}
      pendingRestartInfo = null;
      removePendingRestartBanner();
    });
    actions.appendChild(dismissBtn);

    const banner = makeEl(
      "div",
      {
        id: "programs-restart-pending-banner",
        class: "programs-live-status is-warn programs-restart-pending-banner",
        role: "status",
        "aria-live": "polite",
        dataset: { pendingCode: pendingRestartInfo.code || "" },
      },
      textEl,
      actions
    );

    const panel = document.getElementById("programs-live-panel");
    if (panel) {
      if (panel.childNodes && panel.childNodes.length > 0 && typeof panel.insertBefore === "function") {
        panel.insertBefore(banner, panel.childNodes[0]);
      } else {
        panel.appendChild(banner);
      }
    } else if (document.body) {
      if (document.body.childNodes && document.body.childNodes.length > 0 && typeof document.body.insertBefore === "function") {
        document.body.insertBefore(banner, document.body.childNodes[0]);
      } else {
        document.body.appendChild(banner);
      }
    }
    return banner;
  }

  async function checkPendingProgramRestart() {
    if (!enabled || !restartEnabled) return null;
    let st = null;
    try {
      st = await callUI("GetPendingProgramRestart");
    } catch (_) {
      return null;
    }
    if (!st || !st.ok) return null;
    if (st.code === "restarted") {
      clearRestartWatchTimer();
      const modal = document.getElementById("programs-live-restart-modal");
      if (modal && modal.dataset && modal.dataset.modalStage === "force") {
        closeRestartModal(null);
      }
      pendingRestartInfo = null;
      removePendingRestartBanner();
      if (st.summary) setPanelStatus(st.summary, "ok");
      await refreshProgramsLive();
      return st;
    }
    if (st.has_pending) {
      clearRestartWatchTimer();
      renderPendingRestartBanner(st);
      return st;
    }
    if (st.code === "none" || st.code === "already_running") {
      clearRestartWatchTimer();
      pendingRestartInfo = null;
      removePendingRestartBanner();
    }
    return st;
  }

  function startRestartWatchPolling() {
    clearRestartWatchTimer();
    if (typeof setInterval !== "function") return;
    let ticks = 0;
    restartWatchTimer = setInterval(async () => {
      ticks++;
      if (ticks > 300) {
        clearRestartWatchTimer();
        return;
      }
      await checkPendingProgramRestart();
    }, 1500);
  }

  function closeRestartModal(restoreFocusEl) {
    if (typeof activeModalCleanup === "function") {
      const fn = activeModalCleanup;
      activeModalCleanup = null;
      fn();
    }
    const existing = document.getElementById("programs-live-restart-modal");
    if (existing) existing.remove();
    const existingUpdate = document.getElementById("programs-live-update-modal");
    if (existingUpdate) existingUpdate.remove();
    if (restoreFocusEl && typeof restoreFocusEl.focus === "function") {
      restoreFocusEl.focus();
    }
  }

  function attachModalKeyboardGuards(dialog, cancelBtn, confirmBtn, onCancel) {
    let active = true;
    const handleKeydown = (ev) => {
      if (!active || !ev) return;
      const key = ev.key || "";
      if (key === "Escape") {
        if (typeof ev.preventDefault === "function") ev.preventDefault();
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
        onCancel();
        return;
      }
      if (key === "Enter" || key === " ") {
        // Never allow a held/repeating key to accidentally trigger Restart or End anyway.
        if (ev.repeat) {
          if (typeof ev.preventDefault === "function") ev.preventDefault();
          if (typeof ev.stopPropagation === "function") ev.stopPropagation();
          return;
        }
        // Only allow Enter when the user explicitly moved focus to Cancel or Confirm.
        if (key === "Enter" && document.activeElement !== confirmBtn && document.activeElement !== cancelBtn) {
          if (typeof ev.preventDefault === "function") ev.preventDefault();
          if (typeof ev.stopPropagation === "function") ev.stopPropagation();
        }
      }
    };
    dialog.addEventListener("keydown", handleKeydown);
    if (typeof document.addEventListener === "function") {
      document.addEventListener("keydown", handleKeydown);
    }
    return () => {
      active = false;
      if (typeof document.removeEventListener === "function") {
        document.removeEventListener("keydown", handleKeydown);
      }
    };
  }

  function openForceEndModal(result, triggerBtn) {
    closeRestartModal(null);

    const backdrop = makeEl("div", {
      id: "programs-live-restart-modal",
      class: "programs-live-modal-backdrop",
      dataset: { modalStage: "force" },
    });

    const titleText =
      result.second_question_title ||
      (result.program_name || "This program") + " didn't close on its own. End it anyway?";
    const warnText =
      result.second_question_warning ||
      "Ending Antigravity this way also stops everything running under it \u2014 including its terminals and whatever is running in them. Unsaved files will be lost.";

    const cancelBtn = makeEl("button", {
      type: "button",
      class: "btn programs-live-modal-cancel",
      text: result.cancel_label || "Cancel",
      dataset: { modalAction: "cancel" },
    });

    const forceBtn = makeEl("button", {
      type: "button",
      class: "btn btn-danger programs-live-modal-confirm",
      text: result.force_confirm_label || "End anyway",
      dataset: { modalAction: "force-confirm" },
    });

    const onCancel = async () => {
      closeRestartModal(triggerBtn);
      try {
        const cres = await callUI("CancelProgramRestart", result.force_plan_id);
        if (cres && cres.summary) {
          setPanelStatus(cres.summary, "info");
        }
        if (cres && cres.code === "watching_after_cancel") {
          startRestartWatchPolling();
        }
      } catch (_) {}
    };
    cancelBtn.addEventListener("click", onCancel);

    forceBtn.addEventListener("keydown", (ev) => {
      if (ev && (ev.key === "Enter" || ev.key === " ") && ev.repeat) {
        if (typeof ev.preventDefault === "function") ev.preventDefault();
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
      }
    });

    let submitting = false;
    forceBtn.addEventListener("click", async () => {
      if (submitting) return;
      submitting = true;
      clearRestartWatchTimer();
      cancelBtn.disabled = true;
      forceBtn.disabled = true;
      forceBtn.textContent = "Ending\u2026";
      try {
        const res = await callUI("ForceEndProgramRestart", result.force_plan_id, true);
        closeRestartModal(triggerBtn);
        if (res && res.ok) {
          setPanelStatus(res.summary || "Restarted.", "ok");
          await refreshProgramsLive();
        } else {
          setPanelStatus((res && res.summary) || "Couldn't end this program.", "error");
        }
      } catch (_) {
        closeRestartModal(triggerBtn);
        setPanelStatus("Couldn't end this program.", "error");
      }
    });

    const dialog = makeEl(
      "div",
      {
        class: "programs-live-modal-dialog is-force",
        role: "alertdialog",
        "aria-modal": "true",
        "aria-labelledby": "programs-live-modal-title",
        "aria-describedby": "programs-live-modal-body",
      },
      makeEl("h3", {
        id: "programs-live-modal-title",
        class: "programs-live-modal-title",
        text: titleText,
      }),
      makeEl(
        "div",
        { id: "programs-live-modal-body", class: "programs-live-modal-body" },
        makeEl("p", { class: "programs-live-modal-warning", text: warnText })
      ),
      makeEl("div", { class: "programs-live-modal-actions" }, cancelBtn, forceBtn)
    );

    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    activeModalCleanup = attachModalKeyboardGuards(dialog, cancelBtn, forceBtn, onCancel);
    startRestartWatchPolling();
    if (typeof cancelBtn.focus === "function") {
      cancelBtn.focus();
    }
    return backdrop;
  }

  function openRestartConfirmModal(plan, triggerBtn) {
    closeRestartModal(null);

    const backdrop = makeEl("div", {
      id: "programs-live-restart-modal",
      class: "programs-live-modal-backdrop",
      dataset: { modalStage: "confirm", programId: plan.program_id || "" },
    });

    const body = makeEl("div", {
      id: "programs-live-modal-body",
      class: "programs-live-modal-body",
    });

    // Named cell chips
    const namedCells = Array.isArray(plan.named_cells) ? plan.named_cells.filter(Boolean) : [];
    if (namedCells.length > 0) {
      const cellsRow = makeEl(
        "div",
        { class: "programs-live-modal-cells" },
        makeEl("span", { class: "programs-live-modal-cells-label", text: "Cells at work:" })
      );
      for (const name of namedCells) {
        cellsRow.appendChild(makeEl("span", { class: "programs-live-cell-chip", text: String(name) }));
      }
      body.appendChild(cellsRow);
    }

    // What happens
    if (plan.what_happens) {
      body.appendChild(
        makeEl(
          "div",
          { class: "programs-live-modal-section" },
          makeEl("div", { class: "programs-live-modal-section-head", text: "What happens" }),
          makeEl("p", { class: "programs-live-modal-text", text: plan.what_happens })
        )
      );
    }

    // What could be lost (always includes honest unknown-unsaved / unknown-turn disclosures)
    const lostItems = Array.isArray(plan.what_could_be_lost) ? plan.what_could_be_lost.filter(Boolean) : [];
    if (lostItems.length > 0) {
      const ul = makeEl("ul", { class: "programs-live-modal-list" });
      for (const item of lostItems) {
        ul.appendChild(makeEl("li", { text: String(item) }));
      }
      body.appendChild(
        makeEl(
          "div",
          { class: "programs-live-modal-section" },
          makeEl("div", { class: "programs-live-modal-section-head", text: "What could be lost" }),
          ul
        )
      );
    }

    // How your cells come back
    if (plan.how_cells_come_back) {
      body.appendChild(
        makeEl(
          "div",
          { class: "programs-live-modal-section" },
          makeEl("div", { class: "programs-live-modal-section-head", text: "How your cells come back" }),
          makeEl("p", { class: "programs-live-modal-text", text: plan.how_cells_come_back })
        )
      );
    }

    // Frozen safety button order: Cancel on LEFT (initial focus), Restart on RIGHT (.btn-danger)
    const cancelBtn = makeEl("button", {
      type: "button",
      class: "btn programs-live-modal-cancel",
      text: plan.cancel_label || "Cancel",
      dataset: { modalAction: "cancel" },
    });

    const confirmBtn = makeEl("button", {
      type: "button",
      class: "btn btn-danger programs-live-modal-confirm",
      text: plan.confirm_label || "Restart " + (plan.program_name || ""),
      dataset: { modalAction: "confirm" },
    });

    const onCancel = () => closeRestartModal(triggerBtn);
    cancelBtn.addEventListener("click", onCancel);

    confirmBtn.addEventListener("keydown", (ev) => {
      if (ev && (ev.key === "Enter" || ev.key === " ") && ev.repeat) {
        if (typeof ev.preventDefault === "function") ev.preventDefault();
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
      }
    });

    let submitting = false;
    confirmBtn.addEventListener("click", async () => {
      if (submitting) return;
      submitting = true;
      cancelBtn.disabled = true;
      confirmBtn.disabled = true;
      confirmBtn.textContent = "Restarting\u2026";
      try {
        const res = await callUI("ExecuteProgramRestart", plan.plan_id, true);
        if (res && res.ok) {
          closeRestartModal(triggerBtn);
          setPanelStatus(res.summary || "Restarted.", "ok");
          await refreshProgramsLive();
        } else if (res && res.needs_second_question && res.force_plan_id) {
          openForceEndModal(res, triggerBtn);
        } else {
          closeRestartModal(triggerBtn);
          setPanelStatus((res && res.summary) || "Couldn't restart right now.", "error");
        }
      } catch (_) {
        closeRestartModal(triggerBtn);
        setPanelStatus("Couldn't restart right now.", "error");
      }
    });

    const dialog = makeEl(
      "div",
      {
        class: "programs-live-modal-dialog",
        role: "alertdialog",
        "aria-modal": "true",
        "aria-labelledby": "programs-live-modal-title",
        "aria-describedby": "programs-live-modal-body",
      },
      makeEl("h3", {
        id: "programs-live-modal-title",
        class: "programs-live-modal-title",
        text: plan.title || "Restart " + (plan.program_name || "") + "?",
      }),
      body,
      makeEl("div", { class: "programs-live-modal-actions" }, cancelBtn, confirmBtn)
    );

    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    activeModalCleanup = attachModalKeyboardGuards(dialog, cancelBtn, confirmBtn, onCancel);
    if (typeof cancelBtn.focus === "function") {
      cancelBtn.focus();
    }
    return backdrop;
  }

  async function beginProgramRestart(programID, triggerBtn) {
    if (!enabled || !restartEnabled || !RESTART_SUPPORTED.has(programID)) return;
    if (triggerBtn) triggerBtn.disabled = true;
    try {
      const plan = await callUI("PrepareProgramRestart", programID);
      if (plan && plan.ok && plan.plan_id) {
        openRestartConfirmModal(plan, triggerBtn);
      } else {
        setPanelStatus((plan && plan.summary) || "Couldn't prepare restart.", "error");
      }
    } catch (_) {
      setPanelStatus("Couldn't prepare restart.", "error");
    } finally {
      if (triggerBtn && triggerBtn.dataset && triggerBtn.dataset.cellsNamed !== "false") {
        triggerBtn.disabled = false;
      }
    }
  }

  function openUpdateConfirmModal(plan, triggerBtn) {
    closeRestartModal(null);

    const backdrop = makeEl("div", {
      id: "programs-live-update-modal",
      class: "programs-live-modal-backdrop",
      dataset: { modalStage: "update-confirm", programId: plan.program_id || "" },
    });

    const body = makeEl("div", {
      id: "programs-live-modal-body",
      class: "programs-live-modal-body",
    });

    // Old version -> New version strip
    if (plan.old_version || plan.new_version) {
      const verStrip = makeEl(
        "div",
        { class: "programs-live-update-versions" },
        makeEl("span", { class: "programs-live-version-pill is-old", text: plan.old_version || "Current" }),
        makeEl("span", { class: "programs-live-version-arrow", "aria-hidden": "true", text: "\u2192" }),
        makeEl("span", { class: "programs-live-version-pill is-new", text: plan.new_version || "Latest" })
      );
      body.appendChild(verStrip);
    }

    // Named cell chips
    const cellNames = Array.isArray(plan.cell_names) ? plan.cell_names.filter(Boolean) : [];
    if (cellNames.length > 0) {
      const cellsRow = makeEl(
        "div",
        { class: "programs-live-modal-cells" },
        makeEl("span", { class: "programs-live-modal-cells-label", text: "Cells at work:" })
      );
      for (const name of cellNames) {
        cellsRow.appendChild(makeEl("span", { class: "programs-live-cell-chip", text: String(name) }));
      }
      body.appendChild(cellsRow);
    }

    // Exact allowlisted maker command preview
    if (plan.command_display) {
      body.appendChild(
        makeEl(
          "div",
          { class: "programs-live-modal-section" },
          makeEl("div", { class: "programs-live-modal-section-head", text: "Command" }),
          makeEl("code", { class: "programs-live-cmd-code", text: plan.command_display })
        )
      );
    }

    // What happens
    if (plan.what_happens) {
      const sec = makeEl(
        "div",
        { class: "programs-live-modal-section" },
        makeEl("div", { class: "programs-live-modal-section-head", text: "What happens" }),
        makeEl("p", { class: "programs-live-modal-text", text: plan.what_happens })
      );
      const extraNotes = Array.isArray(plan.extra_notes) ? plan.extra_notes.filter(Boolean) : [];
      if (extraNotes.length > 0) {
        const ul = makeEl("ul", { class: "programs-live-modal-list" });
        for (const note of extraNotes) {
          ul.appendChild(makeEl("li", { text: String(note) }));
        }
        sec.appendChild(ul);
      }
      body.appendChild(sec);
    }

    // If the update fails
    if (plan.if_update_fails) {
      body.appendChild(
        makeEl(
          "div",
          { class: "programs-live-modal-section" },
          makeEl("div", { class: "programs-live-modal-section-head", text: "If the update fails" }),
          makeEl("p", { class: "programs-live-modal-text", text: plan.if_update_fails })
        )
      );
    }

    // Frozen button order: Cancel on LEFT (initial focus), Update <Name> primary on RIGHT
    const cancelBtn = makeEl("button", {
      type: "button",
      class: "btn programs-live-modal-cancel",
      text: plan.cancel_label || "Cancel",
      dataset: { modalAction: "cancel" },
    });

    const confirmBtn = makeEl("button", {
      type: "button",
      class: "btn btn-primary programs-live-modal-confirm",
      text: plan.confirm_label || "Update " + (plan.program_name || ""),
      dataset: { modalAction: "update-confirm" },
    });

    const onCancel = () => closeRestartModal(triggerBtn);
    cancelBtn.addEventListener("click", onCancel);

    confirmBtn.addEventListener("keydown", (ev) => {
      if (ev && (ev.key === "Enter" || ev.key === " ") && ev.repeat) {
        if (typeof ev.preventDefault === "function") ev.preventDefault();
        if (typeof ev.stopPropagation === "function") ev.stopPropagation();
      }
    });

    let submitting = false;
    confirmBtn.addEventListener("click", async () => {
      if (submitting) return;
      submitting = true;
      cancelBtn.disabled = true;
      confirmBtn.disabled = true;
      confirmBtn.textContent = "Updating\u2026";
      try {
        const res = await callUI("ExecuteProgramUpdate", plan.update_plan_id, true);
        closeRestartModal(triggerBtn);
        if (res && res.ok) {
          setPanelStatus(res.summary || "Updated.", "ok");
          await refreshProgramsLive();
        } else {
          setPanelStatus((res && res.summary) || "Couldn't update right now.", "error");
          await refreshProgramsLive();
        }
      } catch (_) {
        closeRestartModal(triggerBtn);
        setPanelStatus("Couldn't update right now.", "error");
      }
    });

    const dialog = makeEl(
      "div",
      {
        class: "programs-live-modal-dialog is-update",
        role: "alertdialog",
        "aria-modal": "true",
        "aria-labelledby": "programs-live-modal-title",
        "aria-describedby": "programs-live-modal-body",
      },
      makeEl("h3", {
        id: "programs-live-modal-title",
        class: "programs-live-modal-title",
        text:
          plan.title ||
          "Update " +
            (plan.program_name || "") +
            " from " +
            (plan.old_version || "") +
            " to " +
            (plan.new_version || "") +
            "?",
      }),
      body,
      makeEl("div", { class: "programs-live-modal-actions" }, cancelBtn, confirmBtn)
    );

    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    activeModalCleanup = attachModalKeyboardGuards(dialog, cancelBtn, confirmBtn, onCancel);
    if (typeof cancelBtn.focus === "function") {
      cancelBtn.focus();
    }
    return backdrop;
  }

  async function beginProgramUpdate(programID, triggerBtn) {
    if (!enabled || !updateEnabled) return;
    if (triggerBtn) triggerBtn.disabled = true;
    try {
      const plan = await callUI("PrepareProgramUpdate", programID);
      if (plan && plan.ok && plan.update_plan_id) {
        openUpdateConfirmModal(plan, triggerBtn);
      } else {
        setPanelStatus((plan && plan.summary) || "Couldn't prepare update.", "error");
      }
    } catch (_) {
      setPanelStatus("Couldn't prepare update.", "error");
    } finally {
      if (triggerBtn && triggerBtn.dataset && triggerBtn.dataset.cellsNamed !== "false") {
        triggerBtn.disabled = false;
      }
    }
  }

  // A program that is here only as a part of another one (Codex in ChatGPT) is in that one's row, unless it has cells of its own.
  function joinParts(list) {
    const inside = (p) => p && p.installed && p.part_of && !p.running && !(Array.isArray(p.cells) && p.cells.length);
    return list.filter((p) => p && !inside(p)).map((p) => {
      const parts = list.filter((q) => inside(q) && q.part_of === p.id);
      return parts.length ? { ...p, parts: parts.map((q) => q.id), title: [p.name || p.id, ...parts.map((q) => q.name || q.id)].join(" with ") } : p;
    });
  }

  function renderInstalledRow(entry, snapOS, legacyControls, runningKnown = true) {
    const legacyMeta = legacyControls
      ? [entry.id, ...(entry.parts || [])].map((id) => legacyControls.get(String(id || "").toLowerCase().trim())).find(Boolean) || null
      : null;
    const row = makeEl("div", {
      class: "programs-live-row is-installed" + (entry.running ? " is-running" : ""),
      role: "listitem",
      dataset: { programId: entry.id || "" },
    });

    const main = makeEl("div", { class: "programs-live-row-main" });
    const canShowUpdate = updateEnabled && isUpdateEligible(entry, snapOS) && hasNewerAvailableVersion(entry);

    // Top line: Name + Version (or version -> available badge) + Install method + Companion CLI badge + Connection badge
    const titleLine = makeEl("div", { class: "programs-live-title-line" });
    titleLine.appendChild(makeEl("span", { class: "programs-live-name", text: entry.title || entry.name || entry.id || "" }));
    if (canShowUpdate) {
      const verText = entry.version
        ? entry.version + " \u2192 " + entry.available_version + " available"
        : entry.available_version + " available";
      titleLine.appendChild(
        makeEl("span", {
          class: "programs-live-update-badge",
          text: verText,
        })
      );
    } else if (entry.version) {
      titleLine.appendChild(makeEl("span", { class: "programs-live-version", text: entry.version }));
      if (updateEnabled && !entry.staged_update_version && !hasNewerAvailableVersion(entry)) {
        const avail = String(entry.available_version || "").trim();
        if (avail) {
          titleLine.appendChild(
            makeEl("span", {
              class: "programs-live-pill programs-live-uptodate-pill",
              text: "Up to date",
            })
          );
        } else if (isUpdateEligible(entry, snapOS)) {
          titleLine.appendChild(
            makeEl("span", {
              class: "programs-live-pill is-muted programs-live-unknown-ver-pill",
              text: "Latest version unknown",
            })
          );
        }
      }
    } else if (entry.installed) {
      titleLine.appendChild(makeEl("span", { class: "programs-live-version", text: "Version unknown" }));
    }
    if (legacyMeta && legacyMeta.connLabel) {
      titleLine.appendChild(
        makeEl("span", {
          class:
            "programs-live-pill programs-live-conn-pill " +
            (legacyMeta.connStatus === "connected" ? "is-ok" : "is-warn"),
          text: legacyMeta.connLabel,
        })
      );
    }
    if (updateEnabled) {
      const methodLabel = formatInstallMethodLabel(entry.install_method);
      if (methodLabel) {
        titleLine.appendChild(
          makeEl("span", {
            class: "programs-live-pill programs-live-method-pill",
            text: methodLabel,
          })
        );
      }
    }
    if (entry.companion_cli && entry.companion_cli.installed) {
      const cliLabel = entry.companion_cli.version
        ? entry.companion_cli.name + " " + entry.companion_cli.version
        : entry.companion_cli.name;
      titleLine.appendChild(
        makeEl("span", {
          class: "programs-live-pill programs-live-cli-pill",
          text: cliLabel,
        })
      );
    }
    main.appendChild(titleLine);

    // Meta line: Running dot + memory badge + active cells
    const metaLine = makeEl("div", { class: "programs-live-meta-line" });
    if (entry.running) {
      metaLine.appendChild(
        makeEl(
          "span",
          { class: "programs-live-state is-running" },
          makeEl("span", { class: "programs-live-dot", "aria-hidden": "true" }),
          "Running"
        )
      );
      const memText = formatLiveMemory(entry.memory_bytes);
      if (memText) {
        const memWarn = Number(entry.memory_bytes) >= 4 * 1024 * 1024 * 1024;
        metaLine.appendChild(
          makeEl("span", {
            class: "programs-live-mem" + (memWarn ? " is-high" : ""),
            text: memText,
          })
        );
      }
    }
    const cellsText = formatLiveCellsLine(entry);
    if (cellsText) {
      metaLine.appendChild(
        makeEl("span", {
          class: "programs-live-cells" + (entry.cells_at_work > 0 ? " is-busy" : ""),
          text: cellsText,
        })
      );
    }
    main.appendChild(metaLine);

    // Optional factual notes (includes "An update is ready. Restart to finish it." for staged desktop updates)
    const notes = collectDisplayNotes(entry);
    if (notes.length > 0) {
      const notesEl = makeEl("div", { class: "programs-live-notes" });
      for (const note of notes) {
        const isStagedReady = note === DESKTOP_STAGED_UPDATE_TEXT;
        notesEl.appendChild(
          makeEl("span", {
            class: "programs-live-note" + (isStagedReady ? " is-staged-ready" : ""),
            text: note,
          })
        );
      }
      main.appendChild(notesEl);
    }

    row.appendChild(main);

    // Right actions: primary Update button for eligible CLIs with newer version;
    // calm Restart button for running Antigravity only in v1; "Not running" pill when stopped.
    const right = makeEl("div", { class: "programs-live-row-right" });
    if (canShowUpdate) {
      const cellsNamed = entry.all_cells_named !== false;
      const updateBtn = makeEl("button", {
        type: "button",
        class: "btn btn-sm btn-primary programs-live-update-btn",
        text: "Update",
        disabled: !cellsNamed,
        title: cellsNamed ? "Update " + (entry.name || entry.id) : UNNAMED_UPDATE_REASON,
        "aria-label": cellsNamed
          ? "Update " + (entry.name || entry.id)
          : "Update disabled: " + UNNAMED_UPDATE_REASON,
        dataset: {
          programUpdateId: entry.id || "",
          cellsNamed: cellsNamed ? "true" : "false",
        },
      });
      if (cellsNamed) {
        updateBtn.addEventListener("click", () => {
          beginProgramUpdate(entry.id, updateBtn);
        });
      }
      right.appendChild(updateBtn);
    }
    if (!entry.running) {
      // with a cell at work, or without a process list, "Not running" would be a guess
      if (runningKnown && !(entry.cells_at_work > 0)) {
        right.appendChild(makeEl("span", { class: "programs-live-pill is-muted", text: "Not running" }));
      }
    } else if (restartEnabled && RESTART_SUPPORTED.has(entry.id)) {
      const cellsNamed = entry.all_cells_named !== false;
      const btn = makeEl("button", {
        type: "button",
        class: "btn btn-sm programs-live-restart-btn",
        text: "Restart",
        disabled: !cellsNamed,
        title: cellsNamed ? "Restart " + (entry.name || entry.id) : UNNAMED_CELLS_REASON,
        "aria-label": cellsNamed
          ? "Restart " + (entry.name || entry.id)
          : "Restart disabled: " + UNNAMED_CELLS_REASON,
        dataset: {
          programRestartId: entry.id || "",
          cellsNamed: cellsNamed ? "true" : "false",
        },
      });
      if (cellsNamed) {
        btn.addEventListener("click", () => {
          beginProgramRestart(entry.id, btn);
        });
      }
      right.appendChild(btn);
    }
    appendPulledLegacyActions(right, legacyMeta, true, false);
    row.appendChild(right);

    return row;
  }

  function renderNotInstalledRow(entry, legacyControls) {
    const legacyMeta = legacyControls ? legacyControls.get(String(entry.id || "").toLowerCase().trim()) : null;
    const right = makeEl(
      "div",
      { class: "programs-live-row-right" },
      makeEl("span", { class: "programs-live-pill is-muted", text: entry.check_failed ? "Couldn't check" : "Not installed" })
    );
    appendPulledLegacyActions(right, legacyMeta, false, entry.check_failed ? undefined : true);
    return makeEl(
      "div",
      {
        class: "programs-live-row is-not-installed",
        role: "listitem",
        dataset: { programId: entry.id || "" },
      },
      makeEl(
        "div",
        { class: "programs-live-row-main" },
        makeEl(
          "div",
          { class: "programs-live-title-line" },
          makeEl("span", { class: "programs-live-name", text: entry.name || entry.id || "" })
        )
      ),
      right
    );
  }

  function renderProgramsLiveSnapshot(snap) {
    if (!snap || !snap.enabled) {
      const existing = document.getElementById("programs-live-panel");
      if (existing) existing.remove();
      setLegacyProgramsListHidden(false);
      return null;
    }
    const panel = ensureProgramsLivePanel();
    if (!panel) return null;
    // Hide the redundant legacy #programs-list while the unified live panel is active
    // so no program ever appears twice or contradicts between Running and Not installed.
    setLegacyProgramsListHidden(true);
    const legacyControls = collectLegacyProgramControls();
    panel.textContent = "";

    if (lastStatusText) {
      setPanelStatus(lastStatusText, lastStatusKind);
    }
    if (pendingRestartInfo) {
      renderPendingRestartBanner(pendingRestartInfo);
    }

    const list = joinParts(Array.isArray(snap.programs) ? snap.programs : []);
    const installed = list.filter((p) => p && p.installed);
    const unchecked = list.filter((p) => p && !p.installed && p.check_failed);
    const notInstalled = list.filter((p) => p && !p.installed && !p.check_failed);
    const runningCount =
      typeof snap.running_count === "number"
        ? snap.running_count
        : installed.filter((p) => p.running).length;

    panel.appendChild(
      makeEl(
        "div",
        { class: "programs-live-summary" },
        makeEl("span", {
          class: "programs-live-summary-text",
          text: snap.running_known === false
            ? "This computer \u00b7 couldn't see what is running"
            : "This computer \u00b7 " + runningCount + " running",
        })
      )
    );

    // Installed section
    const instHead = makeEl(
      "div",
      { class: "programs-live-section-head" },
      makeEl("span", { class: "programs-live-section-title", text: "Installed" }),
      makeEl("span", { class: "programs-live-section-cols", text: "Version \u00b7 Memory \u00b7 Cells" })
    );
    panel.appendChild(instHead);

    const instList = makeEl("div", {
      class: "programs-live-list",
      role: "list",
      "aria-label": "Installed programs",
    });
    if (installed.length === 0 && unchecked.length === 0) {
      instList.appendChild(
        makeEl("div", { class: "programs-live-empty muted", text: "No supported programs found on this computer." })
      );
    } else {
      for (const entry of installed) {
        instList.appendChild(renderInstalledRow(entry, snap.os, legacyControls, snap.running_known !== false));
      }
    }
    for (const entry of unchecked) instList.appendChild(renderNotInstalledRow(entry, legacyControls));
    panel.appendChild(instList);

    // Not installed section
    if (notInstalled.length > 0) {
      panel.appendChild(
        makeEl(
          "div",
          { class: "programs-live-section-head is-secondary" },
          makeEl("span", { class: "programs-live-section-title is-caps", text: "Not installed" })
        )
      );
      const notInstList = makeEl("div", {
        class: "programs-live-list is-not-installed-list",
        role: "list",
        "aria-label": "Programs not installed",
      });
      for (const entry of notInstalled) {
        notInstList.appendChild(renderNotInstalledRow(entry, legacyControls));
      }
      panel.appendChild(notInstList);
    }

    return panel;
  }

  // mayShow: asked when the answer is there; false leaves the page as it is. Returns false when nothing new was shown.
  async function refreshProgramsLive(mayShow) {
    if (!enabled) return true;
    if (inFlight) return false;
    inFlight = true;
    if (!lastSnapshot && ensureProgramsLivePanel()) {
      setLegacyProgramsListHidden(true); // not first the old list, then the new one
      setPanelStatus("Looking at the programs on this computer\u2026", "info");
    }
    try {
      const snap = await callUI("GetProgramsLiveStatus");
      if (mayShow && !mayShow()) return false;
      if (!lastSnapshot || readFailed) setPanelStatus("");
      readFailed = false;
      lastSnapshot = snap;
      renderProgramsLiveSnapshot(snap);
    } catch (_) {
      readFailed = true;
      if (lastSnapshot) {
        setPanelStatus("Couldn't look again. This is what a4sx saw last.", "error");
      } else {
        lastStatusText = "";
        renderProgramsLiveSnapshot(null); // back to the old list
      }
    } finally {
      inFlight = false;
    }
    return true;
  }

  function wireRefreshHooks() {
    if (hooksWired) return;
    hooksWired = true;
    const lookAgainBtn = document.getElementById("programs-look-again");
    if (lookAgainBtn) {
      lookAgainBtn.addEventListener("click", () => {
        refreshProgramsLive();
      });
    }
    const legacyList = document.getElementById("programs-list");
    if (legacyList && typeof MutationObserver === "function" && !legacyListObserver) {
      legacyListObserver = new MutationObserver(() => {
        if (enabled && lastSnapshot && lastSnapshot.enabled) {
          renderProgramsLiveSnapshot(lastSnapshot);
        }
      });
      legacyListObserver.observe(legacyList, { childList: true });
    }
  }

  function removePendingRecoveryBanner() {
    const existing = document.getElementById("programs-update-recovery-banner");
    if (existing) existing.remove();
  }

  function mountPendingRecoveryBanner(banner) {
    const workspaceBody =
      document.querySelector(".workspace > .workspace-body") ||
      document.querySelector(".workspace-body");
    if (workspaceBody && workspaceBody.parentNode && typeof workspaceBody.parentNode.insertBefore === "function") {
      workspaceBody.parentNode.insertBefore(banner, workspaceBody);
    } else if (document.body) {
      const first = document.body.childNodes && document.body.childNodes.length > 0 ? document.body.childNodes[0] : null;
      if (first && typeof document.body.insertBefore === "function") {
        document.body.insertBefore(banner, first);
      } else {
        document.body.appendChild(banner);
      }
    }
  }

  function renderPendingRecoveryBanner(pending) {
    removePendingRecoveryBanner();
    if (!pending || !pending.pending) return null;
    const missing = Array.isArray(pending.missing_cells) ? pending.missing_cells.filter(Boolean) : [];
    const msgText =
      String(pending.message || "").trim() ||
      "An update of " +
        (pending.program_name || "a program") +
        " stopped before your cells came back" +
        (missing.length > 0 ? " (" + missing.join(", ") + ")" : "") +
        ". Bring them back?";

    const msgEl = makeEl("span", { class: "programs-update-recovery-msg", text: msgText });
    const recoverBtn = makeEl("button", {
      type: "button",
      class: "btn btn-sm btn-primary programs-update-recovery-btn",
      text: String(pending.action_label || "").trim() || "Bring cells back",
      dataset: { updateRecoveryAction: "recover" },
    });
    const leaveStoppedBtn = makeEl("button", {
      type: "button",
      class: "btn btn-sm btn-ghost programs-update-recovery-leave",
      text: String(pending.leave_stopped_label || "").trim() || "Leave them stopped",
      dataset: { updateRecoveryAction: "leave-stopped" },
    });
    const dismissBtn = makeEl("button", {
      type: "button",
      class: "btn btn-sm btn-ghost programs-update-recovery-dismiss",
      text: String(pending.dismiss_label || "").trim() || "Not now",
      dataset: { updateRecoveryAction: "dismiss" },
    });

    dismissBtn.addEventListener("click", () => {
      removePendingRecoveryBanner();
    });

    let acting = false;
    leaveStoppedBtn.addEventListener("click", async () => {
      if (acting) return;
      acting = true;
      recoverBtn.disabled = true;
      leaveStoppedBtn.disabled = true;
      dismissBtn.disabled = true;
      try {
        const res = await callUI("DismissPendingProgramUpdate");
        if (res && res.ok) {
          removePendingRecoveryBanner();
          if (res.summary) setPanelStatus(res.summary, "ok");
          if (pageShown()) await refreshProgramsLive();
        } else {
          if (res && res.summary) msgEl.textContent = res.summary;
          recoverBtn.disabled = false;
          leaveStoppedBtn.disabled = false;
          dismissBtn.disabled = false;
          acting = false;
        }
      } catch (_) {
        recoverBtn.disabled = false;
        leaveStoppedBtn.disabled = false;
        dismissBtn.disabled = false;
        acting = false;
      }
    });

    recoverBtn.addEventListener("click", async () => {
      if (acting) return;
      acting = true;
      recoverBtn.disabled = true;
      leaveStoppedBtn.disabled = true;
      dismissBtn.disabled = true;
      recoverBtn.textContent = "Bringing cells back\u2026";
      try {
        const res = await callUI("RecoverPendingProgramUpdates");
        if (res && res.ok) {
          removePendingRecoveryBanner();
          setPanelStatus(res.summary || "Brought your cells back.", "ok");
          if (pageShown()) await refreshProgramsLive();
        } else {
          msgEl.textContent = (res && res.summary) || "Couldn't bring back every cell yet.";
          recoverBtn.textContent = String(pending.action_label || "").trim() || "Bring cells back";
          recoverBtn.disabled = false;
          leaveStoppedBtn.disabled = false;
          dismissBtn.disabled = false;
          acting = false;
        }
      } catch (_) {
        msgEl.textContent = "Couldn't bring back every cell yet.";
        recoverBtn.textContent = String(pending.action_label || "").trim() || "Bring cells back";
        recoverBtn.disabled = false;
        leaveStoppedBtn.disabled = false;
        dismissBtn.disabled = false;
        acting = false;
      }
    });

    const banner = makeEl(
      "div",
      {
        id: "programs-update-recovery-banner",
        class: "programs-update-recovery-banner",
        role: "status",
        "aria-live": "polite",
        dataset: { programId: pending.program_id || "" },
      },
      msgEl,
      makeEl("div", { class: "programs-update-recovery-actions" }, dismissBtn, leaveStoppedBtn, recoverBtn)
    );
    mountPendingRecoveryBanner(banner);
    return banner;
  }

  async function checkPendingProgramUpdate() {
    if (!enabled || !updateEnabled) return null;
    try {
      const pending = await callUI("GetPendingProgramUpdate");
      if (pending && pending.pending) {
        return renderPendingRecoveryBanner(pending);
      }
      removePendingRecoveryBanner();
      return null;
    } catch (_) {
      return null;
    }
  }

  async function initProgramsLive(infoOverride) {
    let info = infoOverride;
    if (!info) {
      try {
        info = await callUI("Info");
      } catch (_) {
        return false;
      }
    }
    if (!info || info.programs_live !== true) {
      enabled = false;
      restartEnabled = false;
      updateEnabled = false;
      return false;
    }
    enabled = true;
    restartEnabled = info.programs_restart === true;
    updateEnabled = info.programs_update === true;
    wireRefreshHooks();
    if (restartEnabled) {
      await checkPendingProgramRestart();
    }
    if (updateEnabled) {
      await checkPendingProgramUpdate();
    }
    if (pageShown()) await refreshProgramsLive();
    return true;
  }

  // The scan starts programs to ask their version, so it runs only for somebody who looks at the page.
  function pageShown() {
    const sec = document.querySelector('section.ssec[data-ssec="programs"]');
    return !!sec && sec.offsetParent !== null;
  }

  // app.js calls this each time the page is opened.
  function pageOpened() {
    refreshProgramsLive();
  }

  // Export helpers for behavioral tests without polluting unrelated globals.
  if (typeof globalThis !== "undefined") {
    globalThis.__a4sxProgramsLive = {
      formatLiveMemory,
      formatLiveCellsLine,
      collectDisplayNotes,
      isUpdateEligible,
      hasNewerAvailableVersion,
      renderProgramsLiveSnapshot,
      initProgramsLive,
      refreshProgramsLive,
      checkPendingProgramUpdate,
      pageOpened,
      beginProgramRestart,
      beginProgramUpdate,
      closeRestartModal,
      checkPendingProgramRestart,
      getLastSnapshot: () => lastSnapshot,
      isRestartEnabled: () => restartEnabled,
      isUpdateEnabled: () => updateEnabled,
    };
  }

  function boot() {
    if (typeof document === "undefined") return;
    initProgramsLive();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", boot, { once: true });
    } else {
      boot();
    }
  }
})();
