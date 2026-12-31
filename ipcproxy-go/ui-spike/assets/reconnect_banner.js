// Minimal-disturbance module for "Is my cell online again?".
// Talks strictly to main.UI.{GetReconnectStatus,ReconnectCell,DismissReconnectNotice,SetReconnectNoticesEnabled}.
// Pure DOM construction (no raw HTML injection).
import { Call, Events } from "/wails/runtime.js";

(function () {
  "use strict";

  const POLL_MS = 2000;
  const SVC = "main.UI.";

  let latestView = null;
  let timer = null;
  let observer = null;
  let inFlight = false;

  function callUI(method, ...args) {
    return Call.ByName(SVC + method, ...args);
  }

  function makeEl(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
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
      if (c !== null && c !== undefined && c !== false) node.appendChild(c);
    }
    return node;
  }

  async function copyPromptText(text, btn) {
    if (!text) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
      }
      if (btn) {
        const prev = btn.textContent;
        btn.textContent = "Copied";
        btn.disabled = true;
        setTimeout(() => {
          btn.textContent = prev;
          btn.disabled = false;
        }, 1200);
      }
    } catch (_) {
      // Clipboard may be blocked in headless WebViews; fail quietly.
    }
  }

  function ensureBannerRoot() {
    let root = document.getElementById("rc-banner-root");
    if (root) return root;
    root = makeEl("div", {
      id: "rc-banner-root",
      class: "rc-banner-root",
      role: "status",
      "aria-live": "polite",
      "aria-atomic": "true",
    });
    const workspaceBody = document.querySelector(".workspace > .workspace-body") || document.querySelector(".workspace-body");
    if (workspaceBody && workspaceBody.parentNode) {
      // .workspace is a flex column; inserting before .workspace-body keeps #main-canvas full-size below the banner.
      workspaceBody.parentNode.insertBefore(root, workspaceBody);
    } else if (document.body) {
      document.body.insertBefore(root, document.body.firstChild);
    }
    return root;
  }

  function renderBanner(view) {
    const root = ensureBannerRoot();
    root.textContent = "";
    if (!view || !view.enabled || !view.active_notice) {
      root.hidden = true;
      return;
    }
    const n = view.active_notice;
    const isTimeout = n.kind === "timeout";
    const bar = makeEl("div", {
      class: "rc-banner " + (isTimeout ? "is-timeout" : "is-online"),
      dataset: { noticeId: n.id || "" },
    });

    const msgWrap = makeEl(
      "div",
      { class: "rc-banner-copy" },
      makeEl("span", { class: "rc-banner-msg", text: n.message || "" }),
      n.reason ? makeEl("span", { class: "rc-banner-reason", text: n.reason }) : null
    );
    bar.appendChild(msgWrap);

    const actions = makeEl("div", { class: "rc-banner-actions" });
    if (isTimeout && n.can_reconnect && Array.isArray(n.targets) && n.targets.length > 0) {
      const btn = makeEl("button", {
        type: "button",
        class: "rc-btn is-primary",
        text: n.action_label || "Connect again",
        onClick: async () => {
          btn.disabled = true;
          for (const t of n.targets) {
            try {
              await callUI("ReconnectCell", t.cell_name || "", t.mesh_id || "", t.instance_id || "");
            } catch (_) {
              // Next poll reflects live state.
            }
          }
          await refresh();
        },
      });
      actions.appendChild(btn);
    }
    actions.appendChild(
      makeEl("button", {
        type: "button",
        class: "rc-btn",
        text: "Turn off notices",
        onClick: async () => {
          try {
            const next = await callUI("SetReconnectNoticesEnabled", false);
            applyView(next);
          } catch (_) {}
        },
      })
    );
    actions.appendChild(
      makeEl("button", {
        type: "button",
        class: "rc-btn is-ghost",
        "aria-label": "Dismiss notice",
        text: "×",
        onClick: async () => {
          try {
            const next = await callUI("DismissReconnectNotice");
            applyView(next);
          } catch (_) {}
        },
      })
    );
    bar.appendChild(actions);
    root.appendChild(bar);
    root.hidden = false;
  }

  // The watched cell a row or the open chat stands for. By its own number; without one by mesh and name together. A chat that
  // isn't a cell never matches, whatever its title is.
  function findCell(node, cells) {
    const d = (node && node.dataset) || {};
    const name = String(d.cellName || "").toLowerCase();
    if (!name || !Array.isArray(cells)) return null;
    const iid = String(d.instanceId || "").toLowerCase();
    if (iid) {
      const same = cells.find((c) => String(c.instance_id || "").toLowerCase() === iid);
      if (same) return same;
    }
    return (
      cells.find(
        (c) =>
          !(iid && c.instance_id) &&
          String(c.cell_name || "").toLowerCase() === name &&
          String(c.mesh_id || "") === String(d.meshId || "")
      ) || null
    );
  }

  function annotateSidebarRows(view) {
    if (!view || !Array.isArray(view.cells)) return;
    const rows = document.querySelectorAll(".cs-row[data-chat-id]");
    for (const row of rows) {
      const cell = findCell(row, view.cells);
      const existing = row.querySelector(".rc-row-meta");
      if (!cell) {
        if (existing) existing.remove();
        continue;
      }
      row.dataset.reconnectState = cell.state || "unknown";
      const main = row.querySelector(".cs-row-text") || row;
      let meta = existing;
      if (!meta) {
        meta = makeEl("span", { class: "rc-row-meta" });
        main.appendChild(meta);
      }
      // Unchanged: leave the note alone, so a button in it isn't swapped out under the pointer.
      const rowKey = JSON.stringify(cell);
      if (meta.rcKey === rowKey) continue;
      meta.rcKey = rowKey;
      meta.textContent = "";
      meta.appendChild(
        makeEl("span", {
          class: "rc-state-text is-" + (cell.state || "unknown"),
          text: cell.state_text || cell.state_word || "Unknown",
        })
      );
      if (cell.waiting > 0 && cell.waiting_text) {
        meta.appendChild(makeEl("span", { class: "rc-waiting-pill", text: cell.waiting_text }));
      }
      if (cell.pull_only && cell.waiting > 0 && cell.copy_prompt) {
        const copyBtn = makeEl("button", {
          type: "button",
          class: "rc-copy-chip",
          title: cell.copy_label || cell.copy_prompt,
          text: cell.copy_label || "Copy: " + cell.copy_prompt,
          onClick: (ev) => {
            ev.stopPropagation();
            copyPromptText(cell.copy_prompt, copyBtn);
          },
        });
        meta.appendChild(copyBtn);
      }
    }
  }

  function annotateCellDetail(view) {
    if (!view || !Array.isArray(view.cells)) return;
    const titleEl = document.querySelector(".cs-detail-title");
    const metaEl = document.querySelector(".cs-detail-meta");
    if (!titleEl || !metaEl) {
      const stale = document.querySelector(".rc-detail-card");
      if (stale) stale.remove();
      return;
    }
    const cell = findCell(titleEl, view.cells);
    let card = document.querySelector(".rc-detail-card");
    if (!cell) {
      if (card) card.remove();
      return;
    }
    if (!card) {
      card = makeEl("div", { class: "rc-detail-card" });
      metaEl.insertAdjacentElement("afterend", card);
    }
    const cardKey = JSON.stringify([!!view.enabled, cell]);
    if (card.rcKey === cardKey) return;
    card.rcKey = cardKey;
    card.textContent = "";
    const top = makeEl(
      "div",
      { class: "rc-detail-row" },
      makeEl("span", {
        class: "rc-state-text is-" + (cell.state || "unknown"),
        text: cell.state_text || cell.state_word || "Unknown",
      }),
      cell.waiting > 0 && cell.waiting_text
        ? makeEl("span", { class: "rc-waiting-pill", text: cell.waiting_text })
        : null
    );
    card.appendChild(top);

    if (cell.reason) {
      card.appendChild(makeEl("div", { class: "rc-detail-note", text: cell.reason }));
    }
    const controls = makeEl("div", { class: "rc-detail-actions" });
    if (cell.can_reconnect) {
      const btn = makeEl("button", {
        type: "button",
        class: "rc-btn is-primary",
        text: "Connect again",
        onClick: async () => {
          btn.disabled = true;
          try {
            await callUI("ReconnectCell", cell.cell_name || "", cell.mesh_id || "", cell.instance_id || "");
          } catch (_) {}
          card.rcKey = ""; // draw the card anew, or the button would stay greyed out
          await refresh();
        },
      });
      controls.appendChild(btn);
    }
    if (cell.pull_only && cell.waiting > 0 && cell.copy_prompt) {
      const copyBtn = makeEl("button", {
        type: "button",
        class: "rc-btn",
        text: cell.copy_label || "Copy: " + cell.copy_prompt,
        onClick: () => copyPromptText(cell.copy_prompt, copyBtn),
      });
      controls.appendChild(copyBtn);
    }
    if (!view.enabled) {
      controls.appendChild(
        makeEl("button", {
          type: "button",
          class: "rc-btn is-ghost",
          text: "Turn on notices",
          onClick: async () => {
            try {
              const next = await callUI("SetReconnectNoticesEnabled", true);
              applyView(next);
            } catch (_) {}
          },
        })
      );
    }
    if (controls.childNodes.length > 0) card.appendChild(controls);
    if (cell.status_line) {
      card.appendChild(makeEl("code", { class: "rc-status-line", text: cell.status_line }));
    }
    if (cell.status_line_hint) {
      card.appendChild(makeEl("div", { class: "rc-detail-hint", text: cell.status_line_hint }));
    }
  }

  function watchPage() {
    if (observer) observer.observe(document.body, { childList: true, subtree: true });
  }

  // The notes are written into the page that the observer watches. It must not see our own changes:
  // each run would start the next one, and the page would freeze for good.
  function annotate(view) {
    if (observer) observer.disconnect();
    try {
      annotateSidebarRows(view);
      annotateCellDetail(view);
    } finally {
      watchPage();
    }
  }

  function applyView(view) {
    latestView = view;
    renderBanner(view);
    annotate(view);
  }

  async function refresh() {
    if (inFlight || document.hidden) return;
    inFlight = true;
    try {
      const view = await callUI("GetReconnectStatus");
      applyView(view);
    } catch (_) {
      // App may still be initializing bindings.
    } finally {
      inFlight = false;
    }
  }

  function start() {
    refresh();
    if (Events && typeof Events.On === "function") {
      try {
        Events.On("reconnect:update", (ev) => {
          const data = ev && ev.data ? ev.data : ev;
          if (data && typeof data === "object") applyView(data);
        });
      } catch (_) {}
    }
    timer = setInterval(refresh, POLL_MS);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) refresh();
    });
    if (typeof MutationObserver === "function" && document.body) {
      observer = new MutationObserver(() => {
        if (latestView) annotate(latestView);
      });
      watchPage();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();
