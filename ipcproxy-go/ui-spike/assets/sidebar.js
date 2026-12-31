// Sidebar S7: Approved Sidebar.html visual parity.
// Left-sidebar chat list (Pinned -> Project folders -> No folder, SVG status glyphs,
// L-connector nested children, unread dot, ⋯ trigger, footer legend + Archive toggle),
// right-click / three-dots / keyboard / touch cascading context menu, and main-area chat detail.
// Zero global leaks; pure DOM construction (zero HTML string interpolation).
import { Call } from "/wails/runtime.js";

(function () {
  "use strict";

  const SVC = "main.UI.";
  const SVG_NS = "http://www.w3.org/2000/svg";
  const LONG_PRESS_MS = 500;
  const LONG_PRESS_MOVE_PX = 10;
  const LOADING_DELAY_MS = 300;
  const PREVIEW_CACHE_MAX = 10;

  // Exact SVG icon paths from approved Sidebar.html
  const ICON_PATHS = {
    chat: "M3 4H21V17H9L3 21Z",
    box: "M12 2L22 7V17L12 22L2 17V7ZM2 7L12 12L22 7M12 12V22",
    run: "M12 2L22 7V17L12 22L2 17V7ZM10 9L15 12L10 15Z",
    start: "M5 3L20 12L5 21Z",
    save: "M12 3V15M7 10L12 15L17 10M4 16V21H20V16",
    clock: "M22 12A10 10 0 1 1 2 12A10 10 0 1 1 22 12M12 5V12L16 14",
    edit: "M3 21L4 16L17 3L21 7L8 20ZM14 6L18 10",
    stop: "M5 5H19V19H5Z",
    dots: "M4 12H5M11 12H12M18 12H19",
    pin: "M7 3H17L16 9L20 14H4L8 9ZM12 14V22",
    folder: "M2 5H10L12 8H22V20H2Z",
    trash: "M3 6H21M6 6L7 21H17L18 6M9 6V3H15V6M10 10V17M14 10V17",
    open: "M11 4H4V20H20V13M13 3H21V11M21 3L11 13",
    link: "M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71",
    eye: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
    pulse: "M22 12H18L15 21L9 3L6 12H2",
    shield: "M12 2L22 7V12C22 17 17.5 21 12 22C6.5 21 2 17 2 12V7ZM9 12L11 14L15 10",
    alert: "M10.29 3.86L1.82 18A2 2 0 0 0 3.53 21H20.47A2 2 0 0 0 22.18 18L13.71 3.86A2 2 0 0 0 10.29 3.86ZM12 9V13M12 17H12.01",
  };

  function callUI(method, ...args) {
    return Call.ByName(SVC + method, ...args);
  }

  function deferRedraw(fn, opts) {
    if (typeof window !== "undefined" && typeof window.A4SXDeferRedraw === "function") {
      return window.A4SXDeferRedraw(fn, opts);
    }
    setTimeout(() => {
      try {
        if (typeof fn === "function") fn();
      } finally {
        if (opts && typeof opts.focusAfter === "function") {
          try {
            const target = opts.focusAfter();
            if (target && target.isConnected && typeof target.focus === "function") {
              target.focus();
            }
          } catch (_) {}
        }
      }
    }, 0);
    return true;
  }

  function svgIcon(name) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.7");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "cs-glyph");
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", ICON_PATHS[name] || ICON_PATHS.chat);
    svg.appendChild(path);
    return svg;
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === "object") {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k === "disabled") node.disabled = !!v;
        else if (k === "type") node.type = String(v);
        else if (k === "title") node.title = String(v);
        else if (k === "value") node.value = String(v);
        else if (k === "dataset" && typeof v === "object") {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
          }
        } else if (v === true) {
          node.setAttribute(k, "");
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const ch of children) {
      appendChildSafe(node, ch);
    }
    return node;
  }

  function appendChildSafe(parent, ch) {
    if (ch === undefined || ch === null || ch === false) return;
    if (Array.isArray(ch)) {
      for (const c of ch) appendChildSafe(parent, c);
      return;
    }
    if (typeof ch === "string" || typeof ch === "number") {
      parent.appendChild(document.createTextNode(String(ch)));
    } else {
      parent.appendChild(ch);
    }
  }

  // Preserve exact cell/chat names (e.g. "web-builder", "nightly-tests") without prettifying.
  function formatDisplayCellLabel(name) {
    return String(name || "").trim();
  }

  // What tells one cell from another, for reconnect_banner.js. A chat that isn't a cell carries only its id.
  function cellDataset(chat) {
    if (!chat.is_cell) return { chatId: chat.id };
    return {
      chatId: chat.id,
      cellName: chat.cell_name || "",
      meshId: chat.mesh_id || "",
      instanceId: chat.instance_id || "",
    };
  }

  function chatStatusKind(chat) {
    if (!chat) return "chat";
    if (chat.is_cell) {
      if (typeof window !== "undefined" && typeof window.A4SXLocalCellStatus === "function" && chat.cell_name) {
        const st = window.A4SXLocalCellStatus({
          cellName: chat.cell_name,
          meshID: chat.mesh_id,
          instanceID: chat.instance_id,
          host: chat.host,
        });
        if (st && st.found) {
          return st.running === true ? "running" : "stopped";
        }
      }
      // Fail-closed: only strictly true counts as running; false/undefined/null -> stopped.
      return chat.live === true ? "running" : "stopped";
    }
    return "chat";
  }

  function chatStatusLabel(chat) {
    const kind = chatStatusKind(chat);
    if (kind === "running") return "Running cell";
    if (kind === "stopped") return "Stopped cell";
    return "Chat";
  }

  function chatStatusIcon(chat) {
    const kind = chatStatusKind(chat);
    if (kind === "running") return svgIcon("run");
    if (kind === "stopped") return svgIcon("box");
    return svgIcon("chat");
  }

  const PROGRAM_ICONS = {
    claude: "claude-color.svg",
    codex: "openai.svg",
    antigravity: "antigravity-color.svg",
    opencode: "opencode.svg",
    cursor: "cursor.svg",
    grok: "grok.svg",
  };

  const TREE_STATE_KEY = "a4sx.chatTreeOpenState.v1";
  const FOLDER_FOLD_LIMIT = 5;

  function loadTreeOpenState() {
    try {
      const raw = localStorage.getItem(TREE_STATE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return null;
      return {
        programs: parsed.programs && typeof parsed.programs === "object" ? parsed.programs : {},
        folders: parsed.folders && typeof parsed.folders === "object" ? parsed.folders : {},
        older: parsed.older && typeof parsed.older === "object" ? parsed.older : {},
        auto: parsed.auto && typeof parsed.auto === "object" ? parsed.auto : {},
      };
    } catch (_) {
      return null;
    }
  }

  function saveTreeOpenState(st) {
    if (!st) return;
    try {
      localStorage.setItem(TREE_STATE_KEY, JSON.stringify(st));
    } catch (_) {}
  }

  function programTileIcon(progKey, iconFile) {
    const k = String(progKey || "").toLowerCase();
    const file = iconFile || PROGRAM_ICONS[k] || "";
    const tile = el("span", {
      class: "cs-prog-tile is-" + (k || "other"),
      "aria-hidden": "true",
    });
    if (file) {
      tile.appendChild(
        el("img", {
          class: "cs-prog-tile-img",
          src: "/icons/" + file,
          alt: "",
          width: "14",
          height: "14",
          decoding: "async",
        })
      );
    }
    return tile;
  }

  function formatRelativeAge(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const now = new Date();
    const startNow = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const startThen = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    const days = Math.round((startNow - startThen) / 86400000);
    if (days <= 0) return "today";
    if (days === 1) return "yesterday";
    if (days < 30) return days + " days ago";
    try {
      return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
    } catch (_) {
      return d.toISOString().slice(0, 10);
    }
  }

  function looksLikeUUID(s) {
    let t = String(s || "").trim().toLowerCase();
    if (!t) return false;
    if (t.startsWith("rollout-") && t.length > 36) t = t.slice(t.length - 36);
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(t);
  }

  function displayChatTitle(chat) {
    if (!chat) return "Untitled session";
    const raw = String(chat.title || "").trim();
    if (chat.is_cell && raw && raw === chat.cell_name) {
      return formatDisplayCellLabel(raw);
    }
    if (raw && !looksLikeUUID(raw)) return raw;
    if (chat.updated_at) {
      const d = new Date(chat.updated_at);
      if (!Number.isNaN(d.getTime())) {
        try {
          const datePart = d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
          const timePart = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
          return "Chat of " + datePart + ", " + timePart;
        } catch (_) {
          return "Chat of " + d.toISOString().slice(0, 16).replace("T", ", ");
        }
      }
    }
    return chat.program ? `${chat.program} session` : "Untitled session";
  }

  function resolveChatMeshName(chat) {
    if (!chat || !chat.is_cell) return "";
    return (
      chat.mesh_name ||
      (chat.mesh_id && typeof window.A4SXMeshNameById === "function" ? window.A4SXMeshNameById(chat.mesh_id) : "") ||
      chat.mesh_id ||
      "mesh"
    );
  }

  const state = {
    tree: null,
    treeOpen: loadTreeOpenState(),
    filter: "",
    chatScope: "unattached",
    chatsCollapsed: false,
    showArchive: false,
    activeChatId: "",
    counterpartChatId: "",
    detailNotice: "",
    previewCache: new Map(),
    previewLoadedUpdatedAt: new Map(),
    previewInFlight: new Map(),
    previewReqSeq: 0,
    previewLoadingTimer: null,
    previewLoadingChatId: "",
    previewLoadingVisible: false,
    listLoadingTimer: null,
    listLoadingVisible: false,
    openMenuEl: null,
    openSubmenuEl: null,
    externalParentMenuEl: null,
    openMenuChat: null,
    openMenuTriggerEl: null,
    openMenuRowEl: null,
    openSubTriggerEl: null,
    programsCache: new Map(),
    toastTimer: null,
    refreshInFlight: false,
    titleCounts: new Map(),
  };

  function setPreviewCacheEntry(chatId, entry) {
    if (!chatId) return;
    if (state.previewCache.has(chatId)) {
      state.previewCache.delete(chatId);
    }
    state.previewCache.set(chatId, entry);
    while (state.previewCache.size > PREVIEW_CACHE_MAX) {
      let evicted = false;
      for (const k of state.previewCache.keys()) {
        if (k !== state.activeChatId) {
          state.previewCache.delete(k);
          state.previewLoadedUpdatedAt.delete(k);
          evicted = true;
          break;
        }
      }
      if (!evicted) break;
    }
  }

  function showToast(message, tone) {
    if (!message) return;
    let toast = document.getElementById("cs-toast");
    if (!toast) {
      toast = el("div", {
        id: "cs-toast",
        class: "cs-toast",
        role: "status",
        "aria-live": "polite",
      });
      document.body.appendChild(toast);
    }
    toast.textContent = String(message);
    if (tone) toast.dataset.tone = tone;
    else delete toast.dataset.tone;
    toast.hidden = false;
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      if (toast) toast.hidden = true;
    }, tone === "bad" ? 9000 : 3600);
  }

  function formatDateLabel(iso) {
    if (!iso) return "Saved version";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    try {
      return d.toLocaleString(undefined, {
        day: "numeric",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch (_) {
      return d.toISOString().slice(0, 16).replace("T", " ");
    }
  }

  function formatDisambigDate(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    try {
      return d.toLocaleDateString(undefined, {
        day: "numeric",
        month: "short",
        year: "numeric",
      });
    } catch (_) {
      return d.toISOString().slice(0, 10);
    }
  }

  function carryOverNoteText(code) {
    if (code === "new_chat_earlier_messages") {
      // Canonical plain-language carry-over explanation: starts a new chat with your earlier messages
      return "Starts a new chat with your earlier messages";
    }
    return "";
  }

  function actionErrorText(res, fallback) {
    if (!res) return fallback;
    switch (res.code) {
      case "program_not_installed":
        return "That program is not installed on this computer.";
      case "not_found":
        return "That chat is no longer available.";
      case "invalid_title":
        return "Please enter a name.";
      case "stop_failed":
        return res.detail ? "Could not stop the running cell: " + res.detail : "Could not stop the running cell.";
      case "launch_failed":
        if (res.old_cell_stopped) {
          return "The running cell was stopped, but starting it again failed" + (res.detail ? ": " + res.detail : ".");
        }
        return res.detail ? "Could not launch as a cell: " + res.detail : "Could not launch as a cell.";
      case "open_failed":
        return res.detail ? "Could not open chat: " + res.detail : "Could not open chat.";
      default:
        return res.detail || res.error || fallback;
    }
  }

  function clearPreviewLoadingTimer() {
    if (state.previewLoadingTimer) {
      clearTimeout(state.previewLoadingTimer);
      state.previewLoadingTimer = null;
    }
    state.previewLoadingChatId = "";
    state.previewLoadingVisible = false;
  }

  function clearListLoadingTimer() {
    if (state.listLoadingTimer) {
      clearTimeout(state.listLoadingTimer);
      state.listLoadingTimer = null;
    }
    state.listLoadingVisible = false;
  }

  function isNonClaudeOpenDisabled(chat) {
    if (window.ALLOW_NON_CLAUDE_CELL_LAUNCH === true) return false;
    const p = String((chat && (chat.harness || chat.program)) || "").toLowerCase();
    return p.includes("codex") || p.includes("grok") || p.includes("opencode");
  }

  function hideChatDetail() {
    clearPreviewLoadingTimer();
    const panel = document.getElementById("cs-chat-detail");
    if (panel) panel.hidden = true;
    const shell = document.getElementById("app-shell");
    if (shell) shell.classList.remove("cs-chat-detail-open");
    // Remove hidden from ALL main views; .view without .on stays invisible by CSS.
    const views = document.querySelectorAll("#main-canvas > section.view");
    for (const v of views) {
      v.hidden = false;
    }
  }

  function navigateToSavedView() {
    if (window.SAVED_BACKUP_UI_ENABLED !== true) return;
    hideChatDetail();
    const navBtn = document.querySelector('#tb-saved-btn, [data-view="saved"]');
    if (navBtn) {
      navBtn.click();
      return;
    }
    const savedSec = document.getElementById("view-saved");
    if (savedSec) {
      savedSec.scrollIntoView({ block: "start" });
    }
  }

  // The row of exactly this cell. Never by a part of its name: "web" isn't "web-builder", and two meshes can have a cell of one name.
  function rowIsCell(row, chat) {
    const d = row.dataset;
    if (chat.instance_id && d.instanceId) return d.instanceId === chat.instance_id;
    return (
      String(d.selectId || "").toLowerCase() === String(chat.cell_name || "").toLowerCase() &&
      String(d.meshId || "") === String(chat.mesh_id || "")
    );
  }

  function navigateToCellMessages(chat) {
    hideChatDetail();
    if (chat && chat.cell_name) {
      const allCellRows = document.querySelectorAll('#sidebar-tree [data-select-kind="cell"]');
      for (const r of allCellRows) {
        if (rowIsCell(r, chat)) {
          r.click();
          return;
        }
      }
    }
    const trafficBtn = document.querySelector('#primary-nav .nav-item[data-view="traffic"]');
    if (trafficBtn) trafficBtn.click();
  }

  function findChatInTree(tree, chatId) {
    if (!tree || !chatId) return null;
    const searchList = (arr) => {
      if (!Array.isArray(arr)) return null;
      for (const it of arr) {
        if (it.id === chatId) return it;
        if (Array.isArray(it.children)) {
          const found = searchList(it.children);
          if (found) return found;
        }
      }
      return null;
    };
    let found = searchList(tree.pinned);
    if (found) return found;
    if (Array.isArray(tree.folders)) {
      for (const f of tree.folders) {
        found = searchList(f.items);
        if (found) return found;
      }
    }
    found = searchList(tree.no_folder);
    if (found) return found;
    if (Array.isArray(tree.programs)) {
      for (const p of tree.programs) {
        if (Array.isArray(p.folders)) {
          for (const f of p.folders) {
            found = searchList(f.items);
            if (found) return found;
          }
        }
        found = searchList(p.no_folder);
        if (found) return found;
      }
    }
    return searchList(tree.archived);
  }

  // ---- Main-Area Selected Chat Detail (Sidebar.html parity) ----

  function renderChatDetail(chat) {
    const panel = document.getElementById("cs-chat-detail");
    if (!panel) return;
    if (!chat) {
      hideChatDetail();
      return;
    }

    // Hide standard main views and the right-hand Host inspector while a sidebar chat is selected.
    const views = document.querySelectorAll("#main-canvas > section.view");
    for (const v of views) {
      v.hidden = true;
    }
    panel.hidden = false;
    const shell = document.getElementById("app-shell");
    if (shell) shell.classList.add("cs-chat-detail-open");

    const kind = chatStatusKind(chat);
    const progLabel = chat.program || "Program";
    const sectionLabel = chat.section || "No folder";
    const resolvedMeshName =
      chat.mesh_name ||
      (chat.mesh_id && typeof window.A4SXMeshNameById === "function" ? window.A4SXMeshNameById(chat.mesh_id) : "") ||
      chat.mesh_id;
    const meshLabel = resolvedMeshName ? resolvedMeshName + " mesh" : "Local mesh";
    const cachedPreview = state.previewCache.get(chat.id) || null;
    if (cachedPreview && state.previewLoadingChatId === chat.id) {
      clearPreviewLoadingTimer();
    } else if (state.previewLoadingChatId && state.previewLoadingChatId !== chat.id) {
      clearPreviewLoadingTimer();
    }

    // 1. Breadcrumb
    const crumb = el(
      "div",
      { class: "cs-detail-crumb" },
      el("span", { text: sectionLabel + " / " + progLabel }),
      el("span", { class: "cs-detail-crumb-right", text: "This computer" })
    );

    // 2. Title + subtitle (Review-1 Point 3: friendly display label; Point 8: shorten "Chat · Local chat" to "Chat")
    const rawTitle = chat.title || progLabel;
    const displayTitle = chat.is_cell && rawTitle === chat.cell_name
      ? formatDisplayCellLabel(rawTitle)
      : rawTitle;
    const titleEl = el("h1", { class: "cs-detail-title", text: displayTitle, dataset: cellDataset(chat) });
    const metaStateCls = "cs-detail-meta-state" + (kind === "running" ? " is-running" : "");
    const metaEl = el(
      "div",
      { class: "cs-detail-meta" },
      el("span", { class: metaStateCls }, chatStatusIcon(chat), el("span", { text: chatStatusLabel(chat) })),
      chat.is_cell ? el("span", { text: " · " + meshLabel }) : null
    );

    // 3. Action bar (Launch as cell › FIRST for plain chats!)
    const actions = el("div", { class: "cs-detail-actions" });
    if (chat.archived) {
      const unarchBtn = el("button", { type: "button", class: "cs-detail-btn is-primary", text: "Unarchive" });
      unarchBtn.addEventListener("click", async () => {
        const res = await callUI("SidebarChatArchive", chat.id, false);
        if (res && res.ok) {
          if (state.activeChatId === chat.id) state.detailNotice = "Restored from Archive.";
          showToast("Restored from Archive.");
          await refreshSidebar();
        }
      });
      actions.appendChild(unarchBtn);
    } else if (kind === "running") {
      const stopBtn = el("button", { type: "button", class: "cs-detail-btn is-danger-outline", text: "Stop" });
      stopBtn.addEventListener("click", () => confirmStopCell(chat));
      const msgBtn = el("button", {
        type: "button",
        class: "cs-detail-btn",
        text: chat.has_unread ? "Messages · New" : "Messages",
      });
      msgBtn.addEventListener("click", () => navigateToCellMessages(chat));
      actions.appendChild(stopBtn);
      actions.appendChild(msgBtn);
    } else if (kind === "stopped") {
      const startBtn = el("button", { type: "button", class: "cs-detail-btn is-primary", text: "Start" });
      startBtn.addEventListener("click", () => executeLaunchAsCell(chat, progLabel, false, false));
      const msgBtn = el("button", { type: "button", class: "cs-detail-btn", text: "Messages" });
      msgBtn.addEventListener("click", () => navigateToCellMessages(chat));
      actions.appendChild(startBtn);
      actions.appendChild(msgBtn);
    } else {
      const launchBtn = el("button", {
        type: "button",
        class: "cs-detail-btn is-primary",
        text: "Launch as cell ›",
        "aria-haspopup": "menu",
      });
      launchBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        openStandaloneSubmenu(launchBtn, (btn) => openProgramsSubmenu(chat, btn, false, true, true));
      });
      const openBtn = el("button", {
        type: "button",
        class: "cs-detail-btn",
        text: "Open in " + progLabel,
      });
      openBtn.addEventListener("click", async () => {
        const res = await callUI("SidebarOpenPlain", chat.id);
        if (!res || !res.ok) {
          showToast(actionErrorText(res, "Could not open in " + progLabel + "."), "bad");
          return;
        }
        const opened = "Opened in " + progLabel;
        showToast(opened);
        if (state.activeChatId !== chat.id) return; // another chat is open by now
        state.detailNotice = opened;
        renderChatDetail(chat);
      });
      actions.appendChild(launchBtn);
      if (!isNonClaudeOpenDisabled(chat)) {
        actions.appendChild(openBtn);
      }
    }

    const savedBackupOn = window.SAVED_BACKUP_UI_ENABLED === true;
    if (!chat.archived && savedBackupOn) {
      const saveBtn = el("button", { type: "button", class: "cs-detail-btn", text: "Save now" });
      saveBtn.addEventListener("click", async () => {
        const res = await callUI("SidebarSaveNow", chat.id);
        if (!res || !res.ok) {
          showToast((res && res.error) || "Could not save chat.", "bad");
          return;
        }
        state.detailNotice = res.message || "Saved privately on this computer.";
        showToast(state.detailNotice);
        state.previewCache.delete(chat.id);
        await refreshSidebar();
      });
      actions.appendChild(saveBtn);
    }

    const moreDetailBtn = el("button", {
      type: "button",
      class: "cs-detail-btn is-more",
      text: "⋯",
      "aria-label": "Actions for " + (chat.title || "chat"),
      "aria-haspopup": "menu",
    });
    moreDetailBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      const rect = moreDetailBtn.getBoundingClientRect();
      openChatContextMenu(chat, rect.left, rect.bottom + 4, moreDetailBtn, null, true);
    });
    actions.appendChild(moreDetailBtn);

    // 4. Optional status notice
    const noticeNode = state.detailNotice
      ? el("div", { class: "cs-detail-notice", role: "status", text: state.detailNotice })
      : null;

    // 5. Latest in this chat (lazy-loaded bounded tail preview)
    const previewList = el("div", { class: "cs-preview-list" });
    const allTurns = cachedPreview && Array.isArray(cachedPreview.turns) ? cachedPreview.turns : [];
    const searchQuery = String((state.previewSearchQuery && state.previewSearchQuery[chat.id]) || "").trim().toLowerCase();
    const visibleTurns = searchQuery
      ? allTurns.filter((turn) => String(turn.text || "").toLowerCase().includes(searchQuery) || String(turn.speaker || "").toLowerCase().includes(searchQuery))
      : allTurns;

    if (cachedPreview && visibleTurns.length > 0) {
      for (const turn of visibleTurns) {
        previewList.appendChild(
          el(
            "div",
            { class: "cs-preview-turn" },
            el("div", { class: "cs-preview-speaker", text: turn.speaker || (turn.role === "user" ? "You" : progLabel) }),
            el("p", { class: "cs-preview-text", text: turn.text || "" })
          )
        );
      }
    } else if (cachedPreview && allTurns.length > 0 && searchQuery) {
      previewList.appendChild(
        el(
          "div",
          { class: "cs-preview-turn" },
          el("p", { class: "cs-preview-text", text: "No matches in the loaded part of this chat." })
        )
      );
    } else if (cachedPreview && cachedPreview.is_binary) {
      previewList.appendChild(
        el(
          "div",
          { class: "cs-preview-turn" },
          el("div", { class: "cs-preview-speaker", text: progLabel }),
          el("p", {
            class: "cs-preview-text",
            text: cachedPreview.notice || ("This chat can't be shown here. Open it in " + progLabel + " to read it."),
          })
        )
      );
    } else if (cachedPreview && cachedPreview.error) {
      const retryBtn = el("button", {
        type: "button",
        class: "cs-detail-btn cs-preview-retry",
        text: "Try again",
      });
      retryBtn.addEventListener("click", () => {
        if (state.previewInFlight.has(chat.id)) return;
        deferRedraw(() => {
          if (state.previewInFlight.has(chat.id)) return;
          state.previewCache.delete(chat.id);
          clearPreviewLoadingTimer();
          fetchChatPreview(chat);
          renderChatDetail(chat);
        }, {
          key: "preview-retry:" + chat.id,
          focusAfter: () =>
            panel.querySelector(".cs-preview-retry") ||
            panel.querySelector(".cs-preview-search") ||
            panel.querySelector(".cs-detail-btn"),
        });
      });
      previewList.appendChild(
        el(
          "div",
          { class: "cs-preview-turn cs-preview-error" },
          el("p", { class: "cs-preview-text", text: "Couldn't load a preview of this chat." }),
          retryBtn
        )
      );
    } else if (cachedPreview && cachedPreview.has_older && !cachedPreview.at_start) {
      previewList.appendChild(
        el(
          "div",
          { class: "cs-preview-turn" },
          el("div", { class: "cs-preview-speaker", text: progLabel }),
          el("p", { class: "cs-preview-text", text: "No messages in the last part of this chat. Load older ones" })
        )
      );
    } else if (cachedPreview) {
      previewList.appendChild(
        el(
          "div",
          { class: "cs-preview-turn" },
          el("div", { class: "cs-preview-speaker", text: progLabel }),
          el("p", { class: "cs-preview-text", text: "Latest messages will appear here once messages are saved in this chat." })
        )
      );
    } else {
      const showLoading = state.previewLoadingChatId === chat.id && state.previewLoadingVisible;
      previewList.appendChild(
        el(
          "div",
          { class: "cs-preview-turn cs-preview-loading-wrap", hidden: !showLoading },
          el("p", { class: "cs-preview-text cs-preview-loading", text: "Loading chat…" })
        )
      );
    }

    const previewControls = el("div", { class: "cs-preview-controls" });
    if (cachedPreview && allTurns.length > 0) {
      const searchInput = el("input", {
        type: "search",
        class: "cs-preview-search",
        placeholder: "Search loaded messages…",
        "aria-label": "Search loaded messages",
        value: (state.previewSearchQuery && state.previewSearchQuery[chat.id]) || "",
      });
      searchInput.addEventListener("input", () => {
        if (!state.previewSearchQuery) state.previewSearchQuery = {};
        state.previewSearchQuery[chat.id] = searchInput.value;
        renderChatDetail(chat);
        const refocused = panel.querySelector(".cs-preview-search");
        if (refocused) {
          refocused.focus();
          const len = refocused.value.length;
          if (typeof refocused.setSelectionRange === "function") refocused.setSelectionRange(len, len);
        }
      });
      previewControls.appendChild(searchInput);
      previewControls.appendChild(
        el("span", {
          class: "cs-preview-note",
          text: savedBackupOn
            ? "In-chat search searches the loaded part only. Save keeps the full file."
            : "In-chat search searches the loaded part only.",
        })
      );
    }

    let loadOlderNode = null;
    if (cachedPreview && !cachedPreview.is_binary && (allTurns.length > 0 || (cachedPreview.has_older && !cachedPreview.at_start))) {
      if (cachedPreview.has_older && !cachedPreview.at_start) {
        const loadOlderBtn = el("button", {
          type: "button",
          class: "cs-detail-btn cs-preview-load-more",
          text: cachedPreview.loading_older
            ? "Loading older messages…"
            : allTurns.length > 0
              ? "Showing the last " + allTurns.length + " messages. Load older ones"
              : "Load older ones",
          disabled: Boolean(cachedPreview.loading_older),
        });
        loadOlderBtn.addEventListener("click", () => {
          if (cachedPreview.loading_older) return;
          deferRedraw(() => {
            if (cachedPreview.loading_older) return;
            const prevOffset = Number(cachedPreview.next_before_offset) || 0;
            cachedPreview.loading_older = true;
            renderChatDetail(chat);
            callUI("SidebarGetChatPreviewPage", chat.id, prevOffset)
              .then((older) => {
                if (state.previewCache.get(chat.id) !== cachedPreview) return;
                const cur = state.previewCache.get(chat.id) || cachedPreview;
                cur.loading_older = false;
                if (older && older.ok) {
                  if (older.is_binary) {
                    cur.has_older = false;
                    cur.at_start = true;
                  } else {
                    const prevTurns = Array.isArray(older.turns) ? older.turns : [];
                    cur.turns = prevTurns.concat(Array.isArray(cur.turns) ? cur.turns : []);
                    cur.loaded_older = true;
                    const nextOffset = Number(older.next_before_offset) || 0;
                    const madeProgress = prevOffset <= 0 || nextOffset < prevOffset;
                    cur.has_older = Boolean(older.has_older) && madeProgress;
                    cur.next_before_offset = madeProgress ? nextOffset : 0;
                    cur.at_start = Boolean(older.at_start) || !madeProgress;
                  }
                } else {
                  cur.has_older = false;
                  cur.at_start = true;
                }
                setPreviewCacheEntry(chat.id, cur);
                if (state.activeChatId === chat.id) renderChatDetail(chat);
              })
              .catch(() => {
                if (state.previewCache.get(chat.id) !== cachedPreview) return;
                const cur = state.previewCache.get(chat.id) || cachedPreview;
                cur.loading_older = false;
                setPreviewCacheEntry(chat.id, cur);
                if (state.activeChatId === chat.id) renderChatDetail(chat);
              });
          }, {
            key: "load-older:" + chat.id,
            focusAfter: () =>
              panel.querySelector(".cs-preview-load-more") ||
              panel.querySelector(".cs-preview-search") ||
              panel.querySelector(".cs-detail-btn"),
          });
        });
        loadOlderNode = loadOlderBtn;
      } else if (cachedPreview.at_start) {
        loadOlderNode = el("div", { class: "cs-preview-note", text: "Beginning of chat" });
      }
    }

    const previewBlock = el(
      "div",
      { class: "cs-detail-block" },
      el(
        "div",
        { class: "cs-detail-block-head" },
        el("h3", { class: "cs-detail-block-title", text: "Latest in this chat" })
      ),
      previewControls,
      loadOlderNode,
      previewList
    );

    // 6. Private backup (Review-1 Point 1: saving is local on this computer, no sign-in required;
    // show completed timestamp ONLY from a verified completed save — never from schedule alone).
    let backupBlock = null;
    if (savedBackupOn) {
      const lastSavedText =
        cachedPreview && cachedPreview.last_saved_at
          ? "Last saved on this computer · " + formatDateLabel(cachedPreview.last_saved_at)
          : "Not saved on this computer yet";
      const dailyText = "Save every day: " + (chat.daily_save ? "on" : "off");

      const bringBackBtn = el("button", {
        type: "button",
        class: "cs-detail-btn",
        text: "Bring back a version ›",
        "aria-haspopup": "menu",
      });
      bringBackBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        openStandaloneSubmenu(bringBackBtn, (btn) => openVersionsSubmenu(chat, btn, true, true));
      });

      backupBlock = el(
        "div",
        { class: "cs-detail-block" },
        el("h3", { class: "cs-detail-block-title", text: "Saved chats" }),
        el(
          "div",
          { class: "cs-backup-row" },
          el(
            "div",
            { class: "cs-backup-meta" },
            el("span", { text: lastSavedText }),
            el("span", { class: "cs-backup-daily", text: dailyText })
          ),
          bringBackBtn
        )
      );
    }

    const content = el(
      "div",
      { class: "cs-detail-content" },
      crumb,
      titleEl,
      metaEl,
      actions,
      noticeNode,
      previewBlock,
      backupBlock
    );

    panel.replaceChildren(content);

    // Fetch fresh preview turns if not yet loaded for this chat (dedup in-flight & drop stale updates).
    if (!cachedPreview && !state.previewInFlight.has(chat.id)) {
      fetchChatPreview(chat);
    }
  }

  function fetchChatPreview(chat) {
    if (!chat || !chat.id) return false;
    if (state.previewInFlight.has(chat.id)) return false;
    const reqToken = ++state.previewReqSeq;
    state.previewInFlight.set(chat.id, reqToken);
    state.previewLoadedUpdatedAt.set(chat.id, String(chat.updated_at || ""));

    if (state.previewLoadingChatId !== chat.id) {
      clearPreviewLoadingTimer();
      state.previewLoadingChatId = chat.id;
      state.previewLoadingVisible = false;
      state.previewLoadingTimer = setTimeout(() => {
        state.previewLoadingTimer = null;
        if (state.activeChatId === chat.id && state.previewInFlight.has(chat.id) && !state.previewCache.has(chat.id)) {
          state.previewLoadingVisible = true;
          const wrap = document.querySelector("#cs-chat-detail .cs-preview-loading-wrap");
          if (wrap) {
            wrap.hidden = false;
          } else {
            renderChatDetail(chat);
          }
        }
      }, LOADING_DELAY_MS);
    }

    callUI("SidebarGetChatPreview", chat.id)
      .then((resp) => {
        if (state.previewInFlight.get(chat.id) !== reqToken) return;
        state.previewInFlight.delete(chat.id);
        if (state.previewLoadingChatId === chat.id) {
          clearPreviewLoadingTimer();
        }
        if (!resp || !resp.ok) {
          setPreviewCacheEntry(chat.id, {
            ok: false,
            error: true,
            turns: [],
            has_older: false,
            at_start: true,
          });
        } else {
          setPreviewCacheEntry(chat.id, resp);
        }
        if (state.activeChatId === chat.id) {
          renderChatDetail(chat);
        }
      })
      .catch(() => {
        if (state.previewInFlight.get(chat.id) !== reqToken) return;
        state.previewInFlight.delete(chat.id);
        if (state.previewLoadingChatId === chat.id) {
          clearPreviewLoadingTimer();
        }
        setPreviewCacheEntry(chat.id, {
          ok: false,
          error: true,
          turns: [],
          has_older: false,
          at_start: true,
        });
        if (state.activeChatId === chat.id) {
          renderChatDetail(chat);
        }
      });
    return true;
  }

  // ---- Modal helpers (Rename, Delete confirmation, Consent, Stop-before-relaunch) ----

  function openDialog({ title, bodyNodes, confirmLabel, confirmDanger, cancelLabel, onConfirm }) {
    closeContextMenu(false);
    const prevFocus = document.activeElement;
    const backdrop = el("div", {
      class: "cs-dialog-backdrop",
      role: "presentation",
    });
    const dialog = el("div", {
      class: "cs-dialog",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": title,
    });
    const head = el("div", { class: "cs-dialog-head", text: title });
    const body = el("div", { class: "cs-dialog-body" }, bodyNodes);
    const cancelBtn = el("button", {
      type: "button",
      class: "cs-btn",
      text: cancelLabel || "Cancel",
    });
    const confirmBtn = el("button", {
      type: "button",
      class: confirmDanger ? "cs-btn cs-btn-danger" : "cs-btn cs-btn-primary",
      text: confirmLabel || "Confirm",
    });
    const foot = el("div", { class: "cs-dialog-foot" }, cancelBtn, confirmBtn);
    dialog.appendChild(head);
    dialog.appendChild(body);
    dialog.appendChild(foot);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    function close() {
      document.removeEventListener("keydown", onKeyDown, true);
      backdrop.remove();
      if (prevFocus && typeof prevFocus.focus === "function") {
        prevFocus.focus();
      }
    }

    function onKeyDown(e) {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        close();
        return;
      }
      if (e.key === "Tab") {
        const focusables = Array.from(
          dialog.querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href], [tabindex]:not([tabindex="-1"])')
        );
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey) {
          if (document.activeElement === first || !dialog.contains(document.activeElement)) {
            e.preventDefault();
            last.focus();
          }
        } else if (document.activeElement === last || !dialog.contains(document.activeElement)) {
          e.preventDefault();
          first.focus();
        }
      }
    }

    document.addEventListener("keydown", onKeyDown, true);
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) close();
    });
    cancelBtn.addEventListener("click", close);
    confirmBtn.addEventListener("keydown", (e) => {
      if (e.repeat && (e.key === "Enter" || e.key === " ")) e.preventDefault(); // a key that is held down isn't a yes
    });
    confirmBtn.addEventListener("click", async () => {
      confirmBtn.disabled = true;
      try {
        const shouldClose = await onConfirm();
        if (shouldClose !== false) close();
        else confirmBtn.disabled = false;
      } catch (err) {
        showToast(String(err && err.message ? err.message : err), "bad");
        confirmBtn.disabled = false;
      }
    });

    const firstInput = dialog.querySelector("input");
    if (firstInput) {
      firstInput.focus();
      firstInput.select();
    } else {
      // Some of these open only after an answer from the app. A key pressed at that moment must not say yes.
      cancelBtn.focus();
    }
    return { close, dialog, confirmBtn };
  }

  function promptRename(chat) {
    const input = el("input", {
      type: "text",
      class: "cs-dialog-input",
      value: chat.title || "",
      "aria-label": "New chat name",
    });
    const dlg = openDialog({
      title: "Rename chat",
      bodyNodes: [
        el("div", { text: "Choose a new name for this chat in the sidebar:" }),
        input,
      ],
      confirmLabel: "Rename",
      onConfirm: async () => {
        const nextTitle = input.value.trim();
        if (!nextTitle) {
          showToast("Please enter a name.", "bad");
          input.focus();
          return false;
        }
        const res = await callUI("SidebarChatRename", chat.id, nextTitle);
        if (!res || !res.ok) {
          showToast(actionErrorText(res, "Could not rename chat."), "bad");
          return false;
        }
        showToast("Renamed to " + nextTitle);
        await refreshSidebar();
        return true;
      },
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        dlg.confirmBtn.click();
      }
    });
  }

  function promptNewSection(chat) {
    const input = el("input", {
      type: "text",
      class: "cs-dialog-input",
      value: chat.section || "",
      "aria-label": "Section name",
    });
    const dlg = openDialog({
      title: "Move to a new section",
      bodyNodes: [
        el("div", { text: "Enter a project folder or section name:" }),
        input,
      ],
      confirmLabel: "Move",
      onConfirm: async () => {
        const sec = input.value.trim();
        if (!sec) {
          showToast("Please enter a section name.", "bad");
          input.focus();
          return false;
        }
        const res = await callUI("SidebarChatMove", chat.id, sec);
        if (!res || !res.ok) {
          showToast(actionErrorText(res, "Could not move chat."), "bad");
          return false;
        }
        showToast("Moved to " + sec);
        await refreshSidebar();
        return true;
      },
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        dlg.confirmBtn.click();
      }
    });
  }

  function confirmDeleteChat(chat) {
    const program = chat.program || "your AI program";
    const whatGoes = chat.is_cell
      ? 'What goes: "' + (chat.cell_name || chat.title || "This cell") + '" is removed from your sidebar and stopped if it is running.'
      : 'What goes: "' + (chat.title || "This chat") + '" is removed from the sidebar list on this computer.';
    const savedBackupOn = window.SAVED_BACKUP_UI_ENABLED === true;
    const whatStays = savedBackupOn
      ? "What stays: Your original conversation files in " + program + ", saved copies in Saved chats, and project folder stay untouched."
      : "What stays: Your original conversation files in " + program + " and your project folder stay untouched.";
    const list = el(
      "ul",
      { class: "cs-dialog-list" },
      el("li", { text: whatGoes }),
      el("li", { text: whatStays })
    );
    openDialog({
      title: "Delete from sidebar?",
      bodyNodes: [list],
      confirmLabel: "Delete",
      confirmDanger: true,
      onConfirm: async () => {
        const res = await callUI("SidebarChatDelete", chat.id, true, chat.instance_id || "");
        if (!res || !res.ok) {
          showToast(actionErrorText(res, "Could not delete chat."), "bad");
          return false;
        }
        if (state.activeChatId === chat.id) {
          state.activeChatId = "";
          hideChatDetail();
        }
        showToast('Removed "' + (chat.title || "chat") + '" from sidebar.');
        await refreshSidebar();
        return true;
      },
    });
  }

  function confirmFirstLaunchConsent(chat, targetProgram, stopExistingConfirmed) {
    const list = el(
      "ul",
      { class: "cs-dialog-list" },
      el("li", { text: "A cell can receive and send mesh messages with peers you allow." }),
      el("li", { text: "Your chat stays on this computer; you can stop the cell at any time." })
    );
    openDialog({
      title: "What a cell may do",
      bodyNodes: [
        el("div", {
          text: 'Before launching "' + (chat.title || "this chat") + '" as a cell in ' + targetProgram + ":",
        }),
        list,
      ],
      confirmLabel: "Allow & launch",
      onConfirm: async () => {
        await executeLaunchAsCell(chat, targetProgram, true, stopExistingConfirmed);
        return true;
      },
    });
  }

  const MAC_REDUCED_ISOLATION_TITLE = "Start this cell with reduced isolation?";
  const MAC_REDUCED_ISOLATION_BODY = "a4sx can't sandbox an agent on macOS yet. The agent in this cell runs as you, so it could read this cell's mesh key and your files. a4sx remembers your yes for this cell. You can take it back in the cell's menu.";

  function confirmMacReducedIsolationConsent(chat, targetProgram, consentAccepted, stopExistingConfirmed, title, body) {
    openDialog({
      title: title || MAC_REDUCED_ISOLATION_TITLE,
      bodyNodes: [
        el("div", {
          text: body || MAC_REDUCED_ISOLATION_BODY,
        }),
      ],
      confirmLabel: "Start",
      cancelLabel: "Cancel",
      onConfirm: async () => {
        await executeLaunchAsCell(chat, targetProgram, consentAccepted, stopExistingConfirmed, true);
        return true;
      },
    });
  }

  function confirmStopCell(chat) {
    const name = chat.cell_name || chat.title || "this cell";
    const rawMesh = chat.mesh_name
      || (chat.mesh_id && typeof window.A4SXMeshNameById === "function" ? window.A4SXMeshNameById(chat.mesh_id) : "")
      || chat.mesh_id
      || "";
    const meshLabel = rawMesh && rawMesh !== "standalone" ? rawMesh : "";
    const inMesh = meshLabel ? " in " + meshLabel : "";
    openDialog({
      title: 'Stop "' + name + '"' + inMesh + "?",
      bodyNodes: [el("div", { text: "It gets no messages" + inMesh + " while it is stopped. You can start it again here. Your chat stays." })],
      confirmLabel: "Stop",
      confirmDanger: true,
      onConfirm: async () => {
        const res = await callUI("SidebarStopCell", chat.id, chat.instance_id || "");
        if (!res || !res.ok) {
          showToast(actionErrorText(res, "Could not stop cell."), "bad");
          return true;
        }
        if (state.activeChatId === chat.id) state.detailNotice = "Stopped " + name;
        showToast("Stopped " + name);
        await refreshSidebar();
        return true;
      },
    });
  }

  function confirmStopAndRelaunch(chat, targetProgram, consentAccepted) {
    const list = el(
      "ul",
      { class: "cs-dialog-list" },
      el("li", {
        text: 'Stops the running cell "' + (chat.cell_name || chat.title) + '" first.',
      }),
      el("li", {
        text: "Starts a new chat in " + targetProgram + " with your earlier messages.",
      })
    );
    openDialog({
      title: "Stop cell and launch in " + targetProgram + "?",
      bodyNodes: [list],
      confirmLabel: "Stop & launch",
      onConfirm: async () => {
        await executeLaunchAsCell(chat, targetProgram, consentAccepted, true);
        return true;
      },
    });
  }

  async function executeLaunchAsCell(chat, targetProgram, consentAccepted, stopExistingConfirmed, acceptMacReducedIsolation) {
    const res = await callUI("SidebarLaunchAsCell", {
      chat_id: chat.id,
      target_program: targetProgram,
      mesh_id: chat.mesh_id || "",
      instance_id: chat.instance_id || "",
      consent_accepted: !!consentAccepted,
      accept_mac_reduced_isolation: !!acceptMacReducedIsolation,
      stop_existing_confirmed: !!stopExistingConfirmed,
    });
    if (!res) {
      showToast("Could not launch as a cell.", "bad");
      return;
    }
    if (res.code === "needs_new_cell") {
      // app.js opens its "Add a cell" wizard with this chat's full identity.
      window.dispatchEvent(new CustomEvent("a4sx-add-chat", {
        detail: {
          session_id: res.session_id || chat.session_id || "",
          program: targetProgram || chat.harness || chat.program || "",
          chat: {
            id: chat.id || "",
            session_id: res.session_id || chat.session_id || "",
            title: chat.title || "",
            program: chat.program || targetProgram || "",
            harness: chat.harness || targetProgram || "",
            folder: chat.folder || "",
            live: !!chat.live,
            pid: chat.pid ? String(chat.pid) : "",
          },
        },
      }));
      return;
    }
    if (res.needs_consent) {
      confirmFirstLaunchConsent(chat, targetProgram, stopExistingConfirmed);
      return;
    }
    if (res.needs_mac_reduced_isolation_consent) {
      confirmMacReducedIsolationConsent(
        chat,
        targetProgram,
        consentAccepted,
        stopExistingConfirmed,
        res.mac_reduced_isolation_consent_title,
        res.mac_reduced_isolation_consent_body
      );
      return;
    }
    if (res.needs_stop_confirm) {
      confirmStopAndRelaunch(chat, targetProgram, consentAccepted);
      return;
    }
    if (!res.ok) {
      showToast(actionErrorText(res, "Could not launch as a cell."), "bad");
      if (res.old_cell_stopped) await refreshSidebar();
      return;
    }
    if (state.activeChatId === chat.id) state.detailNotice = "Running in " + (res.target_program || targetProgram);
    showToast("Launched as a cell in " + (res.target_program || targetProgram));
    if (acceptMacReducedIsolation) {
      window.dispatchEvent(new CustomEvent("a4sx-mac-consent-changed"));
    }
    await refreshSidebar();
  }

  // ---- Cascading Context Menu & Submenu Engine ----

  function closeSubmenu(returnFocus) {
    if (state.openSubmenuEl) {
      state.openSubmenuEl.remove();
      state.openSubmenuEl = null;
    }
    if (state.openMenuEl && state.openMenuEl.hidden) {
      state.openMenuEl.hidden = false;
    }
    if (state.openSubTriggerEl) {
      state.openSubTriggerEl.classList.remove("is-sub-open");
      state.openSubTriggerEl.setAttribute("aria-expanded", "false");
      if (returnFocus) {
        state.openSubTriggerEl.focus();
      }
      state.openSubTriggerEl = null;
    }
    if (!state.openMenuEl && state.externalParentMenuEl) {
      state.externalParentMenuEl = null;
      document.removeEventListener("mousedown", onGlobalPointerDown, true);
      document.removeEventListener("keydown", onGlobalKeyDown, true);
      window.removeEventListener("resize", onWindowDismiss);
    }
  }

  function closeContextMenu(restoreFocus) {
    closeSubmenu(false);
    if (state.openMenuEl) {
      state.openMenuEl.remove();
      state.openMenuEl = null;
    }
    if (state.openMenuRowEl) {
      state.openMenuRowEl.classList.remove("menu-open");
    }
    const trigger = state.openMenuTriggerEl;
    if (trigger && trigger.classList && trigger.classList.contains("cs-more-btn")) {
      trigger.setAttribute("aria-expanded", "false");
    }
    state.openMenuChat = null;
    state.openMenuTriggerEl = null;
    state.openMenuRowEl = null;
    document.removeEventListener("mousedown", onGlobalPointerDown, true);
    document.removeEventListener("keydown", onGlobalKeyDown, true);
    window.removeEventListener("resize", onWindowDismiss);
    if (restoreFocus && trigger && typeof trigger.focus === "function") {
      trigger.focus();
    }
  }

  function openStandaloneSubmenu(triggerBtn, openerFn) {
    closeContextMenu(false);
    state.openMenuTriggerEl = triggerBtn;
    document.addEventListener("mousedown", onGlobalPointerDown, true);
    document.addEventListener("keydown", onGlobalKeyDown, true);
    window.addEventListener("resize", onWindowDismiss);
    openerFn(triggerBtn);
  }

  function onGlobalPointerDown(e) {
    const t = e.target;
    if (state.openMenuEl && state.openMenuEl.contains(t)) return;
    if (state.openSubmenuEl && state.openSubmenuEl.contains(t)) return;
    if (state.externalParentMenuEl && state.externalParentMenuEl.contains(t)) return;
    closeContextMenu(false);
  }

  function onWindowDismiss() {
    closeContextMenu(false);
  }

  function getFocusableMenuItems(menuEl) {
    if (!menuEl) return [];
    return Array.from(menuEl.querySelectorAll("button.cs-menu-item:not(:disabled)"));
  }

  function moveMenuFocus(menuEl, delta) {
    const items = getFocusableMenuItems(menuEl);
    if (!items.length) return;
    const idx = items.indexOf(document.activeElement);
    let next = idx + delta;
    if (idx < 0) next = delta > 0 ? 0 : items.length - 1;
    else if (next < 0) next = items.length - 1;
    else if (next >= items.length) next = 0;
    items[next].focus();
  }

  function firstLetterJump(menuEl, ch) {
    const items = getFocusableMenuItems(menuEl);
    if (!items.length) return false;
    const needle = ch.toLowerCase();
    const curIdx = items.indexOf(document.activeElement);
    for (let offset = 1; offset <= items.length; offset++) {
      const candidate = items[(curIdx + offset) % items.length];
      const label = (candidate.dataset.label || candidate.textContent || "").trim().toLowerCase();
      if (label.startsWith(needle)) {
        candidate.focus();
        return true;
      }
    }
    return false;
  }

  function onGlobalKeyDown(e) {
    if (!state.openMenuEl && !state.openSubmenuEl) return;
    const activeInSub = state.openSubmenuEl && state.openSubmenuEl.contains(document.activeElement);
    const activeMenu = activeInSub || !state.openMenuEl ? state.openSubmenuEl : state.openMenuEl;

    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      if (state.openSubmenuEl && (state.openMenuEl || state.externalParentMenuEl)) {
        closeSubmenu(true);
      } else {
        closeContextMenu(true);
      }
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      e.stopPropagation();
      moveMenuFocus(activeMenu, 1);
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      e.stopPropagation();
      moveMenuFocus(activeMenu, -1);
      return;
    }
    if (e.key === "Home") {
      e.preventDefault();
      const items = getFocusableMenuItems(activeMenu);
      if (items.length) items[0].focus();
      return;
    }
    if (e.key === "End") {
      e.preventDefault();
      const items = getFocusableMenuItems(activeMenu);
      if (items.length) items[items.length - 1].focus();
      return;
    }
    if (e.key === "ArrowRight") {
      if (!activeInSub && document.activeElement && document.activeElement._openSubmenu) {
        e.preventDefault();
        e.stopPropagation();
        document.activeElement._openSubmenu(true);
      }
      return;
    }
    if (e.key === "ArrowLeft") {
      if (activeInSub && (state.openMenuEl || state.externalParentMenuEl)) {
        e.preventDefault();
        e.stopPropagation();
        closeSubmenu(true);
      }
      return;
    }
    if (e.key === "Tab") {
      e.preventDefault();
      closeContextMenu(true);
      return;
    }
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      if (firstLetterJump(activeMenu, e.key)) {
        e.preventDefault();
        e.stopPropagation();
      }
    }
  }

  function positionPopup(popupEl, x, y, avoidRect, dropBelow) {
    popupEl.style.left = "0px";
    popupEl.style.top = "0px";
    const rect = popupEl.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = x;
    let top = y;

    if (avoidRect) {
      if (dropBelow) {
        left = avoidRect.left;
        top = avoidRect.bottom + 4;
      } else {
        const parentMenu = state.openMenuEl || state.externalParentMenuEl;
        const parentMenuRect = parentMenu ? parentMenu.getBoundingClientRect() : avoidRect;
        left = parentMenuRect.right + 4;
        if (left + rect.width > vw - 8) {
          left = Math.max(8, parentMenuRect.left - rect.width - 4);
        }
        top = avoidRect.top - 5;
      }
    }

    if (left + rect.width > vw - 8) left = Math.max(8, vw - rect.width - 8);
    if (top + rect.height > vh - 8) top = Math.max(8, vh - rect.height - 8);
    if (left < 8) left = 8;
    if (top < 8) top = 8;

    popupEl.style.left = Math.round(left) + "px";
    popupEl.style.top = Math.round(top) + "px";
  }

  function buildMenuItem({ label, subnote, icon, primary, isProgram, danger, hasSubmenu, checked, disabled, describedBy, onActivate, onOpenSubmenu }) {
    const labelRow = el("span", { class: "cs-menu-item-label" });
    labelRow.appendChild(document.createTextNode(label));

    const body = el("span", { class: "cs-menu-item-body" }, labelRow);
    if (subnote) {
      body.appendChild(el("span", { class: "cs-menu-subnote", text: subnote }));
    }

    const cls = ["cs-menu-item"];
    if (primary) cls.push("is-primary");
    if (isProgram) cls.push("is-program");
    if (danger) cls.push("is-danger");

    const btnAttrs = {
      type: "button",
      class: cls.join(" "),
      role: "menuitem",
      disabled: !!disabled,
      dataset: { label: label },
    };
    if (describedBy) {
      btnAttrs["aria-describedby"] = describedBy;
    }

    const leadNode = checked !== undefined
      ? el("span", {
          class: checked ? "cs-menu-check cs-menu-checkbox is-checked" : "cs-menu-check cs-menu-checkbox",
          text: checked ? "✓" : "",
          "aria-hidden": "true",
        })
      : (icon ? svgIcon(icon) : null);
    const btn = el("button", btnAttrs, leadNode, body);

    if (hasSubmenu) {
      btn.setAttribute("aria-haspopup", "menu");
      btn.setAttribute("aria-expanded", "false");
      btn.appendChild(el("span", { class: "cs-menu-chev", text: "›", "aria-hidden": "true" }));
      btn._openSubmenu = (focusFirst) => {
        if (onOpenSubmenu) onOpenSubmenu(btn, focusFirst);
      };
      // Hover opens submenu beside it ONLY — never launches anything on hover.
      btn.addEventListener("mouseenter", () => {
        if (onOpenSubmenu) onOpenSubmenu(btn, false);
      });
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (onOpenSubmenu) onOpenSubmenu(btn, true);
      });
    } else {
      btn.addEventListener("mouseenter", () => {
        if (state.openSubmenuEl && state.openMenuEl && state.openMenuEl.contains(btn)) {
          closeSubmenu(false);
        }
      });
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (disabled) return;
        const trig = state.openMenuTriggerEl;
        deferRedraw(async () => {
          closeContextMenu(false);
          if (onActivate) await onActivate();
        }, {
          key: "cs-menu-item:" + (label || ""),
          focusAfter: () => {
            if (document.activeElement && document.activeElement !== document.body) return null;
            return trig && trig.isConnected ? trig : null;
          },
        });
      });
    }
    return btn;
  }

  function openSubmenu(triggerBtn, ariaLabel, headingText, nodes, focusFirst, extraClass, dropBelow, opts) {
    closeSubmenu(false);
    const parentMenuEl = (opts && opts.parentMenuEl) || null;
    if (!state.openMenuEl && parentMenuEl) {
      state.externalParentMenuEl = parentMenuEl;
      document.addEventListener("mousedown", onGlobalPointerDown, true);
      document.addEventListener("keydown", onGlobalKeyDown, true);
      window.addEventListener("resize", onWindowDismiss);
    }
    const narrowSingle = !dropBelow && state.openMenuEl && window.innerWidth < 610;
    const sub = el("div", {
      class: "cs-menu cs-submenu" + (extraClass ? " " + extraClass : ""),
      role: "menu",
      "aria-label": ariaLabel,
      tabindex: "-1",
    });
    if (narrowSingle) {
      const backBtn = el("button", {
        type: "button",
        class: "cs-menu-item",
        role: "menuitem",
        text: "‹ Back",
      });
      backBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        closeSubmenu(true);
      });
      sub.appendChild(backBtn);
      sub.appendChild(el("div", { class: "cs-menu-sep", role: "separator" }));
    }
    if (headingText) {
      sub.appendChild(el("span", { class: "cs-menu-cap", text: headingText }));
    }
    for (const n of nodes) appendChildSafe(sub, n);
    document.body.appendChild(sub);
    state.openSubmenuEl = sub;
    state.openSubTriggerEl = triggerBtn;
    triggerBtn.classList.add("is-sub-open");
    triggerBtn.setAttribute("aria-expanded", "true");
    if (narrowSingle && state.openMenuEl) {
      const rootRect = state.openMenuEl.getBoundingClientRect();
      state.openMenuEl.hidden = true;
      positionPopup(sub, rootRect.left, rootRect.top, null, false);
    } else {
      positionPopup(sub, 0, 0, triggerBtn.getBoundingClientRect(), !!dropBelow);
    }
    if (focusFirst) {
      const items = getFocusableMenuItems(sub);
      if (items.length) items[0].focus();
      else sub.focus();
    }
    return sub;
  }

  function renderProgramSubmenuItems(chat, programs, isRelaunch) {
    if (!programs || !programs.length) {
      return [
        el("div", {
          class: "cs-menu-status",
          text: "No supported AI programs found on this computer.",
        }),
      ];
    }
    const list = isRelaunch ? programs.filter((p) => !p.is_origin) : programs;
    if (!list.length) {
      return [
        el("div", {
          class: "cs-menu-status",
          text: "No other installed programs found on this computer.",
        }),
      ];
    }

    const originOpts = list.filter((p) => p.is_origin);
    const altOpts = list.filter((p) => !p.is_origin);
    const nodes = [];
    const defaultHandoff = "Starts a new chat with your earlier messages";
    const handoffId = "cs-handoff-note";

    for (const opt of originOpts) {
      const isDisabled = !!opt.disabled;
      const isAgy = String(opt.harness || opt.program || "").toLowerCase().includes("antigravity");
      const originSubnote = isAgy
        ? "Original program · connects this chat as it is"
        : "Original program · Continue this chat";
      nodes.push(
        buildMenuItem({
          label: opt.program,
          subnote: isDisabled ? (opt.disabled_reason || "") : originSubnote,
          icon: "start",
          isProgram: true,
          disabled: isDisabled,
          onActivate: isDisabled
            ? null
            : async () => {
                await executeLaunchAsCell(chat, opt.program, false, false);
              },
        })
      );
    }

    if (altOpts.length > 0) {
      if (originOpts.length > 0) {
        nodes.push(el("div", { class: "cs-menu-sep", role: "separator" }));
      }
      const enabledAltOpts = altOpts.filter((p) => !p.disabled);
      const disabledAltOpts = altOpts.filter((p) => p.disabled);
      if (enabledAltOpts.length > 0) {
        // Show the shared carry-over handoff sentence ONCE above alternate programs (per Decisions.txt).
        nodes.push(
          el("div", {
            id: handoffId,
            class: "cs-menu-handoff",
            text: defaultHandoff,
          })
        );
        for (const opt of enabledAltOpts) {
          const rawNote = opt.carry_over_note || carryOverNoteText(opt.carry_over_note_code);
          const extraNote =
            rawNote && rawNote.toLowerCase() !== defaultHandoff.toLowerCase() ? rawNote : "";
          nodes.push(
            buildMenuItem({
              label: opt.program,
              subnote: extraNote,
              icon: "start",
              isProgram: true,
              describedBy: handoffId,
              // NEVER launches on hover — only on explicit click or Enter.
              onActivate: async () => {
                if (isRelaunch) {
                  confirmStopAndRelaunch(chat, opt.program, !!(state.tree && state.tree.first_launch_consented));
                } else {
                  await executeLaunchAsCell(chat, opt.program, false, false);
                }
              },
            })
          );
        }
      }
      for (const opt of disabledAltOpts) {
        nodes.push(
          buildMenuItem({
            label: opt.program,
            subnote: opt.disabled_reason || "",
            icon: "start",
            isProgram: true,
            disabled: true,
          })
        );
      }
    }

    return nodes;
  }

  function openProgramsSubmenu(chat, triggerBtn, isRelaunch, focusFirst, dropBelow, opts) {
    const label = isRelaunch ? "Launch in another program" : "Launch as cell";
    const cached = state.programsCache.get(chat.id);
    const initialNodes = cached
      ? renderProgramSubmenuItems(chat, cached, isRelaunch)
      : [el("div", { class: "cs-menu-status", text: "Checking installed programs…" })];

    const sub = openSubmenu(
      triggerBtn,
      label,
      "Installed on this computer",
      initialNodes,
      focusFirst,
      "is-programs",
      dropBelow,
      opts
    );

    const applyFresh = (resp, allowFollowUp) => {
      if (!resp || !Array.isArray(resp.programs)) return;
      state.programsCache.set(chat.id, resp.programs);
      if (state.openSubmenuEl !== sub) return;
      const heading = resp.programs.length
        ? "Installed on this computer"
        : "No compatible program found";
      const freshNodes = [
        el("span", { class: "cs-menu-cap", text: heading }),
        ...renderProgramSubmenuItems(chat, resp.programs, isRelaunch),
      ];
      sub.replaceChildren(...freshNodes);
      positionPopup(sub, 0, 0, triggerBtn.getBoundingClientRect(), !!dropBelow);
      if (focusFirst && !sub.contains(document.activeElement)) {
        const items = getFocusableMenuItems(sub);
        if (items.length) items[0].focus();
      }
      if (allowFollowUp && resp.loading_more && state.openSubmenuEl === sub) {
        setTimeout(() => {
          if (state.openSubmenuEl !== sub) return;
          callUI("SidebarGetPrograms", chat.id)
            .then((next) => applyFresh(next, false))
            .catch(() => {});
        }, 350);
      }
    };

    // Always ask fresh each time it opens; update in place when fresh result arrives.
    callUI("SidebarGetPrograms", chat.id)
      .then((resp) => applyFresh(resp, true))
      .catch(() => {
        if (state.openSubmenuEl !== sub) return;
        if (!cached) {
          sub.replaceChildren(
            el("span", { class: "cs-menu-cap", text: "Installed on this computer" }),
            el("div", { class: "cs-menu-status", text: "Could not check installed programs." })
          );
        }
      });
  }

  function openVersionsSubmenu(chat, triggerBtn, focusFirst, dropBelow, opts) {
    const sub = openSubmenu(
      triggerBtn,
      "Bring back a version",
      "Bring back a version",
      [
        el("div", { class: "cs-menu-status", text: "Loading saved versions…" }),
        el("div", { class: "cs-menu-sep", role: "separator" }),
        buildMenuItem({
          label: "All saved chats…",
          onActivate: () => navigateToSavedView(),
        }),
      ],
      focusFirst,
      "",
      dropBelow,
      opts
    );

    const loadVersions = () => {
      callUI("SidebarGetVersions", chat.id)
        .then((resp) => {
          if (state.openSubmenuEl !== sub) return;
          const nodes = [el("span", { class: "cs-menu-cap", text: "Bring back a version" })];
          const allVersions = (resp && Array.isArray(resp.versions)) ? resp.versions : [];
          const versions = allVersions.slice(0, 5);
          if (versions.length === 0) {
            nodes.push(
              el("div", {
                class: "cs-menu-status",
                text: (resp && resp.message) || "No saved versions yet. Choose Save now to make the first copy.",
              })
            );
          } else {
            for (const v of versions) {
              nodes.push(
                buildMenuItem({
                  label: formatDateLabel(v.saved_at),
                  subnote: v.computer_name || "",
                  onActivate: async () => {
                    if (opts && typeof opts.recheckBinding === "function" && !opts.recheckBinding()) {
                      return;
                    }
                    const res = await callUI("BringBackSavedItem", {
                      id: v.saved_id,
                      version_id: v.version_id,
                      target: "new_copy",
                    });
                    if (res && res.ok) {
                      showToast("Brought back a separate local copy.");
                      await refreshSidebar();
                    } else {
                      navigateToSavedView();
                    }
                  },
                })
              );
            }
          }
          nodes.push(el("div", { class: "cs-menu-sep", role: "separator" }));
          nodes.push(
            buildMenuItem({
              label: "All saved chats…",
              onActivate: () => navigateToSavedView(),
            })
          );
          sub.replaceChildren(...nodes);
          positionPopup(sub, 0, 0, triggerBtn.getBoundingClientRect(), !!dropBelow);
          if (focusFirst) {
            const items = getFocusableMenuItems(sub);
            if (items.length) items[0].focus();
          }
        })
        .catch(() => {
          if (state.openSubmenuEl !== sub) return;
          const retryBtn = buildMenuItem({
            label: "Retry",
            onActivate: () => {
              sub.replaceChildren(
                el("span", { class: "cs-menu-cap", text: "Bring back a version" }),
                el("div", { class: "cs-menu-status", text: "Loading saved versions…" })
              );
              loadVersions();
            },
          });
          sub.replaceChildren(
            el("span", { class: "cs-menu-cap", text: "Bring back a version" }),
            el("div", { class: "cs-menu-status", text: "Could not check saved versions." }),
            retryBtn,
            el("div", { class: "cs-menu-sep", role: "separator" }),
            buildMenuItem({
              label: "All saved chats…",
              onActivate: () => navigateToSavedView(),
            })
          );
          positionPopup(sub, 0, 0, triggerBtn.getBoundingClientRect(), !!dropBelow);
        });
    };
    loadVersions();
  }

  function openMoveToSectionSubmenu(chat, triggerBtn, focusFirst) {
    const sections = (state.tree && Array.isArray(state.tree.sections)) ? state.tree.sections : [];
    const nodes = [];
    for (const sec of sections) {
      nodes.push(
        buildMenuItem({
          label: sec,
          checked: chat.section === sec,
          onActivate: async () => {
            const res = await callUI("SidebarChatMove", chat.id, sec);
            if (!res || !res.ok) {
              showToast(actionErrorText(res, "Could not move chat."), "bad");
              return;
            }
            showToast("Moved to " + sec);
            await refreshSidebar();
          },
        })
      );
    }
    if (nodes.length > 0) {
      nodes.push(el("div", { class: "cs-menu-sep", role: "separator" }));
    }
    nodes.push(
      buildMenuItem({
        label: "No folder",
        checked: !chat.section,
        onActivate: async () => {
          const res = await callUI("SidebarChatMove", chat.id, "");
          if (!res || !res.ok) {
            showToast(actionErrorText(res, "Could not move chat."), "bad");
            return;
          }
          showToast("Moved to No folder");
          await refreshSidebar();
        },
      })
    );
    nodes.push(
      buildMenuItem({
        label: "New section…",
        onActivate: () => promptNewSection(chat),
      })
    );
    openSubmenu(triggerBtn, "Move to section", "Move to section", nodes, focusFirst);
  }

  function openWakeSubmenu(chat, triggerBtn, focusFirst) {
    if (window.CELL_WAKING_UI_ENABLED !== true) return;
    const cur = (chat.auto_wake || "ask").toLowerCase();
    const options = [
      { key: "on", label: "On" },
      { key: "ask", label: "Ask each time" },
      { key: "off", label: "Off" },
    ];
    const nodes = options.map((opt) =>
      buildMenuItem({
        label: opt.label,
        checked: cur === opt.key,
        onActivate: async () => {
          const res = await callUI("SidebarSetAutoWake", chat.id, opt.key);
          if (!res || !res.ok) {
            showToast(actionErrorText(res, "Could not update wake setting."), "bad");
            return;
          }
          showToast("Wake by itself: " + opt.label);
          await refreshSidebar();
        },
      })
    );
    openSubmenu(triggerBtn, "Wake by itself", "Wake by itself", nodes, focusFirst);
  }

  function openMoreSubmenu(chat, triggerBtn, focusFirst) {
    const savedBackupOn = window.SAVED_BACKUP_UI_ENABLED === true;
    const nodes = [];
    if (savedBackupOn) {
      nodes.push(
        buildMenuItem({
          label: "Save as a file with a password…",
          onActivate: () => {
            navigateToSavedView();
            showToast("Choose a copy in Saved chats to export with a password.");
          },
        }),
        buildMenuItem({
          label: "Save every day",
          checked: !!chat.daily_save,
          onActivate: async () => {
            const next = !chat.daily_save;
            const res = await callUI("SidebarSetDailySave", chat.id, next);
            if (!res || !res.ok) {
              showToast(actionErrorText(res, "Could not update daily save."), "bad");
              return;
            }
            showToast(next ? "Daily save enabled for this chat." : "Daily save turned off for this chat.");
            await refreshSidebar();
          },
        })
      );
    }
    nodes.push(
      buildMenuItem({
        label: "Show folder",
        disabled: !chat.folder,
        onActivate: async () => {
          if (!chat.folder) return;
          const res = await callUI("OpenFolder", chat.folder);
          if (res && !res.ok) {
            showToast(res.summary || "Could not open folder.", "bad");
          }
        },
      }),
      buildMenuItem({
        label: "Copy details for support",
        onActivate: async () => {
          const res = await callUI("SidebarCopySupportDetails", chat.id);
          if (!res || !res.ok || !res.text) {
            showToast("Could not gather support details.", "bad");
            return;
          }
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
              await navigator.clipboard.writeText(res.text);
              showToast("Copied support details to clipboard.");
              return;
            }
          } catch (_) {}
          showToast("Support details ready: " + res.text.replace(/\n/g, " · "));
        },
      })
    );
    if (nodes.length === 0) return;
    openSubmenu(triggerBtn, "More options", "More", nodes, focusFirst);
  }

  // Shared Backup-Restore menu-group builder used across sidebar chats, confirmed-local
  // mesh cells, and unattached local sessions.
  // Exact 4 entries: Save now · Bring back a version › · Save every day (tick) · Save as a file…
  function buildBackupGroup(target, opts) {
    if (window.SAVED_BACKUP_UI_ENABLED !== true) return [];
    const o = opts && typeof opts === "object" ? opts : {};
    const chat = target && typeof target === "object" ? target : {};
    const chatId = chat.id || "";
    const dailyOn = o.dailySave !== undefined ? !!o.dailySave : !!chat.daily_save;
    const recheck = typeof o.recheckBinding === "function" ? o.recheckBinding : null;

    const onSaveNow =
      typeof o.onSaveNow === "function"
        ? o.onSaveNow
        : async () => {
            if (recheck && !recheck()) return;
            const res = await callUI("SidebarSaveNow", chatId);
            if (!res || !res.ok) {
              showToast((res && res.error) || "Could not save chat.", "bad");
              return;
            }
            showToast(res.message || "Saved privately on this computer.");
            if (chatId) state.previewCache.delete(chatId);
            await refreshSidebar();
            if (typeof o.onAfterChange === "function") await o.onAfterChange();
          };
    const onToggleDailySave =
      typeof o.onToggleDailySave === "function"
        ? o.onToggleDailySave
        : async () => {
            if (recheck && !recheck()) return;
            const next = !dailyOn;
            const res = await callUI("SidebarSetDailySave", chatId, next);
            if (!res || !res.ok) {
              showToast(actionErrorText(res, "Could not update daily save."), "bad");
              return;
            }
            showToast(next ? "Daily save enabled for this chat." : "Daily save turned off for this chat.");
            await refreshSidebar();
            if (typeof o.onAfterChange === "function") await o.onAfterChange(next);
          };
    const onSaveAsFile =
      typeof o.onSaveAsFile === "function"
        ? o.onSaveAsFile
        : () => {
            if (recheck && !recheck()) return;
            if (typeof window.A4SXOpenSaveFileModal === "function") {
              if (chat.is_cell && chat.cell_name) {
                window.A4SXOpenSaveFileModal("cell", chat.cell_name);
                return;
              }
              if (chat.session_id) {
                window.A4SXOpenSaveFileModal("chat", chat.session_id);
                return;
              }
            }
            navigateToSavedView();
            showToast("Choose a copy in Saved chats to export as a file.");
          };

    return [
      {
        id: "backup-save-now",
        label: "Save now",
        icon: "save",
        onActivate: onSaveNow,
      },
      {
        id: "backup-versions",
        label: "Bring back a version",
        icon: "clock",
        hasSubmenu: true,
        onOpenSubmenu: (btn, focus, dropBelow) =>
          openVersionsSubmenu(chat, btn, focus, dropBelow, {
            parentMenuEl: o.parentMenuEl || null,
            recheckBinding: recheck,
          }),
      },
      {
        id: "backup-daily",
        label: "Save every day",
        checked: dailyOn,
        onActivate: onToggleDailySave,
      },
      {
        id: "backup-save-file",
        label: "Save as a file…",
        icon: "folder",
        onActivate: onSaveAsFile,
      },
    ];
  }

  function findChatInTreeBy(pred) {
    const tree = state.tree;
    if (!tree || typeof pred !== "function") return null;
    const walk = (arr) => {
      if (!Array.isArray(arr)) return null;
      for (const it of arr) {
        if (pred(it)) return it;
        if (Array.isArray(it.children)) {
          const found = walk(it.children);
          if (found) return found;
        }
      }
      return null;
    };
    let found = walk(tree.pinned);
    if (found) return found;
    if (Array.isArray(tree.folders)) {
      for (const grp of tree.folders) {
        found = walk(grp.items);
        if (found) return found;
      }
    }
    found = walk(tree.no_folder);
    if (found) return found;
    return walk(tree.archived);
  }

  // Strict identity join by host, session, and cell binding — NEVER by display name.
  function findChatByBinding(binding) {
    if (!binding || typeof binding !== "object") return null;
    const host = String(binding.host || "").toLowerCase();
    const meshID = String(binding.meshID || "");
    const instanceID = String(binding.instanceID || "");
    const sessionID = String(binding.sessionID || "");
    const cellName = String(binding.cellName || "").toLowerCase();

    if (instanceID) {
      const byInst = findChatInTreeBy((it) => {
        if (!it.instance_id || it.instance_id !== instanceID) return false;
        if (host && it.host && String(it.host).toLowerCase() !== host) return false;
        return true;
      });
      if (byInst) return byInst;
    }
    if (sessionID) {
      const bySess = findChatInTreeBy((it) => {
        if (!it.session_id || it.session_id !== sessionID) return false;
        if (host && it.host && String(it.host).toLowerCase() !== host) return false;
        return true;
      });
      if (bySess) return bySess;
    }
    if (host && meshID && cellName) {
      return findChatInTreeBy(
        (it) =>
          !!it.is_cell &&
          it.local_confirmed === true &&
          String(it.host || "").toLowerCase() === host &&
          String(it.mesh_id || "") === meshID &&
          String(it.cell_name || "").toLowerCase() === cellName
      );
    }
    return null;
  }

  function applyCounterpartHighlight(chatId) {
    state.counterpartChatId = chatId || "";
    const allRows = document.querySelectorAll("#chat-sidebar-tree .cs-row, #chat-sidebar-tree .cs-chat-row");
    for (const r of allRows) {
      r.classList.toggle("is-counterpart", Boolean(state.counterpartChatId && r.dataset.chatId === state.counterpartChatId && state.activeChatId !== state.counterpartChatId));
    }
  }

  function openMenuForChatRow(chat, x, y, triggerEl, rowEl, focusFirstItem) {
    if (
      chat &&
      chat.is_cell &&
      chat.local_confirmed === true &&
      typeof window.A4SXOpenBoundCellMenu === "function" &&
      window.A4SXOpenBoundCellMenu(
        {
          host: chat.host || "",
          meshID: chat.mesh_id || "",
          instanceID: chat.instance_id || "",
          cellName: chat.cell_name || "",
          sessionID: chat.session_id || "",
        },
        x,
        y,
        triggerEl
      )
    ) {
      return;
    }
    openChatContextMenu(chat, x, y, triggerEl, rowEl, focusFirstItem);
  }

  function openChatContextMenu(chat, x, y, triggerEl, rowEl, focusFirstItem) {
    closeContextMenu(false);

    const menu = el("div", {
      class: "cs-menu",
      role: "menu",
      "aria-label": "Actions for " + (chat.title || "chat"),
      tabindex: "-1",
    });

    const progLabel = chat.program || "program";
    const kind = chatStatusKind(chat);

    if (chat.archived) {
      menu.appendChild(
        buildMenuItem({
          label: "Unarchive",
          icon: "folder",
          primary: true,
          onActivate: async () => {
            const res = await callUI("SidebarChatArchive", chat.id, false);
            if (!res || !res.ok) {
              showToast(actionErrorText(res, "Could not unarchive chat."), "bad");
              return;
            }
            showToast('Restored "' + (chat.title || "chat") + '" from Archive.');
            await refreshSidebar();
          },
        })
      );
      menu.appendChild(
        buildMenuItem({
          label: "Delete…",
          icon: "trash",
          danger: true,
          onActivate: () => confirmDeleteChat(chat),
        })
      );
    } else {
      if (chat.is_cell) {
        // Exact running/stopped cell order matching Sidebar.html:
        // Stop (or Start), Messages, Wake by itself ›, Launch in another program ›
        menu.appendChild(
          buildMenuItem({
            label: kind === "running" ? "Stop" : "Start",
            icon: kind === "running" ? "stop" : "start",
            primary: true,
            onActivate: async () => {
              if (kind === "running") {
                confirmStopCell(chat);
              } else {
                await executeLaunchAsCell(chat, progLabel, false, false);
              }
            },
          })
        );
        menu.appendChild(
          buildMenuItem({
            label: "Messages",
            icon: "chat",
            onActivate: () => navigateToCellMessages(chat),
          })
        );
        if (window.CELL_WAKING_UI_ENABLED === true) {
          menu.appendChild(
            buildMenuItem({
              label: "Wake by itself",
              icon: "clock",
              hasSubmenu: true,
              onOpenSubmenu: (btn, focus) => openWakeSubmenu(chat, btn, focus),
            })
          );
        }
        menu.appendChild(
          buildMenuItem({
            label: "Launch in another program",
            icon: "open",
            hasSubmenu: true,
            onOpenSubmenu: (btn, focus) => openProgramsSubmenu(chat, btn, true, focus),
          })
        );
        if (chat.mac_reduced_isolation_consented && chat.mesh_id && chat.cell_name) {
          menu.appendChild(
            buildMenuItem({
              label: "Don't allow reduced isolation",
              icon: "stop",
              onActivate: async () => {
                try {
                  await callUI("RevokeMacReducedIsolationConsent", chat.mesh_id, chat.cell_name);
                  showToast("Reduced isolation is no longer allowed for " + (chat.cell_name || chat.title || "this cell") + ". If the cell is running, it keeps it until you stop it.");
                  window.dispatchEvent(new CustomEvent("a4sx-mac-consent-changed"));
                  await refreshSidebar();
                } catch (err) {
                  showToast(actionErrorText(err, "Could not turn off reduced isolation."), "bad");
                }
              },
            })
          );
        }
      } else {
        // Exact non-cell order matching Sidebar.html:
        // Launch as cell › (first, highlighted), Open in <Program>
        menu.appendChild(
          buildMenuItem({
            label: "Launch as cell",
            icon: "start",
            primary: true,
            hasSubmenu: true,
            onOpenSubmenu: (btn, focus) => openProgramsSubmenu(chat, btn, false, focus),
          })
        );
        if (!isNonClaudeOpenDisabled(chat)) {
          menu.appendChild(
            buildMenuItem({
              label: "Open in " + progLabel,
              icon: "open",
              onActivate: async () => {
                const res = await callUI("SidebarOpenPlain", chat.id);
                if (!res || !res.ok) {
                  showToast(actionErrorText(res, "Could not open in " + progLabel + "."), "bad");
                  return;
                }
                showToast("Opened in " + progLabel);
              },
            })
          );
        }
      }

      const backupEntries = buildBackupGroup(chat);
      if (backupEntries.length > 0) {
        menu.appendChild(el("div", { class: "cs-menu-sep", role: "separator" }));
        // Shared Backup-Restore group (ONE builder for sidebar chats, local mesh cells, and unattached sessions)
        for (const entry of backupEntries) {
          menu.appendChild(buildMenuItem(entry));
        }
      }

      menu.appendChild(el("div", { class: "cs-menu-sep", role: "separator" }));

      // Unpin/Pin · Rename… · Move to section › · More ›
      menu.appendChild(
        buildMenuItem({
          label: chat.pinned ? "Unpin" : "Pin",
          icon: "pin",
          onActivate: async () => {
            const nextPin = !chat.pinned;
            const res = await callUI("SidebarChatPin", chat.id, nextPin);
            if (!res || !res.ok) {
              showToast(actionErrorText(res, "Could not update pin."), "bad");
              return;
            }
            showToast(nextPin ? "Pinned to top." : "Unpinned.");
            await refreshSidebar();
          },
        })
      );
      menu.appendChild(
        buildMenuItem({
          label: "Rename…",
          icon: "edit",
          onActivate: () => promptRename(chat),
        })
      );
      menu.appendChild(
        buildMenuItem({
          label: "Move to section",
          icon: "folder",
          hasSubmenu: true,
          onOpenSubmenu: (btn, focus) => openMoveToSectionSubmenu(chat, btn, focus),
        })
      );
      menu.appendChild(
        buildMenuItem({
          label: "More",
          icon: "dots",
          hasSubmenu: true,
          onOpenSubmenu: (btn, focus) => openMoreSubmenu(chat, btn, focus),
        })
      );

      menu.appendChild(el("div", { class: "cs-menu-sep", role: "separator" }));

      // Archive, then separator, then destructive Delete… (set apart and red per Decisions.txt)
      menu.appendChild(
        buildMenuItem({
          label: "Archive",
          icon: "box",
          onActivate: async () => {
            const res = await callUI("SidebarChatArchive", chat.id, true);
            if (!res || !res.ok) {
              showToast(actionErrorText(res, "Could not archive chat."), "bad");
              return;
            }
            showToast('Archived "' + (chat.title || "chat") + '".');
            await refreshSidebar();
          },
        })
      );
      menu.appendChild(el("div", { class: "cs-menu-sep", role: "separator" }));
      menu.appendChild(
        buildMenuItem({
          label: "Delete…",
          icon: "trash",
          danger: true,
          onActivate: () => confirmDeleteChat(chat),
        })
      );
    }

    document.body.appendChild(menu);
    state.openMenuEl = menu;
    state.openMenuChat = chat;
    state.openMenuTriggerEl = triggerEl || rowEl;
    if (triggerEl && triggerEl.classList && triggerEl.classList.contains("cs-more-btn")) {
      triggerEl.setAttribute("aria-expanded", "true");
    }
    state.openMenuRowEl = rowEl || null;
    if (rowEl) rowEl.classList.add("menu-open");

    positionPopup(menu, x, y, null, false);

    document.addEventListener("mousedown", onGlobalPointerDown, true);
    document.addEventListener("keydown", onGlobalKeyDown, true);
    window.addEventListener("resize", onWindowDismiss);

    if (focusFirstItem) {
      const items = getFocusableMenuItems(menu);
      if (items.length) items[0].focus();
      else menu.focus();
    } else {
      menu.focus();
    }
  }

  // ---- Sidebar Tree Rendering ----

  function matchesScope(item) {
    if (state.chatScope === "unattached") {
      return !item.is_cell;
    }
    if (state.chatScope === "in_mesh") {
      return !!item.is_cell;
    }
    return true;
  }

  function matchesFilter(item, query) {
    const q = query ? String(query).trim().toLowerCase() : "";
    if (q || matchesScope(item)) {
      if (!q) return true;
      const hay = [
        item.title,
        item.program,
        item.section,
        item.folder_path,
        item.cell_name,
        item.mesh_name,
        item.auto_label,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      if (hay.includes(q)) return true;
    }
    if (Array.isArray(item.children)) {
      return item.children.some((c) => matchesFilter(c, query));
    }
    return false;
  }

  function countMeshTreeChats(tree) {
    if (!tree) return 0;
    const isMeshChat = (it) => Boolean(it && it.is_cell && String(it.mesh_id || "").trim() !== "");
    const countList = (items) => {
      if (!Array.isArray(items)) return 0;
      let n = 0;
      for (const it of items) {
        if (isMeshChat(it)) n += 1;
        if (Array.isArray(it.children)) n += countList(it.children);
      }
      return n;
    };
    if (Array.isArray(tree.programs) && tree.programs.length > 0) {
      let n = 0;
      for (const p of tree.programs) {
        if (Array.isArray(p.folders)) {
          for (const f of p.folders) n += countList(f.items);
        }
        n += countList(p.no_folder);
      }
      return n;
    }
    let n = countList(tree.pinned) + countList(tree.no_folder);
    if (Array.isArray(tree.folders)) {
      for (const g of tree.folders) n += countList(g.items);
    }
    return n;
  }

  function countAllTreeChats(tree) {
    if (!tree) return 0;
    const countList = (items) => {
      if (!Array.isArray(items)) return 0;
      let n = 0;
      for (const it of items) {
        n += 1;
        if (Array.isArray(it.children)) n += countList(it.children);
      }
      return n;
    };
    if (Array.isArray(tree.programs) && tree.programs.length > 0) {
      let n = 0;
      for (const p of tree.programs) {
        if (Array.isArray(p.folders)) {
          for (const f of p.folders) n += countList(f.items);
        }
        n += countList(p.no_folder);
      }
      return n;
    }
    let n = countList(tree.pinned) + countList(tree.no_folder);
    if (Array.isArray(tree.folders)) {
      for (const g of tree.folders) n += countList(g.items);
    }
    return n;
  }

  function updateChatsTabCount(count) {
    const tab = document.getElementById("sidebar-tab-chats");
    if (!tab) return;
    tab.textContent = typeof count === "number" ? `Chats · ${count}` : "Chats";
  }

  function countSectionChats(items) {
    const searching = Boolean(state.filter && state.filter.trim());
    let total = 0;
    for (const it of items) {
      if (searching || matchesScope(it)) total += 1;
      if (Array.isArray(it.children)) {
        total += countSectionChats(it.children);
      }
    }
    return total;
  }

  function selectChat(chat) {
    state.activeChatId = chat.id;
    state.counterpartChatId = "";
    state.detailNotice = "";
    const allRows = document.querySelectorAll("#chat-sidebar-tree .cs-row, #chat-sidebar-tree .cs-chat-row");
    for (const r of allRows) {
      const on = r.dataset.chatId === chat.id;
      r.classList.toggle("is-active", on);
      r.classList.remove("is-counterpart");
      r.setAttribute("aria-selected", on ? "true" : "false");
    }
    if (typeof window.A4SXHighlightBoundCell === "function") {
      window.A4SXHighlightBoundCell(
        chat.is_cell
          ? {
              host: chat.host || "",
              meshID: chat.mesh_id || "",
              instanceID: chat.instance_id || "",
              cellName: chat.cell_name || "",
              sessionID: chat.session_id || "",
            }
          : null
      );
    }
    renderChatDetail(chat);
    fetchChatPreview(chat);
  }

  function visibleChatRows() {
    return Array.from(document.querySelectorAll("#chat-sidebar-tree .cs-row, #chat-sidebar-tree .cs-chat-row")).filter(
      (r) => !r.closest('.cs-section[data-collapsed="true"]')
    );
  }

  function buildChatRow(chat, depth) {
    const wrap = el("div", { class: "cs-row-wrap" });

    const kind = chatStatusKind(chat);
    const rowCls = ["cs-row"];
    if (kind === "running") rowCls.push("is-running");
    else if (kind === "stopped") rowCls.push("is-stopped");
    if (chat.has_unread) rowCls.push("has-unread");
    if (state.activeChatId === chat.id) rowCls.push("is-active");
    else if (state.counterpartChatId === chat.id) rowCls.push("is-counterpart");

    const resolvedMesh = chat.is_cell && (chat.mesh_name || chat.mesh_id)
      ? (chat.mesh_name ||
          (typeof window.A4SXMeshNameById === "function" ? window.A4SXMeshNameById(chat.mesh_id) : "") ||
          chat.mesh_id)
      : "";
    const localityLabel = chat.local_confirmed === false ? "Remote" : "Local";

    const tooltip = [
      chat.title || (chat.program ? `${chat.program} session` : "Untitled session"),
      chat.program || "",
      chatStatusLabel(chat),
      chat.has_unread ? "New message" : "",
    ]
      .filter(Boolean)
      .join(" · ");

    const rawTitleText = chat.title || (chat.program ? `${chat.program} session` : "Untitled session");
    const titleText = chat.is_cell && rawTitleText === chat.cell_name
      ? formatDisplayCellLabel(rawTitleText)
      : rawTitleText;
    const titleKey = String(rawTitleText).trim().toLowerCase();
    const isDuplicateTitle = Boolean(state.titleCounts && state.titleCounts.get(titleKey) >= 2);
    if (isDuplicateTitle) rowCls.push("has-subline");

    const ariaLabel = [
      titleText,
      chatStatusLabel(chat),
      localityLabel,
      resolvedMesh ? "in mesh " + resolvedMesh : "",
      chat.program || "",
      chat.has_unread ? "Unread" : "",
    ]
      .filter(Boolean)
      .join(", ");

    const row = el("div", {
      class: rowCls.join(" "),
      role: "treeitem",
      tabindex: "0",
      title: tooltip,
      "aria-label": ariaLabel,
      "aria-level": String(depth + 1),
      "aria-selected": state.activeChatId === chat.id ? "true" : "false",
      dataset: cellDataset(chat),
    });

    row.appendChild(chatStatusIcon(chat));

    const textNodes = [el("span", { class: "cs-row-title", text: titleText, title: tooltip })];
    if (isDuplicateTitle) {
      const subText = [chat.program || "", formatDisambigDate(chat.updated_at)]
        .filter(Boolean)
        .join(" · ");
      if (subText) {
        textNodes.push(el("span", { class: "cs-row-sub", text: subText }));
      }
    }
    const main = el(
      "span",
      { class: "cs-row-main" },
      el("span", { class: "cs-row-text" }, ...textNodes)
    );
    row.appendChild(main);

    if (resolvedMesh) {
      row.appendChild(
        el(
          "span",
          {
            class: "cs-row-mesh-tag",
            title: "In mesh " + resolvedMesh,
          },
          svgIcon("link"),
          el("span", { text: resolvedMesh })
        )
      );
    }

    if (chat.has_unread) {
      row.appendChild(
        el("span", {
          class: "cs-unread-dot",
          role: "img",
          title: chat.unread_count ? chat.unread_count + " waiting" : "Something new is waiting",
          "aria-label": "Unread",
        })
      );
    }

    const moreBtn = el("button", {
      type: "button",
      class: "cs-more-btn",
      text: "⋯",
      title: "Chat actions",
      "aria-label": "Actions for " + (chat.title || "chat"),
      "aria-haspopup": "menu",
      "aria-expanded": "false",
    });

    moreBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      selectChat(chat);
      const rect = moreBtn.getBoundingClientRect();
      openMenuForChatRow(chat, rect.right - 8, rect.top - 4, moreBtn, row, true);
    });
    row.appendChild(moreBtn);

    // Click selects the chat and renders the main-area detail view.
    row.addEventListener("click", (e) => {
      if (e.target.closest(".cs-more-btn")) return;
      selectChat(chat);
    });

    // Trigger 1: Right-click (contextmenu).
    row.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      e.stopPropagation();
      selectChat(chat);
      const rect = moreBtn.getBoundingClientRect();
      const x = e.clientX || rect.right - 8;
      const y = e.clientY || rect.top - 4;
      openMenuForChatRow(chat, x, y, row, row, true);
    });

    // Trigger 3: Keyboard (ContextMenu key, Shift+F10, Enter/Space select, ArrowUp/ArrowDown in tree).
    row.addEventListener("keydown", (e) => {
      if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
        e.preventDefault();
        e.stopPropagation();
        selectChat(chat);
        const rect = moreBtn.getBoundingClientRect();
        openMenuForChatRow(chat, rect.right - 8, rect.top - 4, row, row, true);
        return;
      }
      if (e.key === "Enter" || e.key === " ") {
        if (e.target === row) {
          e.preventDefault();
          selectChat(chat);
        }
        return;
      }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        const rows = visibleChatRows();
        const idx = rows.indexOf(row);
        if (idx >= 0) {
          const next = rows[idx + (e.key === "ArrowDown" ? 1 : -1)];
          if (next) {
            e.preventDefault();
            next.focus();
          }
        }
        return;
      }
      if (e.key === "Home") {
        const rows = visibleChatRows();
        if (rows.length) {
          e.preventDefault();
          rows[0].focus();
        }
        return;
      }
      if (e.key === "End") {
        const rows = visibleChatRows();
        if (rows.length) {
          e.preventDefault();
          rows[rows.length - 1].focus();
        }
      }
    });

    // Trigger 4: Touch long-press (500ms).
    let pressTimer = null;
    let startX = 0;
    let startY = 0;
    row.addEventListener(
      "touchstart",
      (e) => {
        if (!e.touches || e.touches.length !== 1) return;
        const touch = e.touches[0];
        startX = touch.clientX;
        startY = touch.clientY;
        pressTimer = setTimeout(() => {
          pressTimer = null;
          selectChat(chat);
          openMenuForChatRow(chat, startX, startY, row, row, true);
        }, LONG_PRESS_MS);
      },
      { passive: true }
    );
    const cancelPress = () => {
      if (pressTimer) {
        clearTimeout(pressTimer);
        pressTimer = null;
      }
    };
    row.addEventListener(
      "touchmove",
      (e) => {
        if (!pressTimer || !e.touches || !e.touches.length) return;
        const dx = Math.abs(e.touches[0].clientX - startX);
        const dy = Math.abs(e.touches[0].clientY - startY);
        if (dx > LONG_PRESS_MOVE_PX || dy > LONG_PRESS_MOVE_PX) cancelPress();
      },
      { passive: true }
    );
    row.addEventListener("touchend", cancelPress, { passive: true });
    row.addEventListener("touchcancel", cancelPress, { passive: true });

    wrap.appendChild(row);

    // Nested indented child chats under parent chats with L-connector.
    if (Array.isArray(chat.children) && chat.children.length > 0) {
      const childBox = el("div", { class: "cs-children", role: "group" });
      for (const ch of chat.children) {
        if (matchesFilter(ch, state.filter)) {
          childBox.appendChild(buildChatRow(ch, depth + 1));
        }
      }
      if (childBox.childNodes.length > 0) {
        wrap.appendChild(childBox);
      }
    }

    return wrap;
  }

  function buildSection({ key, name, collapsed, items }) {
    const filtered = items.filter((it) => matchesFilter(it, state.filter));
    if ((state.filter || state.chatScope === "unattached") && filtered.length === 0) return null;

    const isCollapsed = !state.filter && collapsed;
    const sec = el("div", {
      class: "cs-section",
      role: "group",
      dataset: { sectionKey: key, collapsed: isCollapsed ? "true" : "false" },
    });

    const head = el(
      "button",
      {
        type: "button",
        class: "cs-section-head",
        "aria-expanded": isCollapsed ? "false" : "true",
      },
      el("span", { class: "cs-chev", text: "⌄", "aria-hidden": "true" }),
      el("span", { class: "cs-section-name", text: name }),
      el("span", { class: "cs-section-count", text: String(countSectionChats(filtered)) })
    );

    head.addEventListener("click", () => {
      deferRedraw(async () => {
        const nextCollapsed = sec.dataset.collapsed !== "true";
        sec.dataset.collapsed = nextCollapsed ? "true" : "false";
        head.setAttribute("aria-expanded", nextCollapsed ? "false" : "true");
        try {
          await callUI("SidebarToggleFolder", key, nextCollapsed);
        } catch (_) {}
      }, {
        key: "section-fold:" + key,
        focusAfter: () => head,
      });
    });

    const body = el("div", { class: "cs-section-body" });
    for (const item of filtered) {
      if (!state.filter && !matchesScope(item) && Array.isArray(item.children)) {
        for (const ch of item.children) {
          if (matchesFilter(ch, state.filter)) {
            body.appendChild(buildChatRow(ch, 0));
          }
        }
        continue;
      }
      body.appendChild(buildChatRow(item, 0));
    }

    sec.appendChild(head);
    sec.appendChild(body);
    return sec;
  }

  function renderKeyline() {
    const keyline = document.getElementById("cs-sidebar-keyline");
    if (!keyline) return;

    const runningLegend = el(
      "span",
      { class: "cs-keyline-item is-running" },
      svgIcon("run"),
      el("span", { text: "Running" })
    );
    const stoppedLegend = el(
      "span",
      { class: "cs-keyline-item" },
      svgIcon("box"),
      el("span", { text: "Stopped" })
    );
    const archiveBtn = el("button", {
      type: "button",
      class: "cs-keyline-link cs-keyline-archive-btn",
      "aria-pressed": state.showArchive ? "true" : "false",
      text: state.showArchive ? "Back to chats" : "View archive",
    });
    archiveBtn.addEventListener("click", () => {
      state.showArchive = !state.showArchive;
      renderSidebarTree();
      renderKeyline();
    });

    keyline.replaceChildren(runningLegend, stoppedLegend, archiveBtn);
  }

  function ensureTreeOpenState(programs) {
    if (state.treeOpen) return state.treeOpen;
    const initial = { programs: {}, folders: {}, older: {}, auto: {} };
    if (Array.isArray(programs)) {
      for (const prog of programs) {
        // First start: open ONLY programs that have a chat in a mesh.
        initial.programs[prog.key] = (prog.mesh_count || 0) > 0;
        if (Array.isArray(prog.folders)) {
          for (const f of prog.folders) {
            initial.folders[f.key] = !f.collapsed;
          }
        }
        // Keep "Without a folder" collapsed initially to avoid clutter.
        initial.folders["prog:" + prog.key + ":no_folder"] = false;
      }
    }
    state.treeOpen = initial;
    return initial;
  }

  function visibleTreeItems() {
    return Array.from(document.querySelectorAll('#chat-sidebar-tree [role="treeitem"]'));
  }

  function attachTreeKeyNav(elNode, opts) {
    elNode.addEventListener("keydown", (e) => {
      const items = visibleTreeItems();
      const idx = items.indexOf(elNode);
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        if (idx >= 0) {
          const next = items[idx + (e.key === "ArrowDown" ? 1 : -1)];
          if (next) {
            e.preventDefault();
            next.focus();
          }
        }
        return;
      }
      if (e.key === "Home") {
        if (items.length) {
          e.preventDefault();
          items[0].focus();
        }
        return;
      }
      if (e.key === "End") {
        if (items.length) {
          e.preventDefault();
          items[items.length - 1].focus();
        }
        return;
      }
      if (e.key === "ArrowRight") {
        if (opts && opts.isBranch) {
          if (!opts.isOpen()) {
            e.preventDefault();
            opts.setOpen(true);
          } else if (idx >= 0 && items[idx + 1]) {
            e.preventDefault();
            items[idx + 1].focus();
          }
        }
        return;
      }
      if (e.key === "ArrowLeft") {
        if (opts && opts.isBranch && opts.isOpen()) {
          e.preventDefault();
          opts.setOpen(false);
          return;
        }
        if (opts && opts.parentFocusEl && typeof opts.parentFocusEl.focus === "function") {
          e.preventDefault();
          opts.parentFocusEl.focus();
        }
      }
    });
  }

  function buildTreeChatRow(chat, depth, parentFocusEl) {
    const kind = chatStatusKind(chat);
    const titleText = displayChatTitle(chat);
    const meshName = resolveChatMeshName(chat);
    const ageText = !chat.is_cell ? formatRelativeAge(chat.updated_at) : "";

    const tooltip = [
      titleText,
      chat.folder_path || chat.folder || "",
      chatStatusLabel(chat),
      meshName ? "in mesh " + meshName : "",
    ]
      .filter(Boolean)
      .join(" · ");

    const rowCls = ["cs-chat-row"];
    if (kind === "running") rowCls.push("is-running");
    else if (kind === "stopped") rowCls.push("is-stopped");
    if (chat.has_unread) rowCls.push("has-unread");
    if (state.activeChatId === chat.id) rowCls.push("is-active");

    const row = el("div", {
      class: rowCls.join(" "),
      role: "treeitem",
      tabindex: "0",
      title: tooltip,
      "aria-level": String(depth),
      "aria-selected": state.activeChatId === chat.id ? "true" : "false",
      dataset: cellDataset(chat),
    });

    row.appendChild(el("span", { class: "cs-chat-title", text: titleText }));

    if (chat.is_cell && meshName) {
      row.appendChild(
        el(
          "span",
          {
            class: "cs-mesh-pill" + (kind === "running" ? " is-running" : ""),
            title: (kind === "running" ? "Running" : "Stopped") + " in mesh " + meshName,
          },
          el("span", { class: "cs-mesh-dot", "aria-hidden": "true" }),
          el("span", { text: meshName })
        )
      );
    } else if (ageText) {
      row.appendChild(el("span", { class: "cs-chat-age", text: ageText }));
    }

    const moreBtn = el("button", {
      type: "button",
      class: "cs-more-btn",
      text: "⋯",
      title: "Chat actions",
      "aria-label": "Actions for " + titleText,
      "aria-haspopup": "menu",
      "aria-expanded": "false",
    });
    moreBtn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      selectChat(chat);
      const rect = moreBtn.getBoundingClientRect();
      openMenuForChatRow(chat, rect.right - 8, rect.top - 4, moreBtn, row, true);
    });
    row.appendChild(moreBtn);

    row.addEventListener("click", (e) => {
      if (e.target.closest(".cs-more-btn")) return;
      selectChat(chat);
    });
    row.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      e.stopPropagation();
      selectChat(chat);
      const rect = moreBtn.getBoundingClientRect();
      openMenuForChatRow(chat, e.clientX || rect.right - 8, e.clientY || rect.top - 4, row, row, true);
    });
    row.addEventListener("keydown", (e) => {
      if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
        e.preventDefault();
        e.stopPropagation();
        selectChat(chat);
        const rect = moreBtn.getBoundingClientRect();
        openMenuForChatRow(chat, rect.right - 8, rect.top - 4, row, row, true);
        return;
      }
      if ((e.key === "Enter" || e.key === " ") && e.target === row) {
        e.preventDefault();
        selectChat(chat);
      }
    });
    attachTreeKeyNav(row, { isBranch: false, parentFocusEl });
    return row;
  }

  function renderFolderContents(bodyEl, items, folderKey, searching, openState, parentFocusEl) {
    const regular = [];
    const autoMap = new Map();
    for (const it of items) {
      if (it.is_automatic) {
        const lbl = it.auto_label || "automatic";
        if (!autoMap.has(lbl)) autoMap.set(lbl, []);
        autoMap.get(lbl).push(it);
      } else {
        regular.push(it);
      }
    }

    const olderExpanded = searching || !!openState.older[folderKey];
    const visibleCount = olderExpanded ? regular.length : Math.min(FOLDER_FOLD_LIMIT, regular.length);
    const hiddenCount = regular.length - visibleCount;

    const nodes = [];
    for (let i = 0; i < visibleCount; i++) {
      nodes.push(buildTreeChatRow(regular[i], 3, parentFocusEl));
    }

    if (hiddenCount > 0 && !searching) {
      const showMoreBtn = el(
        "button",
        {
          type: "button",
          class: "cs-fold-btn",
          role: "treeitem",
          "aria-level": "3",
          "aria-expanded": "false",
          dataset: { foldKey: folderKey },
        },
        el("span", { class: "cs-tree-chev", "aria-hidden": "true" }),
        el("span", { class: "cs-fold-label", text: "Show " + hiddenCount + " older " + (hiddenCount === 1 ? "chat" : "chats") })
      );
      showMoreBtn.addEventListener("click", () => {
        deferRedraw(() => {
          openState.older[folderKey] = true;
          saveTreeOpenState(openState);
          renderFolderContents(bodyEl, items, folderKey, false, openState, parentFocusEl);
        }, {
          key: "fold-older:" + folderKey,
          focusAfter: () => {
            const rows = bodyEl.querySelectorAll('[role="treeitem"]');
            return rows[visibleCount] || rows[rows.length - 1] || parentFocusEl;
          },
        });
      });
      attachTreeKeyNav(showMoreBtn, {
        isBranch: true,
        isOpen: () => false,
        setOpen: () => {
          deferRedraw(() => {
            openState.older[folderKey] = true;
            saveTreeOpenState(openState);
            renderFolderContents(bodyEl, items, folderKey, false, openState, parentFocusEl);
          }, {
            key: "fold-older:" + folderKey,
            focusAfter: () => {
              const rows = bodyEl.querySelectorAll('[role="treeitem"]');
              return rows[visibleCount] || rows[rows.length - 1] || parentFocusEl;
            },
          });
        },
        parentFocusEl,
      });
      nodes.push(showMoreBtn);
    }

    for (const [label, groupItems] of autoMap.entries()) {
      const autoKey = folderKey + ":auto:" + label;
      const isAutoOpen = searching || !!openState.auto[autoKey];
      const autoLabelText = groupItems.length + " × " + label;
      const autoBtn = el(
        "button",
        {
          type: "button",
          class: "cs-fold-btn",
          role: "treeitem",
          "aria-level": "3",
          "aria-expanded": isAutoOpen ? "true" : "false",
          "aria-label": autoLabelText + ", automatic",
          dataset: { autoKey },
        },
        el("span", { class: "cs-tree-chev" + (isAutoOpen ? " is-open" : ""), "aria-hidden": "true" }),
        el("span", { class: "cs-fold-label", text: autoLabelText }),
        el("span", { class: "cs-fold-meta", text: "automatic" })
      );
      const autoWrap = el("div", { class: "cs-auto-group" });
      let autoBody = null;
      const toggleAuto = (nextOpen) => {
        if (!searching) {
          openState.auto[autoKey] = nextOpen;
          saveTreeOpenState(openState);
        }
        autoBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
        const chev = autoBtn.querySelector(".cs-tree-chev");
        if (chev) chev.classList.toggle("is-open", nextOpen);
        if (nextOpen && !autoBody) {
          autoBody = el("div", { class: "cs-auto-body", role: "group" });
          for (const ch of groupItems) {
            autoBody.appendChild(buildTreeChatRow(ch, 4, autoBtn));
          }
          autoWrap.appendChild(autoBody);
        } else if (!nextOpen && autoBody) {
          autoBody.remove();
          autoBody = null;
        }
      };
      autoBtn.addEventListener("click", () => {
        deferRedraw(() => toggleAuto(autoBtn.getAttribute("aria-expanded") !== "true"), {
          key: "auto-fold:" + autoKey,
          focusAfter: () => autoBtn,
        });
      });
      attachTreeKeyNav(autoBtn, {
        isBranch: true,
        isOpen: () => autoBtn.getAttribute("aria-expanded") === "true",
        setOpen: toggleAuto,
        parentFocusEl,
      });
      autoWrap.appendChild(autoBtn);
      if (isAutoOpen) {
        autoBody = el("div", { class: "cs-auto-body", role: "group" });
        for (const ch of groupItems) {
          autoBody.appendChild(buildTreeChatRow(ch, 4, autoBtn));
        }
        autoWrap.appendChild(autoBody);
      }
      nodes.push(autoWrap);
    }

    bodyEl.replaceChildren(...nodes);
  }

  function buildFolderNode(folder, progKey, searching, openState, parentFocusEl) {
    const filtered = folder.items.filter((it) => matchesFilter(it, state.filter));
    if (filtered.length === 0) return null;

    const folderKey = folder.key || ("prog:" + progKey + ":folder:" + folder.name);
    const isOpen = searching || !!openState.folders[folderKey];

    const grp = el("div", { class: "cs-folder-group", dataset: { folderKey } });
    const head = el(
      "button",
      {
        type: "button",
        class: "cs-folder-head",
        role: "treeitem",
        "aria-level": "2",
        "aria-expanded": isOpen ? "true" : "false",
        title: folder.folder_path || folder.name,
      },
      el("span", { class: "cs-tree-chev" + (isOpen ? " is-open" : ""), "aria-hidden": "true" }),
      folder.kind !== "no_folder" ? (() => {
        const ic = svgIcon("folder");
        ic.setAttribute("class", "cs-folder-glyph");
        return ic;
      })() : null,
      el("span", { class: "cs-folder-name", text: folder.name }),
      el("span", { class: "cs-folder-count", text: String(filtered.length) })
    );

    let bodyEl = null;
    const setOpen = (nextOpen) => {
      if (!searching) {
        openState.folders[folderKey] = nextOpen;
        saveTreeOpenState(openState);
      }
      head.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      const chev = head.querySelector(".cs-tree-chev");
      if (chev) chev.classList.toggle("is-open", nextOpen);
      if (nextOpen && !bodyEl) {
        bodyEl = el("div", { class: "cs-folder-body", role: "group" });
        renderFolderContents(bodyEl, filtered, folderKey, searching, openState, head);
        grp.appendChild(bodyEl);
      } else if (!nextOpen && bodyEl) {
        bodyEl.remove();
        bodyEl = null;
      }
    };

    head.addEventListener("click", () => {
      deferRedraw(() => setOpen(head.getAttribute("aria-expanded") !== "true"), {
        key: "folder-fold:" + folderKey,
        focusAfter: () => head,
      });
    });
    attachTreeKeyNav(head, {
      isBranch: true,
      isOpen: () => head.getAttribute("aria-expanded") === "true",
      setOpen,
      parentFocusEl,
    });

    grp.appendChild(head);
    if (isOpen) {
      bodyEl = el("div", { class: "cs-folder-body", role: "group" });
      renderFolderContents(bodyEl, filtered, folderKey, searching, openState, head);
      grp.appendChild(bodyEl);
    }
    return grp;
  }

  function buildProgramNode(prog, searching, openState) {
    const folders = Array.isArray(prog.folders) ? prog.folders : [];
    const noFolder = Array.isArray(prog.no_folder) ? prog.no_folder : [];

    // Compute filtered counts without rendering collapsed DOM!
    let totalMatched = 0;
    let meshMatched = 0;
    const activeFolders = [];
    for (const f of folders) {
      const fItems = (Array.isArray(f.items) ? f.items : []).filter((it) => matchesFilter(it, state.filter));
      if (fItems.length > 0) {
        totalMatched += fItems.length;
        for (const it of fItems) {
          if (it.is_cell) meshMatched++;
        }
        activeFolders.push({ ...f, items: fItems });
      }
    }
    const nfMatched = noFolder.filter((it) => matchesFilter(it, state.filter));
    if (nfMatched.length > 0) {
      totalMatched += nfMatched.length;
      for (const it of nfMatched) {
        if (it.is_cell) meshMatched++;
      }
      activeFolders.push({
        key: "prog:" + prog.key + ":no_folder",
        kind: "no_folder",
        name: "Without a folder",
        folder_path: "",
        items: nfMatched,
      });
    }
    if (totalMatched === 0) return null;

    const isOpen = searching || !!openState.programs[prog.key];
    const summaryText = meshMatched > 0
      ? meshMatched + " in a mesh · " + totalMatched
      : String(totalMatched);

    const grp = el("div", { class: "cs-prog-group", dataset: { programKey: prog.key } });
    const head = el(
      "button",
      {
        type: "button",
        class: "cs-prog-head",
        role: "treeitem",
        "aria-level": "1",
        "aria-expanded": isOpen ? "true" : "false",
      },
      el("span", { class: "cs-tree-chev" + (isOpen ? " is-open" : ""), "aria-hidden": "true" }),
      programTileIcon(prog.key, prog.icon),
      el("span", { class: "cs-prog-name", text: prog.name }),
      el("span", { class: "cs-prog-summary", text: summaryText })
    );

    let bodyEl = null;
    const renderBody = () => {
      bodyEl = el("div", { class: "cs-prog-body", role: "group" });
      for (const f of activeFolders) {
        const fNode = buildFolderNode(f, prog.key, searching, openState, head);
        if (fNode) bodyEl.appendChild(fNode);
      }
      grp.appendChild(bodyEl);
    };

    const setOpen = (nextOpen) => {
      if (!searching) {
        openState.programs[prog.key] = nextOpen;
        saveTreeOpenState(openState);
      }
      head.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      const chev = head.querySelector(".cs-tree-chev");
      if (chev) chev.classList.toggle("is-open", nextOpen);
      if (nextOpen && !bodyEl) {
        renderBody();
      } else if (!nextOpen && bodyEl) {
        bodyEl.remove();
        bodyEl = null;
      }
    };

    head.addEventListener("click", () => {
      deferRedraw(() => setOpen(head.getAttribute("aria-expanded") !== "true"), {
        key: "prog-fold:" + prog.key,
        focusAfter: () => head,
      });
    });
    attachTreeKeyNav(head, {
      isBranch: true,
      isOpen: () => head.getAttribute("aria-expanded") === "true",
      setOpen,
      parentFocusEl: null,
    });

    grp.appendChild(head);
    if (isOpen) {
      renderBody();
    }
    return { node: grp, count: totalMatched };
  }

  function isChatsTabActive() {
    const chatsTab = document.getElementById("sidebar-tab-chats");
    if (!chatsTab) return true; // markup without Cells/Chats tabs
    return chatsTab.classList.contains("on") || chatsTab.getAttribute("aria-selected") === "true";
  }

  function renderSidebarTree() {
    const mount = document.getElementById("chat-sidebar-tree");
    const totalEl = document.getElementById("cs-chats-total");
    if (!mount) return;
    if (typeof window !== "undefined" && typeof window.A4SXApplySidebarListVisibility === "function") {
      window.A4SXApplySidebarListVisibility();
    } else {
      mount.hidden = !isChatsTabActive() || !!state.chatsCollapsed;
    }
    const tree = state.tree;
    if (!tree) {
      if (totalEl) totalEl.textContent = "0";
      updateChatsTabCount(0);
      mount.dataset.empty = "true";
      mount.replaceChildren();
      renderKeyline();
      return;
    }

    const searching = Boolean(state.filter && state.filter.trim());

    // G1 #2b: Primary 3-level tree (Program -> Folder -> Chat) when not in Archive view.
    if (!state.showArchive && Array.isArray(tree.programs) && tree.programs.length > 0) {
      const openState = ensureTreeOpenState(tree.programs);
      const root = el("div", { class: "cs-tree-root" });
      let totalVisible = 0;
      for (const prog of tree.programs) {
        const res = buildProgramNode(prog, searching, openState);
        if (res) {
          root.appendChild(res.node);
          totalVisible += res.count;
        }
      }

      if (totalEl) totalEl.textContent = String(totalVisible);
      updateChatsTabCount(totalVisible);

      if (totalVisible === 0) {
        mount.dataset.empty = "true";
        if (searching) {
          const clearBtn = el("button", { type: "button", class: "cs-btn", text: "Clear search" });
          clearBtn.addEventListener("click", () => {
            state.filter = "";
            const s1 = document.getElementById("cs-chat-search");
            const s2 = document.getElementById("sidebar-search");
            if (s1) s1.value = "";
            if (s2) s2.value = "";
            renderSidebarTree();
          });
          mount.replaceChildren(
            el("div", { class: "cs-empty" }, el("strong", { text: "No matches" }), clearBtn)
          );
        } else if (state.chatScope === "unattached" && countMeshTreeChats(tree) > 0) {
          mount.replaceChildren(
            el("div", { class: "cs-empty" }, el("span", { text: "All your chats are already in a mesh. You'll find them under Cells." }))
          );
        } else {
          mount.replaceChildren();
        }
      } else {
        mount.dataset.empty = "false";
        mount.replaceChildren(root);
      }

      renderKeyline();
      if (state.activeChatId) {
        const current = findChatInTree(tree, state.activeChatId);
        if (current) renderChatDetail(current);
      }
      return;
    }

    // Legacy / Archive fallback rendering.
    const titleCounts = new Map();
    const countTitles = (items) => {
      if (!Array.isArray(items)) return;
      for (const it of items) {
        if (matchesScope(it)) {
          const key = String(it.title || (it.program ? `${it.program} session` : "Untitled session")).trim().toLowerCase();
          if (key) titleCounts.set(key, (titleCounts.get(key) || 0) + 1);
        }
        if (Array.isArray(it.children)) countTitles(it.children);
      }
    };
    const countPool = state.showArchive
      ? (Array.isArray(tree.archived) ? tree.archived : [])
      : [
          ...(Array.isArray(tree.pinned) ? tree.pinned : []),
          ...(Array.isArray(tree.folders) ? tree.folders.flatMap((g) => (Array.isArray(g.items) ? g.items : [])) : []),
          ...(Array.isArray(tree.no_folder) ? tree.no_folder : []),
        ];
    countTitles(countPool);
    state.titleCounts = titleCounts;

    const sections = [];

    if (state.showArchive) {
      const archived = Array.isArray(tree.archived) ? tree.archived : [];
      if (archived.length > 0) {
        const sec = buildSection({
          key: "archive",
          name: "Archive",
          collapsed: false,
          items: archived,
        });
        if (sec) sections.push(sec);
      }
    } else {
      if (Array.isArray(tree.pinned) && tree.pinned.length > 0) {
        const sec = buildSection({
          key: "pinned",
          name: "Pinned",
          collapsed: !!tree.pinned_collapsed,
          items: tree.pinned,
        });
        if (sec) sections.push(sec);
      }

      if (Array.isArray(tree.folders)) {
        for (const grp of tree.folders) {
          if (!Array.isArray(grp.items) || grp.items.length === 0) continue;
          const sec = buildSection({
            key: grp.key,
            name: grp.name,
            collapsed: !!grp.collapsed,
            items: grp.items,
          });
          if (sec) sections.push(sec);
        }
      }

      if (Array.isArray(tree.no_folder) && tree.no_folder.length > 0) {
        const sec = buildSection({
          key: "no_folder",
          name: "No folder",
          collapsed: !!tree.no_folder_collapsed,
          items: tree.no_folder,
        });
        if (sec) sections.push(sec);
      }
    }

    if (sections.length === 0) {
      mount.dataset.empty = "true";
      if (state.filter) {
        const clearBtn = el("button", { type: "button", class: "cs-btn", text: "Clear search" });
        clearBtn.addEventListener("click", () => {
          state.filter = "";
          const s1 = document.getElementById("cs-chat-search");
          const s2 = document.getElementById("sidebar-search");
          if (s1) s1.value = "";
          if (s2) s2.value = "";
          renderSidebarTree();
        });
        mount.replaceChildren(
          el("div", { class: "cs-empty" }, el("strong", { text: "No matches" }), clearBtn)
        );
      } else if (state.showArchive) {
        mount.replaceChildren(
          el("div", { class: "cs-empty" }, el("strong", { text: "Archive is empty" }))
        );
      } else if (state.chatScope === "unattached" && countMeshTreeChats(tree) > 0) {
        mount.replaceChildren(
          el("div", { class: "cs-empty" }, el("span", { text: "All your chats are already in a mesh. You'll find them under Cells." }))
        );
      } else {
        mount.replaceChildren();
      }
    } else {
      mount.dataset.empty = "false";
      mount.replaceChildren(...sections);
    }

    {
      let visibleTotal = 0;
      const pool = state.showArchive
        ? (Array.isArray(tree.archived) ? tree.archived : [])
        : [
            ...(Array.isArray(tree.pinned) ? tree.pinned : []),
            ...(Array.isArray(tree.folders) ? tree.folders.flatMap((g) => (Array.isArray(g.items) ? g.items : [])) : []),
            ...(Array.isArray(tree.no_folder) ? tree.no_folder : []),
          ];
      visibleTotal = countSectionChats(pool);
      if (totalEl) totalEl.textContent = String(visibleTotal);
      updateChatsTabCount(visibleTotal);
    }

    renderKeyline();

    if (state.activeChatId) {
      const current = findChatInTree(tree, state.activeChatId);
      if (current) {
        renderChatDetail(current);
      }
    }
  }

  async function refreshSidebar() {
    if (state.refreshInFlight) return;
    state.refreshInFlight = true;
    const showPlaceholder = !state.tree;
    if (showPlaceholder) {
      clearListLoadingTimer();
      state.listLoadingTimer = setTimeout(() => {
        state.listLoadingTimer = null;
        if (!state.refreshInFlight || state.tree) return;
        const mount = document.getElementById("chat-sidebar-tree");
        if (mount) {
          state.listLoadingVisible = true;
          mount.dataset.empty = "true";
          mount.replaceChildren(
            el("div", { class: "cs-empty cs-loading-chats", role: "status", text: "Loading chats…" })
          );
        }
      }, LOADING_DELAY_MS);
    }
    try {
      const tree = await callUI("GetSidebarTree");
      if (tree && typeof tree === "object") {
        state.tree = tree;
        clearListLoadingTimer();
        renderSidebarTree();
        if (state.activeChatId) {
          const activeChat = findChatInTree(tree, state.activeChatId);
          if (activeChat && !state.previewInFlight.has(activeChat.id)) {
            const curUpdated = String(activeChat.updated_at || "");
            const reqUpdated = state.previewLoadedUpdatedAt.get(activeChat.id);
            const hasSearch = Boolean(
              String((state.previewSearchQuery && state.previewSearchQuery[activeChat.id]) || "").trim()
            );
            const cached = state.previewCache.get(activeChat.id);
            const hasLoadedOlder = Boolean(cached && cached.loaded_older);
            if (curUpdated && reqUpdated !== undefined && curUpdated !== reqUpdated && !hasSearch && !hasLoadedOlder) {
              fetchChatPreview(activeChat);
            }
          }
        }
      }
    } catch (_) {
      // Quietly keep previous state when Wails runtime is initializing or offline.
    } finally {
      clearListLoadingTimer();
      state.refreshInFlight = false;
      if (showPlaceholder && !state.tree) {
        const mount = document.getElementById("chat-sidebar-tree");
        if (mount && mount.querySelector(".cs-loading-chats")) {
          mount.replaceChildren();
        }
      }
    }
  }

  function init() {
    const mount = document.getElementById("chat-sidebar-tree");
    if (!mount) return;

    const bindSearch = (inputEl) => {
      if (!inputEl) return;
      inputEl.addEventListener("input", () => {
        state.filter = inputEl.value.trim();
        renderSidebarTree();
      });
    };
    bindSearch(document.getElementById("cs-chat-search"));
    bindSearch(document.getElementById("sidebar-search"));

    const filterSel = document.getElementById("cs-chat-filter");
    if (filterSel) {
      filterSel.addEventListener("change", () => {
        if (filterSel.value === "unattached") state.chatScope = "unattached";
        else if (filterSel.value === "in_mesh") state.chatScope = "in_mesh";
        else state.chatScope = "all";
        renderSidebarTree();
      });
    }

    const chatsToggle = document.getElementById("cs-chats-toggle");
    if (chatsToggle) {
      chatsToggle.addEventListener("click", () => {
        deferRedraw(() => {
          state.chatsCollapsed = !state.chatsCollapsed;
          chatsToggle.setAttribute("aria-expanded", state.chatsCollapsed ? "false" : "true");
          renderSidebarTree();
        }, {
          key: "chats-toggle",
          focusAfter: () => chatsToggle,
        });
      });
    }

    // Clicking any primary nav item returns to that main view and hides the chat detail pane.
    const navItems = document.querySelectorAll("#primary-nav .nav-item, #tb-saved-btn");
    for (const item of navItems) {
      item.addEventListener("click", () => {
        state.activeChatId = "";
        hideChatDetail();
        const allRows = document.querySelectorAll("#chat-sidebar-tree .cs-row.is-active, #chat-sidebar-tree .cs-chat-row.is-active");
        for (const r of allRows) {
          r.classList.remove("is-active");
          r.setAttribute("aria-selected", "false");
        }
      });
    }

    const refreshBtn = document.getElementById("refresh");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => {
        clearPreviewLoadingTimer();
        state.previewCache.clear();
        state.previewLoadedUpdatedAt.clear();
        state.previewInFlight.clear();
        refreshSidebar();
      });
    }

    if (typeof window !== "undefined" && typeof window.A4SXApplySidebarListVisibility === "function") {
      window.A4SXApplySidebarListVisibility();
    }
    renderKeyline();
    refreshSidebar();
    setInterval(() => {
      if (!state.openMenuEl && !state.openSubmenuEl && !document.hidden) {
        refreshSidebar();
      }
    }, 60000);
  }

  window.A4SXCloseChatDetail = function () {
    state.previewReqSeq++;
    state.previewInFlight.clear();
    clearPreviewLoadingTimer();
    state.activeChatId = "";
    state.counterpartChatId = "";
    const allRows = document.querySelectorAll("#chat-sidebar-tree .cs-row.is-active, #chat-sidebar-tree .cs-chat-row.is-active");
    for (const r of allRows) {
      r.classList.remove("is-active");
      r.setAttribute("aria-selected", "false");
    }
    hideChatDetail();
  };

  window.A4SXSidebarMenu = {
    buildBackupGroup,
    openSubmenu,
    openVersionsSubmenu,
    openProgramsSubmenu,
    closeSubmenu,
    svgIcon,
    buildMenuItem,
    findChatByBinding,
    applyCounterpartHighlight,
    showChatDetailByBinding: (binding) => {
      const chat = findChatByBinding(binding);
      if (!chat) return false;
      state.activeChatId = "";
      applyCounterpartHighlight(chat.id);
      renderChatDetail(chat);
      return true;
    },
    revealLocalChat: (binding) => {
      const chat = findChatByBinding(binding);
      if (!chat) return false;
      if (!matchesScope(chat)) {
        // the new view hides the control for this filter: a narrower list could never be widened again
        state.chatScope = document.documentElement.classList.contains("layout4") ? "all" : chat.is_cell ? "in_mesh" : "unattached";
      }
      state.filter = "";
      state.showArchive = false;
      const filterSel = document.getElementById("cs-chat-filter");
      if (filterSel) filterSel.value = state.chatScope;
      const searchEl = document.getElementById("sidebar-search");
      if (searchEl) searchEl.value = "";
      state.chatsCollapsed = false;
      const tog = document.getElementById("cs-chats-toggle");
      if (tog) tog.setAttribute("aria-expanded", "true");
      renderSidebarTree();
      selectChat(chat);
      const escId = chat.id.replace(/"/g, '\"');
      const row = document.querySelector('#chat-sidebar-tree .cs-row[data-chat-id="' + escId + '"], #chat-sidebar-tree .cs-chat-row[data-chat-id="' + escId + '"]');
      if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "nearest" });
      return true;
    },
    isChatsCollapsed: () => !!state.chatsCollapsed,
    refresh: () => refreshSidebar(),
    syncStatus: () => {
      if (state.tree) renderSidebarTree();
    },
  };

  function initSidebarResizer() {
    const resizer = document.getElementById("sidebar-resizer");
    const sidebar = document.getElementById("sidebar");
    if (!resizer || !sidebar) return;
    const MIN_W = 220;
    const MAX_W = 480;
    const applyWidth = (w) => {
      const clamped = Math.max(MIN_W, Math.min(MAX_W, Math.round(w)));
      sidebar.style.width = clamped + "px";
      resizer.setAttribute("aria-valuenow", String(clamped));
      try {
        localStorage.setItem("a4sx.sidebarWidth", String(clamped));
      } catch (_) {}
    };
    try {
      const saved = parseInt(localStorage.getItem("a4sx.sidebarWidth") || "", 10);
      if (saved >= MIN_W && saved <= MAX_W) applyWidth(saved);
    } catch (_) {}
    resizer.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      const startX = e.clientX;
      const startW = sidebar.getBoundingClientRect().width;
      resizer.classList.add("is-dragging");
      const onMove = (ev) => applyWidth(startW + (ev.clientX - startX));
      const onUp = () => {
        resizer.classList.remove("is-dragging");
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
    });
    resizer.addEventListener("keydown", (e) => {
      const cur = sidebar.getBoundingClientRect().width || 300;
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        applyWidth(cur - 16);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        applyWidth(cur + 16);
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      init();
      initSidebarResizer();
    });
  } else {
    init();
    initSidebarResizer();
  }
})();
