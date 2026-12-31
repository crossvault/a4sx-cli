// Press-button test for "Set up" inside "+ Add a chat":
// 1. Clicking "Set up" opens #modal-confirm with the real program name (Codex / Antigravity).
// 2. Clicking Cancel writes nothing (InstallPlugin calls === 0) and restores focus to the "Set up" button.
// 3. Clicking Confirm calls InstallPlugin exactly once with the chat's harness and shows the real program name.
// 4. On InstallPlugin failure, the error fallback names the real program (never "Claude Code").
const failures = [];
const assert = (ok, msg) => { if (!ok) failures.push(msg); };

const makeEl = (tag = "div", attrs = {}) => {
  const el = Object.assign({
    tagName: String(tag).toUpperCase(),
    hidden: false,
    disabled: false,
    textContent: "",
    className: "",
    value: "",
    dataset: {},
    style: {},
    children: [],
    isConnected: true,
    onclick: null,
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute() {},
    replaceChildren(...kids) { this.children = kids; },
    appendChild(kid) { this.children.push(kid); return kid; },
    focus() { doc.activeElement = this; },
  }, attrs);
  return el;
};

const doc = { activeElement: null, body: {}, documentElement: {} };
const document = doc;

const els = {
  "#addchat-open-heading": makeEl("h3"),
  "#addchat-list": makeEl("div"),
  "#addchat-empty": makeEl("div", { hidden: true }),
  "#addchat-err": makeEl("div", { hidden: true }),
  "#addchat-done": makeEl("div", { hidden: true }),
  "#addchat-done-msg": makeEl("div"),
  "#addchat-done-try": makeEl("div", { hidden: true }),
  "#modal-confirm": makeEl("div", { hidden: true }),
  "#confirm-title": makeEl("strong"),
  "#confirm-body": makeEl("div"),
  "#confirm-submit": makeEl("button"),
  "#confirm-cancel": makeEl("button"),
  "#confirm-close": makeEl("button"),
  "#confirm-reason-wrap": makeEl("label", { hidden: true }),
  "#confirm-reason-label": makeEl("span"),
  "#confirm-reason-input": makeEl("input"),
};
const $ = (s) => els[s] || null;
const domEl = (tag, attrs = {}, ...kids) => {
  const el = makeEl(tag, {
    textContent: attrs && attrs.text !== undefined ? String(attrs.text) : "",
    className: (attrs && attrs.class) || "",
    dataset: (attrs && attrs.dataset) || {},
  });
  el.replaceChildren(...kids.filter(Boolean));
  return el;
};

const modalTriggers = [];
const rememberModalTrigger = () => {
  const el = doc.activeElement;
  modalTriggers.push(el && el !== doc.body && el !== doc.documentElement ? el : null);
};
const restoreModalFocus = () => {
  const el = modalTriggers.pop();
  if (el && el.isConnected && typeof el.focus === "function") el.focus();
};

let confirmModalAction = null;
let confirmModalBusy = false;
let confirmKey = "";
let addChatBusy = false;
const addChatAdded = new Set();
const addChatFocusSessionID = "";
const addChatApproveState = null;
const info = { plugin_mutators_enabled: true };
const calls = [];
let nextInstallResult = { ok: true };

const call = async (method, ...args) => {
  calls.push([method, ...args]);
  if (method === "InstallPlugin") return nextInstallResult;
  return { chats: [] };
};
const loadAddChatList = async () => {};
const closeAddChatModal = () => {};
const detectedChatPrograms = () => [];
const formatNameList = (xs) => xs.join(", ");
const groupByProgram = (items, fn) => [{ id: "g", label: "Group", items }];
const programGroupForOpenChat = (c) => c.harness || "other";
const addChatReasonText = () => "";
const addChatBadgeColor = () => "#888";
const addChatNoteEl = () => makeEl("div");
const renderInlineErrorBox = (el, msg) => { el.textContent = msg; el.hidden = false; };
let lastErrorOpts = null;
const showModalError = (el, err, opts) => { lastErrorOpts = opts; el.textContent = opts.fallback; el.hidden = false; };
const clearModalError = (el) => { el.textContent = ""; el.hidden = true; };

const findButtonsByText = (root, text, out = []) => {
  if (!root || typeof root !== "object") return out;
  if (root.tagName === "BUTTON" && root.textContent === text) out.push(root);
  for (const ch of root.children || []) findButtonsByText(ch, text, out);
  return out;
};

/*PROGRAMS*/
/*MODAL*/
/*RENDER*/
/*HANDLER*/

(async () => {
  const codexChat = {
    pid: 1001,
    session_id: "cx-1",
    harness: "codex",
    program: "Codex",
    title: "Refactor",
    can_attach: true,
    note_code: "plugin_not_installed",
  };
  const agyChat = {
    pid: 1002,
    session_id: "ag-1",
    harness: "antigravity",
    program: "Antigravity",
    title: "Review",
    can_attach: true,
    note_code: "plugin_not_installed",
  };

  renderAddChatList({ chats: [codexChat, agyChat] });
  const setupBtns = findButtonsByText(els["#addchat-list"], "Set up");
  assert(setupBtns.length === 2, `expected 2 Set up buttons, got ${setupBtns.length}`);

  const codexBtn = setupBtns[0];
  const agyBtn = setupBtns[1];

  // Press Set up on Codex -> confirm modal opens with Codex copy, nothing written.
  codexBtn.focus();
  await codexBtn.onclick();
  assert(els["#modal-confirm"].hidden === false, "confirm modal must open on Set up click");
  assert(els["#confirm-title"].textContent === "Set up Codex?", `unexpected title: ${els["#confirm-title"].textContent}`);
  assert(els["#confirm-body"].textContent.includes("Codex"), "confirm body must name Codex");
  assert(els["#confirm-body"].textContent.includes("A copy of the settings file is kept."), "Codex confirm body must note backup");
  assert(!els["#confirm-body"].textContent.includes("Claude Code"), "confirm body must not hardcode Claude Code");
  assert(els["#confirm-submit"].textContent === "Set up", `unexpected confirm label: ${els["#confirm-submit"].textContent}`);
  assert(doc.activeElement === els["#confirm-cancel"], "default focus must start on Cancel");
  assert(calls.length === 0, "InstallPlugin must not run before Confirm");

  // Click Cancel -> writes nothing and returns focus to the Set up button in + Add a chat.
  els["#confirm-cancel"].onclick();
  assert(els["#modal-confirm"].hidden === true, "Cancel must close confirm modal");
  assert(doc.activeElement === codexBtn, "Cancel must return focus to the Set up button");
  assert(calls.length === 0, "Cancel must not call InstallPlugin");

  // Press Set up on Antigravity -> no backup sentence for Antigravity.
  agyBtn.focus();
  await agyBtn.onclick();
  assert(els["#confirm-title"].textContent === "Set up Antigravity?", `unexpected agy title: ${els["#confirm-title"].textContent}`);
  assert(!els["#confirm-body"].textContent.includes("A copy of the settings file is kept."), "Antigravity confirm body must not claim backup");
  els["#confirm-cancel"].onclick();
  assert(doc.activeElement === agyBtn, "Cancel must return focus to Antigravity Set up button");
  assert(calls.length === 0, "Cancel on Antigravity must not call InstallPlugin");

  // Press Set up on Codex and Confirm -> InstallPlugin called exactly once with "codex".
  nextInstallResult = { ok: true };
  codexBtn.focus();
  await codexBtn.onclick();
  await els["#confirm-submit"].onclick();
  assert(calls.length === 1 && calls[0][0] === "InstallPlugin" && calls[0][1] === "codex",
    `expected single InstallPlugin('codex'), got ${JSON.stringify(calls)}`);
  assert(els["#addchat-done-msg"].textContent === "Codex is set up. Reopen this chat once so it can receive messages.",
    `unexpected done text: ${els["#addchat-done-msg"].textContent}`);
  assert(els["#addchat-done"].hidden === false, "done banner must be shown on success");

  // Error fallback must name Codex, never Claude Code.
  nextInstallResult = { ok: false, error: "boom" };
  codexBtn.focus();
  await codexBtn.onclick();
  await els["#confirm-submit"].onclick();
  assert(lastErrorOpts && lastErrorOpts.fallback === "Could not set up Codex right now.",
    `unexpected error fallback: ${lastErrorOpts && lastErrorOpts.fallback}`);

  if (failures.length) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
})();
