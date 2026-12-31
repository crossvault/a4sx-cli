const failures = [];
const assertEq = (what, got, want) => {
  if (got !== want) failures.push(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
};

// 1. webBaseURL
let snap = { me: {}, cells: [] };
const cellsOf = (s) => (s && s.cells) || [];
/*WEB_BASE_URL*/

snap = { me: { web_url: "https://session-exchange.com?foo=bar#baz" }, cells: [] };
assertEq("query+hash stripped", webBaseURL(), "https://session-exchange.com");

snap = { me: { web_url: "https://user:pass@evil.example/x", server_url: "https://ok.example/api" }, cells: [] };
assertEq("credentials rejected", webBaseURL(), "https://ok.example");

snap = { me: { web_url: "https://evil.example\\@ok.example/", server_url: "https://good.example/api" }, cells: [] };
assertEq("backslash rejected", webBaseURL(), "https://good.example");

snap = { me: { web_url: "http://insecure.example/" }, cells: [] };
assertEq("http rejected", webBaseURL(), "https://session-exchange.com");

snap = { me: {}, cells: [{ policy: { url: "https://app.example:8443/policy/123?a=1" } }] };
assertEq("policy url origin preserves port", webBaseURL(), "https://app.example:8443");

// 2. closeConfirmModal + #confirm-submit
let confirms = 0, cancels = 0, restores = 0;
let confirmModalBusy = false, confirmModalAction = null, confirmModalCancel = null;
const confirmEls = {
  "#modal-confirm": { hidden: false, onclick: null },
  "#confirm-close": { onclick: null },
  "#confirm-cancel": { onclick: null },
  "#confirm-submit": { disabled: false, onclick: null },
  "#confirm-reason-wrap": { hidden: true },
  "#confirm-reason-input": { value: "" },
};
const restoreModalFocus = () => { restores++; };
let $ = (sel) => confirmEls[sel] || null;
/*CONFIRM_CLOSE*/

confirmModalAction = async () => { confirms++; };
confirmModalCancel = () => { cancels++; };
confirmEls["#modal-confirm"].hidden = false;
Promise.resolve(confirmEls["#confirm-submit"].onclick()).then(() => {
  assertEq("confirm ran", confirms, 1);
  assertEq("confirm did not invoke onCancel", cancels, 0);
  assertEq("confirm restored focus once", restores, 1);

  // Double-close when already hidden must not restore focus again
  closeConfirmModal(true);
  assertEq("double close no extra restore", restores, 1);

  // Cancel path invokes onCancel exactly once
  cancels = 0;
  restores = 0;
  confirmEls["#modal-confirm"].hidden = false;
  confirmModalAction = async () => {};
  confirmModalCancel = () => { cancels++; };
  confirmEls["#confirm-cancel"].onclick();
  assertEq("cancel invoked onCancel", cancels, 1);
  assertEq("cancel restored focus once", restores, 1);

  // 3. openSettings / closeSettings focus stack guards & #settings-search Escape
  let remembers = 0, settingsRestores = 0;
  let hostStatusLoaded = true;
  const loadHostStatus = () => {};
  const loadAutostart = () => {};
  const loadExperimentalUpdates = () => {};
  let expUpdatesRowVisible = false;
  const renderAuthUI = () => {};
  const updateDataInfo = () => {};
  const closeAccountPopover = () => {};
  const closeCtxMenu = () => {};
  const closeMatrixPopover = () => {};
  const closeProgramMoreMenu = () => {};
  const selectSettingsSection = () => {};
  const settingsListeners = {};
  const rows = [
    { hidden: false, dataset: { search: "theme" }, textContent: "Theme" },
    { hidden: false, dataset: { search: "proxy" }, textContent: "Proxy" },
  ];
  const adv = [
    { hidden: false, open: false, querySelectorAll: () => [rows[1]] },
  ];
  const contentClasses = new Set();
  const settingsOverlay = {
    hidden: true,
    querySelector: () => ({ focus() {} }),
  };
  const settingsSearch = {
    value: "",
    oninput: null,
    addEventListener: (ev, fn) => { settingsListeners[ev] = fn; },
  };
  const settingsContent = {
    classList: {
      add: (c) => contentClasses.add(c),
      remove: (c) => contentClasses.delete(c),
    },
  };
  const sMap = {
    "#settings-overlay": settingsOverlay,
    "#settings-search": settingsSearch,
    "#settings-content": settingsContent,
    "#settings-close": { focus() {} },
  };
  $ = (sel) => sMap[sel] || null;
  const $$ = (sel) => {
    if (sel === "#settings-content .setting-row") return rows;
    if (sel === "#settings-content details.settings-advanced") return adv;
    return [];
  };
  const rememberModalTrigger = () => { remembers++; };
  const restoreModalFocusOrig = () => { settingsRestores++; };
  /*SETTINGS_FUNCS*/

  // Test openSettings when closed vs already open
  openSettings();
  assertEq("openSettings remembers once", remembers, 1);
  openSettings();
  assertEq("openSettings already open does not push duplicate trigger", remembers, 1);

  // Test #settings-search Escape clears filter & stops propagation
  settingsSearch.value = "theme";
  settingsSearch.oninput({ target: settingsSearch });
  assertEq("search hides non-matching row", rows[1].hidden, true);
  assertEq("search adds searching class", contentClasses.has("searching"), true);
  let prevented = false, stopped = false;
  settingsListeners.keydown({
    key: "Escape",
    target: settingsSearch,
    preventDefault: () => { prevented = true; },
    stopPropagation: () => { stopped = true; },
  });
  assertEq("escape cleared search value", settingsSearch.value, "");
  assertEq("escape prevented default", prevented, true);
  assertEq("escape stopped propagation", stopped, true);
  assertEq("escape restored hidden row", rows[1].hidden, false);
  assertEq("escape removed searching class", contentClasses.has("searching"), false);

  // Escape when empty does not stop propagation so Settings can close
  stopped = false;
  settingsListeners.keydown({
    key: "Escape",
    target: settingsSearch,
    preventDefault: () => {},
    stopPropagation: () => { stopped = true; },
  });
  assertEq("empty escape bubbles to close settings", stopped, false);

  // Test closeSettings double-close guard
  closeSettings();
  assertEq("closeSettings restores once", settingsRestores, 1);
  closeSettings();
  assertEq("closeSettings already hidden no extra restore", settingsRestores, 1);

  if (failures.length) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
});
