// Runs renderMissingCLINoticeBanner and renderHostSetup of app.js in place of APP and HOST_SETUP.
const failures = [];
const elements = new Map();
const calls = [];

function makeEl(tag, attrs = {}, children = []) {
  const el = {
    tag,
    id: attrs.id || "",
    className: attrs.class || "",
    role: attrs.role || "",
    type: attrs.type || "",
    textContent: attrs.text || "",
    disabled: false,
    hidden: false,
    dataset: Object.assign({}, attrs.dataset || {}),
    children: children.filter(Boolean),
    parentNode: null,
    parentElement: { hidden: false },
    onclick: null,
    querySelector(sel) {
      if (sel === ".rollback-banner-msg") {
        for (const c of this.children) {
          if (c.className === "rollback-banner-msg") return c;
          const nested = c.querySelector ? c.querySelector(sel) : null;
          if (nested) return nested;
        }
      }
      return null;
    },
    insertAdjacentElement(pos, child) {
      child.parentNode = this.parentNode;
      if (child.id) elements.set(child.id, child);
    },
    replaceChildren(...kids) {
      this.children = kids;
    },
    remove() {
      if (this.id) elements.delete(this.id);
    },
  };
  return el;
}

const root = { id: "root" };
const anchor = makeEl("div", { id: "login-banner" });
anchor.parentNode = root;
elements.set("login-banner", anchor);

const wdStatus = makeEl("span", { id: "setup-watchdog-status" });
const wdToggle = makeEl("button", { id: "setup-watchdog-toggle" });
const autoStatus = makeEl("span", { id: "setup-autostart-status" });
const autoToggle = makeEl("button", { id: "setup-autostart-toggle" });
const restartErr = makeEl("div", { id: "setup-restart-error" });
elements.set("setup-watchdog-status", wdStatus);
elements.set("setup-watchdog-toggle", wdToggle);
elements.set("setup-autostart-status", autoStatus);
elements.set("setup-autostart-toggle", autoToggle);
elements.set("setup-restart-error", restartErr);

globalThis.document = {
  getElementById(id) { return elements.get(id) || null; },
};

function $(sel) {
  if (sel.startsWith("#")) return elements.get(sel.slice(1)) || null;
  return null;
}

function domEl(tag, attrs, ...children) {
  return makeEl(tag, attrs, children);
}

function safeSessionExchangeURL(u) {
  return typeof u === "string" && u.startsWith("https://session-exchange.com") ? u : "";
}

async function runInstallA4SX() {
  calls.push("runInstallA4SX");
}

async function openHttpsURL(u) {
  calls.push(`openHttpsURL:${u}`);
}

let snap = null;
let hostSetupState = { watchdog: { supported: true, enabled: false }, harnesses: [] };
let autostartState = { enabled: false };
let watchdogBusy = false;
let autostartBusy = false;
let againView = null;
const MOVE_APP_FIRST = "Move a4sx Mesh to your Applications folder first, then open it there. After that it can start when you sign in.";

/*APP*/
/*HOST_SETUP*/

const wantInstallMsg = "a4sx.exe is missing. A virus scanner may have removed it. Install it again to connect your chats.";
const wantInstallBtn = "Install again";
const wantRedownloadMsg = "a4sx.exe is missing. A virus scanner may have removed it. Download the app again, unpack it and open it from there. Your cells and settings stay.";
const wantRedownloadBtn = "Open the download page";
const wantSwitchesNote = "This works again once a4sx.exe is back.";
const wantDownloadURL = "https://session-exchange.com";

(async () => {
  // 1. Can install from self -> "Install again"
  const installNotice = {
    install_dir: "C:\\Users\\alice\\AppData\\Local\\Programs\\a4sx\\native",
    exe_path: "C:\\Users\\alice\\AppData\\Local\\Programs\\a4sx\\native\\a4sx.exe",
    can_install_from_self: true,
    message: wantInstallMsg,
    button_label: wantInstallBtn,
    switches_note: wantSwitchesNote,
  };
  renderMissingCLINoticeBanner(installNotice);
  let banner = document.getElementById("missing-cli-notice-banner");
  if (!banner) {
    failures.push("expected #missing-cli-notice-banner for install mode");
  } else {
    const msgEl = banner.querySelector(".rollback-banner-msg");
    if (!msgEl || msgEl.textContent !== wantInstallMsg) {
      failures.push(`install banner msg = ${JSON.stringify(msgEl && msgEl.textContent)}, want ${JSON.stringify(wantInstallMsg)}`);
    }
    const btn = banner.children.find((c) => c.id === "missing-cli-install-again");
    if (!btn || btn.textContent !== wantInstallBtn) {
      failures.push(`install button = ${JSON.stringify(btn && btn.textContent)}, want ${JSON.stringify(wantInstallBtn)}`);
    } else {
      await btn.onclick();
      if (calls[calls.length - 1] !== "runInstallA4SX") {
        failures.push(`install onclick calls = ${JSON.stringify(calls)}, want runInstallA4SX`);
      }
    }
  }

  // 2. Missing in own folder too -> redownload notice + "Open the download page" + exact URL
  const redownloadNotice = {
    install_dir: "C:\\Users\\alice\\AppData\\Local\\Programs\\a4sx\\native",
    exe_path: "C:\\Users\\alice\\AppData\\Local\\Programs\\a4sx\\native\\a4sx.exe",
    can_install_from_self: false,
    download_url: wantDownloadURL,
    message: wantRedownloadMsg,
    button_label: wantRedownloadBtn,
    switches_note: wantSwitchesNote,
  };
  renderMissingCLINoticeBanner(redownloadNotice);
  banner = document.getElementById("missing-cli-notice-banner");
  if (!banner) {
    failures.push("expected #missing-cli-notice-banner for redownload mode");
  } else {
    const msgEl = banner.querySelector(".rollback-banner-msg");
    if (!msgEl || msgEl.textContent !== wantRedownloadMsg) {
      failures.push(`redownload banner msg = ${JSON.stringify(msgEl && msgEl.textContent)}, want ${JSON.stringify(wantRedownloadMsg)}`);
    }
    const btn = banner.children.find((c) => c.id === "missing-cli-install-again");
    if (!btn || btn.textContent !== wantRedownloadBtn) {
      failures.push(`redownload button = ${JSON.stringify(btn && btn.textContent)}, want ${JSON.stringify(wantRedownloadBtn)}`);
    } else {
      await btn.onclick();
      if (calls[calls.length - 1] !== `openHttpsURL:${wantDownloadURL}`) {
        failures.push(`redownload onclick calls = ${JSON.stringify(calls)}, want openHttpsURL:${wantDownloadURL}`);
      }
    }
  }

  // 3. Both restart/autostart switches hidden with exact note while a4sx.exe is missing
  snap = { missing_cli_notice: redownloadNotice };
  renderHostSetup();
  if (!wdToggle.hidden) failures.push("expected #setup-watchdog-toggle hidden while a4sx.exe is missing");
  if (!autoToggle.hidden) failures.push("expected #setup-autostart-toggle hidden while a4sx.exe is missing");
  if (restartErr.hidden) failures.push("expected #setup-restart-error visible while a4sx.exe is missing");
  if (restartErr.textContent !== wantSwitchesNote) {
    failures.push(`#setup-restart-error text = ${JSON.stringify(restartErr.textContent)}, want ${JSON.stringify(wantSwitchesNote)}`);
  }

  // 4. Clearing missing_cli_notice restores toggles and hides banner + note
  snap = { missing_cli_notice: null };
  renderMissingCLINoticeBanner(null);
  renderHostSetup();
  if (document.getElementById("missing-cli-notice-banner")) {
    failures.push("expected banner removed when notice is null");
  }
  if (wdToggle.hidden) failures.push("expected #setup-watchdog-toggle visible once a4sx.exe is back");
  if (autoToggle.hidden) failures.push("expected #setup-autostart-toggle visible once a4sx.exe is back");
  if (!restartErr.hidden) failures.push("expected #setup-restart-error hidden once a4sx.exe is back");

  if (failures.length) {
    console.error(failures.join("\n"));
    process.exit(1);
  }
})();
