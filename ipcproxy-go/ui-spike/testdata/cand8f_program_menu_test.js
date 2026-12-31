"use strict";

const assert = require("node:assert/strict");

// Minimal DOM shim for domEl and openProgramMoreMenu.
function makeEl(tag) {
  return {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    style: {},
    attrs: {},
    children: [],
    dataset: {},
    onclick: null,
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "class") this.className = String(v);
    },
    getAttribute(k) {
      return this.attrs[k];
    },
    appendChild(c) {
      this.children.push(c);
      return c;
    },
    addEventListener() {},
    remove() {},
    getBoundingClientRect() {
      return { left: 100, right: 300, top: 100, bottom: 130, width: 200, height: 30 };
    },
  };
}

let appendedMenus = [];
let calledActions = [];
let programMoreMenuEl = null;
let info = null;
const PLUGIN_PROGRAMS = {
  "claude-code": true,
  "codex": true,
  "antigravity": true,
  "opencode": true,
  "grok": true,
};

global.document = {
  createElement: makeEl,
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  body: {
    appendChild(el) {
      appendedMenus.push(el);
      return el;
    },
  },
};
global.window = {
  innerWidth: 1280,
  innerHeight: 800,
  ALLOW_NON_CLAUDE_CELL_LAUNCH: true,
};

function closeProgramMoreMenu() {
  programMoreMenuEl = null;
}
function runProgramAction(action, id) {
  calledActions.push({ action, id });
}
function openProgramUninstallPluginConfirm(row) {
  calledActions.push({ action: "openProgramUninstallPluginConfirm", id: row.id });
}
function closeSettings() {}
function openAddCellWizard() {}
function openProgramHandForm() {}

/*DOMEL*/
/*MENU*/

const programIDs = ["claude-code", "antigravity", "codex", "grok", "opencode", "cursor"];
const anchor = makeEl("button");

let checked = 0;
for (const id of programIDs) {
  for (const pluginInstalled of [false, true]) {
    for (const mutatorsEnabled of [false, true]) {
      appendedMenus = [];
      calledActions = [];
      info = { plugin_mutators_enabled: mutatorsEnabled };

      openProgramMoreMenu(anchor, {
        id,
        name: id,
        plugin_installed: pluginInstalled,
      });

      assert.equal(appendedMenus.length, 1, `expected 1 menu for ${id}`);
      const menu = appendedMenus[0];
      const seps = menu.children.filter((c) => c.attrs.role === "separator");
      const items = menu.children.filter((c) => c.attrs.role === "menuitem");
      const labels = items.map((c) => c.textContent);
      const disconnectItem = items.find((c) => c.textContent === "Disconnect from a4sx");
      const removeItem = items.find((c) => c.textContent === "Remove plugin");

      if (id === "cursor") {
        assert.ok(disconnectItem, `cursor must show Disconnect from a4sx (plugin=${pluginInstalled}, mut=${mutatorsEnabled})`);
        disconnectItem.onclick({ stopPropagation() {} });
        assert.deepEqual(calledActions, [{ action: "DisconnectProgram", id: "cursor" }]);
        assert.equal(seps.length, 1, "cursor menu should have separator before Disconnect from a4sx");
      } else {
        assert.equal(
          disconnectItem,
          undefined,
          `${id} must NOT expose Disconnect from a4sx (plugin=${pluginInstalled}, mut=${mutatorsEnabled}), got labels=${JSON.stringify(labels)}`
        );
        const expectRemove = pluginInstalled && mutatorsEnabled && Boolean(PLUGIN_PROGRAMS[id]);
        if (expectRemove) {
          assert.ok(removeItem, `${id} should show Remove plugin when installed and mutators enabled`);
          assert.equal(seps.length, 1, `${id} should show separator before Remove plugin`);
        } else {
          assert.equal(removeItem, undefined, `${id} should NOT show Remove plugin`);
          assert.equal(seps.length, 0, `${id} must NOT render stray separator when nothing is below it`);
        }
      }
      checked++;
    }
  }
}

console.log(`cand8f_program_menu_test.js OK (${checked} matrix cases)`);
