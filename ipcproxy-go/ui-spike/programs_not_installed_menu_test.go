package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestProgramsNotInstalledMenuHidesOpenAndDisconnect verifies that programs under
// "Not installed" (both in the legacy list and in the live Programs page) never
// offer "Open the program" or "Disconnect from a4sx", and never leave a stray
// separator at the bottom of the menu.
func TestProgramsNotInstalledMenuHidesOpenAndDisconnect(t *testing.T) {
	appSrc := appJS(t)
	menuSrc := jsPart(t, appSrc, "function openProgramMoreMenu(anchorBtn, row) {", "\nfunction appendProgramInstallUpdateActions(")
	domElSrc := jsPart(t, appSrc, "function domEl(", "\n}\n") + "\n}\n"

	liveRaw, err := os.ReadFile(filepath.Join("assets", "programs_live.js"))
	if err != nil {
		t.Fatalf("read assets/programs_live.js: %v", err)
	}
	liveSrc := strings.Replace(string(liveRaw), `import { Call } from "/wails/runtime.js";`, `const Call = { ByName: async () => ({}) };`, 1)

	// Pure-Go checks (always run, even without Node.js).
	t.Run("static_guard", func(t *testing.T) {
		if !strings.Contains(menuSrc, "notInstalled") {
			t.Errorf("openProgramMoreMenu must check whether the program is not installed before adding Open the program / Disconnect from a4sx")
		}
		if !strings.Contains(liveSrc, "notInstalled") {
			t.Errorf("assets/programs_live.js must mark Not installed row actions so openProgramMoreMenu hides Open the program / Disconnect from a4sx")
		}
	})

	t.Run("behavioral_menu", func(t *testing.T) {
		nodeBin, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node not on PATH; pure-Go guards ran")
		}

		script := `"use strict";
const assert = require("node:assert/strict");

function makeEl(tag) {
  let _text = "";
  const el = {
    tagName: String(tag || "div").toUpperCase(),
    id: "",
    className: "",
    get textContent() { return _text; },
    set textContent(v) {
      _text = String(v ?? "");
      if (_text === "") {
        this.children.length = 0;
        this.childNodes.length = 0;
      }
    },
    style: {},
    attrs: {},
    children: [],
    childNodes: [],
    dataset: {},
    listeners: {},
    onclick: null,
    parentNode: null,
    hidden: false,
    classList: {
      contains(c) { return String(el.className || "").split(/\s+/).includes(c); },
      add(c) { if (!this.contains(c)) el.className = (el.className + " " + c).trim(); },
      remove(c) { el.className = String(el.className || "").split(/\s+/).filter((x) => x && x !== c).join(" "); },
      toggle(c, on) { if (on) this.add(c); else this.remove(c); },
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "class") this.className = String(v);
      if (k === "id") this.id = String(v);
    },
    getAttribute(k) {
      return this.attrs[k];
    },
    removeAttribute(k) {
      delete this.attrs[k];
    },
    appendChild(c) {
      this.children.push(c);
      this.childNodes.push(c);
      c.parentNode = this;
      return c;
    },
    insertBefore(c, ref) {
      const idx = this.children.indexOf(ref);
      if (idx < 0) return this.appendChild(c);
      this.children.splice(idx, 0, c);
      this.childNodes.splice(idx, 0, c);
      c.parentNode = this;
      return c;
    },
    addEventListener(ev, fn) {
      if (!this.listeners[ev]) this.listeners[ev] = [];
      this.listeners[ev].push(fn);
    },
    click() {
      const ev = { stopPropagation() {}, preventDefault() {} };
      if (typeof this.onclick === "function") this.onclick(ev);
      for (const fn of (this.listeners.click || [])) fn(ev);
    },
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    },
    querySelectorAll(sel) {
      const out = [];
      const match = (n) => {
        if (!n || typeof n !== "object") return false;
        if (sel === ".prog-row" || sel === ".prog-row[data-program-id]") return n.classList && n.classList.contains("prog-row") && Boolean(n.attrs["data-program-id"]);
        if (sel === ".prog-actions") return n.classList && n.classList.contains("prog-actions");
        if (sel === "button") return n.tagName === "BUTTON";
        if (sel === ".prog-pill-ok") return n.classList && n.classList.contains("prog-pill-ok");
        if (sel === ".prog-pill-warn") return n.classList && n.classList.contains("prog-pill-warn");
        if (sel === ".prog-more-btn") return n.classList && n.classList.contains("prog-more-btn");
        if (sel === 'section.ssec[data-ssec="programs"]') return n.tagName === "SECTION" && n.attrs["data-ssec"] === "programs";
        return false;
      };
      const walk = (n) => {
        for (const c of (n.children || [])) {
          if (match(c)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    },
    remove() {
      if (this.parentNode) {
        const i = this.parentNode.children.indexOf(this);
        if (i >= 0) this.parentNode.children.splice(i, 1);
        const j = this.parentNode.childNodes.indexOf(this);
        if (j >= 0) this.parentNode.childNodes.splice(j, 1);
      }
    },
    getBoundingClientRect() {
      return { left: 100, right: 300, top: 100, bottom: 130, width: 200, height: 30 };
    },
  };
  return el;
}

let appendedMenus = [];
let programMoreMenuEl = null;
let info = { plugin_mutators_enabled: false };
const PLUGIN_PROGRAMS = { "claude-code": true, "codex": true, "antigravity": true, "opencode": true, "grok": true };

const docRoot = makeEl("div");
const progSec = makeEl("section");
progSec.setAttribute("class", "ssec on");
progSec.setAttribute("data-ssec", "programs");
progSec.offsetParent = docRoot;
const legacyList = makeEl("div");
legacyList.setAttribute("id", "programs-list");
progSec.appendChild(legacyList);
docRoot.appendChild(progSec);

function findById(node, id) {
  if (node.id === id) return node;
  for (const c of (node.children || [])) {
    const f = findById(c, id);
    if (f) return f;
  }
  return null;
}

global.document = {
  createElement: makeEl,
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  getElementById: (id) => findById(docRoot, id),
  querySelector: (sel) => docRoot.querySelector(sel),
  addEventListener() {},
  removeEventListener() {},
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
  a4sx: { call: async () => ({}) },
};

function closeProgramMoreMenu() { programMoreMenuEl = null; }
function runProgramAction() {}
function openProgramUninstallPluginConfirm() {}
function closeSettings() {}
function openAddCellWizard() {}
function openProgramHandForm() {}

` + domElSrc + "\n" + menuSrc + "\n" + liveSrc + `

// 1. Direct openProgramMoreMenu checks: not installed hides Open the program and Disconnect from a4sx.
for (const id of ["cursor", "claude-code", "antigravity", "codex", "grok", "opencode"]) {
  appendedMenus = [];
  const btn = makeEl("button");
  openProgramMoreMenu(btn, { id, name: id, installed: false, status: "not_installed", plugin_installed: false });
  assert.equal(appendedMenus.length, 1);
  const menu = appendedMenus[0];
  const labels = menu.children.filter((c) => c.attrs.role === "menuitem").map((c) => c.textContent);
  const seps = menu.children.filter((c) => c.attrs.role === "separator");
  assert.ok(!labels.includes("Open the program"), id + " (not installed) must NOT offer Open the program; got " + JSON.stringify(labels));
  assert.ok(!labels.includes("Disconnect from a4sx"), id + " (not installed) must NOT offer Disconnect from a4sx; got " + JSON.stringify(labels));
  assert.equal(seps.length, 0, id + " (not installed) must NOT render a stray separator");
  assert.ok(labels.includes("Choose another folder..."), id + " (not installed) should keep Choose another folder...");
}

// 2. Installed Cursor still offers Open the program and Disconnect from a4sx.
{
  appendedMenus = [];
  const btn = makeEl("button");
  openProgramMoreMenu(btn, { id: "cursor", name: "Cursor", installed: true, status: "connected", plugin_installed: false });
  const menu = appendedMenus[0];
  const labels = menu.children.filter((c) => c.attrs.role === "menuitem").map((c) => c.textContent);
  assert.ok(labels.includes("Open the program"), "installed cursor must offer Open the program");
  assert.ok(labels.includes("Disconnect from a4sx"), "installed cursor must offer Disconnect from a4sx");
}

// 3. End-to-end live Programs page (programs_live.js): Cursor under "Not installed"
// even if legacy row did not set installed:false must still hide Open & Disconnect.
{
  const legacyRow = makeEl("div");
  legacyRow.setAttribute("class", "prog-row");
  legacyRow.setAttribute("data-program-id", "cursor");
  const actionsDiv = makeEl("div");
  actionsDiv.setAttribute("class", "prog-actions");
  const origMore = makeEl("button");
  origMore.setAttribute("class", "btn btn-sm btn-ghost prog-more-btn");
  origMore.textContent = "\u2026";
  origMore.onclick = () => openProgramMoreMenu(origMore, { id: "cursor", name: "Cursor", installed: true, status: "not_connected", plugin_installed: false });
  actionsDiv.appendChild(origMore);
  legacyRow.appendChild(actionsDiv);
  legacyList.appendChild(legacyRow);

  const panel = globalThis.__a4sxProgramsLive.renderProgramsLiveSnapshot({
    enabled: true,
    os: "darwin",
    running_known: true,
    running_count: 0,
    programs: [
      { id: "cursor", name: "Cursor", installed: false, check_failed: false, running: false },
    ],
  });
  assert.ok(panel, "expected live programs panel");
  const proxyBtns = panel.querySelectorAll(".prog-more-btn");
  assert.equal(proxyBtns.length, 1, "expected 1 proxy more button on Not installed Cursor row");

  appendedMenus = [];
  proxyBtns[0].click();
  assert.equal(appendedMenus.length, 1, "clicking proxy more button should open menu");
  const labels = appendedMenus[0].children.filter((c) => c.attrs.role === "menuitem").map((c) => c.textContent);
  const seps = appendedMenus[0].children.filter((c) => c.attrs.role === "separator");
  assert.ok(!labels.includes("Open the program"), "live Not installed Cursor must NOT offer Open the program; got " + JSON.stringify(labels));
  assert.ok(!labels.includes("Disconnect from a4sx"), "live Not installed Cursor must NOT offer Disconnect from a4sx; got " + JSON.stringify(labels));
  assert.equal(seps.length, 0, "live Not installed Cursor must NOT render a stray separator");

  // Re-render with Cursor installed: proxy button must clear notInstalled and show both items again.
  const panel2 = globalThis.__a4sxProgramsLive.renderProgramsLiveSnapshot({
    enabled: true,
    os: "darwin",
    running_known: true,
    running_count: 0,
    programs: [
      { id: "cursor", name: "Cursor", installed: true, check_failed: false, running: false },
    ],
  });
  const proxyBtns2 = panel2.querySelectorAll(".prog-more-btn");
  appendedMenus = [];
  proxyBtns2[0].click();
  const labels2 = appendedMenus[0].children.filter((c) => c.attrs.role === "menuitem").map((c) => c.textContent);
  assert.ok(labels2.includes("Open the program"), "live Installed Cursor must offer Open the program");
  assert.ok(labels2.includes("Disconnect from a4sx"), "live Installed Cursor must offer Disconnect from a4sx");
}

console.log("NOT_INSTALLED_MENU_OK");
`

		tmp := filepath.Join(t.TempDir(), "programs_not_installed_menu_test.js")
		if err := os.WriteFile(tmp, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(nodeBin, tmp)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node behavioral check failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "NOT_INSTALLED_MENU_OK") {
			t.Fatalf("unexpected node output: %s", string(out))
		}
	})
}
