// A small stand-in for the browser's page: enough for the parts of app.js that page_repairs_test.go runs in Node.
const assert = require("node:assert");
class El {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase(); this.id = ""; this.className = ""; this.dataset = {}; this.attrs = {};
    this.childNodes = []; this.parentNode = null; this.hidden = false; this.disabled = false; this.value = "";
    this.style = {}; this.listeners = {}; this.own = "";
  }
  get children() { return this.childNodes.filter((n) => n instanceof El); }
  get textContent() { return this.own + this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(v) { this.replaceChildren(); this.own = String(v); }
  get isConnected() { for (let n = this; n; n = n.parentNode) if (n === document.body) return true; return false; }
  get classList() {
    const has = (c) => this.className.split(/\s+/).includes(c);
    const add = (c) => { if (!has(c)) this.className = (this.className + " " + c).trim(); };
    const remove = (c) => { this.className = this.className.split(/\s+/).filter((x) => x && x !== c).join(" "); };
    return { contains: has, add, remove, toggle: (c, on) => { (on === undefined ? !has(c) : on) ? add(c) : remove(c); } };
  }
  setAttribute(k, v) {
    if (k === "id") this.id = String(v);
    else if (k === "hidden") this.hidden = true;
    else if (k.startsWith("data-")) this.dataset[k.slice(5).replace(/-(\w)/g, (_, c) => c.toUpperCase())] = String(v);
    else this.attrs[k] = String(v);
  }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  appendChild(n) { if (n.parentNode) n.remove(); n.parentNode = this; this.childNodes.push(n); return n; }
  append(...ns) { for (const n of ns) this.appendChild(typeof n === "string" ? document.createTextNode(n) : n); }
  replaceChildren(...ns) {
    for (const n of this.childNodes) n.parentNode = null;
    this.childNodes = []; this.own = "";
    this.append(...ns.filter((n) => n !== null && n !== undefined));
  }
  remove() {
    if (this.parentNode) this.parentNode.childNodes = this.parentNode.childNodes.filter((n) => n !== this);
    this.parentNode = null;
  }
  contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  focus() { document.activeElement = this; }
  blur() { document.activeElement = document.body; }
  select() {}
  scrollIntoView() {}
  getBoundingClientRect() { return { left: 0, top: 0, right: 10, bottom: 10, width: 10, height: 10 }; }
  matches(sel) {
    return sel.split(",").some((one) => {
      const parts = one.trim().split(/\s+(?![^[]*\])/);
      if (!this.matchesOne(parts.pop())) return false;
      let up = this.parentNode;
      while (parts.length) {
        while (up && !up.matchesOne(parts[parts.length - 1])) up = up.parentNode;
        if (!up) return false;
        parts.pop(); up = up.parentNode;
      }
      return true;
    });
  }
  matchesOne(s) {
    s = s.replace(":not(:disabled)", () => { return ""; });
    for (const m of s.matchAll(/^[a-z][\w-]*|#[\w-]+|\.[\w-]+|\[[^\]]+\]/gi)) {
      const p = m[0];
      if (p[0] === "#") { if (this.id !== p.slice(1)) return false; }
      else if (p[0] === ".") { if (!this.classList.contains(p.slice(1))) return false; }
      else if (p[0] === "[") {
        const [k, v] = p.slice(1, -1).split("=");
        const have = k.startsWith("data-") ? this.dataset[k.slice(5).replace(/-(\w)/g, (_, c) => c.toUpperCase())] : this.attrs[k];
        if (have === undefined || (v !== undefined && have !== v.replace(/^["']|["']$/g, ""))) return false;
      } else if (this.tagName !== p.toUpperCase()) return false;
    }
    return true;
  }
  closest(sel) { for (let n = this; n; n = n.parentNode) if (n.matches && n.matches(sel)) return n; return null; }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => { for (const c of n.children) { if (c.matches(sel)) out.push(c); walk(c); } };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  // click runs the handlers of the element and of everything around it, like a real click; a disabled button does nothing.
  click() {
    if (this.disabled) return undefined;
    const e = { type: "click", target: this, clientX: 1, clientY: 1, preventDefault() {}, stopPropagation() { this.stopped = true; } };
    let res;
    for (let n = this; n && !e.stopped; n = n.parentNode) {
      e.currentTarget = n;
      if (typeof n.onclick === "function") { const r = n.onclick(e); res ||= r; }
      for (const fn of n.listeners.click || []) fn(e);
    }
    return res;
  }
}
const document = {
  createElement: (t) => new El(t),
  createElementNS: (_, t) => new El(t),
  createTextNode: (t) => ({ textContent: String(t), parentNode: null, remove: El.prototype.remove }),
  getElementById: (id) => document.body.querySelector("#" + id),
  querySelector: (s) => document.body.querySelector(s),
  querySelectorAll: (s) => document.body.querySelectorAll(s),
  addEventListener() {},
};
document.body = new El("body");
document.documentElement = new El("html");
document.activeElement = document.body;
const window = { innerHeight: 800, innerWidth: 1200 };
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
// page adds empty elements with these ids, e.g. page("button#ok", "div#err").
function page(...specs) {
  for (const s of specs) {
    const [tag, id] = s.split("#");
    const el = new El(tag);
    el.id = id;
    document.body.appendChild(el);
  }
}
// Calls into the app: what a test puts into answers is the answer; a function decides by the arguments.
const calls = [];
const answers = {};
async function call(name, ...args) {
  calls.push([name, ...args]);
  const a = answers[name];
  return typeof a === "function" ? a(...args) : a;
}
const called = (name) => calls.filter((c) => c[0] === name);
// later is an answer the test gives when it wants to.
function later() {
  let give, fail;
  const p = new Promise((a, b) => { give = a; fail = b; });
  p.give = give; p.fail = fail;
  return p;
}
const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
// Timers run only when the test says so.
const timers = new Map();
let timerSeq = 0;
const realTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms) => { timers.set(++timerSeq, { fn, ms, once: true }); return timerSeq; };
globalThis.setInterval = (fn, ms) => { timers.set(++timerSeq, { fn, ms }); return timerSeq; };
globalThis.clearTimeout = globalThis.clearInterval = (id) => { timers.delete(id); };
async function runTimers() {
  for (const [id, t] of [...timers]) {
    if (!timers.has(id)) continue;
    if (t.once) timers.delete(id);
    t.fn();
    await settle();
  }
}
