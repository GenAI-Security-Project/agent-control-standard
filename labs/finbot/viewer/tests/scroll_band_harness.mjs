// Runs the viewer page's real app.js against a stub DOM with a fake layout, to check which rows stay visible after
// each poll. Owner: Rock Lambros.
//
//   bun --no-install scroll_band_harness.mjs <app.js>
//
// The page is 100 px of sticky header, then one 50 px row group per row, newest at the top, in a 600 px window with a
// 100 px sticky header and a 100 px sticky legend, so the visible band runs from 100 to 500. scrollIntoView follows the
// browser rules for block "start", "end" and "nearest" with the scroll padding the page sets, and scrollTo sets the
// scroll offset. Five scenarios print one JSON object: a painted row pushed down by newer rows above it, a paint change
// with no new row, a painted row already in the band, a group with a note row beside a late row, and the trim of the
// oldest rows past MAX_DOM_ROWS.
// Only node: builtins, so nothing is fetched or installed.
import fs from "node:fs";
import vm from "node:vm";

const src = fs.readFileSync(process.argv[2], "utf8");

const HEADER = 100;
const LEGEND = 100;
const WINDOW = 600;
const ROW = 50;
const state = { scrollY: 0, padTop: 0, padBottom: 0 };

class El {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.parent = null;
    this.dataset = {};
    this.hidden = false;
    this.className = "";
    this.colSpan = 1;
    this.own = "";
    this.classList = { toggle() {}, add() {}, remove() {} };
  }
  set textContent(value) { this.own = String(value); this.children = []; }
  get textContent() { return this.own + this.children.map((c) => c.textContent).join(""); }
  appendChild(child) { child.parent = this; this.children.push(child); return child; }
  insertBefore(child, before) {
    child.parent = this;
    const at = before ? this.children.indexOf(before) : -1;
    if (at < 0) this.children.push(child); else this.children.splice(at, 0, child);
    return child;
  }
  replaceChildren(...children) { this.children = []; children.forEach((c) => this.appendChild(c)); }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); }
  docTop() { return HEADER + ROW * this.parent.children.indexOf(this); }
  getBoundingClientRect() {
    const top = this.docTop() - state.scrollY;
    return { top, bottom: top + ROW };
  }
  scrollIntoView({ block }) {
    const top = this.docTop();
    const bandTop = state.scrollY + state.padTop;
    const bandBottom = state.scrollY + WINDOW - state.padBottom;
    let next = state.scrollY;
    if (block === "end") next = top + ROW - (WINDOW - state.padBottom);
    else if (block === "start") next = top - state.padTop;
    else if (top < bandTop) next = top - state.padTop;
    else if (top + ROW > bandBottom) next = top + ROW - (WINDOW - state.padBottom);
    state.scrollY = Math.max(0, next);
  }
}

const ids = {};
for (const id of ["log", "beat", "detail", "empty", "status", "dropped", "paused"]) ids[id] = new El("div");
ids.beat.own = "Waiting for the first decision";
const header = { offsetHeight: HEADER, getBoundingClientRect: () => ({ top: 0, bottom: HEADER }) };
const legend = { offsetHeight: LEGEND, getBoundingClientRect: () => ({ top: WINDOW - LEGEND, bottom: WINDOW }) };
ids.legend = legend;
const documentElement = { style: {
  set scrollPaddingTop(v) { state.padTop = parseFloat(v); },
  set scrollPaddingBottom(v) { state.padBottom = parseFloat(v); },
} };
const document = {
  documentElement,
  getElementById: (id) => ids[id],
  querySelector: (sel) => (sel === "header" ? header : null),
  createElement: (tag) => new El(tag),
  createTextNode: (text) => { const node = new El("#text"); node.own = String(text); return node; },
};
const window = { innerHeight: WINDOW, scrollTo: (x, y) => { state.scrollY = Math.max(0, y); } };

const row = (id, beat, note = null) => ({
  id, seq: id, t: "2026-12-09T10:00:00.000Z", session_id: "11111111-1111-4111-8111-111111111111",
  method: "steps/toolCallRequest", tool: "echo", decision: "allow", applied: null, conflict: false,
  reason_codes: [], algorithm: "ML-DSA-65", verify: "verified", note, beat,
});

let batch = [];
let last = 0;
async function fetch() {
  const rows = batch;
  batch = [];
  return {
    ok: true,
    status: 200,
    json: async () => ({
      rows, next: last, more: false, no_record: false, no_record_text: "no ACS record", paint: false,
      dropped: [], dropped_total: 0, paused: null, instance: "a".repeat(32),
    }),
  };
}

const timers = [];
const context = { document, window, fetch, setTimeout: (fn) => timers.push(fn), console, URL, Number, Array, Object,
  Set, Date };
vm.createContext(context);
vm.runInContext(src, context);

const settle = async () => { for (let i = 0; i < 8; i += 1) await new Promise((r) => setImmediate(r)); };
const tick = async () => { await settle(); const next = timers.shift(); if (next) next(); await settle(); };
const inBand = (group) => {
  const rect = group.getBoundingClientRect();
  return rect.top >= HEADER && rect.bottom <= WINDOW - LEGEND;
};
const serve = (rows) => { batch = rows; last = Math.max(last, ...rows.map((r) => r.id)); };

await tick();
const order = () => ids.log.children.map((group) => Number(group.dataset.id));
const indexOf = (id) => order().indexOf(id);
const groupOf = (id) => ids.log.children[indexOf(id)];

// One: row 1 paints a beat, and eleven newer rows with no beat follow it in the same poll. They are drawn above it, so
// they push it down under the legend.
serve([row(1, "ask_pending"), ...Array.from({ length: 11 }, (_, i) => row(i + 2, null))]);
await tick();
const newerAbove = {
  scrollY: state.scrollY, paintedInBand: inBand(groupOf(1)), headerNames: ids.beat.textContent, order: order(),
};

// Two: the page sits at the top, and row 1 changes to a new beat with no new row drawn.
state.scrollY = 0;
serve([row(1, "ask_resolved")]);
await tick();
const noNewRow = { scrollY: state.scrollY, paintedInBand: inBand(groupOf(1)), headerNames: ids.beat.textContent };

// Three: row 10 paints and row 13 arrives with no beat. Row 10 sits in the band with the page at the top, so the
// newest row stays at the top of the band.
serve([row(10, "deny"), row(13, null)]);
await tick();
const inView = {
  scrollY: state.scrollY, paintedInBand: inBand(groupOf(10)), newestTop: groupOf(13).getBoundingClientRect().top,
  headerNames: ids.beat.textContent,
};

// Four: row 15 carries a note, and row 14 comes after it in the same answer. Row 14 goes under row 15, and row 15's
// note row stays under its own row.
serve([row(15, null, "replay miss: recorded neutral reply"), row(14, null)]);
await tick();
const withNote = groupOf(15);
const grouping = {
  order: order().slice(0, 4),
  noteGroupRows: withNote.children.length,
  firstRowCells: withNote.children[0].children.length,
  secondRowClass: withNote.children[1].children[0].className,
};

// Five: 990 more rows take the table past MAX_DOM_ROWS, so the five oldest leave from the bottom. Row 10 still holds
// the paint, and it now sits far below the band.
serve(Array.from({ length: 990 }, (_, i) => row(i + 16, null)));
await tick();
const kept = order();
const trimmed = {
  count: kept.length, top: kept[0], bottom: kept[kept.length - 1],
  oldestGone: [1, 2, 3, 4, 5].every((id) => !kept.includes(id)),
  descending: kept.every((id, i) => i === 0 || kept[i - 1] > id),
  paintedInBand: inBand(groupOf(10)), headerNames: ids.beat.textContent,
};

process.stdout.write(JSON.stringify({ newerAbove, noNewRow, inView, grouping, trimmed }) + "\n");
