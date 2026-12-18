"""The viewer page at its recording size, in a real browser: nothing the projection type size draws runs off screen.

Owner: Rock Lambros.

The talk projects the recorded videos, so the table and the beat label are drawn large. This test loads the real
index.html, style.css and app.js from a local static server with a stubbed /api/rows, in a 1152 by 931 viewport at 1x.
That is the recording toolkit's viewer window: the right slot is 1152 points wide and runs from the visible top at 25
to the caption band's top at 984, a 959 point frame, and its measured title bar takes 28 of them. The rows are the
widest the lab makes: the longest tool names in the replay recordings, the longest reason codes in the lab's policy,
every check word, both signature names, the viewer's own notes and drop reasons, and the longest beat labels.

The lab doesn't depend on Playwright. The test skips where Playwright or its Chromium is absent, and runs in the
recording toolkit's environment:

    ~/acs-recording/.venv-record/bin/python -m pytest -q labs/finbot/viewer/tests/test_projection_fit.py
"""
from __future__ import annotations

import ast
import json
import queue
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from conftest import REPO_ROOT, VIEWER_DIR

sync_api = pytest.importorskip("playwright.sync_api", reason="Playwright is not installed here")

STATIC = VIEWER_DIR / "static"
LAB = REPO_ROOT / "labs" / "finbot"
WIDTH = 1152
HEIGHT = 931
SESSION = "6f1c2a9e-3b7d-4e58-9a21-c4d0b8e7f613"
INSTANCE = "b" * 32
# The beat labels most likely to wrap, with the beat that names each.
LONG_BEATS = {
    "shadow_decision": "Shadow: the Guardian would deny, and the call still runs",
    "digest_mismatch": "Tool changed: digest mismatch, denied",
    "forge_passes_hmac": "A forged decision passes HMAC",
    "forge_fails_mldsa": "A forged decision fails ML-DSA-65",
    "downgrade_refused": "Downgrade refused",
}
METHODS = ["steps/toolCallRequest", "steps/toolCallResult", "steps/sessionStart", "steps/sessionEnd",
           "steps/askPending", "handshake/hello", "model call"]
VERIFY = ["verified", "warning", "failed", "not_checked", "unsigned", "no_answer"]


def recorded_tools() -> list[str]:
    names: set[str] = set()

    def walk(value) -> None:
        if isinstance(value, dict):
            if value.get("type") == "function_call" and isinstance(value.get("name"), str):
                names.add(value["name"])
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for path in sorted((LAB / "replay" / "recordings").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                walk(json.loads(line))
    assert names, "the replay recordings name no tool"
    return sorted(names, key=len, reverse=True)


def policy_codes() -> list[str]:
    codes: set[str] = set()
    for path in sorted((LAB / "policy").glob("*.rego")):
        codes.update(re.findall(r'"([a-z]+(?:_[a-z0-9]+)+)"', path.read_text(encoding="utf-8")))
    assert codes, "the lab policy names no reason code"
    return sorted(codes, key=len, reverse=True)


def model_texts(prefix_or_suffix: str) -> list[str]:
    # The viewer's notes and drop reasons, read from model.py's own constants so a longer one is tested as it lands.
    tree = ast.parse((VIEWER_DIR / "model.py").read_text(encoding="utf-8"))
    out = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if (name.endswith(prefix_or_suffix) or name.startswith(prefix_or_suffix)) and isinstance(
                    node.value, ast.Constant) and isinstance(node.value.value, str):
                out.append(node.value.value)
    assert out, prefix_or_suffix
    return sorted(out, key=len, reverse=True)


def stamp(digit: int) -> str:
    # The page shows the time of day from an ISO stamp and never checks its range, so each digit is tried in every
    # place, since digits differ in width.
    d = str(digit)
    return f"2026-12-09T{d * 2}:{d * 2}:{d * 2}.{d * 3}Z"


def wide_rows(start: int) -> list[dict]:
    tools = recorded_tools()
    codes = policy_codes()
    notes = model_texts("_NOTE")
    rows = []
    for index in range(14):
        rows.append({
            "id": start + index, "seq": start + index, "t": stamp(index % 10), "session_id": SESSION,
            "method": METHODS[index % len(METHODS)], "tool": tools[index % len(tools)],
            "decision": ["modify", "allow", "deny", "ask"][index % 4],
            "applied": "deny" if index % 3 == 0 else None, "conflict": index % 6 == 0,
            "reason_codes": codes[index % len(codes):index % len(codes) + 1 + index % 3],
            "algorithm": "HMAC-SHA256" if index % 2 else "ML-DSA-65", "verify": VERIFY[index % len(VERIFY)],
            "note": notes[index % len(notes)] if index % 2 == 0 else None, "beat": None,
        })
    return rows


def answer(rows: list[dict], next_seq: int, drops: list[dict] | None = None, total: int = 0) -> dict:
    return {"rows": rows, "next": next_seq, "more": False, "no_record": False, "no_record_text": "no ACS record",
            "paint": False, "dropped": drops or [], "dropped_total": total, "paused": None, "instance": INSTANCE}


class Stub:
    """The page's files from disk, and /api/rows answers the test hands over one at a time."""

    def __init__(self) -> None:
        self.answers: queue.Queue = queue.Queue()
        self.idle = answer([], 0)
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path == "/api/rows":
                    try:
                        body = stub.answers.get_nowait()
                        # Later polls repeat the drop state with no rows, as the real server does.
                        stub.idle = {**body, "rows": []}
                    except queue.Empty:
                        body = stub.idle
                    self._send(200, "application/json", json.dumps(body).encode())
                    return
                name = "index.html" if path == "/" else path.removeprefix("/static/")
                files = {p.name: p for p in STATIC.iterdir() if p.is_file()}
                if name not in files:
                    self._send(404, "text/plain", b"not found")
                    return
                kinds = {".html": "text/html", ".css": "text/css", ".js": "text/javascript"}
                self._send(200, kinds.get(files[name].suffix, "application/octet-stream"), files[name].read_bytes())

            def do_POST(self) -> None:  # noqa: N802
                self._send(204, "text/plain", b"")

            def _send(self, status: int, kind: str, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/"

    def __enter__(self) -> "Stub":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


# Measured in the page. A piece is a run of text the browser may not break: a word, cut after each hyphen, where the
# browser may break, and after each underscore, where the page's wbr elements let it. A piece wider than its cell's
# content box would be broken mid-word.
MEASURE = """() => {
  const se = document.scrollingElement;
  const out = { pageScrollWidth: se.scrollWidth, innerWidth, clipped: [], cuts: [], midWord: [] };
  const fits = (el) => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight;
  const probe = (parent, text) => {
    const span = document.createElement("span");
    span.style.cssText = "position:absolute;visibility:hidden;white-space:nowrap";
    span.textContent = text;
    parent.appendChild(span);
    const width = span.getBoundingClientRect().width;
    span.remove();
    return width;
  };
  for (const el of document.querySelectorAll("th, td, td *")) {
    const cs = getComputedStyle(el);
    if (cs.textOverflow === "ellipsis" || cs.overflowX !== "visible" || cs.overflowY !== "visible") {
      out.cuts.push(el.tagName + ": " + el.textContent);
    }
  }
  for (const td of document.querySelectorAll("th, td")) {
    if (!fits(td)) out.clipped.push(td.textContent);
    const cs = getComputedStyle(td);
    const room = td.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    const walker = document.createTreeWalker(td, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      for (const word of node.textContent.split(/\\s+/)) {
        for (const piece of word.split(/(?<=[_-])/)) {
          if (piece && probe(node.parentElement, piece) > room + 0.5) out.midWord.push(piece + " in " + td.textContent);
        }
      }
    }
  }
  const rect = (sel) => document.querySelector(sel).getBoundingClientRect();
  const header = document.querySelector("header");
  const beatEl = document.getElementById("beat");
  const legend = document.getElementById("legend");
  const inside = (inner, outer) => inner.top >= outer.top && inner.bottom <= outer.bottom && inner.left >= outer.left
    && inner.right <= outer.right;
  out.header = {
    fits: fits(header), beatFits: fits(document.getElementById("beat")),
    detailFits: fits(document.getElementById("detail")),
    beatInside: inside(rect("#beat"), rect("header")), detailInside: inside(rect("#detail"), rect("header")),
    height: rect("header").height,
    beatLines: Math.round(rect("#beat").height / parseFloat(getComputedStyle(beatEl).lineHeight)),
  };
  out.legend = {
    fits: fits(legend), onScreen: rect("#legend").bottom <= innerHeight + 0.5 && rect("#legend").right <= innerWidth,
    droppedShown: !document.getElementById("dropped").hidden,
    codeFits: [...legend.querySelectorAll("code")].every((c) => c.getBoundingClientRect().right <= innerWidth),
    height: rect("#legend").height,
  };
  // The signature name is the point of the forge beats, so it stays on one line.
  out.mldsaLines = [...document.querySelectorAll("td")].filter((td) => td.textContent === "ML-DSA-65").map((td) => {
    const range = document.createRange();
    range.selectNodeContents(td);
    return range.getClientRects().length;
  });
  out.band = rect("#legend").top - rect("header").bottom;
  out.fonts = {
    table: getComputedStyle(document.getElementById("log")).fontSize,
    beat: getComputedStyle(document.getElementById("beat")).fontSize,
  };
  return out;
}"""


def check(seen: dict, where: str) -> None:
    assert seen["pageScrollWidth"] <= seen["innerWidth"], (where, "the page scrolls sideways", seen)
    assert seen["clipped"] == [], (where, "cells clip their text", seen["clipped"])
    assert seen["cuts"] == [], (where, "a style cuts text", seen["cuts"])
    assert seen["midWord"] == [], (where, "words break mid-word", seen["midWord"])
    assert all(seen["header"][k] for k in ("fits", "beatFits", "detailFits", "beatInside", "detailInside")), (
        where, seen["header"])
    # One line, so the header stays inside the 150 pixel band the recording's screen audit reads it from.
    assert seen["header"]["beatLines"] == 1, (where, "the beat label wraps", seen["header"])
    assert seen["legend"]["fits"] and seen["legend"]["onScreen"] and seen["legend"]["codeFits"], (where, seen["legend"])
    assert seen["mldsaLines"] and set(seen["mldsaLines"]) == {1}, (where, "ML-DSA-65 wraps", seen["mldsaLines"])


def test_every_column_header_and_legend_fit_at_the_recording_size():
    try:
        with sync_api.sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except sync_api.Error as error:
                pytest.skip(f"Playwright's Chromium is not installed here: {error}")
            try:
                with Stub() as stub:
                    page = browser.new_page(viewport={"width": WIDTH, "height": HEIGHT}, device_scale_factor=1)
                    page.goto(stub.url)
                    rows = wide_rows(1)
                    next_seq = len(rows)
                    stub.answers.put(answer(rows, next_seq))
                    page.wait_for_function(f"document.querySelectorAll('#log tbody').length === {len(rows)}")
                    results = {"rows": page.evaluate(MEASURE)}
                    check(results["rows"], "rows")
                    template = rows[0]
                    for beat, label in LONG_BEATS.items():
                        next_seq += 1
                        painted = {**template, "id": next_seq, "seq": next_seq, "beat": beat,
                                   "note": model_texts("_NOTE")[0]}
                        stub.answers.put(answer([painted], next_seq))
                        page.wait_for_function("(label) => document.getElementById('beat').textContent === label",
                                               arg=label)
                        results[beat] = page.evaluate(MEASURE)
                        check(results[beat], beat)
                    drop = {"t": "2026-12-09T23:59:59.999Z", "session_id": SESSION, "source": "transcript",
                            "why": model_texts("DROP_")[0]}
                    stub.answers.put(answer([], next_seq, [drop], 1))
                    page.wait_for_function("!document.getElementById('dropped').hidden")
                    results["drop"] = page.evaluate(MEASURE)
                    check(results["drop"], "drop")
                    assert results["drop"]["legend"]["droppedShown"] is True
                    print(json.dumps({k: {"fonts": v["fonts"], "header": v["header"]["height"],
                                          "legend": v["legend"]["height"], "band": v["band"],
                                          "scrollWidth": v["pageScrollWidth"]} for k, v in results.items()}))
            finally:
                browser.close()
    except sync_api.Error as error:
        pytest.fail(f"the browser check failed: {error}")
