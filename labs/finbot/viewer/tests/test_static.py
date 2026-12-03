"""Static checks on the page: text only, no motion, large type, nothing from another origin, a label per beat."""
from __future__ import annotations

import re

from beats import BEATS
from conftest import VIEWER_DIR

STATIC = VIEWER_DIR / "static"


def read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_no_inner_html():
    script = read("app.js")
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                   "setTimeout(\"", "setInterval("):
        assert banned not in script, banned
    assert "textContent" in script


def test_no_animation_or_transition():
    style = read("style.css")
    for banned in ("animation", "transition", "@keyframes", "smooth"):
        assert banned not in style, banned
    assert "smooth" not in read("app.js")


def test_root_font_is_large():
    match = re.search(r"html\s*\{[^}]*font-size:\s*(\d+)px", read("style.css"))
    assert match and int(match.group(1)) >= 20


def test_no_external_fetch():
    for name in ("index.html", "app.js", "style.css"):
        text = read(name)
        assert "http://" not in text and "https://" not in text and "//" + "cdn" not in text, name


def test_every_beat_has_a_label():
    script = read("app.js")
    for beat in BEATS:
        assert re.search(rf"\b{beat}:\s*\"[^\"]+\"", script), beat
    # The page indexes beats in A.12 order, the order the paint log's step numbers use.
    listed = re.search(r"const BEATS = \[([^\]]*)\]", script)
    assert listed and [b.strip().strip('"') for b in listed.group(1).split(",") if b.strip()] == list(BEATS)


def test_page_loads_only_its_own_files():
    page = read("index.html")
    assert re.findall(r'(?:src|href)="([^"]+)"', page) == ["/static/style.css", "/static/app.js"]
    assert "<script>" not in page and "style=" not in page


def test_decision_class_comes_from_a_fixed_set():
    # M6: a decision string from a log never becomes part of a class name as it is.
    script = read("app.js")
    assert '"d-" + row.decision' not in script and "'d-' + row.decision" not in script
    assert re.search(r"const DECISION_CLASSES = \{[^}]*allow: \"d-allow\"", script)
    # Round 2 nit: a key such as "constructor" must not reach Object.prototype through a plain lookup.
    assert "Object.hasOwn(DECISION_CLASSES, row.decision)" in script
    assert "Object.hasOwn(VERIFY_WORDS, row.verify)" in script
    assert "row.verify in VERIFY_WORDS" not in script


def test_page_caps_its_rows():
    match = re.search(r"const MAX_DOM_ROWS = (\d+);", read("app.js"))
    assert match and 0 < int(match.group(1)) <= 2000


def test_page_shows_the_applied_decision_beside_the_signed_one():
    script = read("app.js")
    assert "row.applied" in script and "row.conflict" in script


def test_the_page_always_shows_what_verified_covers():
    # Round 2 W1: a legend that is always on screen, not a hover tooltip, says what the mark doesn't cover.
    page = read("index.html")
    legend = re.search(r'<p id="legend"[^>]*>(.*?)</p>', page, re.S)
    assert legend and "title=" not in legend.group(0)
    text = " ".join(legend.group(1).split())
    assert "deleted or reordered entry still reads verified" in text
    assert "lab verify" in text
    assert "position: sticky" in read("style.css").split("#legend")[1].split("}")[0]


def test_the_page_removes_rows_the_server_says_are_gone():
    # Round 3 F1: rows of a deleted, replaced or edited file come once more as gone, and the page drops them.
    script = read("app.js")
    assert "row.gone" in script and ".remove()" in script


def test_the_page_clears_a_beat_whose_row_is_gone_and_names_the_drop():
    # Round 4 minor: the big label never names a row that left, and a drop is said on the page.
    script = read("app.js")
    gone_branch = script.split("if (row.gone) {")[1].split("continue;")[0]
    assert "beatEl.textContent" in gone_branch and "detailEl.textContent" in gone_branch
    assert 'id="dropped"' in read("index.html")
    assert "data.dropped" in script


def test_the_legend_names_the_edit_the_viewer_can_miss():
    # Round 4 I-2b: a write through a memory map moves neither mtime nor ctime on macOS.
    page = " ".join(read("index.html").split())
    assert "memory map" in page


def test_the_drop_line_keeps_the_file_name_apart():
    # M-B: the name sits in its own monospace element, so no name can run on into the sentence around it. A name the
    # server didn't vouch for reads "a transcript file". M-C: the count since the page loaded sits beside it.
    script = read("app.js")
    assert 'createElement("code")' in script
    assert '"a transcript file"' in script
    assert "since this page loaded" in script
    assert '"Rows dropped for session " +' not in script
    assert "code" in read("style.css")


def test_the_page_says_when_checks_are_paused():
    # Final-review R1: one line, written as text, while a poll fails.
    script = read("app.js")
    assert "data.paused" in script and 'id="paused"' in read("index.html")


def test_a_new_server_instance_resets_the_page():
    # Fix round 2, R5: a page open across a viewer restart drops every row and count it holds and reads again from
    # the start. The drop-count heuristic is gone.
    script = read("app.js")
    assert "data.instance" in script
    reset = script.split("if (instance !== data.instance)")[1].split("return")[0]
    for cleared in ("groups.clear()", "paintedBeat.clear()", "lastPainted = null", "dropsAtLoad = null", "next = 0",
                    "caughtUp = false"):
        assert cleared in reset, cleared
    assert "total < dropsAtLoad" not in script


def test_new_row_groups_go_in_above_older_ones():
    # The newest group sits at the top of the table, so a fresh group goes in front of the largest smaller id, and a
    # group with no smaller id goes last.
    script = read("app.js")
    assert "if (id < row.id && (before === null || Number(before.dataset.id) < id)) before = other;" in script
    assert "table.insertBefore(group, before);" in script


def test_the_page_scrolls_to_the_top_for_new_rows_with_the_band_padding_set():
    # Bar Kaduri's review of PR #695: the sticky legend covered the row the header named. The scroll padding is set
    # from the legend's and the header's measured heights before every scroll, and new rows bring the page to the top.
    script = read("app.js")
    at = script.index("if (newest) window.scrollTo(0, 0);")
    before = script[:at]
    assert 'scrollPaddingBottom = `${document.getElementById("legend")' in before
    assert 'scrollPaddingTop = `${document.querySelector("header")' in before
    assert 'scrollIntoView({ block: "end" })' not in script


def test_the_painted_row_is_scrolled_into_the_band_after_the_newest_row():
    # The painted row takes priority over the newest. The band runs from the header's bottom to the legend's top, and
    # the painted group scrolls into it after the top scroll, whether or not a new row was drawn.
    script = read("app.js")
    assert "if (newest || lastPainted)" in script
    newest_at = script.index("if (newest) window.scrollTo(0, 0);")
    painted_at = script.index('lastPainted.scrollIntoView({ block: "nearest" })')
    assert newest_at < painted_at
    between = script[newest_at:painted_at]
    assert 'getElementById("legend")?.getBoundingClientRect().top' in script
    assert "bandTop" in between and "bandBottom" in between


def test_the_table_text_is_sized_for_projection():
    # The talk projects the recording, so the table text is 1.4 times its old 0.85rem. The beat label grows from 1.9rem
    # only as far as the longest label still fits on one line.
    style = read("style.css")
    assert re.search(r"\ntable \{[^}]*font-size: 1\.19rem;", style)
    assert re.search(r"\ntd\.note \{[^}]*font-size: 1\.12rem;", style)
    assert re.search(r"\n\.applied \{[^}]*font-size: 1\.05rem;", style)
    assert re.search(r"\n\.beat \{[^}]*font-size: 2rem;", style)
