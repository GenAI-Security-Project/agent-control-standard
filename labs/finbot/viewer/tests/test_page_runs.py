"""The page's real app.js, run against a stub DOM and a scripted server (final review R11).

The repository's tooling already requires bun, for the reference implementations' CI, so the test runs the harness
under bun, or node when bun is absent. With neither on the machine it skips, and test_static's source-text check of
the reset still stands.
"""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from conftest import VIEWER_DIR

HARNESS = VIEWER_DIR / "tests" / "page_harness.mjs"
APP = VIEWER_DIR / "static" / "app.js"


def runtime() -> list[str]:
    bun = shutil.which("bun")
    if bun:
        # --no-install keeps bun from fetching anything a bare import names.
        return [bun, "--no-install"]
    node = shutil.which("node")
    if node:
        return [node]
    pytest.skip("neither bun nor node is installed, so the page can't be run here")


def run(*extra: str) -> dict:
    done = subprocess.run([*runtime(), str(HARNESS), str(APP), *extra], capture_output=True, text=True, timeout=60,
                          cwd=HARNESS.parent, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_an_open_page_shows_the_restarted_servers_marks():
    # Server B holds one row under a new id, so only that row may be on the page (final review R13).
    seen = run()
    # The page draws the newest row at the top.
    assert seen["onA"] == [["rm", "deny", "verified"], ["echo", "allow", "verified"]]
    assert seen["onB"] == [["rm", "DENY", "failed"]]


def test_the_harness_catches_a_page_without_the_reset():
    # The same run with the instance check taken out keeps server A's verified marks, the stale view R5 fixed.
    seen = run("--without-reset")
    assert seen["onB"] == [["rm", "deny", "verified"], ["echo", "allow", "verified"]]


def test_the_harness_catches_a_reset_that_keeps_the_old_rows():
    # Review m-1: a reset that redraws but keeps A's rows still shows A's verified marks beside B's row.
    seen = run("--keep-rows")
    assert ["rm", "deny", "verified"] in seen["onB"]
    assert seen["onB"] != [["rm", "DENY", "failed"]]


HOLD_HARNESS = VIEWER_DIR / "tests" / "beat_hold_harness.mjs"


def run_hold(*extra: str) -> dict:
    done = subprocess.run([*runtime(), str(HOLD_HARNESS), str(APP), *extra], capture_output=True, text=True,
                          timeout=60, cwd=HOLD_HARNESS.parent, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_an_ask_keeps_the_headline_through_a_burst_of_routine_beats():
    # A handshake and a first allow from other sessions arrive in the same poll as the ask. The ask stays up until
    # its hold ends, and a later routine beat then takes the headline.
    seen = run_hold()
    assert seen["afterBurst"] == "Ask: the call waits for a human approver"
    assert seen["afterHold"] == "Allow: the Guardian lets the call through"


def test_the_harness_catches_a_page_without_the_hold():
    seen = run_hold("--without-hold")
    assert seen["afterBurst"] == "Allow: the Guardian lets the call through"


BAND_HARNESS = VIEWER_DIR / "tests" / "scroll_band_harness.mjs"


def run_band() -> dict:
    done = subprocess.run([*runtime(), str(BAND_HARNESS), str(APP)], capture_output=True, text=True, timeout=60,
                          cwd=BAND_HARNESS.parent, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_new_rows_go_in_at_the_top_newest_first():
    # The newest row group sits directly under the column headings, so the burned captions at the bottom of a video
    # never cover it, and older groups follow below it.
    seen = run_band()["newerAbove"]
    assert seen["order"] == list(range(12, 0, -1))


def test_a_painted_row_pushed_down_by_newer_rows_stays_in_view():
    # Bar Kaduri's review of PR #695 found the header naming a row the screen hid. Newer rows that paint no beat now
    # go in above the painted row and push it toward the legend, so the painted row wins over the top of the table.
    seen = run_band()["newerAbove"]
    assert seen["headerNames"] == "Ask: the call waits for a human approver"
    assert seen["paintedInBand"] is True
    assert seen["scrollY"] > 0


def test_a_paint_change_without_a_new_row_scrolls_to_the_painted_row():
    seen = run_band()["noNewRow"]
    assert seen["headerNames"] == "Ask resolved"
    assert seen["paintedInBand"] is True


def test_the_newest_row_sits_at_the_top_of_the_band_while_the_painted_row_is_in_view():
    seen = run_band()["inView"]
    assert seen["headerNames"] == "Deny: the call never runs"
    assert seen["paintedInBand"] is True
    assert seen["scrollY"] == 0
    assert seen["newestTop"] == 100


def test_a_group_keeps_its_note_row_under_its_own_row_and_a_late_row_goes_below():
    seen = run_band()["grouping"]
    assert seen["order"] == [15, 14, 13, 12]
    assert seen["noteGroupRows"] == 2
    assert seen["firstRowCells"] == 7
    assert seen["secondRowClass"] == "note"


def test_the_oldest_rows_leave_from_the_bottom_past_the_cap():
    seen = run_band()["trimmed"]
    assert seen["count"] == 1000
    assert seen["top"] == 1005
    assert seen["bottom"] == 6
    assert seen["oldestGone"] is True
    assert seen["descending"] is True
    assert seen["headerNames"] == "Deny: the call never runs"
    assert seen["paintedInBand"] is True
