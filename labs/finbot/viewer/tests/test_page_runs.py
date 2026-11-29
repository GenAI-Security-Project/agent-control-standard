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
    assert seen["onA"] == [["echo", "allow", "verified"], ["rm", "deny", "verified"]]
    assert seen["onB"] == [["rm", "DENY", "failed"]]


def test_the_harness_catches_a_page_without_the_reset():
    # The same run with the instance check taken out keeps server A's verified marks, the stale view R5 fixed.
    seen = run("--without-reset")
    assert seen["onB"] == [["echo", "allow", "verified"], ["rm", "deny", "verified"]]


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


def test_a_painted_row_with_newer_rows_below_it_stays_in_view():
    # Bar Kaduri's review of PR #695: newer rows that paint no beat sat below the painted row, the newest scroll
    # pushed the painted row under the sticky header, and the header still named it.
    seen = run_band()["newerBelow"]
    assert seen["headerNames"] == "Ask: the call waits for a human approver"
    assert seen["paintedInBand"] is True


def test_a_paint_change_without_a_new_row_scrolls_to_the_painted_row():
    seen = run_band()["noNewRow"]
    assert seen["headerNames"] == "Ask resolved"
    assert seen["paintedInBand"] is True


def test_the_newest_row_stays_above_the_legend_while_the_painted_row_is_in_view():
    seen = run_band()["inView"]
    assert seen["headerNames"] == "Deny: the call never runs"
    assert seen["paintedInBand"] is True
    assert seen["newestBottom"] == 500
