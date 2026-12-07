"""Tests for the board reconcile alarm: tools/board_alarm.py and its job in board-reconcile.yml."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from board_alarm import AlarmError, alarm_body, last_alarm, sound  # noqa: E402

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "board-reconcile.yml"
LEADS = ["rocklambros", "afogel", "bar-capsule"]
RUN = "https://github.com/GenAI-Security-Project/agent-control-standard/actions/runs/123"


def bot_comment(state, marker="acs-board-alarm", login="github-actions[bot]"):
    return {"user": {"login": login}, "body": f"<!-- {marker}: {state} -->\nText."}


class FakeGh:
    """Records every gh call. Comments come back as one slurped page."""

    def __init__(self, comments=(), fail=()):
        self.comments = list(comments)
        self.fail = set(fail)
        self.calls: list[list[str]] = []

    def __call__(self, args):
        self.calls.append(args)
        verb = args[2] if len(args) > 2 and args[1] == "-X" else "GET"
        if verb in self.fail:
            return 1, "", "HTTP 403"
        if verb == "POST":
            body = next(a for a in args if a.startswith("body="))[5:]
            self.comments.append({"user": {"login": "github-actions[bot]"}, "body": body})
        if verb == "GET":
            return 0, json.dumps([self.comments]), ""
        return 0, "{}", ""

    def posted(self):
        return [next(a for a in c if a.startswith("body="))[5:] for c in self.calls if "POST" in c]


def test_last_alarm_reads_only_the_bots_board_marker():
    assert last_alarm([]) is None
    assert last_alarm([bot_comment("failing"), bot_comment("passing")]) == "passing"
    assert last_alarm([bot_comment("failing"), bot_comment("passing", login="attacker")]) == "failing"
    # The roadmap monitor comments on the same issue. Its marker must not move this alarm.
    assert last_alarm([bot_comment("failing"), bot_comment("passing", marker="acs-roadmap-alarm")]) == "failing"


def test_first_failure_mentions_every_lead_and_links_the_run():
    gh = FakeGh()
    assert sound(gh, "209", True, RUN, LEADS) == ["failing"]
    assert [c[2] for c in gh.calls if c[1] == "-X"] == ["DELETE", "POST", "PUT"]
    body = gh.posted()[0]
    assert body.startswith("<!-- acs-board-alarm: failing -->")
    assert "@rocklambros @afogel @bar-capsule" in body and RUN in body


def test_repeated_failure_posts_nothing():
    gh = FakeGh(comments=[bot_comment("failing")])
    assert sound(gh, "209", True, RUN, LEADS) == [] and gh.posted() == []


def test_recovery_posts_once_without_mentions():
    gh = FakeGh(comments=[bot_comment("failing")])
    assert sound(gh, "209", False, RUN, LEADS) == ["passing"]
    assert "@" not in gh.posted()[0].split("-->", 1)[1]
    assert sound(gh, "209", False, RUN, LEADS) == []


def test_a_first_passing_run_posts_nothing():
    gh = FakeGh()
    assert sound(gh, "209", False, RUN, LEADS) == [] and gh.posted() == []


def test_a_failed_comment_raises():
    with pytest.raises(AlarmError):
        sound(FakeGh(fail={"POST"}), "209", True, RUN, LEADS)


def test_alarm_body_refuses_a_run_link_it_did_not_build():
    with pytest.raises(ValueError):
        alarm_body("failing", "https://example.com/@everyone", LEADS)


def run_main(monkeypatch, env, gh):
    import board_alarm
    for name in ("RECONCILE_RESULT", "ROADMAP_HEALTH_ISSUE", "RUN_URL"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(board_alarm, "_gh", gh)
    return board_alarm.main()


def test_main_alarms_on_a_failed_reconcile_with_the_real_project_leads(monkeypatch):
    gh = FakeGh()
    assert run_main(monkeypatch, {"RECONCILE_RESULT": "failure", "ROADMAP_HEALTH_ISSUE": "209", "RUN_URL": RUN}, gh) == 0
    assert "@rocklambros @afogel @bar-capsule" in gh.posted()[0]


def test_main_treats_a_cancelled_or_timed_out_reconcile_as_failing(monkeypatch):
    gh = FakeGh()
    assert run_main(monkeypatch, {"RECONCILE_RESULT": "cancelled", "ROADMAP_HEALTH_ISSUE": "209", "RUN_URL": RUN}, gh) == 0
    assert gh.posted()[0].startswith("<!-- acs-board-alarm: failing -->")


def test_main_fails_when_it_cannot_alarm(monkeypatch):
    assert run_main(monkeypatch, {"RECONCILE_RESULT": "failure", "RUN_URL": RUN}, FakeGh()) == 1
    assert run_main(monkeypatch, {"RECONCILE_RESULT": "failure", "ROADMAP_HEALTH_ISSUE": "209", "RUN_URL": RUN}, FakeGh(fail={"POST"})) == 1


def test_the_workflow_alarms_after_every_applying_run_with_a_narrow_token():
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    alarm = jobs["alarm"]
    assert alarm["needs"] == "reconcile"
    assert alarm["if"].startswith("always()")
    assert alarm["permissions"] == {"contents": "read", "issues": "write"}
    assert "environment" not in alarm
    step = alarm["steps"][-1]
    assert step["run"] == "python3 -I -S tools/board_alarm.py"
    assert step["env"]["RECONCILE_RESULT"] == "${{ needs.reconcile.result }}"
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
