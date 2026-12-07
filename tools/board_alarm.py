#!/usr/bin/env python3
"""Tell the project leads when the board reconcile fails, and again when it recovers.

Version 1.0. Owner: ACS project leads.

A failed scheduled run emails only whoever last edited the workflow's cron line, and that
email is easy to miss. The board reconcile failed every night from 2026-11-17 to 2026-12-03
without anyone noticing, because the board had grown past the reconciler's fetch limit. So
after every run that applies, board-reconcile.yml runs this, and it comments on the roadmap
health issue when the result changes: once with an @mention of every project lead when the
reconcile starts failing, and once without mentions when it passes again.

It uses the roadmap monitor's way of commenting on that issue (unlock, comment, relock) and
its own marker, so the two alarms never read each other's state. The comment holds fixed
text and a run link this script checks. Nothing fetched reaches it.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

import roadmap_model as model  # noqa: E402
from monitor_roadmap import AlarmError, _call, _gh, _issue_number, project_lead_logins  # noqa: E402

ALARM = re.compile(r"<!-- acs-board-alarm: (failing|passing) -->")
# The run link is built by the workflow from github.server_url, the repository and the run
# id. Anything else is refused, so the comment can never carry text from outside.
RUN_URL = re.compile(rf"^https://github\.com/{re.escape(model.REPO)}/actions/runs/[0-9]+$")


def last_alarm(comments: list) -> str | None:
    """The state in the bot's most recent board alarm comment. Anyone else's marker is ignored."""
    state = None
    for comment in comments:
        if not isinstance(comment, dict) or (comment.get("user") or {}).get("login") != model.BOT_LOGIN:
            continue
        match = ALARM.search(comment.get("body") or "")
        if match:
            state = match.group(1)
    return state


def alarm_body(state: str, run_url: str, leads: list[str]) -> str:
    if not RUN_URL.fullmatch(run_url):
        raise ValueError("the run link is not this repository's Actions run")
    marker = f"<!-- acs-board-alarm: {state} -->"
    if state == "failing":
        mentions = " ".join(f"@{login}" for login in leads)
        return (
            f"{marker}\n{mentions} The project board reconcile started failing, so the board "
            f"no longer matches the repository. The run log says why: {run_url}"
        )
    return f"{marker}\nThe project board reconcile passes again: {run_url}"


def post(gh, number: str, state: str, run_url: str, leads: list[str]) -> None:
    """Unlock, comment, relock, as the roadmap monitor does. The nightly sweep locks the health
    issue, and GitHub refuses a comment on a locked issue even from the Actions token."""
    base = f"repos/{model.REPO}/issues/{number}"
    gh(["api", "-X", "DELETE", f"{base}/lock"])
    _call(gh, ["api", "-X", "POST", f"{base}/comments", "-f", f"body={alarm_body(state, run_url, leads)}"], "commenting on the health issue")
    code, _out, _err = gh(["api", "-X", "PUT", f"{base}/lock", "-f", "lock_reason=resolved"])
    if code != 0:
        print("::warning::Could not relock the health issue. The next sweep relocks it.")


def sound(gh, number: str, failing: bool, run_url: str, leads: list[str]) -> list[str]:
    """Comment only when the result differs from the last board alarm. Returns the states posted.

    With no earlier board alarm the last state reads as passing, so a first passing run posts
    nothing and a first failing run posts the alarm.
    """
    pages = json.loads(_call(
        gh, ["api", "--paginate", "--slurp", f"repos/{model.REPO}/issues/{number}/comments?per_page=100"],
        "reading the health issue comments",
    ))
    flat = [comment for page in pages if isinstance(page, list) for comment in page]
    current = "failing" if failing else "passing"
    if (last_alarm(flat) or "passing") == current:
        return []
    post(gh, number, current, run_url, leads)
    return [current]


def main() -> int:
    env = dict(os.environ)
    # needs.reconcile.result: success, failure, cancelled or skipped. A cancelled run (for
    # example a timeout) left the board unreconciled too, so only success counts as passing.
    failing = env.get("RECONCILE_RESULT") != "success"
    number = _issue_number(env.get("ROADMAP_HEALTH_ISSUE", ""))
    if number is None:
        print("::error::ROADMAP_HEALTH_ISSUE is not set, so the board alarm cannot comment.")
        return 1
    try:
        leads = project_lead_logins(Path(__file__).resolve().parents[1])
        posted = sound(_gh, number, failing, env.get("RUN_URL", ""), leads)
    except AlarmError as exc:
        print(f"::error::The board alarm did not post: {exc}.")
        return 1
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print(f"::error::The board alarm did not post: {type(exc).__name__}.")
        return 1
    for state in posted:
        print(f"board alarm: posted the {state} comment")
    if not posted:
        print(f"board alarm: no change, the reconcile is still {'failing' if failing else 'passing'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
