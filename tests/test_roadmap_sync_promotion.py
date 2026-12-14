"""Tests for the health issue's promotion and bypass sections.

Both read git history, so each case builds a small repository shaped like this one: squash
merges on integration, promotion by merge commit on main, and a sync from main that lands
on integration as a squash.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import fetch_roadmap  # noqa: E402
from roadmap_sync import (  # noqa: E402
    PROMOTION_BODY,
    PROMOTION_TITLE,
    SyncError,
    promotion_pending,
    render_health,
)

GIT = shutil.which("git") or "/usr/bin/git"
OPEN_PROMOTION = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "open-promotion.yml"


class Repo:
    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str, when: str = "2026-10-01T12:00:00Z") -> str:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.root), "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
        return subprocess.run([GIT, *args], cwd=self.root, env=env, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, name: str, text: str, message: str, when: str = "2026-10-01T12:00:00Z") -> str:
        (self.root / name).write_text(text, encoding="utf-8")
        self.git("add", name)
        self.git("commit", "-q", "-m", message, when=when)
        return self.git("rev-parse", "HEAD")

    def publish(self) -> None:
        for branch in ("main", "integration"):
            self.git("update-ref", f"refs/remotes/origin/{branch}", branch)

    def runner(self):
        return fetch_roadmap._git_runner(GIT, str(self.root))


@pytest.fixture
def repo(tmp_path) -> Repo:
    made = Repo(tmp_path / "repo")
    made.commit("README.md", "base\n", "Base", when="2026-09-01T00:00:00Z")
    made.git("branch", "integration")
    return made


def test_nothing_ahead_is_not_pending(repo):
    repo.publish()
    assert promotion_pending(repo.runner()) is None


def test_integration_work_is_pending_from_its_oldest_commit(repo):
    repo.git("checkout", "-q", "integration")
    repo.commit("spec.md", "one\n", "Add one (#12)", when="2026-09-28T09:00:00Z")
    repo.commit("spec.md", "two\n", "Add two (#13)", when="2026-10-02T09:00:00Z")
    repo.publish()
    assert promotion_pending(repo.runner()) == ("2026-09-28", 2)


def test_content_already_on_main_is_still_pending_until_its_commits_land(repo):
    """A single pull request promotion copies content to main without the commit, and
    delivery is counted by ancestry, so the full promotion is still owed."""
    repo.git("checkout", "-q", "integration")
    repo.commit("docs.md", "fixed\n", "Fix a typo (#40)", when="2026-10-01T00:00:00Z")
    repo.git("checkout", "-q", "main")
    repo.commit("docs.md", "fixed\n", "Promote PR #40: Fix a typo")
    repo.publish()
    assert promotion_pending(repo.runner()) == ("2026-10-01", 1)


def test_conflicting_integration_work_is_pending(repo):
    repo.commit("spec.md", "main\n", "Main change (#50)")
    repo.git("checkout", "-q", "integration")
    repo.commit("spec.md", "integration\n", "Integration change (#51)", when="2026-09-30T00:00:00Z")
    repo.publish()
    assert promotion_pending(repo.runner()) == ("2026-09-30", 1)


def test_unreadable_history_raises_sync_error(tmp_path):
    with pytest.raises(SyncError):
        promotion_pending(fetch_roadmap._git_runner(GIT, str(tmp_path)))


def health(report: dict) -> str:
    return render_health(report, "ok", "2026-10-04T04:10:00Z", "1", [])


def test_promotion_line_names_an_open_pull_request():
    body = health({"promotion": ["2026-09-28", 2, 210]})
    assert "Promotion pending since 2026-09-28." in body
    assert "Promotion pull request #210 is open." in body and "gh pr create" not in body


def test_promotion_command_uses_the_open_promotion_title_and_body():
    body = health({"promotion": ["2026-09-28", 2, None]})
    expected = (
        f"gh pr create --repo GenAI-Security-Project/agent-control-standard --base main --head integration "
        f"--title '{PROMOTION_TITLE}' --body '{PROMOTION_BODY.format(ahead=2)}'"
    )
    assert expected in body
    run = yaml.safe_load(OPEN_PROMOTION.read_text(encoding="utf-8"))["jobs"]["promote"]["steps"][1]["run"]
    assert f'--title "{PROMOTION_TITLE}"' in run
    workflow_body = re.search(r'--body "(.*)"', run).group(1)
    assert workflow_body.replace("\\$", "$").replace("${AHEAD}", "{ahead}") == PROMOTION_BODY


def test_open_promotion_runs_on_dispatch_only():
    # PyYAML reads the key `on` as the boolean True.
    assert yaml.safe_load(OPEN_PROMOTION.read_text(encoding="utf-8"))[True] == {"workflow_dispatch": None}



# --- Bypasses -------------------------------------------------------------------------

from datetime import date  # noqa: E402

from roadmap_sync import SyncError, bypasses  # noqa: E402


class FakeGitHub:
    """Answers the bypass reads from a table. Pulls carry number, base, merged_at, reviews, and files."""

    def __init__(self, pulls: list[dict], commit_pulls: dict[str, list], authors: dict[str, str | None]):
        self.pulls, self.commit_pulls, self.authors = pulls, commit_pulls, authors
        self.access = {"lead": "write", "owner": "admin", "outsider": "read"}
        self.access_reads: list[str] = []

    def closed(self, path: str) -> list[dict]:
        base = re.search(r"base=(\w+)", path).group(1)
        return [p for p in self.pulls if p["base"] == base]

    def get(self, path: str):
        if "/pulls?state=closed" in path:
            return self.closed(path)[:100]  # one page, as the REST call returns
        if path.endswith("/permission"):
            login = path.split("/")[-2]
            self.access_reads.append(login)
            if login not in self.access:
                raise SyncError(f"{path} failed")
            return {"permission": self.access[login]}
        if path.endswith("/pulls"):
            return self.commit_pulls.get(path.split("/")[-2], [])
        oid = path.rsplit("/", 1)[1]
        login = self.authors.get(oid)
        return {"author": {"login": login} if login else None}

    def paginate(self, path: str):
        if "/pulls?state=closed" in path:
            return self.closed(path)
        number = int(re.search(r"/pulls/(\d+)/", path).group(1))
        pull = next(p for p in self.pulls if p["number"] == number)
        if "/reviews" in path:
            # A bare state is a review by the lead, and a pair names the reviewer.
            pairs = [(entry, "lead") if isinstance(entry, str) else entry for entry in pull["reviews"]]
            return [{"state": state, "user": {"login": login}} for state, login in pairs]
        return [{"filename": name} for name in pull["files"]]


def pull(number, base, merged_at, reviews=(), files=("docs/a.md",)):
    return {"number": number, "base": base, "merged_at": merged_at, "reviews": list(reviews), "files": list(files)}


def test_bypasses_count_unapproved_merges_and_flag_roster_changes(repo):
    repo.publish()
    gh = FakeGitHub(
        pulls=[
            pull(1, "integration", "2026-10-03T00:00:00Z", reviews=["APPROVED"]),
            pull(2, "integration", "2026-10-03T00:00:00Z", reviews=["COMMENTED"]),
            pull(3, "main", "2026-10-02T00:00:00Z", files=["GOVERNANCE.md"]),
            pull(4, "integration", "2026-10-01T00:00:00Z", files=["tools/closing_choice.py"]),
            pull(5, "integration", "2026-09-01T00:00:00Z", files=["GOVERNANCE.md"]),
            pull(6, "integration", None, files=["GOVERNANCE.md"]),
        ],
        commit_pulls={}, authors={},
    )
    found = bypasses(gh, lambda args: (0, ""), date(2026, 10, 4))
    assert found == [["count", 3], ["pull", 4, "integration"], ["pull", 3, "main"]]


def test_an_approval_without_write_access_does_not_hide_an_admin_merge(repo):
    repo.publish()
    gh = FakeGitHub(
        pulls=[
            pull(1, "integration", "2026-10-03T00:00:00Z", reviews=[("APPROVED", "outsider")], files=["GOVERNANCE.md"]),
            pull(2, "integration", "2026-10-03T00:00:00Z", reviews=[("APPROVED", "owner")], files=["GOVERNANCE.md"]),
        ],
        commit_pulls={}, authors={},
    )
    assert bypasses(gh, lambda args: (0, ""), date(2026, 10, 4)) == [["count", 1], ["pull", 1, "integration"]]


def test_only_a_reviewers_standing_review_counts(repo):
    repo.publish()
    gh = FakeGitHub(
        pulls=[
            pull(1, "integration", "2026-10-03T00:00:00Z", reviews=["APPROVED", "CHANGES_REQUESTED"]),
            pull(2, "integration", "2026-10-03T00:00:00Z", reviews=["APPROVED", "COMMENTED"]),
            pull(3, "integration", "2026-10-03T00:00:00Z", reviews=["APPROVED", "DISMISSED"]),
        ],
        commit_pulls={}, authors={},
    )
    assert bypasses(gh, lambda args: (0, ""), date(2026, 10, 4)) == [["count", 2]]


def test_a_bot_or_ghost_approval_is_not_looked_up_and_does_not_count(repo):
    repo.publish()
    gh = FakeGitHub(
        pulls=[pull(1, "integration", "2026-10-03T00:00:00Z", reviews=[("APPROVED", "app[bot]"), ("APPROVED", None)])],
        commit_pulls={}, authors={},
    )
    assert bypasses(gh, lambda args: (0, ""), date(2026, 10, 4)) == [["count", 1]]
    assert gh.access_reads == []


def test_each_reviewers_access_is_read_once(repo):
    repo.publish()
    gh = FakeGitHub(
        pulls=[pull(n, "integration", "2026-10-03T00:00:00Z", reviews=[("APPROVED", "outsider")]) for n in (1, 2)],
        commit_pulls={}, authors={},
    )
    bypasses(gh, lambda args: (0, ""), date(2026, 10, 4))
    assert gh.access_reads == ["outsider"]


def test_an_unreadable_access_level_fails_the_section_rather_than_passing_the_merge(repo):
    repo.publish()
    gh = FakeGitHub(
        pulls=[pull(1, "integration", "2026-10-03T00:00:00Z", reviews=[("APPROVED", "gone")])],
        commit_pulls={}, authors={},
    )
    with pytest.raises(SyncError):
        bypasses(gh, lambda args: (0, ""), date(2026, 10, 4))


def test_bypasses_read_past_the_first_page(repo):
    repo.publish()
    newer = [pull(n, "integration", "2026-09-01T00:00:00Z") for n in range(1, 101)]
    gh = FakeGitHub(pulls=[*newer, pull(101, "integration", "2026-10-03T00:00:00Z")], commit_pulls={}, authors={})
    assert bypasses(gh, lambda args: (0, ""), date(2026, 10, 4)) == [["count", 1]]


def test_direct_pushes_are_listed_with_a_checked_login(repo):
    pushed = repo.commit("x.md", "x\n", "Pushed straight to main", when="2026-10-03T00:00:00Z")
    merged = repo.commit("y.md", "y\n", "Merge pull request #9", when="2026-10-03T01:00:00Z")
    repo.git("checkout", "-q", "integration")
    odd = repo.commit("z.md", "z\n", "Pushed by a bot", when="2026-10-03T02:00:00Z")
    repo.publish()
    gh = FakeGitHub(pulls=[], commit_pulls={merged: [{"number": 9}]},
                    authors={pushed: "rocklambros", odd: "evil\n::error::x"})
    found = bypasses(gh, repo.runner(), date(2026, 10, 4))
    assert found == [["count", 0], ["push", "main", "rocklambros"], ["push", "integration", None]]
    body = health({"bypasses": found})
    assert "- Direct push to `main` by `rocklambros`." in body
    assert "- Direct push to `integration` by an account this report does not name." in body
    assert "::error::" not in body


def test_a_quiet_week_reports_none(repo):
    repo.publish()
    gh = FakeGitHub(pulls=[], commit_pulls={}, authors={})
    assert bypasses(gh, repo.runner(), date(2030, 1, 1)) == []
    assert "## Bypasses\n\nMerges into" in health({"bypasses": []})


def test_an_open_full_branch_does_not_repeat_the_full_advice():
    """promote/full-* is what --full builds, so the advice would send the lead to build a second."""
    assert "promote_pr.py --full" not in health({"promotion": ["2026-09-28", 2, 210, True]})
    assert "promote_pr.py --full" in health({"promotion": ["2026-09-28", 2, 210, False]})
    # A snapshot written before the fourth field existed still renders, with the advice.
    assert "promote_pr.py --full" in health({"promotion": ["2026-09-28", 2, 210]})


def test_a_deleted_fork_does_not_break_the_promotion_read(monkeypatch):
    """GitHub returns `"repo": null` for a pull request whose fork was deleted."""
    import roadmap_sync

    class Pulls:
        call_list = None

        def get(self, path):
            assert "pulls?state=open&base=main" in path
            return [
                {"number": 7, "head": {"repo": None, "ref": "integration"}},
                {"number": 9, "head": {"repo": {"full_name": "GenAI-Security-Project/agent-control-standard"},
                                       "ref": "promote/full-abc"}},
            ]

        def paginate(self, path):
            return []

    monkeypatch.setattr(roadmap_sync.fetch_roadmap, "fetch", lambda *a: {"status": "ok", "milestones": []})
    monkeypatch.setattr(roadmap_sync.fetch_roadmap, "attach_facts", lambda fetched, *a: fetched)
    monkeypatch.setattr(roadmap_sync, "promotion_pending", lambda git: ["2026-09-28", 2])
    monkeypatch.setattr(roadmap_sync, "full_branch_for_tip", lambda git: "promote/full-abc")
    monkeypatch.setattr(roadmap_sync, "bypasses", lambda gh, git, today: [])
    monkeypatch.setattr(roadmap_sync, "site_monitor_failure", lambda gh: [])
    failed = []
    snapshot = roadmap_sync._snapshot(Pulls(), None, roadmap_sync.date(2026, 11, 1), failed)
    assert "promotion" not in failed
    assert snapshot["promotion"] == ["2026-09-28", 2, 9, True]


def test_an_open_replacement_outranks_the_original_promotion(monkeypatch):
    """While the --full replacement is reviewed, the original integration pull request may stay
    open with a lower number. The report names the replacement and drops the --full advice."""
    import roadmap_sync

    repo = {"full_name": "GenAI-Security-Project/agent-control-standard"}

    class Pulls:
        call_list = None

        def get(self, path):
            return [
                {"number": 9, "head": {"repo": repo, "ref": "integration"}},
                {"number": 12, "head": {"repo": repo, "ref": "promote/full-abc"}},
            ]

        def paginate(self, path):
            return []

    monkeypatch.setattr(roadmap_sync.fetch_roadmap, "fetch", lambda *a: {"status": "ok", "milestones": []})
    monkeypatch.setattr(roadmap_sync.fetch_roadmap, "attach_facts", lambda fetched, *a: fetched)
    monkeypatch.setattr(roadmap_sync, "promotion_pending", lambda git: ["2026-09-28", 2])
    monkeypatch.setattr(roadmap_sync, "full_branch_for_tip", lambda git: "promote/full-abc")
    monkeypatch.setattr(roadmap_sync, "bypasses", lambda gh, git, today: [])
    monkeypatch.setattr(roadmap_sync, "site_monitor_failure", lambda gh: [])
    snapshot = roadmap_sync._snapshot(Pulls(), None, roadmap_sync.date(2026, 11, 1), [])
    assert snapshot["promotion"] == ["2026-09-28", 2, 12, True]
    body = health({"promotion": snapshot["promotion"]})
    assert "Promotion pull request #12 is open." in body and "promote_pr.py --full" not in body


def _promotion_snapshot(monkeypatch, heads):
    import roadmap_sync

    repo = {"full_name": "GenAI-Security-Project/agent-control-standard"}

    class Pulls:
        call_list = None

        def get(self, path):
            return [{"number": number, "head": {"repo": repo, "ref": ref}} for number, ref in heads]

        def paginate(self, path):
            return []

    monkeypatch.setattr(roadmap_sync.fetch_roadmap, "fetch", lambda *a: {"status": "ok", "milestones": []})
    monkeypatch.setattr(roadmap_sync.fetch_roadmap, "attach_facts", lambda fetched, *a: fetched)
    monkeypatch.setattr(roadmap_sync, "promotion_pending", lambda git: ["2026-09-28", 2])
    monkeypatch.setattr(roadmap_sync, "full_branch_for_tip", lambda git: "promote/full-0123456789ab")
    monkeypatch.setattr(roadmap_sync, "bypasses", lambda gh, git, today: [])
    monkeypatch.setattr(roadmap_sync, "site_monitor_failure", lambda gh: [])
    return roadmap_sync._snapshot(Pulls(), None, roadmap_sync.date(2026, 11, 1), [])["promotion"]


def test_a_replacement_built_from_an_older_tip_does_not_count(monkeypatch):
    """integration moved after the lead ran --full, so the replacement no longer promotes what is
    pending. The report names the integration pull request and keeps the --full advice."""
    snapshot = _promotion_snapshot(monkeypatch, [(9, "integration"), (12, "promote/full-ffffffffffff")])
    assert snapshot == ["2026-09-28", 2, 9, False]
    assert "promote_pr.py --full" in health({"promotion": snapshot})


def test_the_current_replacement_outranks_a_stale_one(monkeypatch):
    """Two replacements can be open at once, because each tip gets its own branch name."""
    snapshot = _promotion_snapshot(
        monkeypatch, [(12, "promote/full-ffffffffffff"), (14, "promote/full-0123456789ab"), (9, "integration")]
    )
    assert snapshot == ["2026-09-28", 2, 14, True]
