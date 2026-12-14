"""Pins which pull requests the DCO check skips.

The check is required on main. A promotion carries commits that already landed on
integration and cannot be rewritten, so one old unsigned commit (a Dependabot squash,
for example) would block every promotion for good. Since PR #464, promotions come from
promote/* branches, which the base-branch guard holds to integration's content."""
from __future__ import annotations

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def test_dco_skips_bots_and_the_landed_heads_including_promotion_branches():
    condition = " ".join(yaml.safe_load((WORKFLOWS / "dco.yml").read_text(encoding="utf-8"))["jobs"]["dco"]["if"].split())
    assert "github.event.pull_request.user.type != 'Bot'" in condition
    assert "github.event.pull_request.head.repo.full_name == github.repository" in condition
    for head in ("github.event.pull_request.head.ref == 'main'",
                 "github.event.pull_request.head.ref == 'integration'",
                 "(startsWith(github.event.pull_request.head.ref, 'promote/') && github.event.pull_request.base.ref == 'main')"):
        assert head in condition


def test_only_one_workflow_reports_the_dco_check():
    """main requires the check by its name, dco, so a second job with that name and
    without the skips above would block a promotion on its own."""
    owners = [path.name for path in WORKFLOWS.glob("*.yml")
              if "dco" in (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("jobs", {})]
    assert owners == ["dco.yml"]
