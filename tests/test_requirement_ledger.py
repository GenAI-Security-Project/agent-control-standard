"""Guards for the requirement ledger in `tests/conformance/ledger.yaml`.

The ledger is how the project says which ACS requirements the reference stack
is shown to meet. That claim is only worth something while the ledger agrees
with two things it does not control: the spec text it quotes, and the tests and
code it names. Both move. A requirement reworded in `conformance.md`, a test
renamed in the adapters suite, or a refactor that removes the line a mutation
edits would each leave a row that still reads "conformant" with nothing behind
it, and the build would stay green.

So this guard re-reads the spec and the code on every run:

- every row quotes its requirement exactly, inside the section its ID names,
  under the bold item label it names;
- every mandatory keyword (MUST, MUST NOT, REQUIRED, non-conformant) and every
  bold item in a covered section has a row, so a requirement added to the spec
  cannot go unrecorded. SHOULD and MAY items have no row: skipping one leaves a
  deployment conformant;
- every named test still exists, and every recorded mutation still applies,
  because its `find` text occurs exactly once in its file;
- a row reads conformant only when it records a mutation; every other row
  carries a note that says what is missing.
- every applicable row has a killing test. Until the backlog is empty this
  is an expected failure that names the rows still missing one.

What it does not check is that each mutation is still killed, because that runs
the adapters suite in its own environment. `tests/conformance/run_mutations.py`
does that, and a reviewer runs it when a row's status changes.

Each rule below also runs against a deliberately broken copy of the ledger, so
a rule that stops firing fails here rather than passing quietly.
"""

from __future__ import annotations

import ast
import copy
import re
from pathlib import Path

import pytest
import yaml
from markdown.extensions.toc import slugify

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "tests" / "conformance" / "ledger.yaml"

FIELDS = {"id", "file", "section", "item", "keyword", "text", "role", "condition", "kills", "status"}
STATUSES = {"conformant", "not-yet", "not-testable"}
ROLES = {"guardian", "client", "both", "deployment"}
# The keywords that make a requirement mandatory. "non-conformant" is how the
# Liveness item states its requirement, so it counts like a MUST. SHOULD and MAY
# are left out on purpose: a deployment that skips one is still conformant.
NORMATIVE = re.compile(r"\bMUST(?: NOT)?\b|\bREQUIRED\b|\bnon-conformant\b")
BOLD_ITEM = re.compile(r"^- \*\*(.+?)\*\*", re.MULTILINE)
HEADING = re.compile(r"^(#{1,6}) +(.+?) *#*$", re.MULTILINE)


def item_slug(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")


def sections(markdown: str) -> dict[str, str]:
    """Heading anchor -> the text under that heading, up to the next heading of the same or higher level."""
    found = list(HEADING.finditer(markdown))
    out = {}
    for i, match in enumerate(found):
        level = len(match.group(1))
        end = len(markdown)
        for later in found[i + 1:]:
            if len(later.group(1)) <= level:
                end = later.start()
                break
        out[slugify(match.group(2), "-")] = markdown[match.end():end]
    return out


def _test_exists(node: str) -> bool:
    path, *names = node.split("::")
    file = ROOT / path
    if not file.is_file() or not names:
        return False
    scope = ast.parse(file.read_text(encoding="utf-8")).body
    for name in names:
        match = next((n for n in scope if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                      and n.name == name), None)
        if match is None:
            return False
        scope = getattr(match, "body", [])
    return True


def problems(ledger: dict, read=lambda p: (ROOT / p).read_text(encoding="utf-8")) -> list[str]:
    """Every way the ledger disagrees with the spec and the code; empty when it agrees."""
    found: list[str] = []
    rows = ledger.get("requirements") or []
    seen: set[str] = set()
    covered: dict[tuple[str, str], list[dict]] = {}

    for row in rows:
        rid = row.get("id", "<no id>")
        missing = FIELDS - row.keys()
        if missing:
            found.append(f"{rid}: missing field(s) {sorted(missing)}")
            continue
        if rid in seen:
            found.append(f"{rid}: duplicate id")
        seen.add(rid)
        if row["status"] not in STATUSES:
            found.append(f"{rid}: status {row['status']!r} is not one of {sorted(STATUSES)}")
        if row["role"] not in ROLES:
            found.append(f"{rid}: role {row['role']!r} is not one of {sorted(ROLES)}")

        # The ID is anchored to its section and item, and the text sits there verbatim.
        if not rid.startswith(row["section"] + "/"):
            found.append(f"{rid}: id does not start with its section anchor {row['section']!r}")
        try:
            body = sections(read(row["file"])).get(row["section"])
        except FileNotFoundError:
            found.append(f"{rid}: {row['file']} does not exist")
            continue
        if body is None:
            found.append(f"{rid}: {row['file']} has no heading with anchor #{row['section']}")
            continue
        covered.setdefault((row["file"], row["section"]), []).append(row)
        if row["item"] is not None:
            if f"- **{row['item']}**" not in body:
                found.append(f"{rid}: no bold item **{row['item']}** in #{row['section']}")
            if rid.split("/")[1] != item_slug(row["item"]):
                found.append(f"{rid}: id names item {rid.split('/')[1]!r}, row names {item_slug(row['item'])!r}")
        if row["text"] not in body:
            found.append(f"{rid}: text no longer appears verbatim in #{row['section']} of {row['file']}")

        # Named tests exist; recorded mutations still apply.
        for kill in row["kills"] or []:
            if not _test_exists(kill.get("test", "")):
                found.append(f"{rid}: test {kill.get('test')!r} does not exist")
            mutation = kill.get("mutation")
            if mutation:
                try:
                    count = read(mutation["file"]).count(mutation["find"])
                except FileNotFoundError:
                    found.append(f"{rid}: mutation file {mutation['file']} does not exist")
                    continue
                if count != 1:
                    found.append(f"{rid}: mutation `find` occurs {count} times in {mutation['file']}, not once")
                if mutation["find"] == mutation["replace"]:
                    found.append(f"{rid}: mutation changes nothing")

        # Conformant means a recorded, killed mutation; anything else says what is missing.
        if row["status"] == "conformant" and not any(k.get("mutation") for k in row["kills"] or []):
            found.append(f"{rid}: conformant with no recorded mutation")
        if row["status"] != "conformant" and not str(row.get("status_note") or "").strip():
            found.append(f"{rid}: {row['status']} with no status_note saying what is missing")

    # Every mandatory keyword and bold item in a covered section has a row.
    for (file, anchor), section_rows in covered.items():
        body = sections(read(file))[anchor]
        spans = []
        for row in section_rows:
            start = body.find(row["text"])
            if start >= 0:
                spans.append((start, start + len(row["text"])))
        for match in NORMATIVE.finditer(body):
            if not any(a <= match.start() < b for a, b in spans):
                line = body[:match.start()].count("\n") + 1
                found.append(f"{file}#{anchor}: {match.group(0)} on line {line} of the section has no row")
        items = {row["item"] for row in section_rows}
        for label in BOLD_ITEM.findall(body):
            if label not in items:
                found.append(f"{file}#{anchor}: item **{label}** has no row")
    return found


@pytest.fixture(scope="module")
def ledger() -> dict:
    return yaml.safe_load(LEDGER.read_text(encoding="utf-8"))


def _row(ledger: dict, rid: str) -> dict:
    return next(r for r in ledger["requirements"] if r["id"] == rid)


def test_ledger_agrees_with_the_spec_and_the_code(ledger):
    assert problems(ledger) == []


def test_ledger_covers_the_acs_core_baseline(ledger):
    assert any(r["section"] == "acs-core-mandatory-baseline" for r in ledger["requirements"])


def backlog(ledger: dict) -> list[str]:
    """Rows that apply but have no killed mutation yet."""
    return [r["id"] for r in ledger["requirements"] if r["status"] == "not-yet"]


# The end state #33 asks for: every applicable row has a killing test. Until the
# backlog is empty this is an expected failure, so CI stays green while the
# ledger says, row by row, what is missing. `strict=True` makes it fail the
# build the moment the backlog empties, so the marker cannot outlive the gap.
@pytest.mark.xfail(strict=True, reason="rows still marked not-yet; see backlog() and issue #855")
def test_every_applicable_row_has_a_killing_test(ledger):
    assert backlog(ledger) == []


# Each rule must still fire. A broken copy of the ledger, or of the spec it reads, has to fail.

def test_a_reworded_requirement_is_caught(ledger):
    broken = copy.deepcopy(ledger)
    _row(broken, "acs-core-mandatory-baseline/replay-protection/reject")["text"] = "Guardians SHOULD reject replays."
    assert any("verbatim" in p for p in problems(broken))


def test_a_requirement_added_to_the_spec_without_a_row_is_caught(ledger):
    def read(path):
        text = (ROOT / path).read_text(encoding="utf-8")
        if path == "docs/spec/conformance.md":
            text = text.replace("## ACS-Trace", "- **Audit export** - Guardians MUST export the chain.\n\n## ACS-Trace", 1)
        return text
    found = problems(ledger, read)
    assert any("MUST on line" in p for p in found)
    assert any("**Audit export** has no row" in p for p in found)


def test_an_id_that_drifts_from_its_section_or_item_is_caught(ledger):
    broken = copy.deepcopy(ledger)
    _row(broken, "acs-core-mandatory-baseline/replay-protection/reject")["item"] = "Baseline integrity"
    assert any("id names item" in p for p in problems(broken))


def test_a_renamed_test_is_caught(ledger):
    broken = copy.deepcopy(ledger)
    kill = _row(broken, "acs-core-mandatory-baseline/replay-protection/reject")["kills"][0]
    kill["test"] = kill["test"] + "_renamed"
    assert any("does not exist" in p for p in problems(broken))


def test_a_mutation_that_no_longer_applies_is_caught(ledger):
    broken = copy.deepcopy(ledger)
    mutation = _row(broken, "acs-core-mandatory-baseline/replay-protection/reject")["kills"][0]["mutation"]
    mutation["find"] = "this text is in no file"
    assert any("occurs 0 times" in p for p in problems(broken))


def test_conformant_without_a_mutation_is_caught(ledger):
    broken = copy.deepcopy(ledger)
    row = _row(broken, "acs-core-mandatory-baseline/hook-taxonomy/minimum")
    row["status"] = "conformant"
    assert any("conformant with no recorded mutation" in p for p in problems(broken))


def test_a_gap_without_a_note_is_caught(ledger):
    broken = copy.deepcopy(ledger)
    _row(broken, "acs-core-mandatory-baseline/hook-taxonomy/subagent-start")["status_note"] = ""
    assert any("no status_note" in p for p in problems(broken))
