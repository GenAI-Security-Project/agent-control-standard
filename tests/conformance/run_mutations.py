"""Re-run the killed mutations the requirement ledger records.

For every `kills` entry that names a mutation, this script:

1. runs the named test against the unchanged tree, where it must run and pass;
2. applies the mutation, an exact `find` -> `replace` in one file;
3. runs the same test again, where it must run and fail, so the mutation is
   killed;
4. restores the file, whatever happened.

Both answers come from the test's own result in pytest's JUnit report, never
from the exit status alone, because pytest also exits nonzero when it collects
nothing or cannot import the test. A replacement that does not parse, a
collection or setup error, a skipped test and a test that was not selected all
print ERROR: they say nothing about whether the test checks the requirement.

The named tests live in the adapters suite, which has its own uv project and
lockfile, so this runs them there rather than in the repository guard
environment. It is not a pytest module and CI does not collect it; the guard in
`tests/test_requirement_ledger.py` checks the ledger's structure, and this
script is how a reviewer checks its claims:

    uv run python tests/conformance/run_mutations.py            # every recorded mutation
    uv run python tests/conformance/run_mutations.py ID [ID...] # the named rows only

Run `uv sync --locked --group test` in `adapters/` once first. Exit status is 0
only when at least one mutation ran and every one was killed.
`tests/test_run_mutations.py` checks these rules against a small throwaway suite.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "tests" / "conformance" / "ledger.yaml"
ADAPTERS = ROOT / "adapters"
PYTHON = ["uv", "run", "--locked", "python"]


def _run_test(node: str) -> tuple[str, str]:
    """Run one adapters test node in the adapters environment.

    Returns ("passed" | "failed" | "error", detail). "passed" and "failed" both mean the
    selected test ran to a result; anything else is "error", and the detail says why.
    """
    if not node.startswith("adapters/"):
        raise SystemExit(f"{node}: only adapters/ tests are runnable here")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.xml"
        proc = subprocess.run(
            [*PYTHON, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}",
             node.removeprefix("adapters/")],
            cwd=ADAPTERS, capture_output=True, text=True,
        )
        cases = list(ET.parse(report).getroot().iter("testcase")) if report.is_file() else []
    if any(case.find("error") is not None for case in cases):
        return "error", "it could not be collected, set up or torn down"
    name = node.rsplit("::", 1)[-1]
    if not cases or any(case.get("name", "").split("[", 1)[0] != name for case in cases):
        return "error", f"pytest did not run it (exit {proc.returncode})"
    if any(case.find("skipped") is not None for case in cases):
        return "error", "it was skipped"
    failed = any(case.find("failure") is not None for case in cases)
    if proc.returncode != int(failed):
        return "error", f"pytest exited {proc.returncode}, which does not match its report"
    return ("failed" if failed else "passed"), ""


def _parse_error(file: str, source: str) -> str | None:
    """Why the mutated source does not parse. The adapters run as subprocesses, where that would pass for a failing test."""
    if not file.endswith(".py"):
        return None
    try:
        compile(source, file, "exec")
    except (SyntaxError, ValueError) as e:
        return str(e)
    return None


def main(selected: list[str]) -> int:
    rows = yaml.safe_load(LEDGER.read_text(encoding="utf-8"))["requirements"]
    failures = ran = 0
    for unknown in sorted(set(selected) - {row["id"] for row in rows}):
        print(f"ERROR     {unknown}: no such row in the ledger")
        failures += 1
    for row in rows:
        if selected and row["id"] not in selected:
            continue
        for kill in row.get("kills") or []:
            mutation = kill.get("mutation")
            if not mutation:
                continue
            ran += 1
            path = ROOT / mutation["file"]
            original = path.read_text(encoding="utf-8")
            label = f"{row['id']}: {kill['test'].rsplit('::', 1)[-1]}"
            if original.count(mutation["find"]) != 1:
                print(f"STALE     {label}: `find` no longer occurs exactly once in {mutation['file']}")
                failures += 1
                continue
            mutated = original.replace(mutation["find"], mutation["replace"], 1)
            problem = _parse_error(mutation["file"], mutated)
            if problem:
                print(f"ERROR     {label}: the replacement does not parse: {problem}")
                failures += 1
                continue
            outcome, detail = _run_test(kill["test"])
            if outcome != "passed":
                if outcome == "failed":
                    print(f"RED       {label}: the test fails on the unchanged tree")
                else:
                    print(f"ERROR     {label}: no result on the unchanged tree: {detail}")
                failures += 1
                continue
            try:
                path.write_text(mutated, encoding="utf-8")
                outcome, detail = _run_test(kill["test"])
            finally:
                path.write_text(original, encoding="utf-8")
            if outcome == "failed":
                print(f"KILLED    {label}")
                continue
            failures += 1
            if outcome == "passed":
                print(f"SURVIVED  {label}: the test still passes with the mutation applied")
            else:
                print(f"ERROR     {label}: no result with the mutation applied: {detail}")
    if not ran:
        print("ERROR     no recorded mutation was selected")
        failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
