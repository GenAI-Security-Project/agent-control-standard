"""Re-run the killed mutations the requirement ledger records.

For every `kills` entry that names a mutation, this script:

1. runs the named test against the unchanged tree, which must pass;
2. applies the mutation, an exact `find` -> `replace` in one file;
3. runs the same test again, which must fail, so the mutation is killed;
4. restores the file, whatever happened.

The named tests live in the adapters suite, which has its own uv project and
lockfile, so this runs them there rather than in the repository guard
environment. It is not a pytest module and CI does not collect it; the guard in
`tests/test_requirement_ledger.py` checks the ledger's structure, and this
script is how a reviewer checks its claims:

    uv run python tests/conformance/run_mutations.py            # every recorded mutation
    uv run python tests/conformance/run_mutations.py ID [ID...] # the named rows only

Run `uv sync --locked --group test` in `adapters/` once first. Exit status is 0
only when every mutation run is killed.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "tests" / "conformance" / "ledger.yaml"
ADAPTERS = ROOT / "adapters"


def _run_test(node: str) -> bool:
    """Run one adapters test node in the adapters environment; True when it passes."""
    if not node.startswith("adapters/"):
        raise SystemExit(f"{node}: only adapters/ tests are runnable here")
    proc = subprocess.run(
        ["uv", "run", "--locked", "python", "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
         node.removeprefix("adapters/")],
        cwd=ADAPTERS, capture_output=True, text=True,
    )
    return proc.returncode == 0


def main(selected: list[str]) -> int:
    rows = yaml.safe_load(LEDGER.read_text(encoding="utf-8"))["requirements"]
    failures = 0
    for row in rows:
        if selected and row["id"] not in selected:
            continue
        for kill in row.get("kills") or []:
            mutation = kill.get("mutation")
            if not mutation:
                continue
            path = ROOT / mutation["file"]
            original = path.read_text(encoding="utf-8")
            label = f"{row['id']}: {kill['test'].rsplit('::', 1)[-1]}"
            if original.count(mutation["find"]) != 1:
                print(f"STALE     {label}: `find` no longer occurs exactly once in {mutation['file']}")
                failures += 1
                continue
            if not _run_test(kill["test"]):
                print(f"RED       {label}: the test fails on the unchanged tree")
                failures += 1
                continue
            try:
                path.write_text(original.replace(mutation["find"], mutation["replace"], 1), encoding="utf-8")
                survived = _run_test(kill["test"])
            finally:
                path.write_text(original, encoding="utf-8")
            if survived:
                print(f"SURVIVED  {label}: the test still passes with the mutation applied")
                failures += 1
            else:
                print(f"KILLED    {label}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
