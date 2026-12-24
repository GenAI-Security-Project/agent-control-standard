"""Tests for `tests/conformance/run_mutations.py`.

The runner is what backs every "conformant" row in the requirement ledger, so it
must never count a kill it did not see. Each case here gives it a one-row ledger
over a throwaway source file and test file, and checks the verdict it prints and
its exit status. Nothing here needs the adapters environment.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

RUNNER = Path(__file__).resolve().parent / "conformance" / "run_mutations.py"

SOURCE = "def limit():\n    return 3\n"
SUITE = """\
import subprocess
import sys
import unittest
from pathlib import Path

import pytest

SOURCE = Path(__file__).with_name("source.py")


def value():
    scope = {}
    exec(SOURCE.read_text(), scope)
    return scope["limit"]()


def test_checks():
    assert value() == 3


def test_checks_nothing():
    value()


def test_red():
    assert value() == 4


def test_checks_in_a_subprocess():
    assert subprocess.run([sys.executable, str(SOURCE)]).returncode == 0


@pytest.mark.skip(reason="not today")
def test_skipped():
    assert value() == 3


def test_skips_when_mutated():
    if value() != 3:
        pytest.skip("not today")


@pytest.fixture
def broken_when_mutated():
    assert value() == 3


def test_setup_breaks(broken_when_mutated):
    pass


class Case(unittest.TestCase):
    def test_subtests(self):
        for part in ("a", "b"):
            with self.subTest(part):
                self.assertEqual(value(), 3)
"""


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Run the runner over one recorded mutation; return its exit status and what it printed."""
    spec = importlib.util.spec_from_file_location("run_mutations", RUNNER)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    adapters = tmp_path / "adapters"
    adapters.mkdir()
    source = adapters / "source.py"
    source.write_text(SOURCE, encoding="utf-8")
    (adapters / "test_suite.py").write_text(SUITE, encoding="utf-8")
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setattr(runner, "ADAPTERS", adapters)
    monkeypatch.setattr(runner, "LEDGER", tmp_path / "ledger.yaml")
    monkeypatch.setattr(runner, "PYTHON", [sys.executable])

    def go(test: str, replace: str = "return 4", selected: tuple[str, ...] = ()) -> tuple[int, str]:
        mutation = {"file": "adapters/source.py", "find": "return 3", "replace": replace}
        kills = [{"test": f"adapters/test_suite.py::{test}", "mutation": mutation}]
        rows = [{"id": "row", "kills": kills}, {"id": "no-mutation", "kills": []}]
        runner.LEDGER.write_text(yaml.safe_dump({"requirements": rows}), encoding="utf-8")
        status = runner.main(list(selected))
        assert source.read_text(encoding="utf-8") == SOURCE, "the runner must restore the file"
        return status, capsys.readouterr().out

    return go


@pytest.mark.parametrize("test", ["test_checks", "Case::test_subtests"])
def test_a_test_that_runs_and_fails_is_a_kill(run, test):
    status, out = run(test)
    assert (status, out.split()[0]) == (0, "KILLED")


@pytest.mark.parametrize("test, verdict", [("test_checks_nothing", "SURVIVED"), ("test_red", "RED")])
def test_a_test_that_does_not_kill_is_reported(run, test, verdict):
    status, out = run(test)
    assert (status, out.split()[0]) == (1, verdict)


# Without the parse check the subprocess case would read as a kill: the test runs, and fails.
@pytest.mark.parametrize("test", ["test_checks", "test_checks_in_a_subprocess"])
def test_a_replacement_that_does_not_parse_is_an_error(run, test):
    status, out = run(test, replace="return (((")
    assert status == 1
    assert out.startswith("ERROR") and "does not parse" in out


def test_a_test_skipped_on_the_unchanged_tree_is_an_error(run):
    status, out = run("test_skipped")
    assert status == 1
    assert out.startswith("ERROR") and "no result on the unchanged tree: it was skipped" in out


def test_a_test_skipped_under_the_mutation_is_an_error(run):
    status, out = run("test_skips_when_mutated")
    assert status == 1
    assert out.startswith("ERROR") and "no result with the mutation applied: it was skipped" in out


def test_a_setup_error_under_the_mutation_is_an_error(run):
    status, out = run("test_setup_breaks")
    assert status == 1
    assert out.startswith("ERROR") and "could not be collected, set up or torn down" in out


def test_a_test_that_does_not_exist_is_an_error(run):
    status, out = run("test_renamed")
    assert status == 1
    assert out.startswith("ERROR") and "pytest did not run it" in out


def test_a_deselected_test_is_an_error(run, monkeypatch):
    monkeypatch.setenv("PYTEST_ADDOPTS", "--deselect test_suite.py::test_checks")
    status, out = run("test_checks")
    assert status == 1
    assert out.startswith("ERROR") and "pytest did not run it" in out


@pytest.mark.parametrize("selected, message", [("typo", "no such row"), ("no-mutation", "no recorded mutation")])
def test_a_selection_that_runs_nothing_is_an_error(run, selected, message):
    status, out = run("test_checks", selected=(selected,))
    assert status == 1
    assert out.startswith("ERROR") and message in out
