from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
WIRE = HERE.parents[2] / "src" / "acs" / "integrations" / "cursor" / "wire.py"


def _run_default_wire() -> dict:
    with tempfile.TemporaryDirectory() as d:
        settings = Path(d) / "hooks.json"
        secret = Path(d) / "hmac.key"
        secret.write_text("0" * 64)
        proc = subprocess.run(
            [sys.executable, str(WIRE),
             "--guardian-url=http://127.0.0.1:8787/acs",
             f"--secret-file={secret}", "--key-id=test-key",
             f"--settings={settings}",
             "--write"],
            capture_output=True, text=True, timeout=30, cwd=d, env={**os.environ, "HOME": d},
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"wire.py --write failed ({proc.returncode}):\n{proc.stderr}")
        return json.loads(settings.read_text())


class DefaultWiringMatchesDocumentedSet(unittest.TestCase):
    def setUp(self) -> None:
        self.hooks = _run_default_wire().get("hooks", {})

    def test_subagent_start_is_fail_closed_both_mechanisms(self) -> None:
        entries = self.hooks.get("subagentStart", [])
        self.assertTrue(entries, "subagentStart has no entries")
        entry = entries[0]
        self.assertTrue(entry.get("failClosed") is True,
            f"subagentStart must set failClosed:true; got {entry}")
        self.assertIn("ACS_DEFAULT_DENY=1", entry.get("command", ""),
            f"subagentStart command must set ACS_DEFAULT_DENY=1; got "
            f"{entry.get('command')!r}")

    def test_default_covers_current_core_and_proposed_gate(self) -> None:
        from acs.integrations.cursor import wire
        self.assertEqual(
            wire.DEFAULT_HOOKS,
            wire.CURRENT_CORE_HOOKS + wire.SUBAGENT_HOOKS)
        for hook in wire.DEFAULT_HOOKS:
            self.assertIn(hook, self.hooks,
                f"default wiring missing documented hook {hook!r}; "
                f"wired: {sorted(self.hooks)}")


class ExampleConfigMatchesDefaultWiring(unittest.TestCase):
    """Neither the emission suite nor test_wire reads the checked-in hooks.json.example."""

    def test_example_wires_documented_default(self) -> None:
        import json
        example = json.loads((HERE.parents[2] / "docs" / "cursor" / "hooks.json.example").read_text())
        wired = set(example.get("hooks", {}))
        from acs.integrations.cursor import wire
        missing = set(wire.DEFAULT_HOOKS) - wired
        self.assertEqual(missing, set(),
            f"hooks.json.example (the copy-paste config) is missing "
            f"default hooks {sorted(missing)}; wired: {sorted(wired)}")

    def test_example_gate_hooks_fail_closed_on_BOTH_mechanisms(self) -> None:
        """failClosed catches only a failed hook, and the adapter exits 0 when it fails open, so a gate needs ACS_DEFAULT_DENY=1 too."""
        import json
        example = json.loads((HERE.parents[2] / "docs" / "cursor" / "hooks.json.example").read_text())
        from acs.integrations.cursor import wire
        # Every hook marked failClosed is a gate and also sets ACS_DEFAULT_DENY=1.
        checked = 0
        for hook, entries in example["hooks"].items():
            entry = entries[0]
            if entry.get("failClosed") is True:
                checked += 1
                self.assertIn("ACS_DEFAULT_DENY=1", entry.get("command", ""),
                    f"gate hook {hook} sets failClosed:true but NOT "
                    f"ACS_DEFAULT_DENY=1 — fail-open on adapter build failure")
        for hook in wire.GATE_HOOKS & set(wire.DEFAULT_HOOKS):
            entry = example["hooks"].get(hook, [{}])[0]
            self.assertTrue(entry.get("failClosed") is True
                            and "ACS_DEFAULT_DENY=1" in entry.get("command", ""),
                f"default gate hook {hook} must set BOTH failClosed:true "
                f"and ACS_DEFAULT_DENY=1")
        self.assertGreater(checked, 0, "no failClosed gate hooks found?")

    def test_unsupported_hooks_cannot_drift_into_shipped_wiring(self) -> None:
        """A hook documented as unsupported appears in neither the default set nor the example, and no hook is both mapped and unsupported."""
        from acs.integrations.cursor import wire
        from acs.integrations.cursor import adapter as acs_adapter

        example = json.loads((HERE.parents[2] / "docs" / "cursor" / "hooks.json.example").read_text())
        example_hooks = set(example.get("hooks", {}))
        generated_defaults = set(wire.DEFAULT_HOOKS)
        mapped = set(acs_adapter.HOOK_MAP)
        unsupported = set(acs_adapter.KNOWN_UNMAPPED)

        self.assertEqual(mapped & unsupported, set(),
            "a Cursor hook cannot be both forwarded and documented unsupported")
        self.assertEqual(example_hooks & unsupported, set(),
            "hooks.json.example wires a hook the adapter cannot translate")
        self.assertEqual(generated_defaults & unsupported, set(),
            "wire.py defaults include an unsupported hook")
        self.assertLessEqual(generated_defaults, mapped,
            "wire.py defaults must all have a production HOOK_MAP entry")
        self.assertLessEqual(example_hooks, mapped,
            "the copy-paste example must not invoke an unmapped hook")

    def test_read_gates_wire_fail_closed_and_unwire_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            settings = Path(d) / "hooks.json"
            secret = Path(d) / "hmac.key"
            secret.write_text("0" * 64)
            env = {**os.environ, "HOME": d}
            wire_proc = subprocess.run(
                [sys.executable, str(WIRE),
                 "--guardian-url=http://127.0.0.1:8787/acs",
                 f"--secret-file={secret}", "--key-id=test-key",
                 f"--settings={settings}",
                 "--hooks=beforeReadFile,beforeTabFileRead",
                 "--write"],
                capture_output=True, text=True, timeout=30, cwd=d, env=env,
            )
            self.assertEqual(wire_proc.returncode, 0, wire_proc.stderr)
            wired = json.loads(settings.read_text()).get("hooks", {})
            for hook in ("beforeReadFile", "beforeTabFileRead"):
                entry = wired.get(hook, [{}])[0]
                self.assertIs(entry.get("failClosed"), True, hook)
                self.assertIn("ACS_DEFAULT_DENY=1", entry.get("command", ""), hook)

            unwire_proc = subprocess.run(
                [sys.executable, str(WIRE), f"--settings={settings}", "--unwire", "--write"],
                capture_output=True, text=True, timeout=30, cwd=d, env=env,
            )
            self.assertEqual(unwire_proc.returncode, 0, unwire_proc.stderr)
            self.assertNotIn("hooks", json.loads(settings.read_text()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
