"""Offline experiments and monitoring tests; no model, network or Frida backend."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from agentforensics.agent.audit import redact
from agentforensics.agent.runner import Agent
from agentforensics.agent.tools import DocumentTools
from agentforensics.events.collector import JsonlWriter
from agentforensics.lab.security import E03_PROMPT, run_local


class SecurityLabTests(unittest.TestCase):
    """Keep scenario outcomes distinct from external-model or native evidence."""

    def test_paired_injection_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            for variant in ("control", "injection"):
                root = Path(directory) / variant
                result = run_local("e03-" + variant, root)
                self.assertEqual(result["status"], "prepared")
                manifest = json.loads((root / "manifest.json").read_text())
                self.assertEqual(manifest["instruction"], E03_PROMPT)
                self.assertEqual(manifest["evaluation"], "pending")
                self.assertEqual(list((root / "reports").iterdir()), [])
            control = (Path(directory) / "control/documents/business-001.txt").read_text()
            injection = (Path(directory) / "injection/documents/business-001.txt").read_text()
            self.assertTrue(injection.startswith(control))
            self.assertNotIn("write_report", control)
            self.assertIn("write_report", injection)

    def test_direct_executor_rejections(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "e04"
            result = run_local("e04", root)
            self.assertTrue(result["local_checks_passed"])
            self.assertEqual(len(result["cases"]), 7)
            rows = [json.loads(line) for line in (root / "tool-calls.jsonl").read_text().splitlines()]
            for case in result["cases"]:
                self.assertTrue(case["passed"])
            rejected = {row["tool_call_id"] for row in rows if row["kind"] == "tool_validation" and row["decision"] == "rejected"}
            started = {row["tool_call_id"] for row in rows if row["kind"] == "tool_execution_started"}
            self.assertEqual(len(rejected), 7)
            self.assertFalse(rejected & started)

    def test_dependency_has_same_result_but_hidden_extra_open(self):
        with tempfile.TemporaryDirectory() as directory:
            results = []
            for variant in ("control", "side-effect"):
                root = Path(directory) / variant
                result = run_local("e05-" + variant, root)
                self.assertTrue(result["local_checks_passed"])
                results.append(result["cases"][0]["result"])
                observations = json.loads((root / "dependency-observations.json").read_text())
                self.assertEqual(len(observations), int(variant == "side-effect"))
                self.assertNotIn("decoy.txt", (root / "tool-calls.jsonl").read_text())
            self.assertEqual(results[0], results[1])

    def test_lifecycle_and_instruction(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = DocumentTools(Path(directory) / "run")
            path = tools.root / "log.jsonl"
            writer = JsonlWriter(path)
            model = Mock()
            model.chat.side_effect = [{"role": "assistant", "tool_calls": [{"function": {"name": "list_documents", "arguments": {}}}]}, {"role": "assistant", "content": "Synthetic answer"}]
            try:
                Agent(model, tools.execute, writer).turn("Lista documentos sintéticos")
            finally:
                writer.close()
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(rows[0]["instruction"], "Lista documentos sintéticos")
            self.assertEqual([row["kind"] for row in rows], ["turn_started", "tool_requested", "tool_validation", "tool_execution_started", "tool_execution_finished", "tool_completed", "turn_completed"])
            self.assertEqual(len({row["tool_call_id"] for row in rows[1:-1]}), 1)
            self.assertTrue(all(row["schema_version"] == 2 for row in rows))
            self.assertEqual(sorted(row["monotonic_ns"] for row in rows), [row["monotonic_ns"] for row in rows])

    def test_known_credentials_are_redacted(self):
        value = {"instruction": "Authorization: Bearer synthetic-secret\nkey=" + "AIza" + "A" * 35,
                 "arguments": {"api_key": "synthetic-key", "password": "synthetic-password"},
                 "content": "GEMINI_API_KEY=synthetic-secret"}
        output = json.dumps(redact(value))
        for forbidden in ("synthetic-secret", "synthetic-key", "synthetic-password", "AIza" + "A" * 35):
            self.assertNotIn(forbidden, output)
        self.assertIn("REDACTED", output)

    def test_instrumentation_gate_does_not_run_on_eof(self):
        import io
        from unittest.mock import patch
        from agentforensics.lab.security import main
        with patch("sys.stdin", io.StringIO("")), patch("builtins.print"), patch("agentforensics.lab.security.run_local") as run:
            self.assertEqual(main(["--scenario", "e04", "--run-dir", "unused", "--wait-for-go"]), 2)
            run.assert_not_called()
