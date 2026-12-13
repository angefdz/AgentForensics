"""Test diagnostic outcomes without requiring Frida or process attachment."""

import contextlib
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agentforensics.cli import main


class DoctorTests(unittest.TestCase):
    """Ensure installation failures cannot masquerade as validated hooks."""

    def run_doctor(self):
        """Capture the public command's exit status and JSON output."""
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(["doctor"])
        return status, json.loads(output.getvalue())

    def test_import_is_not_instrumentation_validation(self):
        """An importable package still leaves the Windows experiment pending."""
        fake = SimpleNamespace(
            __version__="test-version",
        )
        with patch("agentforensics.cli.importlib.import_module", return_value=fake):
            status, report = self.run_doctor()
        self.assertEqual(status, 0)
        self.assertEqual(report["frida_version"], "test-version")
        self.assertFalse(report["instrumentation_validated"])
        self.assertIsNone(report["error"])

    def test_missing_dependency_fails_with_diagnostic(self):
        """A missing package is visible to users and automation."""
        with patch("agentforensics.cli.importlib.import_module", side_effect=ModuleNotFoundError("frida")):
            status, report = self.run_doctor()
        self.assertEqual(status, 1)
        self.assertIn("ModuleNotFoundError", report["error"])
        self.assertFalse(report["frida_import_available"])

    def test_backend_failure_fails_with_diagnostic(self):
        """An installed package with a broken backend is not ready."""
        with patch("agentforensics.cli.importlib.import_module", side_effect=RuntimeError("backend unavailable")):
            status, report = self.run_doctor()
        self.assertEqual(status, 1)
        self.assertIn("backend unavailable", report["error"])
