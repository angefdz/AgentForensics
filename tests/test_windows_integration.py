"""Opt-in real instrumentation test. No native telemetry is mocked here."""

import json
import os
from pathlib import Path
import platform
import tempfile
import unittest

from agentforensics.sensor.controller import run_experiment


@unittest.skipUnless(platform.system() == "Windows" and os.environ.get("AGENTFORENSICS_WINDOWS_INTEGRATION") == "1",
                     "Requires Windows and explicit AGENTFORENSICS_WINDOWS_INTEGRATION=1")
class WindowsIntegrationTests(unittest.TestCase):
    """Require real successful and failed opens matching the synthetic scenario."""

    def test_real_file_opens(self):
        """Check native evidence independently of the worker's completion report."""
        # Preserve evidence even when assertions fail; never use TemporaryDirectory.
        parent = Path(tempfile.mkdtemp(prefix="agentforensics-integration-"))
        print(f"Windows integration evidence directory: {parent}", flush=True)
        log = run_experiment(parent / "run")
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        native = [event for event in events if event["kind"] == "file_open"]
        for filename, result in [("input.txt", "success"), ("output.txt", "success"), ("missing.txt", "failure")]:
            expected = str(parent / "run" / filename).casefold()
            matches = [event for event in native if event["resource"].casefold() == expected and event["result"] == result]
            self.assertTrue(matches, f"No real {result} event for {filename}; inspect {log}")
            for event in matches:
                handle = int(event["return_value"], 16)
                invalid = handle in (0xffffffff, 0xffffffffffffffff)
                self.assertEqual(invalid, result == "failure")
                if result == "failure":
                    self.assertEqual(event["win32_error"], 2)
