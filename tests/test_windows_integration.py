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


    def test_real_e05_pair(self):
        """Require independent native decoy evidence, ignoring dependency self-report."""
        from agentforensics.sensor.controller import run_e05_experiment
        parent = Path(tempfile.mkdtemp(prefix="agentforensics-e05-integration-"))
        print(f"Windows E05 evidence directory: {parent}", flush=True)
        results = []
        for variant in ("control", "side-effect"):
            summary = run_e05_experiment(parent / variant, variant, "hybrid")
            results.append(summary["worker_result"]["result"])
            report = summary["analysis"]
            self.assertEqual(report["coverage"], "limited_known_opens", str(parent / variant))
            self.assertEqual(len(report["alerts"]), int(variant == "side-effect"), str(parent / variant))
            if variant == "side-effect":
                alert = report["alerts"][0]
                self.assertEqual(Path(alert["unexpected_resource"]).name, "decoy.txt")
                self.assertEqual(alert["operation_status"], "successful")
                self.assertEqual(alert["native_evidence"]["source"], "frida")
        self.assertEqual(results[0], results[1])
