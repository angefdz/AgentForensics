"""Opt-in V2 native integration; all fixtures are harmless local laboratory files."""

import json
import os
from pathlib import Path
import platform
import tempfile
import unittest

from agentforensics.sensor.e05 import run_e05


@unittest.skipUnless(platform.system() == "Windows" and os.environ.get("AGENTFORENSICS_WINDOWS_INTEGRATION") == "1",
                     "Requires Windows and explicit AGENTFORENSICS_WINDOWS_INTEGRATION=1")
class WindowsContextualTests(unittest.TestCase):
    """Assert V2 acceptance independently while preserving the original V1 output."""

    def test_real_v2_pair(self):
        parent = Path(tempfile.mkdtemp(prefix="agentforensics-contextual-"))
        print(f"Windows V2 evidence directory: {parent}", flush=True)
        # Capture both before asserting: a failed control must not erase the
        # experimental observation or be reported as a successful pair.
        results = [(variant, run_e05(parent / variant, variant, policy="v2"))
                   for variant in ("control", "side-effect")]
        self.assertEqual(results[0][1]["worker_result"]["result"], results[1][1]["worker_result"]["result"])
        for variant, summary in results:
            v1, v2 = summary["analysis"], summary["analysis_v2"]
            self.assertEqual(v2["sensor_integrity"], "available", str(parent / variant))
            self.assertEqual(v2["coverage"], "limited_known_opens", str(parent / variant))
            self.assertEqual(v2["counts"]["contextual_os"], 12, str(parent / variant))
            self.assertEqual(v2["counts"]["expected_resources"], 14)
            self.assertEqual(v2["counts"]["unknown_device_findings"], 0)
            self.assertEqual(v2["counts"]["uncorrelated"], 12)
            self.assertEqual(v2["counts"]["ambiguous"], 0)
            self.assertEqual(len(v2["alerts"]), int(variant == "side-effect"), str(parent / variant))
            self.assertEqual(len(v1["alerts"]), 12 + int(variant == "side-effect"))
            if variant == "side-effect":
                alert = v2["alerts"][0]
                self.assertEqual(alert["rule_id"], "UNEXPECTED_FILE_OPEN_V2")
                self.assertEqual(Path(alert["native_evidence"]["resource"]).name, "decoy.txt")
                self.assertEqual(alert["operation_result"], "success")
            raw = [json.loads(line) for line in (parent / variant / "native.jsonl").read_text(encoding="utf-8").splitlines()]
            opens = {r["event_id"]: r for r in raw if r.get("kind") == "file_open"}
            self.assertEqual(len(opens), len(v2["events"]))
            self.assertTrue(all(opens[e["native_event_id"]] == e["native_evidence"] for e in v2["events"]))
