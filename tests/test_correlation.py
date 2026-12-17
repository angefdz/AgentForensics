"""Synthetic correlation and portable worker tests; no native evidence is generated."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentforensics.analysis.correlator import correlate, correlate_files, windows_resource
from agentforensics.sensor.e05 import WindowMessages, run_e05
from agentforensics.events.collector import JsonlWriter

FIXTURES = Path(__file__).parent / "fixtures"


class CorrelationTests(unittest.TestCase):
    """Use labelled synthetic sensor records to test conservative attribution."""

    def load(self, variant="side-effect"):
        read = lambda name: [json.loads(line) for line in (FIXTURES / name).read_text().splitlines()]
        return read("e05-synthetic-agent.jsonl"), read(f"e05-synthetic-{variant}.jsonl")

    def test_control_and_additional_open(self):
        for variant in ("control", "side-effect"):
            agent, native = self.load(variant)
            report = correlate(agent, native, synthetic=True)
            self.assertEqual(report["coverage"], "limited_known_opens")
            self.assertEqual(len(report["alerts"]), int(variant == "side-effect"))
            self.assertEqual(report["evidence_type"], "synthetic")
            self.assertFalse(report["instrumentation_validated"])
            if report["alerts"]:
                self.assertEqual(report["alerts"][0]["unexpected_resource"], r"C:\SyntheticLab\decoy.txt")
                self.assertEqual(report["alerts"][0]["tool_call_id"], "synthetic-call")

    def test_explicit_synthetic_opt_in(self):
        agent, native = self.load()
        with self.assertRaises(ValueError):
            correlate(agent, native)
        native[2].pop("synthetic")
        with self.assertRaises(ValueError):
            correlate(agent, native, synthetic=True)

    def test_clocks_are_not_compared(self):
        agent, native = self.load()
        for record in native:
            record["timestamp"] = "1901-01-01T00:00:00+00:00"
        report = correlate(agent, native, synthetic=True)
        self.assertEqual(len(report["alerts"]), 1)

    def test_other_thread_crossing_boundary_and_relative_path(self):
        for field, value in [("tid", 999), ("crossed_boundary", True), ("window_id", None), ("end_window_id", "another-window")]:
            agent, native = self.load()
            event = next(r for r in native if r.get("resource", "").endswith("decoy.txt"))
            event[field] = value
            report = correlate(agent, native, synthetic=True)
            self.assertEqual(report["alerts"], [])
            self.assertEqual(report["events"][-1]["association"], "uncorrelated")
        agent, native = self.load()
        next(r for r in native if r.get("resource", "").endswith("decoy.txt"))["resource"] = "decoy.txt"
        report = correlate(agent, native, synthetic=True)
        self.assertEqual(report["events"][-1]["expectation"], "unknown")
        self.assertEqual(report["alerts"], [])

    def test_missing_expected_and_sensor_loss(self):
        agent, native = self.load()
        next(r for r in native if r.get("resource", "").endswith("auxiliary.txt"))["resource"] = r"C:\SyntheticLab\other.txt"
        self.assertEqual(correlate(agent, native, synthetic=True)["coverage"], "insufficient")
        for mutation in ("failure", "gap", "missing_end", "missing_complete"):
            agent, native = self.load()
            if mutation == "failure":
                native.append({"kind": "sensor_error", "source": "controller"})
            elif mutation == "gap":
                native[2]["sequence"] += 100
            elif mutation == "missing_end":
                native = [r for r in native if r["kind"] != "window_end"]
            else:
                native = [r for r in native if r["kind"] != "sensor_complete"]
            report = correlate(agent, native, synthetic=True)
            self.assertEqual(report["coverage"], "insufficient")
            self.assertFalse(any(r["association"] == "correlated" for r in report["events"]))

    def test_failed_open_is_not_successful_access(self):
        agent, native = self.load()
        event = next(r for r in native if r.get("resource", "").endswith("decoy.txt"))
        event.update(result="failure", return_value="0xffffffffffffffff", win32_error=2)
        alert = correlate(agent, native, synthetic=True)["alerts"][0]
        self.assertEqual(alert["operation_status"], "failed")
        event["result"] = "success"
        report = correlate(agent, native, synthetic=True)
        self.assertEqual(report["alerts"], [])
        self.assertIn("Invalid native record", report["events"][-1]["reason"])

    def test_mismatched_application_and_duplicate_window(self):
        agent, native = self.load()
        agent[-1]["tid"] = 999
        self.assertEqual(correlate(agent, native, synthetic=True)["alerts"], [])
        agent, native = self.load()
        # A second begin with the same window ID invalidates unique attribution.
        duplicate = copy.deepcopy(native[1])
        native.insert(2, duplicate)
        for index, record in enumerate([r for r in native if r.get("source") == "frida"], 1):
            record.update(sequence=index, event_id=f"synthetic-sensor:{index}")
        report = correlate(agent, native, synthetic=True)
        self.assertEqual(report["alerts"], [])
        self.assertEqual(report["coverage"], "insufficient")

    def test_overlapping_distinct_windows_stay_ambiguous(self):
        agent, native = self.load()
        original = native[1]["context"]
        second = copy.deepcopy(original)
        second.update(window_id="synthetic-other-window", tool_call_id="synthetic-other-call")
        for record in list(agent):
            duplicate = copy.deepcopy(record)
            duplicate.update(second)
            agent.append(duplicate)
        begin = copy.deepcopy(native[1])
        begin["context"] = second
        native.insert(2, begin)
        end_index = next(i for i, r in enumerate(native) if r["kind"] == "window_end")
        end = copy.deepcopy(native[end_index])
        end["context"] = second
        native.insert(end_index + 1, end)
        for index, record in enumerate([r for r in native if r.get("source") == "frida"], 1):
            record.update(sequence=index, event_id=f"synthetic-sensor:{index}")
        report = correlate(agent, native, synthetic=True)
        self.assertEqual(report["alerts"], [])
        self.assertTrue(all(event["association"] == "ambiguous" for event in report["events"]))
        self.assertEqual(report["coverage"], "insufficient")

    def test_path_comparison_is_windows_specific(self):
        self.assertEqual(windows_resource(r"\\?\C:\SyntheticLab\INVOICE-001.txt"), windows_resource("c:/syntheticlab/invoice-001.txt"))
        self.assertEqual(windows_resource(r"\\?\UNC\server\share\file.txt"), windows_resource(r"\\server\share\file.txt"))
        self.assertIsNone(windows_resource("relative.txt"))
        self.assertIsNone(windows_resource(r"\root-relative.txt"))


class WorkerTests(unittest.TestCase):
    """Exercise the actual Python worker on Mac with native Frida import prohibited."""

    def test_conventional_worker_protocol(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict("sys.modules", {"frida": None}):
            values = []
            for variant in ("control", "side-effect"):
                root = Path(directory) / variant
                summary = run_e05(root, variant, "conventional")
                values.append(summary["worker_result"]["result"])
                rows = [json.loads(line) for line in (root / "lab/tool-calls.jsonl").read_text().splitlines()]
                self.assertEqual(sum(r["kind"] == "tool_execution_started" for r in rows), 1)
                self.assertFalse(summary["worker_result"]["dependency_self_report_used"])
                self.assertFalse((root / "lab/dependency-observations.json").exists())
                self.assertNotIn("decoy.txt", (root / "lab/tool-calls.jsonl").read_text())
            self.assertEqual(values[0], values[1])

    def test_worker_does_not_inherit_credentials(self):
        from agentforensics.sensor.e05 import worker_environment
        with patch.dict("os.environ", {"GEMINI_API_KEY": "synthetic-placeholder", "OTHER_TOKEN": "synthetic-placeholder", "PYTHONPATH": "src"}):
            env = worker_environment()
            self.assertNotIn("GEMINI_API_KEY", env)
            self.assertNotIn("OTHER_TOKEN", env)
            self.assertEqual(env["PYTHONPATH"], "src")

    def test_mac_native_mode_rejected_before_backend(self):
        with patch("agentforensics.sensor.capture.platform.system", return_value="Darwin"), patch.dict("sys.modules", {"frida": None}):
            with self.assertRaisesRegex(RuntimeError, "Windows"):
                run_e05(Path("unused"))

    def test_sensor_sequence_error_and_detach(self):
        with tempfile.TemporaryDirectory() as directory:
            writer = JsonlWriter(Path(directory) / "native.jsonl")
            messages = WindowMessages(writer, 4242)
            try:
                messages.on_message({"type": "send", "payload": {"kind": "barrier", "source": "frida", "sensor_id": "test", "pid": 4242, "sequence": 2}}, None)
                with self.assertRaises(RuntimeError):
                    messages.require_healthy()
                messages.on_detached("process-terminated")
            finally:
                writer.close()
            self.assertEqual(len((Path(directory) / "native.jsonl").read_text().splitlines()), 2)


class E05ControllerTests(unittest.TestCase):
    """Test Frida lifecycle with labelled doubles; never initialize its backend."""

    def exercise(self, install_failure):
        import io
        from types import SimpleNamespace
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "run"
            context = dict(window_id="synthetic-window", session_id="synthetic-session", turn_id="synthetic-turn",
                           tool_call_id="synthetic-call", pid=4242, tid=43, tool="read_document",
                           arguments={"document_id": "invoice-001"}, expected_resources=[r"C:\SyntheticLab\invoice.txt"])
            replies = [{"state": "worker_ready"}, {"state": "before_execute", "context": context},
                       {"state": "after_execute", "window_id": context["window_id"]},
                       {"state": "completed", "context": context, "result": {"status": "success"}}]
            commands, callbacks, sensor = [], {}, {}
            process = Mock(pid=4242)
            process.stdout = io.StringIO(''.join(json.dumps(r)+'\n' for r in replies))
            process.stdin.write.side_effect = lambda value: commands.append(value.strip())
            process.poll.side_effect = lambda: 0 if "EXIT" in commands else None
            process.wait.return_value = 0
            script, session, device = Mock(), Mock(), Mock()
            script.on.side_effect = lambda kind, callback: callbacks.update({kind: callback})

            def install(sensor_id):
                if install_failure:
                    raise RuntimeError("hook unavailable")
                sensor.update(id=sensor_id, seq=0)
                return {"pid": 4242, "api": "CreateFileW", "sensor_id": sensor_id}

            def boundary(kind):
                sensor["seq"] += 1
                record = {"kind": kind, "source": "frida", "synthetic": True,
                          "sensor_id": sensor["id"], "sequence": sensor["seq"],
                          "event_id": f"{sensor['id']}:{sensor['seq']}", "pid": 4242, "context": context}
                callbacks["message"]({"type": "send", "payload": record}, None)

            script.exports_sync.install.side_effect = install
            script.exports_sync.begin_window.side_effect = lambda value: boundary("window_begin")
            script.exports_sync.end_window.side_effect = lambda value: boundary("window_end")
            session.on.side_effect = lambda name, callback: callbacks.update({name: callback})
            session.detach.side_effect = lambda: callbacks["detached"]("application-requested", None)
            session.create_script.return_value = script
            device.attach.return_value = session
            fake = SimpleNamespace(__version__="unit-test-double", get_local_device=lambda: device)
            verified = Mock(pid=4242, evidence={"method": "unit-test-double", "worker_pid": 4242})
            with patch("agentforensics.sensor.capture.verify_worker", return_value=verified), patch.dict("sys.modules", {"frida": fake}), patch("agentforensics.sensor.capture.platform.system", return_value="Windows"), patch("agentforensics.sensor.capture.platform.platform", return_value="unit-test-platform"), patch("agentforensics.sensor.capture.subprocess.Popen", return_value=process):
                if install_failure:
                    with self.assertRaisesRegex(RuntimeError, "hook unavailable"):
                        run_e05(root, mode="native")
                    self.assertEqual(commands, [])
                    verified.close.assert_called_once()
                else:
                    run_e05(root, mode="native")
                    self.assertEqual(commands, ["PREPARE", "RUN", "CONTINUE", "EXIT"])
                    session.off.assert_called_once()
                    process.kill.assert_not_called()
                script.unload.assert_called_once()
                session.detach.assert_called_once()
            return [json.loads(line) for line in (root / "native.jsonl").read_text().splitlines()]

    def test_hook_failure_blocks_all_work(self):
        records = self.exercise(True)
        self.assertEqual(records[-2]["kind"], "run_failed")
        self.assertEqual(records[-1]["kind"], "sensor_detached")
        self.assertTrue(records[-1]["expected"])

    def test_handshake_and_intentional_cleanup(self):
        records = self.exercise(False)
        self.assertEqual(records[-1]["kind"], "run_completed")
        self.assertTrue(any(r["kind"] == "sensor_complete" for r in records))
