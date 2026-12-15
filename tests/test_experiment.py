"""Portable unit tests using synthetic messages, never native evidence."""

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentforensics.events.collector import JsonlWriter, validate_open_event
from agentforensics.lab.file_probe import SYNTHETIC_TEXT, main, perform_operations
from agentforensics.sensor.controller import SensorMessages, read_result, run_experiment


def example_event():
    """Return a test double; it was not produced by Frida."""
    return dict(kind="file_open", source="frida", timestamp="2026-12-13T20:00:00Z",
                pid=123, tid=456, api="CreateFileW", resource="C:\\lab\\input.txt",
                return_value="0x42", result="success", win32_error=0)


class ExperimentTests(unittest.TestCase):
    """Check workload, protocol, schema and persistence without native hooks."""

    def test_workload(self):
        """Verify independent filesystem effects and the expected missing-file error."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "input.txt").write_text(SYNTHETIC_TEXT, encoding="utf-8")
            self.assertEqual(perform_operations(root)["missing_file"], "FileNotFoundError")
            self.assertEqual((root / "output.txt").read_text(encoding="utf-8"), "Synthetic report\n" + SYNTHETIC_TEXT)
            self.assertFalse((root / "missing.txt").exists())
            with self.assertRaises(FileExistsError):
                perform_operations(root)

    def test_worker_refuses_to_run_without_go(self):
        """EOF or an unexpected command cannot release the workload."""
        with patch("sys.argv", ["probe", "unused"]), patch("sys.stdin", io.StringIO("STOP\n")), patch("agentforensics.lab.file_probe.perform_operations") as run:
            self.assertEqual(main(), 2)
            run.assert_not_called()

    def test_schema_rejects_bad_fields(self):
        """Invalid attribution, types and timestamps must not become native records."""
        validate_open_event(example_event(), 123)
        for field, value in [("pid", 999), ("tid", False), ("api", "invented"),
                             ("resource", None), ("return_value", "42"),
                             ("result", "unknown"), ("timestamp", "yesterday")]:
            with self.subTest(field=field), self.assertRaises((ValueError, TypeError)):
                validate_open_event({**example_event(), field: value}, 123)

    def test_messages_and_barrier(self):
        """Persist one event, acknowledge drain, and latch JavaScript errors."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.jsonl"
            writer = JsonlWriter(path)
            messages = SensorMessages(writer, 123)
            messages.on_message({"type": "send", "payload": example_event()}, None)
            messages.on_message({"type": "send", "payload": {"kind": "barrier"}}, None)
            self.assertTrue(messages.barrier.is_set())
            messages.require_healthy()
            messages.on_message({"type": "error", "description": "test error"}, None)
            with self.assertRaises(RuntimeError):
                messages.require_healthy()
            writer.close()
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(rows[0], example_event())
            self.assertEqual(rows[1]["kind"], "sensor_error")
            with self.assertRaises(FileExistsError):
                JsonlWriter(path)

    def test_detachment_fails_health(self):
        """Losing the session cannot be reported as a healthy sensor."""
        messages = SensorMessages(None, 123)
        messages.on_detached("process-terminated")
        with self.assertRaises(RuntimeError):
            messages.require_healthy()

    def test_worker_result_eof(self):
        """A dead worker cannot look like successful completion."""
        with self.assertRaises(RuntimeError):
            read_result(io.StringIO(""), 1)

    def test_non_windows_rejected_before_frida(self):
        """Portable tests must not initialize the unstable Mac native backend."""
        with patch("agentforensics.sensor.controller.platform.system", return_value="Darwin"):
            with self.assertRaisesRegex(RuntimeError, "Windows"):
                run_experiment(Path("unused"))


class ControllerLifecycleTests(unittest.TestCase):
    """Use explicit Frida/process doubles to check ordering, not API coverage."""

    def exercise(self, install_failure):
        """Run the orchestration with a fake owned worker and fake sensor."""
        from types import SimpleNamespace
        from unittest.mock import Mock
        from agentforensics.lab.file_probe import SYNTHETIC_TEXT

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "run"
            order = []
            callbacks = {}
            process = Mock(pid=123)
            process.stdout = io.StringIO('{"state":"worker_ready"}\n{"status":"completed"}\n')
            process.poll.return_value = None
            process.wait.return_value = 0

            def command(text):
                order.append(text.strip())
                if text == "GO\n":
                    (root / "output.txt").write_text("Synthetic report\n" + SYNTHETIC_TEXT, encoding="utf-8")

            process.stdin.write.side_effect = command
            script = Mock()
            script.on.side_effect = lambda name, callback: callbacks.update({name: callback})

            def install():
                order.append("installed")
                if install_failure:
                    raise RuntimeError("hook unavailable")
                return {"pid": 123, "api": "CreateFileW"}

            script.exports_sync.install.side_effect = install
            script.exports_sync.barrier.side_effect = lambda: callbacks["message"]({"type": "send", "payload": {"kind": "barrier"}}, None)
            session = Mock()
            session.on.side_effect = lambda name, callback: callbacks.update({name: callback})
            session.detach.side_effect = lambda: callbacks["detached"]("application-requested", None)
            session.create_script.return_value = script
            device = Mock()
            device.attach.return_value = session
            fake = SimpleNamespace(__version__="unit-test-double", get_local_device=lambda: device)
            verified = Mock(pid=123, evidence={"method": "unit-test-double", "worker_pid": 123})
            with patch("agentforensics.sensor.controller.verify_worker", return_value=verified), patch.dict("sys.modules", {"frida": fake}), patch("agentforensics.sensor.controller.platform.system", return_value="Windows"), patch("agentforensics.sensor.controller.platform.platform", return_value="unit-test-platform"), patch("agentforensics.sensor.controller.subprocess.Popen", return_value=process):
                if install_failure:
                    with self.assertRaisesRegex(RuntimeError, "hook unavailable"):
                        run_experiment(root)
                    self.assertNotIn("GO", order)
                    self.assertEqual(order, ["installed"])
                else:
                    run_experiment(root)
                    self.assertEqual(order, ["installed", "GO", "EXIT"])
                    session.off.assert_called_once()
                script.unload.assert_called_once()
                session.detach.assert_called_once()
                verified.close.assert_called_once()
                process.stdin.close.assert_called_once()
            return [json.loads(line) for line in (root / "events.jsonl").read_text().splitlines()]

    def test_hook_failure_never_releases_worker(self):
        """An attach/install failure preserves failure evidence and kills the worker."""
        rows = self.exercise(True)
        self.assertEqual(rows[-2]["kind"], "run_failed")
        self.assertEqual(rows[-1]["kind"], "sensor_detached")
        self.assertTrue(rows[-1]["expected"])

    def test_readiness_precedes_go(self):
        """Successful orchestration is not mislabeled as proven native coverage."""
        rows = self.exercise(False)
        self.assertEqual(rows[-1]["kind"], "run_completed")
        self.assertFalse(rows[-1]["instrumentation_validated"])
        self.assertFalse(any(row["kind"] == "file_open" for row in rows))
