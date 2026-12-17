"""Independent process identity, liveness and cleanup tests without a Frida backend."""

import copy
import os
import sys
import unittest
from unittest.mock import Mock

from agentforensics.sensor.identity import verify_worker
from agentforensics.sensor.controller import SensorMessages, detach_session


class Lease:
    """OS inspection double with separately controlled immutable process facts."""

    def __init__(self, row):
        self.initial = copy.deepcopy(row)
        self.current = copy.deepcopy(row)
        self.closed = False

    def inspect(self):
        if self.current is None:
            raise RuntimeError("Worker terminated prematurely")
        return copy.deepcopy(self.current)

    def close(self):
        self.closed = True


class IdentityTests(unittest.TestCase):
    def setup_case(self, indirect=False):
        process = Mock(pid=100)
        process.poll.return_value = None
        root = Lease({"pid": 100, "ppid": os.getpid(), "created": 10, "image": sys.executable})
        worker = Lease({"pid": 200, "ppid": 100, "created": 11, "image": sys._base_executable}) if indirect else root
        rows = {100: root, worker.initial["pid"]: worker}
        hello = {"state": "worker_ready", "controller_nonce": "unit-nonce", "pid": worker.initial["pid"],
                 "ppid": worker.initial["ppid"], "executable": sys.executable}
        return process, root, worker, hello, lambda pid: rows[pid]

    def test_direct_and_launcher_child(self):
        for indirect in (False, True):
            process, root, worker, hello, factory = self.setup_case(indirect)
            verified = verify_worker(process, hello, "unit-nonce", windows=True, lease_factory=factory)
            self.assertEqual(verified.pid, 200 if indirect else 100)
            verified.check()
            verified.close()
            self.assertTrue(root.closed)
            self.assertTrue(worker.closed)

    def test_unrelated_parent_image_and_creation_are_rejected(self):
        for field, value in [("ppid", 999), ("image", "/unrelated/program.exe"), ("created", 1)]:
            process, root, worker, hello, factory = self.setup_case(True)
            worker.initial[field] = value
            worker.current[field] = value
            if field == "ppid":
                hello["ppid"] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                verify_worker(process, hello, "unit-nonce", windows=True, lease_factory=factory)
            self.assertTrue(root.closed)
            self.assertTrue(worker.closed)

    def test_forged_handshake_and_wrong_ppid(self):
        for field, value in [("controller_nonce", "wrong"), ("executable", "/wrong/python"),
                             ("pid", True), ("ppid", 555), ("state", "completed")]:
            process, root, worker, hello, factory = self.setup_case(True)
            hello[field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                verify_worker(process, hello, "unit-nonce", windows=True, lease_factory=factory)

    def test_worker_exit_identity_change_and_launcher_exit(self):
        for change in ("worker_exit", "identity", "launcher_exit"):
            process, root, worker, hello, factory = self.setup_case(True)
            verified = verify_worker(process, hello, "unit-nonce", windows=True, lease_factory=factory)
            if change == "worker_exit":
                worker.current = None
            elif change == "identity":
                worker.current["created"] = 999
            else:
                process.poll.return_value = 0
            try:
                with self.assertRaises(RuntimeError):
                    verified.check()
            finally:
                verified.close()
            self.assertTrue(root.closed)
            self.assertTrue(worker.closed)

    def test_posix_accepts_only_live_owned_direct_child(self):
        process, root, worker, hello, factory = self.setup_case()
        verified = verify_worker(process, hello, "unit-nonce", windows=False)
        verified.close()
        hello["pid"] += 1
        with self.assertRaises(RuntimeError):
            verify_worker(process, hello, "unit-nonce", windows=False)
        hello["pid"] -= 1
        process.poll.return_value = 0
        with self.assertRaises(RuntimeError):
            verify_worker(process, hello, "unit-nonce", windows=False)


class DetachTests(unittest.TestCase):
    def test_expected_detach_preserves_callback_context(self):
        writer, session = Mock(), Mock()
        messages = SensorMessages(writer, 100)
        session.detach.side_effect = lambda: messages.on_detached("application-requested")
        detach_session(session, messages, "unit-cleanup")
        messages.require_healthy()
        event = writer.write.call_args.args[0]
        self.assertEqual(event["kind"], "sensor_detached")
        self.assertTrue(event["expected"])
        self.assertEqual(event["context"], "unit-cleanup")
        self.assertEqual(event["reason"], "application-requested")

    def test_unexpected_and_crashing_detach_fail(self):
        for expected, crash in [(None, None), ("cleanup", "synthetic-crash")]:
            messages = SensorMessages(Mock(), 100)
            messages.detach_context = expected
            messages.on_detached("process-terminated", crash)
            with self.assertRaises(RuntimeError):
                messages.require_healthy()
            self.assertFalse(messages.writer.write.call_args.args[0]["expected"])


class ControllerIdentityGateTests(unittest.TestCase):
    def test_rejected_identity_never_attaches_or_releases(self):
        import io
        import json
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from agentforensics.sensor.e05 import run_e05
        from agentforensics.sensor.controller import run_experiment
        for module, run in [("agentforensics.sensor.capture", run_e05), ("agentforensics.sensor.controller", run_experiment)]:
            with tempfile.TemporaryDirectory() as directory:
                process = Mock(pid=100)
                process.stdout = io.StringIO(json.dumps({"state": "worker_ready"})+'\n')
                process.poll.return_value = None
                process.wait.return_value = 0
                frida = Mock()
                frida.__version__ = "unit-test-double"
                with patch.dict("sys.modules", {"frida": frida}), patch(module+".platform.system", return_value="Windows"), patch(module+".platform.platform", return_value="unit-test-platform"), patch(module+".subprocess.Popen", return_value=process), patch(module+".verify_worker", side_effect=RuntimeError("Unrelated process")):
                    with self.assertRaisesRegex(RuntimeError, "Unrelated process"):
                        run(Path(directory)/"run")
                frida.get_local_device.assert_not_called()
                process.stdin.write.assert_not_called()
                process.stdin.close.assert_called_once()
                self.assertTrue(process.stdout.closed)
