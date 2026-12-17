"""Run one controlled Windows experiment; never attach to arbitrary processes."""

from datetime import datetime, timezone
from importlib.resources import files
import json
from pathlib import Path
import platform
import queue
import subprocess
import sys
import threading

from agentforensics.events.collector import JsonlWriter, validate_open_event
from agentforensics.lab.file_probe import SYNTHETIC_TEXT
from agentforensics.sensor.identity import controller_nonce, verify_worker


def read_result(stream, timeout: float) -> dict:
    """Read a worker result with a bounded wait, including unexpected EOF."""
    lines = queue.Queue()
    threading.Thread(target=lambda: lines.put(stream.readline()), daemon=True).start()
    try:
        line = lines.get(timeout=timeout)
    except queue.Empty as exc:
        raise TimeoutError("Worker did not report completion") from exc
    if not line:
        raise RuntimeError("Worker exited before reporting completion")
    return json.loads(line)


class SensorMessages:
    """Consume ordered Frida messages and latch failures instead of hiding them."""

    def __init__(self, writer: JsonlWriter, pid: int):
        """Bind telemetry to the owned worker and create a drain barrier."""
        self.writer = writer
        self.pid = pid
        self.barrier = threading.Event()
        self.failed = threading.Event()
        self.detached = threading.Event()
        self.detach_context = None

    def on_message(self, message, data) -> None:
        """Persist valid events; retain raw failures and fail the run closed."""
        try:
            if message.get("type") != "send" or data is not None:
                raise ValueError("Unexpected Frida message")
            payload = message["payload"]
            if payload.get("kind") == "barrier":
                self.barrier.set()
                return
            validate_open_event(payload, self.pid)
            self.writer.write(payload)
        except Exception as exc:
            self.failed.set()
            try:
                self.writer.write({"kind": "sensor_error", "source": "controller",
                                   "error": str(exc), "raw_message": message})
            except Exception:
                # Disk errors must still prevent a successful run.
                pass

    def on_detached(self, reason, crash=None) -> None:
        """Preserve the detach notification and distinguish deliberate cleanup from loss."""
        expected = self.detach_context is not None and crash is None
        if not expected:
            self.failed.set()
        try:
            if self.writer is not None:
                self.writer.write({"kind": "sensor_detached" if expected else "sensor_error",
                                   "source": "controller", "timestamp": datetime.now(timezone.utc).isoformat(),
                                   "pid": self.pid, "expected": expected, "reason": str(reason),
                                   "crash": str(crash) if crash is not None else None,
                                   "context": self.detach_context})
        finally:
            self.detached.set()

    def require_healthy(self) -> None:
        """Refuse to proceed after any telemetry or lifecycle failure."""
        if self.failed.is_set():
            raise RuntimeError("Sensor failed; evidence is incomplete")


def detach_session(session, messages, context):
    """Retain the actual callback through intentional detach, including its context."""
    messages.detach_context = context
    session.detach()
    if not messages.detached.wait(2):
        messages.writer.write({"kind": "sensor_detach_unconfirmed", "source": "controller",
                               "context": context, "pid": messages.pid})
    session.off("detached", messages.on_detached)


def close_owned_process(process, verified=None):
    """Close the control pipe before reaping the owned launcher and release leases."""
    try:
        if process is not None:
            process.stdin.close()
            if process.poll() is None:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            else:
                process.wait()
            process.stdout.close()
    finally:
        if verified is not None:
            verified.close()


def run_experiment(root: Path, timeout: float = 20) -> Path:
    """Create a fresh lab, attach, arm, release, drain, and clean up resources.

    The run directory must not exist. Completion describes transport/workload
    success only; native coverage requires independent evidence review.
    """
    if platform.system() != "Windows":
        raise RuntimeError("Native integration requires Windows; use unit tests on Mac")
    if timeout <= 0:
        raise ValueError("Timeout must be positive")
    import frida

    root = root.resolve()
    root.mkdir(parents=True, exist_ok=False)
    (root / "input.txt").write_text(SYNTHETIC_TEXT, encoding="utf-8")
    writer = JsonlWriter(root / "events.jsonl")
    process = session = script = messages = verified = None
    nonce = controller_nonce()

    def record(kind: str, **fields) -> None:
        """Timestamp controller records without presenting them as native evidence."""
        writer.write({"kind": kind, "source": "controller",
                      "timestamp": datetime.now(timezone.utc).isoformat(), **fields})

    try:
        record("run_started", python=sys.version, frida=frida.__version__,
               os=platform.platform(), architecture=platform.machine())
        with (root / "worker.stderr.txt").open("x", encoding="utf-8") as stderr:
            process = subprocess.Popen(
                [sys.executable, "-u", "-m", "agentforensics.lab.file_probe", str(root), "--controller-nonce", nonce],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                text=True, encoding="utf-8",
            )
            hello = read_result(process.stdout, timeout)
            verified = verify_worker(process, hello, nonce)
            record("worker_verified", **verified.evidence)
            verified.check()
            messages = SensorMessages(writer, verified.pid)
            session = frida.get_local_device().attach(verified.pid)
            verified.check()
            session.on("detached", messages.on_detached)
            script = session.create_script(files("agentforensics.sensor").joinpath("hooks.js").read_text(encoding="utf-8"))
            script.on("message", messages.on_message)
            script.load()
            readiness = script.exports_sync.install()
            if readiness.get("pid") != verified.pid or readiness.get("api") != "CreateFileW":
                raise RuntimeError("Invalid sensor readiness response")
            messages.require_healthy()
            record("sensor_ready", **readiness)
            verified.check()
            process.stdin.write("GO\n")
            process.stdin.flush()
            result = read_result(process.stdout, timeout)
            record("worker_result", result=result)
            if result.get("status") != "completed":
                raise RuntimeError("Worker failed")
            script.exports_sync.barrier()
            if not messages.barrier.wait(timeout):
                raise TimeoutError("Sensor drain barrier not received")
            messages.require_healthy()
            expected = "Synthetic report\n" + SYNTHETIC_TEXT
            if (root / "output.txt").read_text(encoding="utf-8") != expected or (root / "missing.txt").exists():
                raise RuntimeError("Independent filesystem checks failed")
            # Keep the worker alive until evidence has drained and hooks unload.
            script.unload()
            script = None
            messages.require_healthy()
            detach_session(session, messages, "completed_file_probe")
            messages.require_healthy()
            session = None
            process.stdin.write("EXIT\n")
            process.stdin.flush()
            if process.wait(timeout=timeout) != 0:
                raise RuntimeError("Worker exit failed")
            record("run_completed", instrumentation_validated=False,
                   note="Review native events against scenario before claiming coverage")
        return root / "events.jsonl"
    except BaseException as exc:
        record("run_failed", error=f"{type(exc).__name__}: {exc}")
        raise
    finally:
        # Cleanup must not mask the original failure or release an unarmed worker.
        try:
            if script is not None:
                script.unload()
        except Exception as exc:
            record("cleanup_error", error=str(exc))
        try:
            if session is not None:
                detach_session(session, messages, "file_probe_exception_cleanup")
        except Exception as exc:
            record("cleanup_error", error=str(exc))
        close_owned_process(process, verified)
        writer.close()


def run_e05_experiment(root: Path, variant="control", mode="hybrid", timeout=20, *, policy="v1"):
    """Extend the existing controller with a dedicated tool-worker experiment."""
    from agentforensics.sensor.e05 import run_e05
    return run_e05(root, variant, mode, timeout, policy=policy)
