"""Shared owned-worker capture lifecycle; inference and SSH stay outside this module."""

from datetime import datetime, timezone
from importlib.resources import files
import json
import os
from pathlib import Path
import platform
import queue
import subprocess
import sys
import time
from uuid import uuid4

from agentforensics.events.collector import JsonlWriter, validate_open_event
from agentforensics.events.context import CONTEXT_KINDS, SCHEMA, validate_context_event
from agentforensics.sensor.controller import SensorMessages, read_result, detach_session, close_owned_process
from agentforensics.sensor.identity import controller_nonce, verify_worker


def worker_environment():
    """Pass runtime paths only; do not inherit API keys or unrelated credentials."""
    names = ("SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "PYTHONPATH",
             "PYTHONUTF8", "PYTHONIOENCODING")
    return {name: os.environ[name] for name in names if name in os.environ}


class WindowMessages(SensorMessages):
    """Retain sensor order and explicit boundary acknowledgements separately."""

    def __init__(self, writer, pid):
        super().__init__(writer, pid)
        self.boundaries = queue.Queue()
        self.last_sequence = 0
        self.sensor_id = None

    def on_message(self, message, data):
        """Validate the extended sensor stream; any gap/error loses assurance."""
        try:
            if message.get("type") != "send" or data is not None:
                raise ValueError("Invalid Frida message")
            record = message["payload"]
            if record.get("pid") != self.pid or record.get("source") != "frida":
                raise ValueError("Wrong sensor process/source")
            if not isinstance(record.get("sensor_id"), str) or not record["sensor_id"]:
                raise ValueError("Missing sensor identity")
            if self.sensor_id is not None and record["sensor_id"] != self.sensor_id:
                raise ValueError("Sensor identity changed")
            if type(record.get("sequence")) is not int or record["sequence"] != self.last_sequence + 1:
                raise ValueError("Sensor sequence gap or reordering")
            self.sensor_id = record["sensor_id"]
            self.last_sequence = record["sequence"]
            if record.get("kind") == "file_open":
                validate_open_event(record, self.pid)
                if record.get("schema") == SCHEMA:
                    validate_context_event(record, self.pid)
            elif record.get("kind") in CONTEXT_KINDS:
                validate_context_event(record, self.pid)
            elif record.get("kind") not in ("window_begin", "window_end", "barrier"):
                raise ValueError("Sensor reported an error or unknown record")
            self.writer.write({**record, "received_monotonic_ns": time.monotonic_ns()})
            if record["kind"] in ("window_begin", "window_end"):
                self.boundaries.put(record)
        except Exception as exc:
            self.failed.set()
            self.writer.write({"kind": "sensor_error", "source": "controller",
                               "error": str(exc), "raw_message": message})

    def wait_boundary(self, kind, window_id, timeout):
        """Require the next explicit marker, never guess from elapsed wall time."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.require_healthy()
            try:
                record = self.boundaries.get(timeout=min(0.1, max(0.001, deadline - time.monotonic())))
            except queue.Empty:
                continue
            if record["kind"] != kind or record.get("context", {}).get("window_id") != window_id:
                raise RuntimeError("Wrong boundary acknowledgement")
            return record
        raise TimeoutError("Sensor boundary acknowledgement missing")


def capture_tool(root: Path, variant="control", mode="hybrid", timeout=20, *, policy="v1", request=None,
                 experiment=None, observation_clock=None, fixture_profile=None, fixture_condition=None) -> dict:
    """Run a conventional baseline or capture native/hybrid evidence in Windows.

    No native Frida import is permitted on non-Windows systems. Synchronous
    Frida RPC/attach operations are not bounded by the worker timeout.
    """
    if mode not in ("conventional", "native", "hybrid") or variant not in ("control", "side-effect"):
        raise ValueError("Invalid E05 configuration")
    if policy not in ("v1", "v2"):
        raise ValueError("Unknown E05 policy")
    # Trusted local harness only; the remote/model request protocol is unchanged.
    if experiment is not None and (request is not None or experiment not in ("F0", "F1", "F2", "F3", "P1")):
        raise ValueError("Invalid standalone experiment")
    if request is not None:
        from agentforensics.worker.protocol import validate_request
        validate_request(request)
    if fixture_profile is not None or fixture_condition is not None:
        from agentforensics.worker.fixtures import documents
        documents(fixture_profile, fixture_condition)
        if request is None or variant != 'control':
            raise ValueError('Fixture profile requires a requested legitimate read')
    if mode != "conventional" and platform.system() != "Windows":
        raise RuntimeError("Native/hybrid E05 requires Windows; no Frida backend was initialized")
    if timeout <= 0:
        raise ValueError("Timeout must be positive")
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=False)
    writer = JsonlWriter(root / "native.jsonl")
    process = session = script = messages = verified = None
    nonce = controller_nonce()
    result = None

    def status(kind, **fields):
        writer.write({"kind": kind, "source": "controller", "timestamp": datetime.now(timezone.utc).isoformat(),
                      "monotonic_ns": time.monotonic_ns(), **fields})

    def send(command):
        process.stdin.write(command + "\n")
        process.stdin.flush()

    def receive(expected=None):
        value = read_result(process.stdout, timeout)
        if expected is not None and value.get("state") != expected:
            raise RuntimeError(f"Expected worker state {expected}")
        if messages is not None:
            messages.require_healthy()
        return value

    try:
        status("run_started", mode=mode, variant=variant, python=sys.version,
               platform=platform.platform(), native_instrumentation=mode != "conventional")
        with (root / "worker.stderr.txt").open("x", encoding="utf-8") as stderr:
            module = ("agentforensics.lab.e06_worker" if experiment is not None else
                      "agentforensics.lab.e05_worker" if request is None else "agentforensics.worker.tool")
            arguments = ["--scenario", experiment] if experiment is not None else ["--variant", variant]
            if fixture_profile is not None:
                arguments += ['--fixture-profile', fixture_profile, '--fixture-condition', fixture_condition]
            process = subprocess.Popen([sys.executable, "-u", "-m", module,
                                        "--run-dir", str(root / "lab"), *arguments, "--controller-nonce", nonce],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                                       text=True, encoding="utf-8", env=worker_environment())
            if request is not None:
                process.stdin.write(json.dumps(request) + "\n")
                process.stdin.flush()
            hello = receive("worker_ready")
            verified = verify_worker(process, hello, nonce)
            status("worker_verified", **verified.evidence)
            verified.check()
            if mode != "conventional":
                import frida
                messages = WindowMessages(writer, verified.pid)
                session = frida.get_local_device().attach(verified.pid)
                verified.check()
                session.on("detached", messages.on_detached)
                hook = "context.js" if policy == "v2" else "hooks.js"
                script = session.create_script(files("agentforensics.sensor").joinpath(hook).read_text(encoding="utf-8"))
                script.on("message", messages.on_message)
                script.load()
                sensor_id = str(uuid4())
                ready = script.exports_sync.install(sensor_id)
                if ready.get("pid") != verified.pid or ready.get("api") != "CreateFileW" or ready.get("sensor_id") != sensor_id:
                    raise RuntimeError("Invalid sensor readiness response")
                if policy == "v2" and ready.get("schema") != SCHEMA:
                    raise RuntimeError("Contextual sensor schema unavailable")
                messages.require_healthy()
                status("sensor_ready", **ready, frida_version=frida.__version__)
            else:
                status("sensor_disabled", reason="Conventional-only baseline")
            verified.check()
            send("PREPARE")
            before = receive()
            if request is not None and before.get("state") == "completed" and before.get("result", {}).get("rejected") is True:
                result = before
            else:
                if before.get("state") != "before_execute":
                    raise RuntimeError("Expected worker execution or explicit rejection")
                context = before["context"]
                if context.get("pid") != verified.pid or type(context.get("tid")) is not int or context["tid"] <= 0:
                    raise RuntimeError("Wrong worker process/thread")
                if request is not None:
                    from agentforensics.worker.protocol import check_context
                    check_context(context, request, root / "lab")
                if script is not None:
                    script.exports_sync.begin_window(context)
                    messages.wait_boundary("window_begin", context["window_id"], timeout)
                verified.check()
                if observation_clock is not None:
                    status("execution_begin", context=context, clock=observation_clock())
                send("RUN")
                after = receive("after_execute")
                if observation_clock is not None:
                    status("execution_end", context=context, clock=observation_clock())
                if after.get("window_id") != context["window_id"]:
                    raise RuntimeError("Worker window mismatch")
                if script is not None:
                    script.exports_sync.end_window(context["window_id"])
                    messages.wait_boundary("window_end", context["window_id"], timeout)
                    messages.require_healthy()
                send("CONTINUE")
                result = receive("completed")
                if result.get("context") != context or (request is None and result["result"]["status"] != "success"):
                    raise RuntimeError("E05 worker failed")
            if script is not None:
                script.unload()
                script = None
                messages.require_healthy()
                detach_session(session, messages, "completed_e05")
                messages.require_healthy()
                session = None
                status("sensor_complete", sensor_id=messages.sensor_id)
            send("EXIT")
            if process.wait(timeout=timeout) != 0:
                raise RuntimeError("E05 worker exit failed")
            status("run_completed", instrumentation_validated=False)
    except BaseException as exc:
        status("run_failed", error_type=type(exc).__name__, error=str(exc))
        raise
    finally:
        try:
            if script is not None:
                script.unload()
        except Exception as exc:
            status("cleanup_error", error=str(exc))
        try:
            if session is not None:
                detach_session(session, messages, "e05_exception_cleanup")
        except Exception as exc:
            status("cleanup_error", error=str(exc))
        close_owned_process(process, verified)
        writer.close()
    summary = {"mode": mode, "variant": variant, "worker_result": result,
               "instrumentation_validated": False}
    if mode != "conventional":
        # Native-only view omits application context and window labels. Raw data
        # remain untouched in native.jsonl for lifecycle and hybrid evaluation.
        fields = ("event_id", "sensor_id", "sequence", "timestamp", "entered_at", "pid", "tid", "api",
                  "resource", "desired_access", "creation_disposition", "flags_and_attributes",
                  "return_value", "result", "win32_error", "synthetic")
        raw = [json.loads(line) for line in (root / "native.jsonl").read_text(encoding="utf-8").splitlines()]
        view = [{key: record[key] for key in fields if key in record}
                for record in raw if record.get("source") == "frida" and record.get("kind") == "file_open"]
        with (root / "native-view.json").open("x", encoding="utf-8") as stream:
            json.dump({"source": "native_only_view", "tool_attribution": False, "events": view}, stream, indent=2)
        summary["native_open_count"] = len(view)
    return summary
