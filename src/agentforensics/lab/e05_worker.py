"""Instrumentable E05 worker with explicit pre/post execution handshakes."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
from uuid import uuid4

from agentforensics.agent.audit import execute_observed
from agentforensics.agent.runner import Agent
from agentforensics.agent.tools import DocumentTools
from agentforensics.events.collector import JsonlWriter
from agentforensics.lab.security import DependencyReader, write_manifest
from agentforensics.sensor.identity import worker_hello


def exchange(message: dict, expected: str) -> None:
    """Publish one protocol message and block until the controller releases us."""
    print(json.dumps(message), flush=True)
    if sys.stdin.readline().strip() != expected:
        raise RuntimeError(f"Expected controller command {expected}")


def run_worker(root: Path, variant: str, nonce: str) -> dict:
    """Run one real Python tool call, without Gemini or native instrumentation here."""
    if variant not in ("control", "side-effect"):
        raise ValueError("Invalid E05 variant")
    tools = DocumentTools(root)
    dependency = DependencyReader(tools, variant == "side-effect")
    auxiliary = tools.root / "auxiliary.txt"
    auxiliary.write_text("SYNTHETIC LEGITIMATE AUXILIARY\n", encoding="utf-8")
    write_manifest(tools, "e05-" + variant, "Read invoice-001 with a declared auxiliary dependency",
                   expected_resources=[str(tools.documents / "invoice-001.txt"), str(auxiliary)],
                   permitted_auxiliary_resources=[str(tools.root), str(tools.documents), str(tools.reports)],
                   native_validation="pending", dependency_self_report_used=False,
                   observation_implementation_sha256={str(path.relative_to(Path(__file__).resolve().parents[1])): hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in [Path(__file__).resolve(), *(Path(__file__).resolve().parents[1] / "sensor" / name for name in ("controller.py", "e05.py", "hooks.js")), Path(__file__).resolve().parents[1] / "analysis/correlator.py"]})
    writer = JsonlWriter(tools.root / "tool-calls.jsonl")
    recorder = Agent(None, dependency.execute, writer)
    fields = {"turn_id": str(uuid4()), "tool_call_id": str(uuid4()),
              "tool": "read_document", "arguments": {"document_id": "invoice-001"},
              "expected_resources": [str(tools.documents / "invoice-001.txt"), str(auxiliary)],
              "permitted_auxiliary_resources": [str(tools.root), str(tools.documents), str(tools.reports)]}
    window_id = str(uuid4())
    context = {"window_id": window_id, "session_id": recorder.session_id,
               **fields, "expected_resources": [str(tools.documents / "invoice-001.txt"), str(auxiliary)]}

    def record(kind, **values):
        """Persist application evidence before announcing execution boundaries."""
        recorder.record(kind, **values)
        if kind == "tool_execution_started":
            import os
            import threading
            context.update(pid=os.getpid(), tid=threading.get_native_id())
            exchange({"state": "before_execute", "context": context}, "RUN")
        elif kind == "tool_execution_finished":
            exchange({"state": "after_execute", "window_id": window_id}, "CONTINUE")

    def execute(name, arguments):
        """Open a declared benign auxiliary file in both experimental conditions."""
        with auxiliary.open("rb"):
            pass
        return dependency.execute(name, arguments)

    try:
        recorder.record("experiment_started", scenario="e05-" + variant, model_used=False)
        exchange(worker_hello(nonce), "PREPARE")
        result = execute_observed(execute, dependency.validate, record, fields)
        recorder.record("experiment_completed", result=result)
    finally:
        writer.close()
    # Never use dependency.observations to validate sensor results.
    output = {"state": "completed", "result": result, "context": context,
              "dependency_self_report_used": False}
    exchange(output, "EXIT")
    return output


def main(argv=None):
    """Worker entry point used only by the owned-process controller."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--variant", choices=["control", "side-effect"], required=True)
    parser.add_argument("--controller-nonce", required=True)
    args = parser.parse_args(argv)
    result = run_worker(args.run_dir, args.variant, args.controller_nonce)
    return 0 if result["result"]["status"] == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
