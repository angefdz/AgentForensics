"""Preserved E05 harness over the shared capture lifecycle."""

import json
from pathlib import Path

from agentforensics.sensor.capture import capture_tool, WindowMessages, worker_environment


def run_e05(root: Path, variant="control", mode="hybrid", timeout=20, *, policy="v1") -> dict:
    """Keep the original E05 workload, analyses, outputs and acceptance behavior."""
    summary = capture_tool(root, variant, mode, timeout, policy=policy)
    root = root.resolve()
    if mode == "hybrid":
        from agentforensics.analysis.correlator import correlate_files
        summary["analysis"] = correlate_files(root / "lab/tool-calls.jsonl", root / "native.jsonl", root / "correlation.json")
        if policy == "v2":
            from agentforensics.analysis.contextual import correlate_context_files
            summary["analysis_v2"] = correlate_context_files(root / "lab/tool-calls.jsonl", root / "native.jsonl", root / "correlation-v2.json")
    else:
        summary["note"] = "Conventional/native view only; no tool attribution decision made"
    with (root / "run-summary.json").open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, indent=2)
    return summary
