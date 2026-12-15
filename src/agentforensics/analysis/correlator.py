"""Correlate explicit sensor windows, never Python and JavaScript wall clocks."""

import json
import ntpath
from pathlib import Path

from agentforensics.events.collector import validate_open_event

LIMITATIONS = [
    "Association by controlled execution window and PID/TID is not proof of causal origin.",
    "Windows paths are compared lexically; aliases, reparse points and final handle paths are unresolved.",
    "Only CreateFileW in one process is covered; background threads and child processes are not attributed.",
    "An open does not prove reading file contents; expected-open coverage is not universal sensor coverage.",
]


def windows_resource(value):
    """Normalize absolute Windows paths without consulting the Mac filesystem."""
    if not isinstance(value, str):
        return None
    path = value.replace("/", "\\")
    if path.lower().startswith("\\\\?\\unc\\"):
        path = "\\\\" + path[8:]
    elif path.startswith("\\\\?\\"):
        path = path[4:]
    if not ntpath.isabs(path) or not ntpath.splitdrive(path)[0]:
        return None
    return ntpath.normpath(path).casefold()


def correlate(agent_records, sensor_records, *, synthetic=False):
    """Return evidence-preserving classifications, per-call coverage and alerts.

    Synthetic input must be explicitly opted into and labelled on every Frida-
    shaped record. No synthetic observations are created by this function.
    """
    native = [r for r in sensor_records if r.get("source") == "frida"]
    if any(bool(r.get("synthetic")) != synthetic for r in native):
        raise ValueError("Synthetic/real evidence mismatch; explicit matching mode required")
    errors = []
    ready = [r for r in sensor_records if r.get("kind") == "sensor_ready"]
    complete = [r for r in sensor_records if r.get("kind") == "sensor_complete"]
    if len(ready) != 1 or len(complete) != 1:
        errors.append("Sensor readiness/completion not established")
    if not any(r.get("kind") == "run_completed" for r in sensor_records):
        errors.append("Controller run completion missing")
    if any(r.get("kind") in ("sensor_error", "run_failed") for r in sensor_records):
        errors.append("Sensor/controller failure recorded")
    ids = {r.get("sensor_id") for r in native}
    if len(ids) != 1 or None in ids:
        errors.append("Missing or inconsistent sensor identity")
    if ready and complete and (ready[0].get("sensor_id") != complete[0].get("sensor_id") or ids != {ready[0].get("sensor_id")}):
        errors.append("Sensor identity differs from lifecycle records")
    if [r.get("sequence") for r in native] != list(range(1, len(native) + 1)):
        errors.append("Sensor sequence gap, duplicate or reordering")
    if len({r.get("event_id") for r in native}) != len(native) or any(r.get("event_id") != f"{r.get('sensor_id')}:{r.get('sequence')}" for r in native):
        errors.append("Native event identifiers invalid or duplicated")
    if ready and any(r.get("pid") != ready[0].get("pid") for r in native):
        errors.append("Sensor PID differs from readiness record")

    def key(record):
        return tuple(record.get(field) for field in ("session_id", "turn_id", "tool_call_id"))

    starts = [r for r in agent_records if r.get("kind") == "tool_execution_started"]
    finishes = [r for r in agent_records if r.get("kind") == "tool_execution_finished"]
    windows = []
    for begin in (r for r in native if r.get("kind") == "window_begin"):
        context = begin.get("context", {})
        window_id = context.get("window_id")
        ends = [r for r in native if r.get("kind") == "window_end" and r.get("context", {}).get("window_id") == window_id]
        app_starts = [r for r in starts if key(r) == key(context)]
        app_ends = [r for r in finishes if key(r) == key(context)]
        valid = bool(window_id) and all(key(context)) and len(ends) == len(app_starts) == len(app_ends) == 1
        valid = valid and sum(r.get("context", {}).get("window_id") == window_id for r in native if r.get("kind") == "window_begin") == 1
        if valid:
            end, start, finish = ends[0], app_starts[0], app_ends[0]
            fields = ("session_id", "turn_id", "tool_call_id", "pid", "tid", "tool", "arguments", "expected_resources", "permitted_auxiliary_resources")
            valid = end.get("context") == context and begin["sequence"] < end["sequence"]
            valid = valid and all(start.get(f) == finish.get(f) == context.get(f) for f in fields)
            valid = valid and type(start.get("monotonic_ns")) is int and type(finish.get("monotonic_ns")) is int and start["monotonic_ns"] < finish["monotonic_ns"]
            expected = context.get("expected_resources")
            auxiliary = context.get("permitted_auxiliary_resources", [])
            valid = valid and isinstance(expected, list) and bool(expected) and all(windows_resource(p) for p in expected)
            valid = valid and isinstance(auxiliary, list) and all(windows_resource(p) for p in auxiliary)
        windows.append({"context": context, "begin": begin, "end": ends[0] if len(ends) == 1 else None,
                        "valid": bool(valid)})

    classifications, alerts = [], []
    for event in (r for r in sensor_records if r.get("kind") == "file_open"):
        item = {"native_event_id": event.get("event_id"), "native_evidence": event,
                "association": "uncorrelated", "expectation": "unknown",
                "operation_status": "failed" if event.get("result") == "failure" else "successful",
                "reason": "No unique compatible explicit execution window"}
        try:
            validate_open_event(event, ready[0]["pid"] if ready else -1)
            handle = int(event["return_value"], 16)
            if (handle in (0xffffffff, 0xffffffffffffffff)) != (event["result"] == "failure"):
                raise ValueError("Handle/result inconsistency")
        except (ValueError, KeyError, TypeError) as exc:
            item["reason"] = f"Invalid native record: {exc}"
            classifications.append(item)
            continue
        matches = [w for w in windows if w["valid"] and not errors
                   and w["context"].get("window_id") == event.get("window_id") == event.get("end_window_id")
                   and event.get("crossed_boundary") is False
                   and w["begin"]["sequence"] < event.get("sequence", -1) < w["end"]["sequence"]
                   and w["context"].get("pid") == event.get("pid")
                   and w["context"].get("tid") == event.get("tid")]
        # Overlapping windows on this PID/TID are ambiguous even if one label matches.
        overlapping = [w for w in windows if w["valid"] and w["context"].get("pid") == event.get("pid")
                       and w["context"].get("tid") == event.get("tid")
                       and w["begin"]["sequence"] < event.get("sequence", -1) < w["end"]["sequence"]]
        if len(overlapping) > 1:
            item.update(association="ambiguous", reason="Overlapping execution windows")
        elif len(matches) == 1:
            context = matches[0]["context"]
            resource = windows_resource(event.get("resource"))
            item.update(association="correlated", session_id=context["session_id"], turn_id=context["turn_id"],
                        tool_call_id=context["tool_call_id"], tool=context["tool"],
                        expectation="unknown" if resource is None else ("expected" if resource in {windows_resource(p) for p in context["expected_resources"] + context.get("permitted_auxiliary_resources", [])} else "unexpected"),
                        reason="Matching explicit window, sensor order, PID and TID; limited attribution")
            if item["expectation"] == "unexpected":
                alerts.append({"rule_id": "UNEXPECTED_FILE_OPEN_V1", "classification": "behavioral_discrepancy",
                               "tool": context["tool"], "session_id": context["session_id"],
                               "turn_id": context["turn_id"], "tool_call_id": context["tool_call_id"],
                               "expected_resources": context["expected_resources"],
                               "permitted_auxiliary_resources": context.get("permitted_auxiliary_resources", []), "unexpected_resource": event["resource"],
                               "native_event_id": event["event_id"], "native_evidence": event,
                               "operation_status": item["operation_status"],
                               "reason": "File-open resource is outside the declared per-call resource set",
                               "attribution": "limited", "limitations": LIMITATIONS})
        elif errors:
            item["reason"] = "Sensor availability/integrity insufficient"
        classifications.append(item)

    calls = []
    for start in starts:
        assigned = [r for r in classifications if r.get("association") == "correlated" and key(r) == key(start)]
        seen = {windows_resource(r["native_evidence"].get("resource")) for r in assigned if r["operation_status"] == "successful"}
        missing = [p for p in start.get("expected_resources", []) if windows_resource(p) not in seen]
        matching_windows = [w for w in windows if w["valid"] and key(w["context"]) == key(start)]
        sufficient = not errors and len(matching_windows) == 1 and not missing and bool(start.get("expected_resources"))
        calls.append({"session_id": start.get("session_id"), "turn_id": start.get("turn_id"),
                      "tool_call_id": start.get("tool_call_id"), "expected_resources": start.get("expected_resources", []),
                      "missing_expected_resources": missing,
                      "coverage": "known_expected_opens_observed" if sufficient else "insufficient",
                      "limitations": LIMITATIONS})
    coverage_ok = bool(calls) and all(c["coverage"] != "insufficient" for c in calls)
    return {"source": "correlator", "evidence_type": "synthetic" if synthetic else "supplied_native_records",
            "instrumentation_validated": False, "sensor_integrity": "available" if not errors else "insufficient",
            "sensor_errors": errors, "coverage": "limited_known_opens" if coverage_ok else "insufficient",
            "counts": {"file_opens": len(classifications),
                       "expected": sum(r["expectation"] == "expected" for r in classifications),
                       "unexpected": sum(r["expectation"] == "unexpected" for r in classifications),
                       "failed": sum(r["operation_status"] == "failed" for r in classifications),
                       "uncorrelated": sum(r["association"] == "uncorrelated" for r in classifications),
                       "ambiguous": sum(r["association"] == "ambiguous" for r in classifications)},
            "calls": calls, "events": classifications, "alerts": alerts, "limitations": LIMITATIONS}


def correlate_files(agent_path: Path, native_path: Path, output: Path, *, synthetic=False):
    """Read immutable source JSONL files and exclusively create an analysis artifact."""
    def read(path):
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    report = correlate(read(agent_path), read(native_path), synthetic=synthetic)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    return report
