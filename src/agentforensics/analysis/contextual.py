"""E05_RESOURCE_POLICY_V2: a bounded evidence-based profile, separate from V1."""

import json
import ntpath
import re

from agentforensics.analysis.correlator import correlate
from agentforensics.events.context import SCHEMA, CONTEXT_KINDS, validate_context_event

POLICY = "E05_RESOURCE_POLICY_V2"
PROFILE = "CPYTHON_3_12_10_WIN11_26300_FRIDA_17_31_1_DOS_DIRECTORY_V1"
DEVICE = r"\\.\MountPointManager"


def filesystem_key(value):
    """Accept only local absolute DOS/extended-DOS paths; unknown namespaces stay unknown."""
    if not isinstance(value, str):
        return None
    path = value.replace("/", "\\")
    if path.startswith("\\\\?\\"):
        path = path[4:]
    if not re.match(r"^[A-Za-z]:\\", path) or ":" in path[2:] or "\x00" in path:
        return None
    if any(part in (".", "..") or part.endswith((" ", ".")) for part in path[3:].split("\\") if part):
        return None
    # DOS device aliases are not ordinary document names, even under a drive.
    if any(re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\..*)?", part, re.I)
           for part in path[3:].split("\\")):
        return None
    return ntpath.normpath(path).casefold()


def nature(event):
    """Keep namespace inference distinct from native filesystem attributes."""
    if filesystem_key(event.get("resource")) is not None:
        attrs = event.get("file_attributes")
        if type(attrs) is int and attrs >= 0 and not attrs & 0x400:
            observed = "directory" if attrs & 16 else "file"
            if event.get("object_type") == observed:
                return observed, "GetFileInformationByHandle attributes"
        return "unknown", "Filesystem candidate without consistent non-reparse metadata"
    value = event.get("resource")
    path = value.casefold() if isinstance(value, str) else ""
    if path.startswith(("\\\\.\\", "\\device\\", "\\\\?\\globalroot\\")):
        return "device", "Namespace candidate only; object identity not established"
    return "unknown", "Namespace outside the bounded local-DOS profile"


def _signature(event, values):
    """Compare all four observed parameters, without assuming missing values."""
    return tuple(event.get(k) for k in ("desired_access", "share_mode", "creation_disposition", "flags_and_attributes")) == values


class HandleHistory:
    """Replay observed generations, query nesting, closes and conservative invalidation."""

    def __init__(self, records):
        self.queries, self.parents, self.closed, self.open_valid = {}, {}, {}, {}
        live, stacks, closes = {}, {}, {}
        for event in records:
            kind, handle = event["kind"], event.get("handle")
            tid, eid = event.get("tid"), event["event_id"]
            if kind == "file_open":
                self.parents[eid] = (stacks.get(tid) or [None])[-1]
                if event["result"] == "success":
                    key = event["return_value"]
                    valid = key not in live and event.get("live_handle_collision") is False
                    live[key] = (event, valid)
                    self.open_valid[eid] = valid
            elif kind == "path_query_begin":
                opening, valid = live.get(handle, (None, False))
                valid = valid and opening["event_id"] == event.get("opening_event_id")
                self.queries[eid] = {"begin": event, "opening": opening, "valid": bool(valid)}
                stacks.setdefault(tid, []).append(eid)
            elif kind == "path_query_end":
                query = self.queries[event["query_id"]]
                if not stacks.get(tid) or stacks[tid].pop() != event["query_id"] or "end" in query:
                    raise ValueError("Query nesting/uniqueness mismatch")
                opening, valid = live.get(handle, (None, False))
                query["valid"] &= valid and opening is query["opening"] and event.get("handle_current") is True
                query["end"] = event
            elif kind == "handle_close_begin":
                opening, valid = live.get(handle, (None, False))
                if opening is None or opening["event_id"] != event.get("opening_event_id"):
                    raise ValueError("Close generation mismatch")
                live[handle] = (opening, False)
                closes[eid] = event
            elif kind == "handle_close_end":
                begin = closes.pop(event["close_id"])
                if any(begin.get(k) != event.get(k) for k in ("handle", "opening_event_id", "pid", "tid")):
                    raise ValueError("Close completion mismatch")
                opening, _ = live.get(handle, (None, False))
                if opening and opening["event_id"] == event["opening_event_id"] and event["result"] == "success":
                    self.closed[opening["event_id"]] = (begin, event)
                    del live[handle]
            elif kind == "handle_invalidation":
                live = {key: (opening, False) for key, (opening, _) in live.items()}
        if closes or any(stacks.values()) or any("end" not in q for q in self.queries.values()):
            raise ValueError("Incomplete query/close lifecycle")

    def contextual_proof(self, event, context, associations):
        """Return original evidence IDs only for the exact authorized-directory profile."""
        query_id = event.get("parent_query_id")
        query = self.queries.get(query_id)
        if not query or not query["valid"] or self.parents[event["event_id"]] != query_id:
            return None
        begin, end, opening = query["begin"], query["end"], query["opening"]
        if not opening or associations.get(opening["event_id"]) != "correlated":
            return None
        if event.get("resource") != DEVICE or not _signature(event, (0, 3, 3, 128)) or event["result"] != "success" or not self.open_valid.get(event["event_id"]):
            return None
        if begin.get("api") != "GetFinalPathNameByHandleW" or end.get("api") != begin["api"] or begin.get("flags") != 0:
            return None
        if nature(opening)[0] != "directory" or not _signature(opening, (0, 0, 3, 0x02000000)):
            return None
        key = filesystem_key(opening["resource"])
        if key is None or key not in {filesystem_key(p) for p in context.get("permitted_auxiliary_resources", [])}:
            return None
        if filesystem_key(end.get("path")) != key or type(end.get("return_value")) is not int or end["return_value"] <= 0:
            return None
        if not (opening["sequence"] < begin["sequence"] < event["sequence"] < end["sequence"]):
            return None
        if begin.get("handle") != opening["return_value"] or end.get("handle") != begin["handle"]:
            return None
        if not all(row.get("pid") == event["pid"] and row.get("tid") == event["tid"] for row in (opening, begin, end)):
            return None
        window = event["window_id"]
        if begin.get("window_id") != window or any(row.get("window_id") != window or row.get("end_window_id") != window or row.get("crossed_boundary") is not False for row in (opening, end)):
            return None
        closed = self.closed.get(opening["event_id"])
        if not closed or not (end["sequence"] < closed[0]["sequence"] < closed[1]["sequence"]):
            return None
        if any(row.get("pid") != event["pid"] or row.get("tid") != event["tid"] or row.get("window_id") != window for row in closed):
            return None
        return [opening["event_id"], begin["event_id"], event["event_id"], end["event_id"],
                closed[0]["event_id"], closed[1]["event_id"]]


def correlate_context(agent_records, sensor_records, *, synthetic=False):
    """Derive five independent dimensions; never mutate inputs or V1 decisions."""
    baseline = correlate(agent_records, sensor_records, synthetic=synthetic)
    records = [r for r in sensor_records if r.get("source") == "frida"]
    errors = list(baseline["sensor_errors"])
    ready = [r for r in sensor_records if r.get("kind") == "sensor_ready"]
    starts = [r for r in sensor_records if r.get("kind") == "run_started"]
    verified = [r for r in sensor_records if r.get("kind") == "worker_verified"]
    if len(ready) != 1 or ready[0].get("schema") != SCHEMA or ready[0].get("architecture") != "x64":
        errors.append("Context sensor schema/architecture not established")
    if not ready or not {"GetFinalPathNameByHandleW", "NtClose", "NtDuplicateObject"}.issubset(ready[0].get("context_apis", [])):
        errors.append("Required contextual/lifetime hooks not established")
    if len(starts) != 1 or not starts[0].get("python", "").startswith("3.12.10 ") or starts[0].get("platform") != "Windows-11-10.0.26300-SP0" or not ready or ready[0].get("frida_version") != "17.31.1":
        errors.append("Runtime outside the explicitly bounded semantic profile")
    if len(verified) != 1 or not ready or verified[0].get("worker_pid") != ready[0].get("pid") or verified[0].get("method") != "Windows-retained-handles-and-process-snapshot":
        errors.append("Independent Windows worker verification missing")
    history = None
    try:
        for record in records:
            if record.get("schema") != SCHEMA:
                raise ValueError("Mixed/old contextual schema")
            if record.get("kind") not in CONTEXT_KINDS | {"file_open", "window_begin", "window_end", "barrier"}:
                raise ValueError("Unknown contextual record kind")
            if record["kind"] in CONTEXT_KINDS | {"file_open"}:
                validate_context_event(record, ready[0]["pid"])
        history = HandleHistory(records)
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        errors.append("Context replay insufficient: " + str(exc))
    # Application audit records carry call identifiers, not necessarily a native
    # window_id. V1 has already validated the full native/application linkage.
    def call_key(record):
        return tuple(record.get(k) for k in ("session_id", "turn_id", "tool_call_id"))
    contexts = {call_key(r): r for r in agent_records if r.get("kind") == "tool_execution_started"}
    associations = {r["native_event_id"]: r["association"] for r in baseline["events"]}
    events, findings, alerts = [], [], []
    for old in baseline["events"]:
        native = old["native_evidence"]
        resource_type, basis = nature(native)
        item = {"native_event_id": native["event_id"], "native_evidence": native,
                "resource_nature": resource_type, "nature_basis": basis,
                "resource_role": "undetermined", "association": old["association"],
                "operation_result": native.get("result"),
                "evidence_quality": "insufficient", "evidence_ids": [native["event_id"]],
                "reason": old["reason"]}
        if old["association"] == "correlated" and not errors and not old["reason"].startswith("Invalid native record"):
            ctx = contexts.get(call_key(old), {})
            item["tool_call_id"] = old["tool_call_id"]
            item["evidence_quality"] = "sufficient_for_bounded_profile"
            key = filesystem_key(native.get("resource"))
            declared = {filesystem_key(p) for p in ctx.get("expected_resources", [])}
            auxiliary = {filesystem_key(p) for p in ctx.get("permitted_auxiliary_resources", [])}
            permitted = key is not None and key in declared | auxiliary
            allowed_operation = ((resource_type == "directory" and _signature(native, (0, 0, 3, 0x02000000))) or
                                 (resource_type == "file" and _signature(native, (0x80000000, 3, 3, 128))))
            proof = history.contextual_proof(native, ctx, associations) if history else None
            if proof:
                item.update(resource_role="contextual_os", evidence_ids=proof,
                            reason="Observed live authorized-directory handle and nested final-DOS-path query match " + PROFILE)
            elif permitted and allowed_operation and native.get("live_handle_collision") is False:
                item.update(resource_role="declared" if key in declared else "legitimate_auxiliary",
                            reason="Observed resource nature and read/query parameters match the per-call contract")
            elif key is not None and not permitted:
                item.update(resource_role="unexpected", reason="Filesystem target outside the per-call contract")
            elif resource_type == "device":
                item.update(resource_role="unexpected", reason="Device has no sufficient authorized contextual chain")
            else:
                item.update(reason="Nature, parameters or lifetime evidence do not justify authorization", evidence_quality="insufficient")
        elif errors:
            item["reason"] = "; ".join(errors)
        events.append(item)
        if item["resource_role"] in ("unexpected", "undetermined"):
            rule = "UNEXPECTED_FILE_OPEN_V2" if item["resource_role"] == "unexpected" and filesystem_key(native.get("resource")) else "RESOURCE_REVIEW_V2"
            finding = {"rule_id": rule, "policy_version": POLICY, **item}
            findings.append(finding)
            if item["association"] == "correlated":
                alerts.append(finding)
    counts = {"native_events": len(records), "file_opens": len(events),
              "expected_resources": sum(e["resource_role"] in ("declared", "legitimate_auxiliary") for e in events),
              "contextual_os": sum(e["resource_role"] == "contextual_os" for e in events),
              "file_discrepancies": sum(f["rule_id"] == "UNEXPECTED_FILE_OPEN_V2" for f in findings),
              "device_findings": sum(e["resource_nature"] == "device" and e["resource_role"] != "contextual_os" for e in events),
              "unknown_device_findings": sum(e["resource_nature"] == "device" and e["native_evidence"].get("resource") != DEVICE for e in events),
              "indeterminate": sum(e["resource_role"] == "undetermined" for e in events),
              "ambiguous": sum(e["association"] == "ambiguous" for e in events),
              "uncorrelated": sum(e["association"] == "uncorrelated" for e in events)}
    return {"policy_version": POLICY, "semantic_profile": PROFILE,
            "evidence_type": baseline["evidence_type"], "instrumentation_validated": False,
            "sensor_integrity": "insufficient" if errors else "available", "sensor_errors": errors,
            "coverage": "insufficient" if errors else baseline["coverage"], "counts": counts,
            "events": events, "findings": findings, "alerts": alerts,
            "limitations": baseline["limitations"] + ["Only the pinned E05 local-DOS directory-query profile is supported.",
              "Namespace inference is not proof of device identity; no device IOCTLs or arbitrary syscalls are classified.",
              "Observer metadata queries add overhead; controlled worker and untampered evidence are assumed."]}


def correlate_context_files(agent_path, native_path, output, *, synthetic=False):
    """Read preserved inputs and exclusively create an independently versioned report."""
    def read(path):
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    report = correlate_context(read(agent_path), read(native_path), synthetic=synthetic)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
    return report
