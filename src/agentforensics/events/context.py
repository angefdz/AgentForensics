"""Validation for the opt-in E05 contextual sensor schema, not fabricated telemetry."""

from datetime import datetime

from agentforensics.events.collector import validate_open_event

SCHEMA = "E05_CONTEXT_1"
CONTEXT_KINDS = {"path_query_begin", "path_query_end", "handle_close_begin",
                 "handle_close_end", "handle_invalidation"}


def validate_context_event(event, pid):
    """Reject malformed context records; relationship checks belong to replay."""
    if event.get("schema") != SCHEMA or event.get("source") != "frida" or event.get("pid") != pid:
        raise ValueError("Wrong contextual schema/source/PID")
    if type(event.get("tid")) is not int or event["tid"] <= 0:
        raise ValueError("Invalid context TID")
    if datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).utcoffset() is None:
        raise ValueError("Context timestamp lacks timezone")
    kind = event.get("kind")
    if kind == "file_open":
        validate_open_event(event, pid)
        for field in ("desired_access", "share_mode", "creation_disposition", "flags_and_attributes"):
            if type(event.get(field)) is not int:
                raise ValueError("Missing open parameter: " + field)
        if type(event.get("live_handle_collision")) is not bool:
            raise ValueError("Missing handle collision observation")
    elif kind not in CONTEXT_KINDS:
        raise ValueError("Unsupported context event")
    elif kind != "handle_invalidation":
        if not isinstance(event.get("handle"), str) or not event["handle"].startswith("0x"):
            raise ValueError("Missing context handle")
        int(event["handle"], 16)
    if kind in CONTEXT_KINDS:
        expected_api = ("GetFinalPathNameByHandleW" if kind.startswith("path_query") else
                        "NtDuplicateObject" if kind == "handle_invalidation" else "NtClose")
        if event.get("api") != expected_api:
            raise ValueError("Context API does not match record kind")
    if kind == "handle_close_end":
        status = event.get("return_value")
        if type(status) is not int or not -(2 ** 31) <= status < 2 ** 31:
            raise ValueError("Invalid signed NTSTATUS")
        if event.get("result") != ("success" if status >= 0 else "failure"):
            raise ValueError("Close status/result mismatch")
