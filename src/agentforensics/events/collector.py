"""Validate file-open telemetry and append JSONL records without buffering."""

from datetime import datetime
import json
from pathlib import Path
import threading


def validate_open_event(event: dict, pid: int) -> None:
    """Reject malformed telemetry or evidence attributed to another process."""
    if event.get("kind") != "file_open" or event.get("source") != "frida":
        raise ValueError("Not a Frida file-open event")
    if type(event.get("pid")) is not int or event["pid"] != pid:
        raise ValueError("Unexpected PID")
    if type(event.get("tid")) is not int or event["tid"] <= 0:
        raise ValueError("Invalid TID")
    if event.get("api") != "CreateFileW":
        raise ValueError("Unsupported API")
    if not isinstance(event.get("resource"), str) or not event["resource"]:
        raise ValueError("Missing resource")
    value = event.get("return_value")
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("Expected hexadecimal handle")
    int(value, 16)
    if event.get("result") not in ("success", "failure"):
        raise ValueError("Invalid result")
    if type(event.get("win32_error")) is not int:
        raise ValueError("Missing Win32 error")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.utcoffset() is None:
        raise ValueError("Timestamp must include timezone")


class JsonlWriter:
    """Serialize controller and sensor records safely from callback threads."""

    def __init__(self, path: Path):
        """Exclusively create a log so previous evidence cannot be overwritten."""
        self._file = path.open("x", encoding="utf-8")
        self._lock = threading.Lock()

    def write(self, record: dict) -> None:
        """Append one JSON object and flush it to the OS (not an fsync guarantee)."""
        line = json.dumps(record, ensure_ascii=False, allow_nan=False)
        with self._lock:
            self._file.write(line + "\n")
            self._file.flush()

    def close(self) -> None:
        """Close after Frida callbacks have been stopped."""
        with self._lock:
            self._file.close()
