# Windows file-open experiment

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

## Status and scope

The implementation is available; native coverage has not been validated on
Windows. Portable unit tests use explicit test doubles. Their messages are
not experimental evidence. No AI agent, policy middleware, UI or detector is
part of this experiment.

The repository root is `Proyecto/`, which contains `.git`, `pyproject.toml` and
`src/`. The parent workspace is not a Git repository; the sibling
`Documentacion/` directory is outside this repository. Run commands below from
`Proyecto/`, or from the root of its transferred copy in the VM.

## Run in Windows 11

Use the isolated VM, snapshot and synthetic-only setup in `lab-setup.md`.
Transfer the current source, not the Mac `.venv`. Uncommitted changes will not
appear in a fresh clone of the remote repository. No push is needed: a reviewed
source copy excluding `.git`, `.venv`, `build`, caches and local artifacts is
sufficient. Use a standard user; do not disable OS security protections to
force a failed attachment.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m agentforensics doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m agentforensics experiment --run-dir artifacts\windows-run-001
```

The run directory must not already exist. Choose a new name for each run.
Reinstall with `python -m pip install .` after changing source. The controller
creates synthetic `input.txt`, the worker creates `output.txt`, and
`missing.txt` must remain absent. Records go to `events.jsonl`; worker errors
go to `worker.stderr.txt`. Review paths and environment metadata before sharing.
Save `python -m pip freeze` with the run as well.

The default 20-second timeout bounds worker completion, message draining and
worker exit. Frida's synchronous attach/load/RPC calls are not bounded by this
option; an unresponsive native backend may require interrupting the controller.
Python cleanup handles ordinary exceptions and Ctrl+C, but cannot guarantee
cleanup after a native crash or forceful termination. Inspect the VM for a
remaining worker after such a failure.

## Synchronization and lifecycle

1. The controller creates a fresh lab and launches only its own Python worker.
2. The worker waits on stdin; it cannot perform scenario file operations yet.
3. The controller attaches to the owned PID, registers callbacks, loads the
   packaged JavaScript and calls `install()` synchronously.
4. `install()` resolves `kernelbase.dll!CreateFileW`, attaches an observer,
   flushes the interceptor and returns the PID, address, module and architecture.
   Failure here prevents `GO` and triggers cleanup.
5. After checking readiness and health, the controller sends `GO`. The worker
   reads input, writes output exclusively, attempts the absent file and reports
   a structured result on stdout. It then waits for `EXIT`.
6. The controller calls `barrier()` and waits for its message on the same
   message stream, after preceding hook messages. This avoids an arbitrary
   sleep to drain telemetry. It independently checks output contents and the
   absence of the missing file, unloads hooks, detaches, then sends `EXIT`.
7. On errors it records failure and cleans up the script, session, owned
   worker and log. Unexpected detachment or invalid telemetry fails the run.

Only scenario operations are gated; Python startup and sensor-induced/runtime
activity may appear in telemetry. No native evidence is fabricated or inferred
from the worker's stdout. `run_completed` indicates orchestration and filesystem
checks passed; it deliberately does not claim native coverage.

## Event interpretation

Each JSONL line is a separate object. `kind=file_open`, `source=frida` marks
native telemetry; controller lifecycle records have `source=controller`.

| Field | Meaning |
| --- | --- |
| `timestamp` | UTC ISO 8601 wall-clock time at the return hook, millisecond resolution. Not monotonic. |
| `pid`, `tid` | Instrumented process and thread identifiers. |
| `api` | `CreateFileW`; no read/write-content coverage is claimed. |
| `resource` | UTF-16 pathname supplied to the API, not a canonical final path. |
| `return_value` | Hexadecimal handle, preserving native pointer width. |
| `result` | `failure` for INVALID_HANDLE_VALUE, otherwise `success`. |
| `win32_error` | Captured thread last-error value; on success it may be stale and is not interpreted as failure. |

The hook changes no arguments, return values or last-error values explicitly.
Instrumentation still affects timing. A successful open does not prove that
content was read. A failed open does not imply a successful read. Only one API
in one owned process is covered; direct syscalls, other open APIs and child
processes are outside scope. If Python does not use this export on the selected
Windows runtime, the experiment must fail acceptance rather than manufacture
substitute observations. Resolve the real call path before extending hooks.

## Tests and acceptance

Portable tests on Mac, without initializing the native Frida backend:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

This explicit source path tests current source without relying on the Mac's
problematic editable-install `.pth` file. Windows integration is skipped by
default. Enable it only in the VM:

```powershell
$env:AGENTFORENSICS_WINDOWS_INTEGRATION = "1"
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_windows_integration.py -v
Remove-Item Env:AGENTFORENSICS_WINDOWS_INTEGRATION
```

The integration test preserves its temporary evidence directory and prints the
path even if it fails. It requires actual matching native records for successful
input/output opens and a failed missing-file open, checks handle semantics and
Win32 error 2 for the absent file. Review the saved JSONL and output independently;
record OS/runtime versions and repeat the run. Paths with aliases or Windows
prefix differences may need manual review; the test does not silently discard
such differences. No Windows integration results have been obtained yet.

## Implementation map

| File | Functions/classes and responsibilities |
| --- | --- |
| `lab/file_probe.py` | `perform_operations()` executes known effects; `main()` enforces GO/result/EXIT protocol. `SYNTHETIC_TEXT` defines the fixture. |
| `sensor/controller.py` | `read_result()` bounds stdout waiting; `SensorMessages` handles telemetry, drain acknowledgement and failure state; `run_experiment()` owns the lifecycle. Its nested `record()` writes controller metadata. |
| `sensor/hooks.js` | RPC `install()` installs one observational interceptor; `onEnter()` captures the path/TID, `onLeave()` reports the actual return; RPC `barrier()` acknowledges message draining. |
| `events/collector.py` | `validate_open_event()` validates attribution and required fields; `JsonlWriter.__init__()` creates exclusively, `write()` serializes and flushes under a lock, `close()` closes the log. No fsync/crash-durability guarantee. |
| Package `__init__.py` files | Declare `lab`, `sensor` and `events` packages without initialization side effects. |
| `cli.py` | Existing doctor remains; `main()` now routes the Windows-only `experiment` command and reports errors. |
| `pyproject.toml` | Includes `sensor/hooks.js` in installed distributions. No added dependency. |
| `tests/test_experiment.py` | Portable workload, protocol, schema, persistence, lifecycle-ordering and failure-cleanup tests; all sensor doubles are explicitly synthetic. |
| `tests/test_windows_integration.py` | Opt-in integration that requires actual Windows native telemetry. |

The transport follows Frida's [message API](https://frida.re/docs/messages/) and
[JavaScript API](https://frida.re/docs/javascript-api/) for module resolution,
interceptors, thread last-error and RPC. The API documentation is a design
reference, not proof this experiment has run successfully.
