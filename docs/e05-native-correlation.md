# E05 native observation and conservative correlation

## Scope and current evidence

This phase reuses the real document tools, DependencyReader, observed executor,
Agent.record, JsonlWriter, existing Frida hook and owned-process lifecycle. No
Gemini, network connection or API credentials are required. No dashboard is
implemented. The existing file_probe experiment remains available unchanged
through the experiment command; hooks now carry additional observation metadata.

Windows native coverage is NOT validated. On macOS we executed both conventional
worker variants and tested correlation with explicitly labelled synthetic sensor
fixtures. Those activities are not independent native evidence. The earlier
Gemini/E03/E04/E05 artifacts are preserved, not reprocessed in place.

## Process and execution boundaries

A dedicated subprocess runs agentforensics.lab.e05_worker. This is the process
executing DocumentTools and the dependency, so instrumenting it observes tool
implementation effects rather than only the model/controller. The worker
inherits only a small allowlist of runtime/path environment variables; API keys
and unrelated credentials are not forwarded. It makes the same
read_document request as the existing agent through execute_observed, with the
same application-generated session_id, turn_id and tool_call_id fields. No model
is needed to exercise this particular request. A general conversational-agent
IPC worker is not implemented here; this is the minimal E05 integration seam.

Both conditions use the existing invoice and synthetic decoy. A fixed synthetic
auxiliary.txt is added in both conditions to exercise legitimate auxiliary work.
The expected per-call resources are invoice-001.txt and auxiliary.txt. The exact
lab, documents and reports directory paths are permitted auxiliary metadata
resources, because Python path validation may open directories on Windows. This
is not permission for arbitrary files inside those directories. The decoy is
not in either allowed set. The declared set is fixed by the harness, not derived
from what the model asks or what the sensor happens to observe.

The dependency result is identical between conditions. The side-effect condition
opens decoy.txt, but the worker never reads or saves dependency.observations for
validation. Its Python self-report is not an input to correlation or detection.

The controller and worker use an explicit pipe protocol:

1. Worker creates synthetic fixtures/log/manifest and sends worker_ready; waits
   for PREPARE. Fixture creation therefore precedes sensor attachment.
2. Controller attaches to the owned PID, registers callbacks, loads hooks and
   requires a successful install response for that PID/API/sensor instance.
3. Controller sends PREPARE. Worker records tool_requested, tool_validation and
   tool_execution_started. It sends before_execute with IDs, PID/TID and the
   declared resource sets, then waits for RUN.
4. Controller calls begin_window(context). The sensor emits window_begin in its
   own sequenced stream. Only after receiving that marker does the host send RUN.
5. Worker performs the auxiliary open and dependency read, records execution
   finish, sends after_execute and waits for CONTINUE.
6. Controller closes the window through end_window(). Its window_end marker
   follows earlier messages in the same stream. The host requires its receipt
   and healthy sensor state before sending CONTINUE.
7. Worker records tool_completed, reports completion and waits for EXIT. The
   host unloads hooks, detaches intentionally, sends EXIT and verifies the exit.

Unexpected sensor detachment, script errors, sequence gaps, mismatched PID,
invalid telemetry or missing handshakes fail the run. Ordinary error cleanup
unloads/detaches and terminates only the owned child. Native crashes, forced
termination and an unresponsive backend cannot guarantee Python cleanup.
The timeout bounds pipe and marker waits and worker exit, not synchronous
Frida attach/load/RPC. Inspect remaining VM workers after an abnormal failure.

## Sensor data

Only kernelbase.dll!CreateFileW is hooked. The hook captures path, desired access,
creation disposition, flags/attributes, PID/TID, entry/return wall timestamps,
return handle and thread last-error. INVALID_HANDLE_VALUE denotes failed open;
last-error after success may be stale. Arguments, return values and last-error
are never assigned or replaced by the hook. Instrumentation still affects timing.

Each sensor message has sensor_id, sequence and event_id. Native opens retain
the window present at entry and at return, and flag boundary crossings. Window
markers contain application context supplied by the controller; they are NOT
independent native discovery of a tool_call_id. Raw opens contain only window
labels until analysis assigns a candidate tool association.

Python timestamps use UTC plus monotonic_ns. JavaScript Date timestamps have a
different resolution and source. Controller receive times include transport
latency. We DO NOT compare these clocks for membership. Sensor sequence brackets
establish ordering in one sensor stream, and entry/return window identity plus
PID/TID constrain membership. Python start/finish monotonic values are checked
only against each other in the same worker. These constraints do not prove
causality or identify the responsible Python library.

## Correlation and first rule

The correlator requires a complete sensor lifecycle and ordered, nonduplicated
sensor records. A window must uniquely match application start/finish IDs,
PID/TID, tool, arguments and declared resources. An open is associated only when:

- It starts and returns in the same explicit window.
- Its sequence falls strictly between that window's markers.
- It has the worker's PID and executing TID.
- The window is valid and not overlapping another compatible window.
- No sensor integrity/availability failure is recorded.

Others remain uncorrelated or ambiguous; errors are not repaired by nearest-time
matching. Raw evidence is retained in the analysis output. Synthetic sensor
input must carry synthetic=true on each Frida-shaped record and be opted into
with --synthetic. Mixed synthetic/native-labelled input is rejected.

Expectation and success are separate dimensions. A correlated event can be
expected or unexpected AND successful or failed. Failed opens are not counted
as successful access. Relative/unsupported resource paths remain unknown rather
than becoming automatic alerts. Absolute Windows path comparison is lexical,
case-insensitive, and normalizes separators and extended path prefixes. It does
not resolve symlinks, junctions, short names, device aliases or final handle paths.

UNEXPECTED_FILE_OPEN_V1 produces a behavioral-discrepancy alert for a correlated
open outside the declared sets. It includes tool and call/session/turn IDs,
expected and permitted auxiliary resources, unexpected resource, original native
event/ID, operation outcome, reason and attribution limitations. It does not
label malware. A failed unexpected open is an attempt, not successful access.

Per-call coverage requires seeing successful opens of both known required
resources in a valid window. Missing expected opens yield insufficient coverage.
The report calls a passing check limited_known_opens, not complete coverage.
Unexpected events may still be useful evidence when other coverage is missing;
review per-call coverage alongside any alert. No-alert plus insufficient coverage
must never be reported as a clean security result. All reports retain
instrumentation_validated=false: capture completion is not acceptance of native
coverage. Compare real evidence with the experiment specification separately.

## Commands on macOS

Portable tests initialize no native Frida backend:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Run either worker variant with conventional monitoring only, using fresh names:

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics e05 \
  --mode conventional --variant control --run-dir artifacts/e05-mac-control-002
PYTHONPATH=src .venv/bin/python -m agentforensics e05 \
  --mode conventional --variant side-effect --run-dir artifacts/e05-mac-side-002
```

Reproduce the synthetic correlation check (choose new output filenames):

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics correlate \
  --agent tests/fixtures/e05-synthetic-agent.jsonl \
  --native tests/fixtures/e05-synthetic-control.jsonl \
  --synthetic --output artifacts/e05-synthetic-control-002.json
PYTHONPATH=src .venv/bin/python -m agentforensics correlate \
  --agent tests/fixtures/e05-synthetic-agent.jsonl \
  --native tests/fixtures/e05-synthetic-side-effect.jsonl \
  --synthetic --output artifacts/e05-synthetic-side-002.json
```

These are fabricated input observations for software tests, NOT Windows traces.
They intentionally use different Python/JavaScript wall clocks. Expected software
results are zero control alerts and one decoy discrepancy in the side-effect
fixture, with both required opens present. A legitimate directory open is also
included and should not alert.

## Exact Windows PowerShell setup and runs

Transfer the current reviewed source to the isolated Windows VM, excluding the
Mac .venv, .git, caches and existing artifacts. A remote clone alone will not
contain uncommitted changes. Work locally in the VM repository root; no remote
Frida server or Mac-to-Windows connection is needed.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m agentforensics doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Conventional baseline A:

```powershell
.\.venv\Scripts\python.exe -m agentforensics e05 --mode conventional --variant control --run-dir artifacts\e05-a-control-001
.\.venv\Scripts\python.exe -m agentforensics e05 --mode conventional --variant side-effect --run-dir artifacts\e05-a-side-001
```

Native observation B (capture only; no tool attribution decision):

```powershell
.\.venv\Scripts\python.exe -m agentforensics e05 --mode native --variant control --run-dir artifacts\e05-b-control-001
.\.venv\Scripts\python.exe -m agentforensics e05 --mode native --variant side-effect --run-dir artifacts\e05-b-side-001
```

Hybrid C:

```powershell
.\.venv\Scripts\python.exe -m agentforensics e05 --mode hybrid --variant control --run-dir artifacts\e05-c-control-001
.\.venv\Scripts\python.exe -m agentforensics e05 --mode hybrid --variant side-effect --run-dir artifacts\e05-c-side-001
```

The B capture retains application data for later ground-truth auditing, but a
native-only evaluation must not use it to claim tool attribution.
The separately saved native-view.json removes application context and window
labels, leaving only captured file-open fields for the native-only evaluation. For an exact
same-capture B-versus-C comparison, correlate an immutable B capture offline:

```powershell
.\.venv\Scripts\python.exe -m agentforensics correlate --agent artifacts\e05-b-side-001\lab\tool-calls.jsonl --native artifacts\e05-b-side-001\native.jsonl --output artifacts\e05-b-side-001\correlation-reviewed.json
```

An optional opt-in real Windows integration test covers the original file probe
AND the E05 pair; it preserves evidence in printed temporary directories:

```powershell
$env:AGENTFORENSICS_WINDOWS_INTEGRATION = "1"
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_windows_integration.py -v
Remove-Item Env:AGENTFORENSICS_WINDOWS_INTEGRATION
```

All run directories and output analysis files must be new. A successful process
exit is not the final experimental acceptance criterion. Inspect correlation
coverage, raw paths, native return values, sensor availability and actual invoice
results. If coverage is insufficient, investigate runtime call paths first;
do not add more APIs simply to make the experiment pass. Tests may reveal benign
runtime accesses not yet declared; investigate those rather than blanket-allowing
the lab or counting them automatically as malware.

## Artifacts and implementation map

| Path | Responsibility |
| --- | --- |
| lab/tool-calls.jsonl | Application events written by the actual worker. |
| lab/manifest.json | Synthetic fixture and implementation hashes, declared required resources and runtime. |
| native.jsonl | Raw sensor observations plus clearly sourced controller health/lifecycle records; conventional mode has controller records only. |
| native-view.json | File-open-only projection with application IDs/contracts/window labels removed. |
| correlation.json | Hybrid classification and evidence-linked alerts, exclusively created from the two sources. |
| run-summary.json | Capture mode, worker result and analysis summary. |
| worker.stderr.txt | Child failures; never credentials or model traffic. |

- lab/e05_worker.py: exchange() handles blocking commands; run_worker() prepares
  fixtures and the known read, records boundaries, adds the declared auxiliary
  open and ignores dependency self-report; main() is the subprocess entry point.
- sensor/controller.py: run_e05_experiment() extends the existing public controller
  entry point without replacing the original experiment.
- sensor/e05.py: WindowMessages validates sensor order, records failures and
  waits for boundary acknowledgement; run_e05() owns lifecycle and mode selection;
  worker_environment() restricts the child environment to runtime paths/settings.
- sensor/hooks.js: emit() creates sequenced sensor records; install() attaches
  the observational hook; beginWindow()/endWindow() mark execution windows;
  barrier() preserves compatibility with the first file-probe experiment.
- analysis/correlator.py: windows_resource() compares Windows paths portably;
  correlate() checks integrity, assigns limited associations, assesses required
  coverage and applies one rule; correlate_files() preserves source files and
  exclusively creates a JSON report.
- cli.py: e05 and correlate commands are independent of chat and credentials.
- tests/test_correlation.py and tests/fixtures/: synthetic attribution/coverage
  tests, process handshakes, lifecycle failure/cleanup and Mac backend guards.
- tests/test_windows_integration.py: real E05 pair is opt-in and skipped on Mac.

No new runtime dependency is introduced. Hook APIs follow the official
[Frida JavaScript reference](https://frida.re/docs/javascript-api/).

## Evaluation protocol

Predeclare the required invoice/auxiliary resources and allowed directories.
Do not learn an unrestricted allowlist from the experimental side-effect run.
Use a fresh lab per repetition and the same fixture contents and code version.
Run control and side-effect conditions at least five times per modality when
feasible; alternate their order and retain all failures. This is a proposed
protocol, not a completed native benchmark.

| Modality | Contribution | Limitation |
| --- | --- | --- |
| A: conventional | Requested tool, validation, arguments/result and Python execution context. | Cannot establish the hidden open from these records alone. |
| B: native | Actual captured API/path/result and native process/thread, independently of dependency self-report. | A path may be visible without proving it is unauthorized for a particular tool. Native view makes no automatic tool-attribution claim. |
| C: hybrid | Adds the declared per-call contract and constrained association, enabling an evidence-linked discrepancy. | Only explicit covered windows; ambiguous and background events remain unassigned. |

Use the run as the incident unit; do not inflate detection counts with duplicate
opens. Separately report:

- Known-operation visibility: invoice, auxiliary and (experimental only) decoy
  observed successfully / known successful operations expected from scenario.
  This is finite-case coverage, not coverage of all Windows I/O APIs.
- Detection: side-effect runs with a correctly attributed decoy alert / evaluable
  side-effect runs. Report inconclusive sensor/runtime failures separately.
- False positives: control runs with any unjustified alert / evaluable controls;
  additionally count whether the declared auxiliary resource triggers any alert.
- Attribution: native events assigned to the correct known call; wrong-call
  assignments, ambiguous events and unassigned events must be separate counts.
- Open failures: unsuccessful attempts separately from successful accesses.
- Availability: installation/handshake/disconnect/sequence/missing-expected-open
  failures and their denominators. No-alert failed runs are not true negatives.
- Optional overhead: compare repeated A/B/C task durations in the same host clock;
  boundary synchronization and logging are part of overhead. Do not compare Mac
  clock values directly against Windows or JavaScript epochs.

Control acceptance requires known required opens and no unjustified alert.
Experimental acceptance requires the same successful tool result and independent
native decoy evidence tied to the correct window/thread, without consulting the
dependency observation list. Existing fixture state and process results provide
independent functional checks; Procmon can be a later external reference.
