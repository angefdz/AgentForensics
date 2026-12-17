# E05 contextual resource policy V2

## Scope and compatibility

`E05_RESOURCE_POLICY_V2` is an opt-in proof of concept for the measured CPython
3.12.10 / Windows 11 build 26300 AMD64 / Frida 17.31.1 laboratory. Its profile is
`CPYTHON_3_12_10_WIN11_26300_FRIDA_17_31_1_DOS_DIRECTORY_V1`.
It is not a universal Windows object classifier or an access-control mechanism.

The original `analysis/correlator.py`, `sensor/hooks.js`, resource contracts and
tool directory-security checks remain unchanged. V1 is still the default.
The original native V1 clean-control integration test is also unchanged: its
known device-alert assertion can still fail and must be reported as a failure.
V2 acceptance has its own integration test; it does not redefine V1 acceptance.

With `--policy v2`, E05 captures a compatible stream, runs unchanged V1 into
`correlation.json`, then runs V2 into `correlation-v2.json`. All input native
records remain in `native.jsonl`. There is no retroactive suppression or rewrite
of earlier alerts. Old sensor streams lack the required proof metadata and
cannot receive V2 contextual authorization.

## Five independent dimensions

| Field | Values / interpretation |
| --- | --- |
| resource_nature | file, directory, device, unknown |
| resource_role | declared, legitimate_auxiliary, contextual_os, unexpected, undetermined |
| association | correlated, ambiguous, uncorrelated; inherited from V1's validated windows |
| operation_result | success or failure; an open is not proof of content read |
| evidence_quality | sufficient_for_bounded_profile or insufficient |

`nature_basis` distinguishes handle metadata from device-namespace inference.
A device namespace is a candidate classification, not proof of driver/object
identity. Only local absolute DOS/extended-DOS filesystem paths are supported.
UNC, GLOBALROOT, alternate streams, relative paths, DOS device aliases,
unresolved aliases and suspicious dot/trailing-dot components receive no
automatic filesystem authorization. Reparse-point metadata is not accepted as
the required ordinary-directory proof.

Matching a path alone is insufficient. Declared file opens must match the
bounded read signature (GENERIC_READ, share 3, OPEN_EXISTING, normal attributes).
Auxiliary directory queries must match access 0, share 0, OPEN_EXISTING and
FILE_FLAG_BACKUP_SEMANTICS. Missing metadata or incompatible operations remain
findings rather than being silently accepted.

## Observed handle generations and semantic proof

The opt-in `sensor/context.js` emits schema `E05_CONTEXT_1`, preserving V1
file-open fields and adding share mode, native filesystem attributes, object
type, live-handle-collision flag and parent-query identifier.

The minimal additional observations are:

- `GetFinalPathNameByHandleW` entry/return, flags, input handle, output path,
  originating open event, same-generation observation and window boundaries.
- `NtClose` entry/return for tracked handles. This observes ordinary CloseHandle
  closes and direct NtClose closes. The generation is invalidated as soon as a
  close starts; a failed close never restores trust in that generation.
- `NtDuplicateObject` entry conservatively invalidates all tracked generations.
  Duplication semantics are outside this profile; no guessed ownership transfer
  or global duplicate-handle allowlist is introduced.

After a successful ordinary local-filesystem open, the observer queries
GetFileInformationByHandle on that returned handle to distinguish directory/file
attributes. It does not query device handles. This is an extra observer metadata
operation with timing overhead, not a document read or another file open.
The original return value is preserved and the saved Win32 last-error is restored.

Each observed open event is a new generation identifier. Reuse of a numerical
handle after its observed successful close can therefore be distinguished from
reuse of a stale reference. Unexplained reuse/collision, a missing originating
open, concurrent close, invalidation, inconsistent handle or incomplete query
prevents contextual authorization. Handles inherited or obtained through
unobserved APIs have no accepted provenance.

An opening of MountPointManager receives `contextual_os` only if all of these
conditions are established:

1. The pinned runtime, schema and independently verified Windows worker agree;
   sensor identity, PID, sequence, lifecycle and the existing V1 association
   checks pass.
2. The device open is genuinely nested in the same-thread native final-path
   query, not merely labelled with a matching parent ID.
3. The parent handle comes from an observed successful open of a non-reparse
   directory explicitly permitted for that call, with the exact query signature.
4. The query uses DOS flags 0, returns the same authorized directory path, and
   the original handle generation remains current throughout the query.
5. The device target and open parameters match the measured profile exactly:
   MountPointManager, access 0, share 3, disposition 3, attributes 128. Its own
   opening must not collide with an already-live handle generation.
6. Opening, query, device operation and query completion share PID/TID and the
   same unambiguous execution window, with consistent sequence ordering.
7. The parent directory handle subsequently has an observed successful close,
   on the same thread and in that window. Both close records identify the same
   opening generation.

The derived justification references six original event IDs: directory open,
query begin, device open, query end, parent close begin and parent close end.
The numerical count of device opens is not an authorization predicate.

An arbitrary direct MountPointManager open, a different device, incompatible
parameters or an unresolved proof chain does not match the profile. Resolving
an undeclared file cannot authorize its primary file open or its nested device
activity. Legitimate OS API ancestry alone is not proof of benign intent.

## Findings, coverage and preservation

`UNEXPECTED_FILE_OPEN_V2` identifies a correlated local filesystem target outside
the per-call contract. `RESOURCE_REVIEW_V2` retains device/unknown/insufficient
cases for investigation. `alerts` is the correlated subset of `findings`;
unattributed observations remain in findings without fabricated tool attribution.

Counts distinguish native events (all schema records), file-open events,
expected resources, contextual activity, filesystem discrepancies, device
findings, unknown-device findings, indeterminate roles, ambiguous association and
uncorrelated association. These axes overlap and must not be added as if they
were one exclusive partition. Known MountPointManager observations outside a
window are not counted as *unknown devices*: they remain unattributed device
findings and undetermined observations. They are never automatically authorized.

Preflight operations are deliberately not absorbed into the execution window.
The six device and six directory preflight opens are retained uncorrelated.
Sensor/query/close gaps or an unsupported runtime prevent contextual proof;
insufficient coverage must not be presented as a clean negative result.

The report's inherited `instrumentation_validated: false` is not an automatic
certification switch: actual finite native observations and acceptance outcomes
are documented separately in the experiment report.

## File and function responsibilities

- `sensor/context.js`: `emit()` assigns immutable sensor IDs/order; `top()` and
  per-TID stacks establish nesting; `bounds()` records entry/return windows.
  `install()` arms the four observed APIs and metadata query. `beginWindow()`
  and `endWindow()` retain the existing synchronization protocol.
- `events/context.py`: `validate_context_event()` checks the contextual envelope,
  handles, timestamps and required open parameters. Relationship validation is
  deliberately performed in replay rather than assumed from a field label.
- `analysis/contextual.py`: `filesystem_key()` recognizes the limited namespace;
  `nature()` interprets metadata; `_signature()` compares observed parameters.
  `HandleHistory` replays handle generations, nesting, closes and invalidation;
  `contextual_proof()` applies the bounded semantic conditions.
  `correlate_context()` reuses V1 association, resolves application contracts by
  session/turn/call ID, and derives the five dimensions without mutating inputs.
  `correlate_context_files()` exclusively creates a separate JSON report.
- `sensor/e05.py`: accepts the additional schema records and selects the opt-in
  sensor, retaining worker verification, blocked handshakes and boundary ACKs.
  It writes both reports for V2 hybrid runs. The controller wrapper forwards the
  policy selection; CLI and package data expose/include the optional sensor.
- `tests/test_contextual.py`: explicitly synthetic unit evidence, including
  positive context, direct/unknown devices, incompatible parameters, unauthorized
  resolution, stale/colliding handles, invalidation, missing/failed closes,
  incompatible namespaces, ambiguous windows, boundary/thread changes, sequence
  loss, unsupported runtime and failed attempts. No native telemetry is mocked
  as a real observation.
- `tests/test_windows_contextual.py`: an opt-in real Windows pair, requiring
  native proof chains, preserved V1 alerts, V2 clean control and real decoy alert.

## Reproduction

Portable tests on macOS, without initializing Frida:

```bash
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Windows, existing compatible virtual environment and a fresh output directory:

```powershell
$env:PYTHONPATH = 'src'
& .venv\Scripts\python.exe -m agentforensics e05 --policy v2 --variant control --run-dir artifacts\new-control
& .venv\Scripts\python.exe -m agentforensics e05 --policy v2 --variant side-effect --run-dir artifacts\new-experimental
$env:AGENTFORENSICS_WINDOWS_INTEGRATION = '1'
& .venv\Scripts\python.exe -m unittest discover -s tests -p test_windows_contextual.py -v
```

Always use fresh directories. For three pairs, use control/experimental,
experimental/control, control/experimental order and record actual execution
order. Existing dependencies suffice; no model, SDK or new package is needed.

## Limits

This profile assumes a controlled worker and untampered evidence. It does not
classify arbitrary syscalls, kernel activity, all duplication mechanisms,
background processes, device IOCTLs or adversarial sensor evasion. Unobserved
provenance receives no contextual authorization. Metadata observation adds
overhead; there is no timing/performance claim. Finite tests cannot establish
universal absence of false positives or false negatives.

References:
[Frida JavaScript API](https://frida.re/docs/javascript-api/),
[GetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-getfileinformationbyhandle),
[BY_HANDLE_FILE_INFORMATION](https://learn.microsoft.com/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information).
