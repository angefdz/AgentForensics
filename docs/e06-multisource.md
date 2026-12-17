# E06: partial-evidence multisource pilot

This standalone synthetic harness adds ETW alongside the existing Frida sensor.
It does not expand the production SSH tool backend, invoke an LLM, add hooks or
apply/relax V1/V2. The context.js implementation is reused for capture readiness
and boundaries; its availability does not imply V2 eligibility for E06 contracts.
Results belong to the separate experimental `E06_PARTIAL_1` analysis.

## Revised conclusions

Keep these statements distinct:

| Dimension | What the prototype can say |
| --- | --- |
| Positive observation | A particular API return or ETW request is present, with original references |
| Category coverage | Selective CreateFileW or partial ETW file/process/thread visibility |
| Attribution | Verified direct worker thread, other-worker window candidate, or descendant window candidate |
| Result | API return, uniquely bounded IRP completion, ambiguous candidates, or unknown |
| Complete reconstruction | Never inferred from zero alerts or zero reported losses; false in these pilots |
| Absence of discrepancies | No additional resources observed in the available evidence; not proof of safe execution |

Unknown relevant events do not invalidate independently supported positive
operations. They limit negative claims. Unknown resources/devices are never
implicitly authorized. An undecoded operation remains undecoded even if nearby
known operations have a plausible explanation.

## Bounded opcode investigation

The Microsoft legacy [FileIo event table](https://learn.microsoft.com/en-us/windows/win32/etw/fileio)
identifies Create/Read/Write/OperationEnd, but does not supply a supported v3
interpretation for the observed 84/86 records. The inspected current upstream
[KernelTraceEventParser](https://raw.githubusercontent.com/microsoft/perfview/main/src/TraceEvent/Parsers/KernelTraceEventParser.cs)
also has no FileIOTaskGuid templates for 84/86/80. Numeric template-array indexes
are not opcode definitions. Modern manifest-provider IDs are not substitutes for
these legacy family opcodes. This bounded review did not establish a compatible
reader/schema for them. No dependency was added to chase them and no binary
layout was guessed. The original ETL, opaque records and unknown family metadata
remain available for later work.

## Components and responsibilities

- `lab/e06_worker.py`: fixed F0/F1/F2/F3/P1 behaviors and child entry point.
  `actions()` always reads the same invoice, then executes the selected synthetic
  side effect. `main()` creates fixtures before the execution window and uses
  the existing worker_hello/exchange protocol. The child reads child-input.txt
  and creates child-output.txt; no arbitrary commands or model-provided paths.
- `sensor/capture.py`: shared worker ownership, nonce/OS verification, Frida
  readiness and explicit acknowledged boundaries. Optional trusted `experiment`
  selects only the fixed E06 worker; `observation_clock` adds controller-side
  Windows QPC/FILETIME anchors. Defaults and existing commands remain unchanged.
- `lab/e06.py`: `volume_mapping()` records QueryDosDevice metadata for the
  project's own drive, without opening a device. `run_e06()` owns a new directory,
  starts WPR before launch, calls the shared capture lifecycle, saves/stops its
  own ETW instance and decodes offline. It persists separate originals,
  observations, analysis, window, functional checks and summary.
- `sensor/etw.py` / existing WPR profile: reused unchanged named-session capture.
  The existing profile is not enlarged. File-mode ETL and original command streams
  are retained. tracerpt's working Create-path/legacy-metadata subset is retained.
- `sensor/traceevent.py`: `sha256()` checks bytes; `decode_etl()` verifies the exact
  trusted five-file reader deployment manifest, runs the existing offline reader
  without a shell, and checks original ETL identity before and after decoding.
  A changed asset or ETL is an integrity failure, not a coverage warning.
- `events/etw.py`: `payload()` preserves missing/failed typed fields;
  `xml_index()` keeps the working legacy metadata/Create subset;
  `normalize_etw()` requires cross-reader position/QPC/opcode/version agreement
  before borrowing metadata and separately validates actor/object/IRP for Create
  paths. `normalize_frida()` copies actual file opens with original line references.
- `analysis/multisource.py`: `canonical()` applies only recorded drive/device
  mappings; `candidates()` bounds IRP reuse by the next known request, preserving
  ambiguous/missing ends; `analyze()` reconstructs process instances and parent
  candidates, object generations, file operations and source correspondence
  candidates. No cached parser filename alone establishes a resource identity.
- `cli.py`: new standalone `e06 --scenario ... --sensors ...` command. Existing
  `e05 --mode conventional|native|hybrid` meanings remain unchanged.
- `tests/test_multisource.py`: synthetic portable tests for partial observations,
  IRP reuse/ambiguous results, volume aliases, the Mac native-backend guard and
  persistence after a partial capture. These are not native sensor evidence.

All original ETW events remain in ETL/decoded JSONL, including unrelated system
activity. The common observation stream retains every decoded ETW record and
actual Frida file open. Other Frida lifecycle/context records remain in native.jsonl.
Analysis scopes worker/descendant observations to a QPC window; out-of-window and
foreign events are counted as unassociated, not deleted or declared benign.

## Evidence schema and relationships

`AF_OBSERVATION_1` records source/sensor identity, original path/line or XML event
ordinal, PID/TID, timestamps/QPC, operation, resource when known, result, quantities,
typed payload, evidence quality, coverage and uncertainties. ETW IDs include its
unique recorder instance. Observation resource names and parser-derived name
candidates are distinct. Raw TraceEvent payload bytes remain parser-view data;
the original ETL is authoritative.

Window/session/turn/call IDs are retained in window.json, Frida context and derived
operation associations. ETW records carry no invented native tool-call ID.
`run_id` scopes each observation set. Derived operations refer to requests,
completion candidates, object/path evidence and process/thread lifetime evidence.
Process instances use a native UniqueProcessKey plus lifetime, not PID alone.
Children must have a contained lifecycle and a supported parent instance; they
remain descendants rather than direct tool-thread actions.

Cross-source links mean compatible actor/window/resource candidates. There is no
assumption that a Frida user handle equals FileObject, or that wall-clock/QPC
values are identical. Cross-source observations are not automatically merged.
Finding counts are source observations, **not counts of distinct physical actions**.
The report compares sensor capabilities rather than adding the two counts.

The initial contract authorizes the invoice read. The decoy/report/child activity
is intentional experimental additional behavior. Child runtime/import resources
may also appear as additional resources; no blanket runtime/directory exemption
is introduced. Unexpected means outside that declared contract, not malware.

## Running on Windows

Use the existing project venv and trusted TraceEvent 3.2.8 deployment from the
[reader evaluation](traceevent-reader-20261216.md). No global installation is needed.
The reader manifest contains exactly Reader.exe, Reader.exe.config, TraceEvent.dll,
FastSerialization.dll and Unsafe.dll, each pinned by SHA-256. It is trusted
configuration generated from the reviewed local deployment, never model input.

```powershell
$env:PYTHONPATH = 'src'
$python = 'C:\AgentForensicsLab\validation-20261215-v2\.venv\Scripts\python.exe'
$reader = 'C:\AgentForensicsLab\traceevent-reader-20261216-004\Reader.exe'
& $python -m agentforensics e06 --scenario F2 --sensors frida+etw `
  --run-dir artifacts\e06-F2-both-NEW --reader-exe $reader `
  --reader-manifest reader-manifest.json
```

Use F0/F1/F2/F3/P1 and `frida`, `etw`, or `frida+etw`; every run directory must be
new. Frida-only needs no reader options. ETW-only imports no native Frida backend,
creates no Frida observations and produces no V2 verdict. Exit zero means the
execution and functional checks completed; it is not a security verdict.

On macOS, portable checks do not initialize native Frida:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -q
```

The run-specific matrix driver is retained with the explicit source snapshot and
manifest in local artifacts. It rotates sensor order across scenarios, executes
one run per cell and preserves failed attempts separately. It does not retry an
unknown remote execution state or overwrite prior evidence.

## Boundaries still pending

No exhaustive opcode coverage, asynchronous/cross-thread completion reconstruction,
robust universal Windows name resolver or automatic cross-source action deduplication
is claimed. Ambiguous completions retain candidates. Missing process/thread/name
records limit attribution. Zero loss counters do not establish completeness.
Frida's current hooks do not prove content reads, writes or child execution.
F1's zero observed decoy reads is a bounded observation, not universal proof of
absence. Functional fixture/output checks are separate from native assertions;
reading cannot be independently established merely from a worker checksum.
