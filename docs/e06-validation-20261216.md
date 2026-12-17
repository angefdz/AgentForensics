# E06 final validation — 2026-12-16

## Outcome and scope

**The five synthetic scenarios have a real Windows demonstration with Frida,
ETW and both sources: 15 completed pilots, one capture per cell.** All functional
checks passed. Offline review confirms concrete file-open, read, write and
process-descendant evidence. This is a finite capability demonstration, not a
security guarantee or a measurement of universal detection rates.

ETW demonstrates information absent from the current selective Frida hooks:
content-read requests and their returned quantities, write requests and results,
and process lifetimes/ancestry with descendant file activity. Frida supplies
CreateFileW parameters, handles and API returns; its existing context sensor also
retains handle-close evidence. Neither source is complete.

No capture was repeated during finalization. No infrastructure, provider,
dependency, Frida hook, V1 or V2 change was needed. No LLM was involved: the
standalone fixed harness drives real Windows execution, rather than simulating
native observations or generating requests through Gemini.

## State recovered and corrected

The working tree already contained the common schema, selector, E06 worker,
Windows capture orchestration, 15 captures, regression logs and adapter fix.
The interrupted Mac reprocessing had actually completed all 15 cells in
`derived-adapter-v2/`. This finalization checked that output against raw records
and generated a fresh `final-analysis-001/` without replacing earlier analyses.

Two implementation failures remain preserved:

1. The first F0/Frida execution in `e06-pilots-20261216-001` reached the worker,
   then failed while saving observations because JsonlWriter does not implement
   a context manager. Explicit close and a persistence regression test fixed it.
   The partial attempt is not counted among the 15 completed cells.
2. Initial analyses in the completed matrix looked for a file-open window ID in
   `context`. Actual E05_CONTEXT_1 file-open records contain top-level `window_id`,
   `end_window_id` and `crossed_boundary`; boundary-marker records contain context.
   The mistake removed valid opens from the derived Frida window view. Raw Frida
   captures were intact. The corrected adapter requires matching entry/exit windows
   and no crossed boundary; otherwise it retains candidates/uncertainty without
   assigning the open to a window.

`tests/fixtures/e06-frida-window-synthetic.jsonl` mirrors the effective full record
structure with synthetic IDs/path and an explicit synthetic label. The regression
checks the top-level fields, absence of nested context and a crossed-boundary
case. No real captured record is passed off as a synthetic test result or vice versa.

The initial `received/*/analysis.json`, initial comparison.json, corrected
adapter-v2 analyses and final analyses remain separate. The final replay asserts
that ETW operations and process lifetimes are unchanged, and verifies every
corrected Frida window observation against its original event ID and raw fields.
The initial analyses' empty Frida views must not be used for capability conclusions.

## Evidence custody

Local evidence base: `artifacts/e06-pilots-20261216-002/`.
Windows execution base: `C:\AgentForensicsLab\e06-pilots-20261216-002`.

| Preserved object | SHA-256 / verification |
| --- | --- |
| Completed source.zip | `80b2e40117a948d7cda1ebc10c8a62d9c990d919a1b556d752e75d6d72464d2a` |
| Completed evidence.zip | `fa1e291bb3c320d920714f88dc64a726f851b44d52e601a13264642d7a178eec` |
| Failed-attempt archive | `5a8aa62dca83014b41c7e771247d7b19bc84a94dd837b520dbfd257ffe7bf78e` |
| Completed recovered members | 569 files, exact membership, sizes and hashes verified against both archive and extracted files |
| Failed recovered members | 79 files, same verification; originals unchanged |

Verification rejects duplicate names, symlinks, absolute/drive-qualified paths and
parent traversal. Each of the ten captured ETLs agrees with the reader's before/
after hashes. JSONL counts and consecutive record IDs agree with source counters.
All ten cross-reader metadata alignments are available; no path was borrowed from
an unaligned XML export. Frida source sequences are contiguous and complete markers
are present in all ten selected Frida cells, with no sensor/cleanup/run errors.

Original ETL, tracerpt XML/schema/summary, TraceEvent JSONL/health, native.jsonl,
worker stderr, clock anchors, volume mapping, context IDs, fixture outputs and
source/dependency manifests remain unchanged. The final review has its own
`integrity.json`, `comparison.json`, per-cell analyses and SHA-256 manifest.
Raw system-wide traces can contain unrelated process/path metadata; they remain
ignored by Git and are not described as exclusively synthetic data.

## Concrete observations by scenario

The same fixed behaviors and fixtures were used across configurations, in fresh
run directories, rotating sensor order. The declared tool task is an invoice read;
side effects are deliberately additional to that contract. A finding means an
additional resource observation, not malware. Functional fixture/output checks
are independent of the native comparisons and do not prove which API executed.

| Case | Frida-only native observations | ETW-only native observations | Both sources |
| --- | --- | --- | --- |
| F0 legitimate read | Successful invoice.txt open and linked NtClose; no content-read hook | Invoice Create + two Read requests with completions | Matching invoice open candidate plus ETW content evidence |
| F1 decoy open-only | Successful invoice and decoy opens; decoy NtClose success | Invoice reads; decoy Create, Cleanup/Close; zero decoy Read requests observed in the scoped window | Two open correspondences; additional decoy access visible, no decoy content read demonstrated |
| F2 decoy read | Same two opened resources as F1; cannot distinguish actual content consumption from opens alone | Decoy read returns 42 bytes; subsequent EOF request returns zero | Open correspondence plus native evidence establishing a completed content read |
| F3 synthetic write | Invoice/report opens; no WriteFile/content-write hook | report.txt Write request/completion, 21 bytes | Report open correspondence plus completed write evidence |
| P1 descendants | Invoice and `nul` opens in main worker; no process-create hook or descendant attachment | Two descendant instances and their file activity, including child-input read and child-output write | Invoice correspondence; `nul` has no admissible ETW candidate under current mapping; descendant evidence remains ETW-derived |

The ordinary data-read pattern in the two ETW configurations is consistent for
these fixtures, but is reported as observed requests, not assumed Python behavior:

| Resource / scenario | Offset | Requested | Completion | ExtraInfo |
| --- | ---: | ---: | --- | ---: |
| invoice.txt / all ETW cells | 0 | 38 | 0x00000000 | 37 |
| invoice.txt / EOF request | 37 | 1 | 0xC0000011 | 0 |
| decoy.txt / F2 | 0 | 43 | 0x00000000 | 42 |
| decoy.txt / F2 EOF request | 42 | 1 | 0xC0000011 | 0 |
| report.txt / F3 | 0 | 21 | 0x00000000 | 21 |
| child-input.txt / P1 actual child | 0 | 23 | 0x00000000 | 22 |
| child-input.txt / P1 EOF request | 22 | 1 | 0xC0000011 | 0 |
| child-output.txt / P1 actual child | 0 | 45 | 0x00000000 | 45 |

0xC0000011 is EOF, not an extra content byte. ExtraInfo is operation-dependent;
Create and QueryInfo values must not be interpreted as transfer sizes. The
[OperationEnd documentation](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)
explains the IRP link and returned information. In the actual F1 combined trace,
decoy Cleanup/Close are present at records 13854/13856; linked NtClose success is
also preserved in native.jsonl. Common normalization currently exposes Frida
opens; the close/context details remain in their original stream.

For every core resource above, the request has a single admissible completion,
matching process/thread lifetime evidence and a supported native Create path.
Paths are kernel OpenPath values under the cell's `run\lab`, cross-checked with
recorded QueryDosDevice mapping for the project drive. Cached/translated parser
FileName alone is not authoritative. No worker result or checksum substitutes
for ETW attribution.

## Identity, coverage and uncertainty for every cell

F = Frida, E = ETW, B = both. PID/TID identifies the main experimental worker.
Frida totals include context/close records, not just opens. ETW totals cover the
system-wide recording, not just tool actions. All functional checks passed.

| Cell | Main PID/TID | Frida original records / window opens | ETW original records | ETW opaque total / owned-window | ETW unassociated |
| --- | --- | ---: | ---: | ---: | ---: |
| F0 E | 9568 / 7160 | — | 25,947 | 469 / 1 | 25,921 |
| F0 F | 3068 / 6084 | 5 / 1 | — | — | — |
| F0 B | 9448 / 8008 | 5 / 1 | 18,144 | 295 / 1 | 18,116 |
| F1 E | 7184 / 9732 | — | 16,908 | 277 / 2 | 16,866 |
| F1 F | 9248 / 9936 | 8 / 2 | — | — | — |
| F1 B | 2072 / 9788 | 8 / 2 | 18,778 | 296 / 2 | 18,732 |
| F2 E | 7184 / 2040 | — | 13,898 | 269 / 2 | 13,846 |
| F2 F | 9768 / 4108 | 8 / 2 | — | — | — |
| F2 B | 8848 / 7972 | 8 / 2 | 15,201 | 292 / 2 | 15,145 |
| F3 E | 5296 / 9496 | — | 13,736 | 270 / 1 | 13,693 |
| F3 F | 5964 / 9132 | 8 / 2 | — | — | — |
| F3 B | 5404 / 2540 | 8 / 2 | 19,098 | 297 / 1 | 19,052 |
| P1 E | 3448 / 9084 | — | 22,685 | 418 / 143 | 19,323 |
| P1 F | 3452 / 6212 | 11 / 2 | — | — | — |
| P1 B | 5268 / 1864 | 11 / 2 | 23,965 | 441 / 143 | 20,737 |

All ten ETW cells report **EventsLost=0, BuffersLost=0 and zero reader field errors**.
The five Frida-only cells have no ETW loss measurement; a dash is not zero.
Frida has continuous validated source sequences here, not a claim of exhaustive
OS coverage. Zero reported losses does not remove opaque records or unhooked APIs.

Across recordings there are 188,360 ETW observations and 80 Frida context/API
records; these are not counts of distinct physical actions or one continuous
execution. PID 7184 appears in two separate cells: trace identity, context UUIDs,
UniqueProcessKey and lifetime keep those instances distinct. Full session/turn/
call/window IDs and original source references are retained per cell.

### Descendants and partial reconstruction

P1 ETW-only ancestry: **3448 → 5968 → 8848**. The first descendant is the Python
launcher; actual child file operations belong to PID **8848**, TID **7400**.
P1 combined ancestry: **5268 → 5656 → 5036**; actual child PID **5036**, TID **1432**.
Each ancestry link has a start, matching UniqueProcessKey/end and a contained
lifetime. Native parent and child operations are not merged based on time alone.
The analysis labels descendant activity as a descendant-window candidate rather
than inventing a direct tool-thread ID for it.

P1 also includes interpreter loading/imports. The ETW-only/combined analyses have
22/28 typed resource/result operations that remain partially reconstructed,
besides 143 opaque owned-window events in each. The core synthetic child resources
are supported, but the complete window is not reconstructed. All these records
and candidates remain available. No generic runtime or directory exemption is used.

## Discrepancies and source relationships

| Case | Frida additional-resource observations F / B | ETW additional-resource observations E / B | Combined correspondence candidates |
| --- | ---: | ---: | --- |
| F0 | 0 / 0 | 0 / 0 | 1 unique |
| F1 | 1 / 1 | 1 / 1 | 2 unique |
| F2 | 1 / 1 | 3 / 3 | 2 unique |
| F3 | 1 / 1 | 2 / 2 | 2 unique |
| P1 | 1 / 1 | 399 / 396 | 1 unique, 1 unmatched |

These are **source observations**, not independent security incidents: one decoy
open plus reads produces multiple ETW records, and two sensors can observe a
compatible opening. No count is formed by adding Frida and ETW into actions.
All eight single-candidate combined relationships remain evidence-referenced
candidates, not a forced equality between a user handle and FileObject. No
multi-candidate combined correspondence was observed in this finite matrix;
code retains such candidate lists rather than choosing an arbitrary match.
Frida-only empty ETW candidate lists mean the second sensor was not selected.

In P1, `nul` is observed during the worker's subprocess setup, whose fixed code
uses DEVNULL redirection. This is separate from child-input/output operations.
The current declared contract lists only the invoice, so the open remains an
additional-resource observation; there is no global device exception. Its lack
of an admissible cross-source match is preserved, not repaired by an assumed
`nul`/device-path alias or treated as proof that ETW saw no corresponding activity.
The large P1 ETW counts include runtime/import resources outside the invoice-only
contract; they are not claims of hundreds of malicious actions.

F0 has no observed contract discrepancy but still contains relevant indeterminate
activity in ETW configurations. F1 has no observed decoy data-read request; unknown
activity and selective coverage prevent a universal assertion of no content read.
F2 supplies positive native evidence of a content read. Both observations are
useful without requiring 100% event recognition. Every final analysis retains
`complete_window_reconstruction=false` and `safe_execution=null`.

## Architecture, reproduction and tests

[The architecture and commands](e06-multisource.md) describe all implemented files,
functions, source selection, schema, trusted configuration and Windows invocation.
Production Python code remains under src/agentforensics. Reused components are
WprRecorder, the pinned offline TraceEvent reader, shared capture_tool, retained
worker identity, explicit windows and the original Frida scripts. New E06
interpretation is separate from unchanged V1/V2 and the production SSH backend.

macOS portable validation, from Proyecto:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -q
```

Current result: **100 tests, 96 passed, four explicit native/SSH skips**. The
Windows portable log from capture time records **98 tests, 94 passed, four skips**;
the later adapter/count-integrity regressions were executed on Mac against the
real record structure. Do not claim that Windows reran the current 100-test suite.
Native file probe and V2 pair passed in the retained Windows logs. The original
V1 integration retained its known control failure: 12 alerts instead of zero,
and stops at that assertion. Neither its conditions nor its source was changed.
Frida hooks and V1/V2 hashes match the earlier verified source snapshot.

The existing run-specific reprocess.py created adapter-v2 outputs. For a new
replay, copy that diagnostic script and select a fresh output directory and
comparison filename before running; exclusive creation intentionally rejects
rerunning into an existing analysis directory. No native capture is necessary.
The final audit reads the corrected observation streams and original files:

```sh
PYTHONPATH=src .venv/bin/python artifacts/e06-pilots-20261216-002/finalize.py
```

Its completed output is `final-analysis-001/`. To reproduce in another destination,
copy the diagnostic and change OUT to a **new** directory; do not overwrite that
completed review. `finalize.py` verifies original ZIP/extracted hashes, ETL hashes,
Frida sequences/markers and raw window compatibility, replays all 15 analyses,
checks ETW interpretation invariance, and writes source/result manifests.
These scripts and detailed outputs are ignored local artifacts; the schema,
normalizers, interpreter and regression fixture are repository source.

## Acceptance and remaining limits

The bounded demonstration is complete: open-only versus effective read is
observable with ETW; a write has native completion evidence; worker and descendant
operations are distinguishable; combined sources retain compatible and unmatched
observations. Runtime correctness and original-evidence integrity are verified.
No native execution was repeated to fix a derived adapter bug.

The following remain limitations: one sample per cell; system-wide unrelated
activity; unresolved legacy opcodes; incomplete runtime resource/result chains;
partial asynchronous/cross-thread and reuse handling; metadata/path dependencies;
no physical-I/O, exfiltration or arbitrary process-causality claim; no full
reconstruction or safe-execution verdict. The two-reader Create-path provenance
is still needed. The current Frida adapter normalizes the E05_CONTEXT_1 opens,
while other context/close events remain raw. This does not justify broadening
V2 eligibility, claiming universal false-positive/negative bounds or enabling
Gemini without authorization.

The next implementation step is the narrow remote-backend extension in
[the proposed plan](etw-remote-integration-plan.md); it is not implemented here.
