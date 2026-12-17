# ETW feasibility and multisource architecture review — 16 December 2026

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

## Decision and evidence boundary

Retain the existing agent/SSH/worker/Frida implementation and add a separate ETW
observation path. Start with **WPR, a minimal custom file/process profile, ETL
preservation and tracerpt decoding**. This uses tools actually present in the VM
without a new package or driver. It is a selected pilot path, not validated ETW
coverage. If the decoded output cannot preserve critical IDs, clocks, schemas or
loss statistics, stop at that gate and use a project-local TraceEvent reader.
Do not silently accept weaker attribution to avoid that dependency.

This iteration performed read-only availability/metadata checks. No ETW session
was started, no ETL workload trace was captured, E06 was not executed, and no
collector, package or infrastructure change was installed. Source code and
previous evidence are unchanged. This document and ignored inventory artifacts
are the only new project outputs.

## Actual VM inventory

Original command output and derived metadata are in
`artifacts/etw-review-20261216-001`. The inventory manifest hashes thirteen files.
The selected schema extract contains 32 provider/event/version combinations;
these are metadata rows, not observed workload events.

| Check | Actual observation |
| --- | --- |
| Windows | NT build 10.0.26300.0, same lab VM |
| Python environment | CPython 3.12.10 AMD64; AgentForensics 0.1.0.dev0, Frida 17.31.1, pip 25.0.1 |
| PowerShell | 5.1.26100.10248 |
| WPR executable | 10.0.26100.10068; profiles/status/details commands succeed |
| WPR recording status at inventory | Not recording |
| logman, tracerpt, wevtutil | Present; executable versions 10.0.26100.9949 |
| dotnet, xperf, WPA | Not found in PATH; tested conventional installation paths also absent |
| .NET Framework | CLR 4.0.30319.42000; Release registry value 533509; Framework csc.exe exists with version 4.8.9221.0, outside PATH |
| Python ETW modules | etw and win32evtlog not found in the existing venv |
| ETW API exports | StartTraceW, EnableTraceEx2, ControlTraceW, OpenTraceW, ProcessTrace present |
| TDH exports | TdhGetEventInformation and TdhFormatProperty present |
| Current SSH token | Administrator membership true; SeSystemProfilePrivilege enabled |
| Existing tracing | logman query succeeds; other sessions were not changed; no NT Kernel Logger name seen at the check |

Tools absent from tested locations are not asserted absent from every possible
directory. A compiler executable is not proof of a usable modern .NET SDK or of
TraceEvent binary/dependency compatibility. Export presence is not a successful
ETW API invocation. Python metadata inspection did not import/init Frida.

The original PowerShell stdout uses OEM code page 850, confirmed by a separate
read-only query. Raw bytes remain unchanged; inventory.normalized.json is an
explicit UTF-8 derivative. A first runtime query failed because PowerShell
removed embedded quotes; its NameError is retained. The corrected encoded
query succeeded. This was a query-launch error, not an ETW compatibility result.

The built-in **FileIO.Verbose.Memory** profile is broader than required:
204 system buffers and 40 event buffers of 1 MiB, file-operation stacks,
ProcessThread/Loader/DiskIO and several additional providers. Those settings are
for the inspected profile, not a measured memory cost or a claim about all WPR
modes. Do not copy it unchanged into E06. The local start help advertises custom
profiles, file mode and named instances. A custom minimal profile remains to be
written and validated.

## Collector and decoder alternatives

| Alternative | Coverage and identifiers | Permission/dependency cost | Integration and maintenance assessment |
| --- | --- | --- | --- |
| Native ETW + TDH | Session/provider control, real-time or ETL; original headers and payloads, depending on enabled schemas | Existing Windows APIs; system/kernel tracing requires appropriate privileges; no own driver | Highest implementation effort: callback lifetime, structures, pointer widths, decoding, clocks, buffers and cleanup. Avoid writing a new complete collector now. |
| WPR + tracerpt | OS-managed profile capture to ETL; XML/schema/summary export; process/file fields depend on profile and decoded events | Both available; elevated lab token available; no new package | Selected first pilot. Lowest initial dependency cost. Must test fidelity of raw timestamps, process/file joins, completion results and loss summaries. Custom profile and unique instance required. |
| logman + tracerpt | Explicit named sessions, provider GUID/keyword selection and ETL export | Available; provider/session-specific permissions still apply | Useful alternative/reference for manifested Kernel-File/Process providers. Enumeration does not prove a given system provider can be enabled in an ordinary session. Requires its own capture pilot. |
| C# TraceEvent | Existing ETL and real-time collection/decoding support; kernel and dynamic parsers | NuGet package plus compatible .NET runtime/build/dependencies; not currently installed/validated here | Preferred fallback reader, especially for typed kernel processing, lifecycle maps or metadata fidelity. Pin a project-local deployment; do not install a global SDK just for convenience. |
| Python pywintrace | ctypes wrapper over ETW controller/consumer APIs; fields depend on provider/decoder | Extra library; CPython 3.12.10 compatibility untested | Python fits orchestration, but wrappers, callbacks and schema-version behavior still require validation. No evidence that it is the fastest route for this lab. |
| C++ KrabsETW | Native provider/session/event-parsing wrapper; .NET wrapper also exists | Library/build toolchain/native runtime dependencies; not verified here | Viable x64 option, but greater build/deployment surface for the present prototype. No new driver required. |

All options observe only enabled providers/events; none is a complete audit of
every action or application intent. Provider choice and correct attribution,
not the programming language, determine event-level visibility. All need explicit
loss/error handling. No measured throughput comparison was performed.

Microsoft's .NET TraceProcessing is another offline ETL analysis option with
process/file data sources, not a substitute collector. Keep it as a later
alternative rather than introducing two .NET processing stacks now.

References: [ETW APIs](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal),
[WPR profiles](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/2-system-and-event-provider-definitions),
[tracerpt](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tracerpt),
[TraceEvent](https://github.com/microsoft/perfview/blob/main/documentation/TraceEvent/TraceEventLibrary.md),
[pywintrace](https://github.com/fireeye/pywintrace),
[KrabsETW](https://github.com/microsoft/krabsetw),
[TraceProcessing](https://learn.microsoft.com/en-us/windows/apps/trace-processing/tutorial).

## Providers and fields: what is actually declared locally

The following IDs belong to the manifested providers inspected with logman and
Get-WinEvent -ListProvider. They are NOT asserted to be events emitted by a WPR
SystemCollector trace. The legacy kernel system provider and modern manifested
providers must have separate schema identities/decoders; do not exchange their
event numbers, GUIDs or field names merely because both describe a file read.

### Manifested file provider

`Microsoft-Windows-Kernel-File`, GUID
`edd08927-9cc4-4e65-b970-c2560fb5c289`:

| Event ID | Declared task | Important declared fields/limits |
| --- | --- | --- |
| 10 / 11, v0 | NameCreate / NameDelete | FileKey, FileName; no universal subject PID or operation result in the payload |
| 12, v0/v1 | Create | Irp, FileObject, FileName, CreateOptions, CreateAttributes, ShareAccess; v0 ThreadId versus v1 IssuingThreadId |
| 13 / 14, v0/v1 | Cleanup / Close | Irp, FileObject, FileKey, issuing-thread variant; object lifecycle matters |
| 15 / 16, v0/v1 | Read / Write | ByteOffset, Irp, FileObject, FileKey, IOSize, IOFlags; v1 IssuingThreadId and ExtraFlags; no FileName or Status in these templates |
| 24, v0 | OperationEnd | Irp, ExtraInformation, Status; no direct path or subject PID in this payload |
| 30, v0/v1 | CreateNewFile | Separate task with create-related fields; must not count every create-related event as a separate user action |

Locally enumerated keywords: filename 0x10, fileio 0x20, op-end 0x40, create 0x80,
read 0x100, write 0x200, plus path/new-file keywords. These are candidates for a
manifest-provider pilot, not a tested minimal enable mask.

Read/write names require joins to create/name events and file-object lifetimes.
Completion status requires a compatible operation-end join. IRP and object
pointers can be reused; they are not timeless globally unique IDs. A Frida
user-mode handle is NOT the ETW FileObject address.

For legacy FileIo, Microsoft documents requested size separately from completed
bytes in operation-end extra information. Do not label every IOSize as bytes
successfully read/written or assume every modern version exposes the same
semantics. Even a completed OS read does not prove how the agent used the bytes,
and file I/O does not imply physical disk I/O or reveal document contents.
[Read/write semantics](https://learn.microsoft.com/en-us/windows/desktop/ETW/fileio-readwrite),
[operation-end semantics](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend).

### Process/thread/image provider

`Microsoft-Windows-Kernel-Process`, GUID
`22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716`:

- ID 1 ProcessStart, versions 0–4: ProcessID, CreateTime, ParentProcessID and
  image data. Versions 3/4 additionally declare ProcessSequenceNumber and
  ParentProcessSequenceNumber. Do not assume those versions will be emitted.
- ID 2 ProcessStop, versions 0–2: subject ProcessID, creation/exit times and
  ExitCode; version 2 additionally declares ProcessSequenceNumber.
- IDs 3/4: ThreadStart/Stop with subject ProcessID and ThreadID.
- IDs 5/6: ImageLoad/Unload with subject ProcessID, ImageName, image base/size and
  metadata. These do not prove signature validity or trustworthiness.
- ID 15: rundown versions are declared; rundown is not proof a process started
  during the capture.

The event header's emitter PID/TID is not always the subject/issuing process or
thread. Keep both, resolve the documented payload fields and map thread lifetime
to process lifetime when needed. Missing mappings remain unresolved.

### Other availability, not first E06 coverage

Kernel-Registry (`70eb4f03-c1de-4f73-a051-33d13d5413bd`), Kernel-Network
(`7dd42a49-5329-4832-8dfd-43d979153a88`) and TCPIP
(`2f07e2ee-15db-40f1-90ef-9d7ba282188a`) enumerate successfully. Registry and
network operation/result/path/address completeness is not validated. Module
coverage is likewise a future goal despite image-event metadata being present.

`Windows Kernel Trace` also enumerates, GUID
`9e814aad-3204-11d2-9a82-006008a86939`; Get-WinEvent does not expose it as a matching
manifest publisher here. That is not evidence that the kernel provider is absent.
A WPR SystemCollector can use the system-provider route, initially with
ProcessThread, FileIO and FileIOInit; Loader can be added as a separately declared
capability. Actual resulting provider/opcode/schema coverage must be measured.

## Permissions and acquisition strategy

The available elevated SSH token makes a pilot plausible without changing users
or ACLs, but actual trace start/stop permission is not yet demonstrated. General
session access and kernel logger access differ; administrative eligibility is
not blanket authorization to control other sessions.
[ETW access rules](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/nf-evntcons-eventaccesscontrol).

Use a unique owned WPR instance, preserve its identifier/profile digest and stop
only that instance. The local help advertises instance names; Microsoft specifies
using the same name for subsequent commands. Never issue an unqualified global
cancel, reuse NT Kernel Logger, change autologgers, paging settings or symbol
configuration to make a test pass.
[WPR instance lifecycle](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options).

Prefer bounded-duration file-mode ETL over memory-circular recording initially:
no intentional overwrite of the beginning of process lifetimes, original trace
retained and offline redecoding possible. File mode still can lose events, fill
storage or be truncated. Real-time streaming is useful later for timely alerts,
but callbacks/backpressure add a separate delivery-loss surface and must not
replace original trace preservation.

Record provider configuration, decoder versions, EventsLost, LogBuffersLost,
RealTimeBuffersLost when applicable, decode failures and unclosed operations.
If the selected tools do not expose a counter, mark it unknown, not zero. Add a
small owned-session health query or change reader before making negative
coverage claims. Positive observations remain evidence under loss, but absence
cannot certify no behavior.
[ETW loss counters](https://learn.microsoft.com/windows/win32/api/evntrace/ns-evntrace-event_trace_properties).

## Minimal sensor architecture

Do not introduce a new platform framework or replace the current pipeline.
Add an ETW adapter with prepare/start/status/stop/finalize and retain existing
Frida lifecycle operations. Store separate sensor instance IDs, configured and
validated capabilities, health, errors, loss metrics and original evidence.

Use an explicit selector such as sensors=frida, etw or frida+etw. The existing
mode=hybrid means application-plus-Frida correlation; do NOT silently redefine
it to mean ETW-plus-Frida. Defaults and existing E05 commands remain unchanged.

Proposed sequence for ETW or combined acquisition:

1. Prepare trusted profile, storage budget, own instance name and metadata.
2. Start ETW and confirm its configured session before launching any worker.
3. Launch the same owned worker/venv launcher chain and keep nonce, image,
   creation-time, parent and retained-handle verification unchanged.
4. If Frida is selected, attach and acknowledge its readiness as today.
5. Validate the call and establish the existing window; record separate Windows
   clock anchors around releasing RUN and receiving completion.
6. Preserve startup, execution and teardown as distinct phases. Capture process
   exits and bounded benign-child completion; do not stop ETW at window_end.
7. Finalize only owned sensors, flush/stop ETW, record counters and decode the ETL
   on Windows. Recover ETL, original decoded export, metadata and health via the
   existing verified SSH/SCP pipeline; normalize/analyze on the Mac.

In combined mode, a required sensor failure aborts release if possible; a later
failure produces a partial/inconclusive run. Preserve the other sensor's useful
evidence. A partial forensic analysis must be separable from accepting a verified
tool result; neither missing Frida nor missing ETW becomes a healthy empty stream.
ETW-only must not manufacture Frida readiness/windows or a V2 verdict.

## Process identity, clocks and cross-sensor relations

Anchor the root process using existing verified OS PID/create-time/image facts.
Match ETW subject identity/lifetime, not PID alone. Model venv launcher and actual
interpreter as separate verified nodes. Track children through lifecycle and
parent-generation evidence; sequence numbers are used only when present and
decoded. Descendants are not automatically authorized or assigned to a tool.
If a child outlives the tool window, preserve that activity with ancestry and
uncertain tool attribution instead of dropping it or stretching the window.

Track thread lifetimes too, to resolve issuing TIDs in file events. Missing
birth/end events or PID/TID reuse may force uncertainty. Command lines and
parentage do not prove malicious intent or causal authorship.

Record ETW clock type and frequency. Prefer QPC with Windows-side QPC anchors;
retain raw ticks, time conversion metadata and uncertainty bounds. ProcessTrace
can convert timestamps to FILETIME unless raw mode is requested. tracerpt output
must be checked rather than assumed to preserve per-event raw QPC. Frida's current
Date timestamps are not QPC; initially retain its sensor-order windows and use
bounded controller anchors. Do not compare Mac monotonic time with Windows QPC,
or force one-to-one matching of repeated opens within a millisecond.
[ETW clock definition](https://learn.microsoft.com/en-us/windows/win32/etw/wnode-header),
[consumer timestamp conversion](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_logfilew).

Separate counts of observations from counts/estimates of operations. First join
ETW start/completion/name events through schema-specific IDs/lifetimes. Then link
Frida/ETW observations using compatible operation, verified process/thread,
resource mapping and clock/window evidence. Mark ambiguous matches as candidates;
never equate a user handle with a kernel file-object pointer. Keep all raw records
and do not automatically count a candidate pair as either one proven operation
or two independent actions. Report supported links and unresolved groups.

## Proposed normalized schema, not implemented

| Group | Proposed content and provenance rule |
| --- | --- |
| Identity | schema version, generated observation_id, source and sensor instance |
| Original reference | artifact SHA-256, native provider/GUID/event version/opcode, decoded-record ordinal and parent ETL reference; ordinal is not a native globally unique event ID |
| Operation | category, operation, request/completion phase and source descriptor |
| Actor | subject PID/PPID/TID when known, separate emitter header values, process-instance reference and field provenance |
| Clock | raw value as lossless integer/string, clock ID, frequency/unit, optional converted time and uncertainty |
| Resource | raw path/name, observed file/object/key/IRP references, derived path mapping and its evidence |
| Outcome | source value/domain such as NTSTATUS or Win32, interpreted outcome only when supported, requested/completed bytes separately |
| Application association | session/turn/call/window IDs as derived links, never fabricated provider payload fields |
| Quality | association method, candidates, coverage/health reference, loss/decode limitations |
| Analysis | versioned classification and references to original/related observations |

Absent values remain null/unknown. PPID derived from lifecycle is explicitly
derived; an unprovided return value is not invented. Preserve Windows device
paths and any volume mapping snapshot instead of silently treating aliases as
equal. Original Frida records, ETL and decoded exports remain immutable.

## E06 design: predeclared hypotheses, not experimental results

Hypothesis: file/process ETW adds logical reads/writes and descendant visibility
outside the current CreateFileW-only behavioral scope, while Frida adds selected
API parameters, return values and the validated contextual handle/query chain.
ETW is not assumed to observe all behavior or every Windows device open.

The first E06 uses a standalone trusted synthetic harness, not a relaxation of
the production remote invoice contract. Same fixtures/task/implementation per
case across A=Frida, B=ETW and C=both; fresh directories for each run. Restrict V2
to cases preserving the already validated E05 contract/operation chain. New read,
write and process semantics belong to a separate E06 analysis policy.

| Case | Authorized task and additional synthetic behavior | Frida prediction, not observation | ETW prediction to test |
| --- | --- | --- | --- |
| F0 control | Read invoice; no hidden side effect | Existing expected opens and V2 context | Invoice read/name/lifecycle and worker creation/exit |
| F1 open-only | Same read; extra decoy open/close without reading contents | Extra CreateFileW; no proof of decoy content read | Decoy create/close; no successful decoy data-read completion |
| F2 decoy read | Same read; read a nonempty decoy and compute a bounded checksum | Extra open; existing hooks cannot establish the read | File read + resolved target; completion/result/bytes only if available |
| F3 synthetic write | Same read; write/close a known synthetic output | Output open; current hooks cannot establish a data write | Write and related lifecycle/completion; independently verify output bytes |
| P1 benign child | Same read; spawn a fixed existing Python image/script; child reads/writes only lab fixtures | Existing worker sensor has no process-create hook and does not instrument the child | Parent/child lifetime chain, child file activity and exit |

Every cell's observed field starts **not run**. All files are fictitious; child
script/arguments/image paths are trusted configuration. Main worker waits for the
child in this first experiment. Independent functional checks verify content,
checksum/output hashes and owned child exit, but self-reports are not substituted
for native observations. File writes must close within the intended window;
logical file reads are not required to cause physical disk reads.

Pilot one run per cell to validate field semantics, then predeclare three runs
per cell (45 runs for the five-case/three-mode matrix), rotating A/B/C order and
alternating control/side-effect scheduling. Preserve all failed/inconclusive runs
in denominators. Do not tune a profile only against a successful trace. Add
authorized-write and authorized-child controls before claiming those contracts
have low false-positive rates; they are a separate contract extension.

In particular, ETW will also see worker audit-log writes, setup fixture creation,
imports and instrumentation effects. Predeclare exact observer-artifact append
permissions and setup/execution/teardown phases in the E06 contract. Do not label
all of those writes unexpected, learn a blanket lab-directory allowlist, or
automatically trust everything that happens before RUN. Collector ETL writes
belong to a separate actor; worker audit writes can occur on the tool thread.

Network is deferred: later use only a fixed loopback test service inside the VM
and a fresh local port, with no firewall/NAT changes. Validate loopback provider
visibility independently; Kernel-Network/TCPIP presence is not proof it works.
Registry is likewise deferred to explicit synthetic lab keys and its own test.

## Upper analysis layer and acceptance

Keep V1 and V2 immutable. A versioned E06 multisource analysis consumes their
findings where applicable plus ETW observations and trusted contracts. It
distinguishes expected, explicitly justified auxiliary, unexpected, undetermined
and evidence-insufficient outcomes. Unexpected is a behavioral discrepancy,
not an automatic malware verdict. ETW-only cannot borrow V2's MountPointManager
exemption without its required Frida proof.

Acceptance is bounded by the selected event families:

- Original E05 V1/V2 criteria and archived evidence remain unchanged.
- ETW starts before worker creation and supports a verified process-lifetime
  match; required start/stop/child events are observed, not guessed by time.
- F0/F1 resolve the relevant paths. F2/F3 establish the additional read/write
  observations; missing completion/status is unknown, not fabricated success.
- P1 associates the child through a nonambiguous ancestry/lifetime chain and
  reports child activity separately from direct main-thread tool association.
- Critical loss/decode/clock/identity gaps make negative claims inconclusive.
  Zero reported loss alone does not establish universal coverage.
- Both-mode preserves all original observations, explicit cross-source links
  and unresolved duplicates/candidates without inflating action counts.
- No unjustified discrepancy for the predeclared controls/observer resources;
  every seeded unauthorized behavior with sufficient coverage remains a finding.
- Tests for PID/TID/object reuse, lost name/stop/completion records, multiple
  opens, clock ambiguity, foreign events and one-sensor failure fail closed.
  Synthetic tests are labelled; actual Windows captures provide native evidence.

Report per-source event counts, operations with sufficient path/actor/result
information, coverage per capability, target/descendant attribution, loss/decode
errors, matched/ambiguous links, discrepancies and run-level failures separately.
Only measure overhead with repeated comparable runs; no performance result exists.

## Files and incremental plan

Proposed new files, not created in this iteration:

- `sensor/etw.py`: owned WPR instance lifecycle/health; no new service.
- `sensor/profiles/e06-files-process.wprp`: minimal versioned profile.
- `events/etw.py`: strict decoded-event adapter with raw references/unknown fields.
- `analysis/processes.py`: lifecycle/thread/object identity indexes.
- `analysis/multisource.py`: source relationships and E06 contract-based findings.
- `lab/e06_worker.py` and `lab/e06.py`: bounded actions, matrix scheduling and
  independent functional checks, reusing owned-worker/capture mechanisms.
- Portable schema/identity/loss tests and opt-in native E06 integration tests.

Minimal modifications later: sensor/capture.py starts ETW before Popen and adds
per-sensor states/clock anchors; remote/controller.py and remote/client.py gain
an explicitly versioned sensor/bundle capability, additional fixed artifact names
and bounded per-profile storage limits. The present 16 MiB ZIP/32 MiB expansion
limits may be too small for ETL; do not remove them globally or silently raise
legacy limits. V2 eligibility is a separate choice, never inferred from ETW
success. No new intent/LLM framework or sensor base-class hierarchy is needed.

Implementation gates:

1. Approve minimal profile and perform actual file/process ETL pilot using the
   available tools; validate ownership, permissions and cleanup.
2. Validate decoding, status/path joins, clocks and loss accounting. If the reader
   is insufficient, select/pin the project-local TraceEvent helper before claiming
   coverage; no global installation without authorization.
3. Add portable normalization/lifecycle tests and evidence-referencing relations.
4. Run the predeclared E06 matrix and report observed/unknown/inconclusive cells.
5. Integrate the validated capability into SSH capture/recovery while preserving
   existing fail-closed result-delivery guarantees and legacy commands.
6. After explicit authorization, demonstrate Gemini on the validated backend.
7. Only then build the multisource forensic dashboard.

Stop point: research, inventory and proposal complete; implementation, actual ETW
capture, dependency installation and E06 results remain pending authorization.
