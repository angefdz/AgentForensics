# TraceEvent evaluation on the unchanged pilot ETL — 2026-12-16

**Result: read/write/thread decoding recovered; three positive file-operation
associations supported; complete worker-window attribution remains insufficient.**
E06 expansion is stopped at the newly characterized opaque FileIO operation.
No WPR capture was repeated and no profile, Frida hook, V1 or V2 change was made.
This supplements, rather than replaces, the preserved
[tracerpt pilot report](etw-pilot-20261216.md).

## Compatibility and local dependencies

The VM reports .NET Framework Release 533509, Version 4.8.09221, with the existing
x64 C# compiler under Windows/Microsoft.NET/Framework64/v4.0.30319. Its netstandard
2.0 facade is available both there and in the GAC. The first lookup under a
Facades subdirectory failed; no SDK or facade installation was necessary.

TraceEvent **3.2.8** targets netstandard2.0 and was selected as a pinned evaluation
version compatible with that existing runtime. Compatibility was tested by actual
compilation and a complete offline read, not inferred only from NuGet metadata.
The upstream documentation describes ETWTraceEventSource with typed parsers:
[Microsoft TraceEvent guide](https://raw.githubusercontent.com/microsoft/perfview/main/documentation/TraceEvent/TraceEventProgrammersGuide.md).
Package/framework metadata: [TraceEvent 3.2.8](https://www.nuget.org/packages/Microsoft.Diagnostics.Tracing.TraceEvent/3.2.8).
No claim is made that this version recognizes every event emitted by build 26300.

Only the following three project-local DLLs were required and actually loaded
for this offline code path:

| Package | Package version | Selected asset / assembly version |
| --- | --- | --- |
| Microsoft.Diagnostics.Tracing.TraceEvent | 3.2.8 | netstandard2.0 TraceEvent.dll / 3.2.8.0 |
| Same package | 3.2.8 | netstandard2.0 FastSerialization.dll / 3.2.8.0 |
| System.Runtime.CompilerServices.Unsafe | 6.1.2 | net462 Unsafe.dll / 6.0.3.0 |

The reader uses the existing framework System.Web.Extensions serializer, not a
new JSON library. Other declared top-level TraceEvent dependencies were downloaded
to the ignored Mac artifact directory for inspection, but were not deployed or
loaded in Windows. This minimal offline subset is not a supported deployment
for arbitrary TraceEvent APIs such as EventPipe, live collection or symbols.
Package and selected-member SHA-256 pins are in
`tools/traceevent/dependencies.json`; no Python dependency was added.

## Preserved attempts

Four dedicated directories were used; no previous evidence was overwritten:

1. `traceevent-reader-20261216-001`: compilation failed because QPCFreq was not
   public. The reader was corrected to retain the frequency from the trace header
   rather than access a private API. The compiler warning for public TimeStampQPC
   remains visible; raw ticks are intentional for this comparison.
2. `...-002`: compiled; reading stopped with missing Unsafe assembly, after 21
   records. Partial output, 46 field errors and the exception are preserved.
3. `...-003`: added pinned Unsafe 6.1.2 locally; reading stopped with assembly
   identity mismatch. TraceEvent references 6.0.0.0; the DLL is 6.0.3.0. The partial
   21 records, field errors and binding failure are preserved.
4. `...-004`: an app-local Reader.exe.config redirect resolved that binding.
   Same ETL, same reader logic, no global binding change. Exit 0; 17,879 emitted
   records and source callbacks, 283 unhandled records, **zero field errors**.

These are decoder executions over an existing file, not four experimental
captures. The three early failures must not be included as successful reads.
The later SSH interruption was caused by VM suspension, confirmed by the user.
After reactivation, file existence was checked before creating the evidence
bundle; the completed reader was not rerun.

## Input identity and custody

The exact original file was read in place:
`C:\AgentForensicsLab\etw-pilot-20261216-001\etw\original.etl`.

SHA-256 before/after all completed read attempts:
`d873f05a92d7e628e5fc6570eda6372ecdadb25dc714050be09a6c94a9f4894f`.
The Mac copy has the same hash. WPR's original ETL, tracerpt XML/schema/summary
and their manifests remain untouched.

New local evidence directory: `artifacts/traceevent-reader-20261216-001/`.
The recovered archive is `evidence-recovered.zip`, SHA-256
`9a976a30e981ac37ddfbe1e8f6d0cdabb0a54e33c11330ef5b12631eefd7eef5`.
All **33 files**, sizes, hashes, member set and safe paths were checked before
extraction to `received/`. Original compile/reader logs, DLLs, executable, source,
local configuration, partial decodes and final decode are retained. The final
JSONL/health reside under `received/traceevent-reader-20261216-004/decoded-001/`.
Mac-side comparisons are separate derived artifacts. Raw system-wide metadata
remains excluded from Git and must not be published as exclusively synthetic data.

## Comparison on the same captured bytes

| Dimension | tracerpt | TraceEvent 3.2.8 |
| --- | --- | --- |
| Source events | 17,879 in both XML passes | 17,879 callbacks, no duplicate emission |
| Identity of comparison | Original raw QPC/opcode/version | All 17,879 ordinal QPC/opcode/version positions agree |
| Read payloads | 266 Read v3 processing errors 15005 | 266 typed FileIOReadWriteTraceData records |
| Write payloads | 530 Write v3 processing errors 15005 | 530 typed records |
| IRP/object/key | Missing typed read/write values | UInt64 values copied as invariant strings |
| Offset/requested size | Missing typed read/write values | Offset, IoSize, IoFlags available |
| Thread events | 4,141 Thread v3 processing errors | 4,141 typed thread events, including worker starts/stops |
| Process lifecycle | Available | Start/stop, parent, UniqueProcessKey and exit status available |
| Completions | IRP, NtStatus, ExtraInfo available | Same values; NtStatus represented as signed Int32 |
| Paths | Verbatim native Create/OpenPath available | FileName can be cached/translated by the library; verify provenance |
| Decode failures | 4,943 ProcessingErrorData records, despite exit zero | Zero field-extraction exceptions in final read, but 283 unhandled records |
| Reported losses | EventsLost=0, BuffersLost=0, summary/WPR zero | source.EventsLost=0; retained header also exposes BuffersLost=0 |

TraceEvent reports 17,596 recognized records. Unhandled is not equivalent to
lost: all 283 opaque records retain timestamp, available common identity,
event name and parser-view bytes. These include 124 FileIO opcode 86, 109 opcode
84, one opcode 80 and other process/system metadata. Their payload semantics are
not inferred from counts, names or nearby events. The JSONL alone reports a zero
provider GUID for unhandled legacy events; the original family GUID is recovered
only through the independently matched tracerpt extended metadata/ETL.

## Reconstructed worker operations

The controller's independent retained-handle verification identifies launcher
3648 and worker **8612**. TraceEvent ProcessStart/Stop agrees on that parent chain
and matching UniqueProcessKey values. The worker's main thread is **8944**:
start QPC 88642909710, stop 88645944086, inside worker process lifetime
[88642703292, 88645951063]. All three requests and completions fall inside those
lifetimes and controller operation bracket [88645642961, 88645689795].

| Request → completion record | Resource from native Create chain | Offset | Requested bytes | NtStatus | ExtraInfo |
| --- | --- | --- | --- | --- | --- |
| 8955 → 8956 | input.txt | 0 | 62 | 0x00000000 | 61 |
| 8957 → 8958 | input.txt | 61 | 1 | 0xC0000011, end of file | 0 |
| 9007 → 9008 | output.txt | 0 | 79 | 0x00000000 | 79 |

For read completion, ExtraInfo supplies the returned byte count. Its meaning is
operation-dependent, not a generic size for Create or QueryInfo. Microsoft
documents the [FileIo OperationEnd correlation and ExtraInfo semantics](https://learn.microsoft.com/en-us/windows/win32/etw/fileio-opend)
and [I/O status information for completed transfers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/i-o-status-blocks).
The successful write's ExtraInfo is 79; retain that native value and its request
context rather than applying a byte interpretation to every completion.

The first read returned fewer bytes than requested; the second is an EOF request,
not an additional byte of document content. These results come from ETW, not the
worker's report or an assumed Python read pattern.

The input requests share FileObject `0xFFFF838715B98830`; the output uses
`0xFFFF838715B99C80`. Both use IRP `0xFFFF83870F6EEA78` at different times.
The comparison preserves distinct IRP generations by bounding each request with
its next known request. Same-actor matching completions are unique within each
bound; none of the three intervals contains an opaque worker-thread event.

Input's authoritative path comes from Create 8919 and successful completion 8920;
output's from Create 8969 and successful completion 8988. Their original native
OpenPath values are under
`\Device\HarddiskVolume3\AgentForensicsLab\etw-pilot-20261216-001\workload`.
The create comparisons match event position/QPC/opcode/version, actor, IRP and
FileObject across readers. Each read/write parser-view payload exactly matches
the corresponding preserved tracerpt ProcessingErrorData hex bytes. No binary
field-offset decoder was written in Python.

Earlier FileObject reuse by other processes is visible. The comparison selects
the most recent creation globally and checks for close/cleanup invalidations
before each request; it does not use a permanent pointer-to-name dictionary.
Input cleanup occurs at 8959 and output cleanup at 9011. Input object Close is
later at 13568 on PID 4; output object Close is not observed before capture end.
Cleanup and Close have different semantics; neither is fabricated to complete
a neat lifetime. No Frida user handle is equated with these kernel objects.

## Time and export limitations

Header PerfFreq=10,000,000 matches controller QPC frequency. Exact raw ticks agree
across readers for all events, permitting the existing Windows QPC bracket to be
used without comparing Mac and Windows wall clocks. ISO per-event UTC is also
exported. Generic DateTime header payload strings use .NET display formatting;
the precise numeric FILETIME anchors remain in the original ETL/tracerpt header
and controller log. They must be preserved in any future production schema.

TraceEvent's FileName getters can translate paths even when volume-tracking
callbacks are disabled. The comparison therefore uses verified native Create
paths from the working tracerpt subset; no drive-letter equivalence is silently
assumed. This is a diagnostic cross-reader reconstruction, not evidence that the
current JSONL is a self-contained production path normalizer.

Likewise, exported `raw_payload_hex` is the payload visible after TraceEvent
FixupData. Thread/process fixups may change fields; the unchanged ETL remains the
authoritative original. Typed actor/subject meanings vary by event family.

## New attribution gap and stop decision

Record **8921**, QPC **88645648178**, is `FileIO/Opcode(86)`, version 3, PID 8612,
TID 8944, inside the operation bracket. The original XML's extended metadata
confirms FileIo family `90cbdc39-4a3e-11d1-84f4-0000f80464e3`. Neither reader provides
typed resource, IRP or result for it. Nearby completion 8922 is visible, but
temporal adjacency alone is insufficient to assign that completion or resource
to the opaque request. The operation remains **indeterminate**, not legitimate
auxiliary/contextual activity and not a proven malicious operation.

The global unknown count alone is not the reason for stopping. This unknown is
specifically owned by the experimental worker's tool thread inside its operation
window. The three positive read/write associations remain supported; a complete
behavioral account of that window is not established. We cannot conclude that
no other relevant file activity occurred or claim a clean E06 control.

Following the user's explicit stop condition for new attribution gaps, no general
ETW normalization, sensor selector, multisource policy, E06 scenario captures or
matrix repetitions were introduced. Next bounded investigation: determine whether
a compatible supported reader version has an authoritative schema for opcodes
84/86, first checking its upstream implementation against this same ETL. Do not
guess binary offsets, silently relabel unknowns, extend WPR or relax acceptance.

## Source, commands and tests

New files are confined to `tools/traceevent/` and its portable tests:
Reader.cs (offline C# wrapper), dependencies.json (pinned assets), prepare.py
(verified local staging), build.ps1 (existing compiler/app-local redirect),
compare_pilot.py (bounded diagnostic associations), and README.md (function
responsibilities and reproduction). No production source path or Python package
requirements changed in this iteration. See the
[tool instructions](../tools/traceevent/README.md) for exact commands.

On macOS, the full portable suite ran **93 tests: 89 passed, four explicit
native/SSH skips**. Four added synthetic tests cover IRP reuse bounds, ambiguous
completion preservation, foreign/missing identity and tampered package rejection.
The dependency preparer also staged the actual pinned assets successfully on Mac.
The Windows read is real native ETL decoding; it is not simulated telemetry.
The packaged build.ps1 is the reproducible equivalent of the commands used; that
script itself was not rerun on Windows. The successful native build/read uses the
retained Reader.cs; subsequent source edits are explanatory comments only.

No new Frida native regression run was needed for these isolated tools. The Frida
hooks and V1/V2 source hashes match the original pilot snapshot; its earlier
native V2 pass and known V1 control failure remain historical results, not tests
rerun here. No Gemini request, secret transfer, global installation, infrastructure
change, commit or push was performed.
