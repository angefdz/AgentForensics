# Offline TraceEvent reader

This diagnostic tool reads an existing ETL. It does not start sessions, modify
WPR profiles, load Frida or implement E06 detection policy. Its current validation
is described in [the evaluation report](../../docs/traceevent-reader-20261216.md).

Dependencies are pinned by package version and package/asset SHA-256 in
`dependencies.json`. This is a deliberately bounded **offline file-reader**
deployment: three DLLs from two packages, not a general TraceEvent SDK restore.
EventPipe, symbol analysis, relogging, live collection and unrelated APIs are not
supported by this dependency subset. The existing Windows .NET Framework 4.8,
netstandard 2.0 facade and C# compiler are reused. Python requirements are unchanged.

Download the two official archives to a project-local `packages` directory. URLs
and hashes are in the lock file; do not resolve floating/latest versions. Example
from the repository root on macOS, with a new directory:

```sh
mkdir -p artifacts/traceevent-packages-NEW
curl -fL https://api.nuget.org/v3-flatcontainer/microsoft.diagnostics.tracing.traceevent/3.2.8/microsoft.diagnostics.tracing.traceevent.3.2.8.nupkg \
  -o artifacts/traceevent-packages-NEW/microsoft.diagnostics.tracing.traceevent.3.2.8.nupkg
curl -fL https://api.nuget.org/v3-flatcontainer/system.runtime.compilerservices.unsafe/6.1.2/system.runtime.compilerservices.unsafe.6.1.2.nupkg \
  -o artifacts/traceevent-packages-NEW/system.runtime.compilerservices.unsafe.6.1.2.nupkg
python3 tools/traceevent/prepare.py artifacts/traceevent-packages-NEW artifacts/traceevent-deploy-NEW
```

`prepare.py` has no network access. `digest()` hashes bytes; `prepare()` verifies
all packages and selected members before creating the destination, extracts only
the allowlisted DLLs, copies source/build/lock files and writes a staged manifest.
Transfer that staged directory using the existing SSH/SCP setup, excluding other
workspace files. Use a fresh project directory on Windows.

In Windows PowerShell, from the staged directory:

```powershell
powershell.exe -NoProfile -File .\build.ps1
.\Reader.exe 'C:\AgentForensicsLab\etw-pilot-20261216-001\etw\original.etl' `
  d873f05a92d7e628e5fc6570eda6372ecdadb25dc714050be09a6c94a9f4894f `
  '.\decoded-NEW'
$LASTEXITCODE
```

`build.ps1` validates the staged manifest, checks the existing compiler/facade and
Unsafe assembly identity, writes an app-local binding redirect and compiles x64.
It does not change PATH, registry, GAC, system policy or global packages. If local
script policy prevents invoking it, the equivalent existing-compiler command is:

```powershell
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 `
  "/r:$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\netstandard.dll" `
  /r:System.Web.Extensions.dll /r:Microsoft.Diagnostics.Tracing.TraceEvent.dll `
  /r:Microsoft.Diagnostics.FastSerialization.dll /out:Reader.exe Reader.cs
```

The app-local `Reader.exe.config` binding redirect is also necessary: TraceEvent
references Unsafe assembly 6.0.0.0, while package 6.1.2 contains assembly 6.0.3.0.
The tested configuration is retained in the evidence and specified in build.ps1.
Compiling alone does not prepare that redirect.

Reader functions:

- `Hash()` checks input bytes before decoding and again afterward.
- `Emit()` copies typed fields and their CLR types during callbacks, records
  individual extraction errors, and preserves opaque records. Integer payloads
  and QPC values are invariant strings, avoiding floating-point pointer loss.
- `Main()` validates arguments/hash, requires a new output directory, registers
  KernelTraceEventParser plus unhandled callbacks, processes the file and records
  source counts/loss/assemblies/errors. It never marks coverage validated.

`events.jsonl` has one record per source callback in the validated capture. Its
`raw_payload_hex` is the **parser-view** payload; TraceEvent fixups can rewrite
thread/process data. It is not a replacement for the unchanged ETL. `FileName`
may be translated/cached by the library; it is not inherently a raw or independently
proven path. DateTime payload values use .NET's invariant display formatting;
precise header FILETIME values remain available in the original ETL/tracerpt XML.
Per-event QPC and UTC are exported separately. Unknown provider GUIDs may be zero
in the JSONL; the original legacy family remains in the ETL and tracerpt extended
metadata. These limitations prevent treating this diagnostic export as a finished
production evidence schema.

Exit zero means decoding completed, **not** sufficient coverage or safe execution.
Inspect `health.json`, opaque records and field errors. The QPC compiler warning
is retained: the public API is discouraged for ordinary applications, but raw
ticks are required for this diagnostic comparison; private reflection is not used.

On the Mac, compare the retained pilot without modifying originals:

```sh
python3 tools/traceevent/compare_pilot.py \
  artifacts/etw-pilot-20261216-001/received \
  artifacts/traceevent-reader-20261216-001/received/traceevent-reader-20261216-004/decoded-001 \
  > /tmp/agentforensics-traceevent-comparison.json
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -q
```

`compare_pilot.py` is intentionally tied to the original pilot hash. `values()`
retrieves copied typed strings; `completion_candidates()` bounds an IRP by its
next known request and retains multiple/foreign/missing candidates conservatively.
`inspect()` checks input identity, all cross-reader QPC/opcode/version positions,
worker process/thread lifetimes, object creation/invalidation and completion
chains. Authoritative paths use the successfully decoded tracerpt Create subset,
not the worker output or unverified parser drive translations. This is diagnostic
analysis, not the general ETW normalizer or a policy exception for unknown events.
