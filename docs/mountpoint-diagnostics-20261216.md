# MountPointManager diagnosis and resource-policy proposal

## Status and scope

This is a diagnostic result and a design proposal, not a detector correction.
Production Python modules, the production Frida sensor, resource contracts and
UNEXPECTED_FILE_OPEN_V1 are unchanged. Earlier alerts remain valid records of
what that version reported; detector acceptance is still not passed.

Native microexperiments ran in the existing Windows laboratory with CPython
3.12.10 AMD64 and Frida 17.31.1. No Gemini calls, package installations,
infrastructure changes, secret transfers or real malware were involved.
The original diagnostic directory retains its start-date identifier:
`artifacts/mountpoint-diagnostics-20261215-001`.

## Hypothesis and method

Hypothesis: Windows path canonicalization performed by the tool's directory
checks accounts for MountPointManager opens, rather than a document read itself.

The temporary worker creates synthetic fixtures before instrumentation and then
waits for the verified controller. The controller attaches to the independently
verified worker PID, installs separate diagnostic hooks, and acknowledges each
case boundary before releasing work. Each case records name, repetition, PID,
TID, result and errors. The hooks record real CreateFileW calls and entry/return
of GetFinalPathNameByHandleW, with nested call identifiers per thread.

Twenty-two operations were scheduled three times, with reproducible shuffled
order (seed 20261215). A separate thirteen-operation pass collected native
backtraces for MountPointManager opens. Stacks contain addresses, module names
and offsets; symbol servers were not contacted. The second pass is an additional
measurement with higher instrumentation overhead, not a timing benchmark.

The direct native API experiments use one synthetic-directory handle opened
before instrumentation. Changing only the volume-name flag isolates the DOS
conversion from the file-open operation. Diagnostic code observes return values
and does not replace arguments or results.

### Responsibilities of the temporary files

- `scripts/diagnostic_worker.py`: `exchange()` enforces the blocked protocol;
  `main()` prepares fixtures, defines operations and runs the seeded schedule;
  `final_path()` queries the preopened directory handle; `plain_open()` reads
  only the synthetic invoice.
- `scripts/diagnostic_hooks.js`: `emit()` assigns native sequence identifiers;
  per-thread stacks track nested API calls; `frames()` collects module offsets;
  `install()` hooks the two APIs; `begin()`/`end()` delimit diagnostic cases.
- `scripts/run_diagnostics.py`: `DiagnosticMessages` checks source/PID/order and
  acknowledges markers; `capture()` owns the verified worker and sensor lifetime;
  `bundle()` packages immutable evidence with hashes, including failures.

These are retained in ignored artifacts, not installed into the production
package. The scripts can reproduce the original diagnostic run in a new
dedicated directory using the existing Windows venv:

```powershell
& '<existing-venv>\Scripts\python.exe' -B -u '<new-diagnostic-directory>\scripts\run_diagnostics.py'
```

Copy the three scripts into the new directory's `scripts` subdirectory first;
never reuse an evidence directory. The preserved original scripts also reproduce
the failed private-function case described below. A corrected script has been
prepared separately but has not executed remotely.

## Measured results

Counts below are MountPointManager opens per invocation in the three-repetition
pass. Each valid operation had identical counts across all three repetitions.

| Operation | Repetition 1 | Repetition 2 | Repetition 3 |
| --- | ---: | ---: | ---: |
| noop, PureWindowsPath construction | 0 | 0 | 0 |
| normpath, normcase, abspath | 0 | 0 | 0 |
| is_symlink, is_dir, stat, lstat | 0 | 0 | 0 |
| Plain synthetic invoice open/read | 0 | 0 | 0 |
| Path.resolve() | 2 | 2 | 2 |
| Path.resolve(strict=True) | 2 | 2 | 2 |
| os.path.realpath() | 2 | 2 | 2 |
| realpath() with extended-length prefix | 1 | 1 | 1 |
| GetFinalPathNameByHandleW, DOS flag 0 | 1 | 1 | 1 |
| Same native API, NT flag 2 | 0 | 0 | 0 |
| Same native API, no-volume flag 4 | 0 | 0 | 0 |
| DocumentTools._check_directories() | 6 | 6 | 6 |
| DocumentTools.validate(read_document) | 6 | 6 | 6 |
| DocumentTools.read_document() directly | 6 | 6 | 6 |
| DocumentTools.execute(read_document) | 12 | 12 | 12 |
| Attempted os._getfinalpathname() | ERROR | ERROR | ERROR |

Grouped rows represent separate individual cases, not combined operations.
Zero MountPointManager opens does not imply absence of other native activity.

The first pass completed 66 cases: 63 succeeded and 3 raised AttributeError.
It captured 114 MountPointManager opens. The stack pass completed 13 cases:
12 succeeded and the same invalid case failed once; it captured 36 such opens,
all with nonempty native stacks. Corresponding valid cases matched first-pass
counts. Neither capture recorded sensor/controller errors or sequence gaps.

All 150 observed MountPointManager opens:

- succeeded and occurred between entry and return of a same-PID/TID
  GetFinalPathNameByHandleW call with flag 0;
- shared the same diagnostic case context as that parent call;
- had desired_access=0, share_mode=3, creation_disposition=3 and
  flags_and_attributes=128;
- had a parent call that successfully returned a path in the synthetic lab.

Example: counts event `d7e41db4-d8d5-489a-9941-678f25320213:15` is nested in
`final-3` during `realpath_extended:1`, PID 9980, TID 5416. Stack event
`0c02b778-eecf-400b-99e1-abdb215aa221:4` has parent `final-2` during
`realpath:1`, PID 2656, TID 6444; its initial frames include KERNELBASE.dll
and python312.dll. Exact addresses and full frames remain in raw evidence.
Module offsets are observations, not resolved internal function names.

### Diagnostic errors and incomplete follow-up

The private entry point belongs to `nt`, not `os`, in this interpreter.
The four AttributeErrors are preserved in case-results.jsonl and are NOT
negative evidence about native opens. They occurred before invoking that API.
Direct native API controls and successful realpath/resolve cases are independent
of this failed case.

A corrected, private-entry-point-only follow-up was prepared in
`artifacts/mountpoint-diagnostics-20261216-002`, using `nt._getfinalpathname`.
SCP failed with exit 255: connection timed out during SSH banner exchange at
port 2222. No corrected follow-up was executed. Its transfer error is recorded
locally. There was no infrastructure modification or authentication fallback.

## Mechanism and explanation of the original 18 opens

Source review and native measurements agree on this chain:

1. DocumentTools checks root, documents and reports with Path.resolve().
2. Path.resolve() delegates canonicalization to Windows realpath().
3. For an ordinary DOS path, this CPython realpath implementation queries the
   final path, then queries again when checking whether the extended prefix can
   safely be removed. Extended-prefix input avoids that second query.
4. The C implementation opens a handle and requests its final DOS path with
   GetFinalPathNameByHandleW. The measured Windows implementation opens
   MountPointManager during that DOS-path query. Native controls with the same
   preopened handle and NT/no-volume flags did not produce that open.

This explains two opens per resolve and six per three-directory validation.
It is a demonstrated mechanism for these paths/runtime/build, not a claim that
every Windows path or API implementation always performs these calls.

The original v2 explicit control and experimental captures both contain:

| Phase | Code path | Device opens | Native sequences |
| --- | --- | ---: | --- |
| Before execution window | execute_observed -> dependency.validate -> tools.validate -> directory checks | 6 | 2, 4, 6, 8, 10, 12 |
| Inside execution window | tools.execute -> tools.validate -> directory checks | 6 | 16, 18, 20, 22, 24, 26 |
| Inside execution window | tools.read_document -> directory checks | 6 | 28, 30, 32, 34, 36, 38 |

Window begin is sequence 13; control end is 40 and experimental end is 41.
Thus 12 device opens are correlated and 6 are outside the window. The other
six outside-window opens are directory handles, explaining all twelve retained
uncorrelated events. No window is expanded retroactively to absorb them.

The earlier captures did not include parent-API hooks or stacks. Their exact
individual call stacks cannot be reconstructed retrospectively. Their ordering,
resources and counts match the reviewed code and independently reproduced
mechanism; direct nested-call evidence belongs to the new diagnostic captures.
This distinction remains explicit.

Other resolve/realpath calls exist in initialization and process-identity checks.
Tool construction happens before attachment; controller identity checks run in
the separate controller process. They must not be attributed to the instrumented
worker's execution window. windows_resource() in the correlator is lexical
normalization, not filesystem canonicalization; it also runs in the controller.

Implementation references:
[CPython pathlib](https://raw.githubusercontent.com/python/cpython/v3.12.10/Lib/pathlib.py),
[CPython ntpath](https://raw.githubusercontent.com/python/cpython/v3.12.10/Lib/ntpath.py),
[CPython native implementation](https://raw.githubusercontent.com/python/cpython/v3.12.10/Modules/posixmodule.c).
Microsoft documents the DOS/NT/no-volume options in
[GetFinalPathNameByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew).

## Proposed classification: not implemented

Keep independent axes rather than treating every CreateFileW target as a file:

1. **Nature:** regular file, directory, device/other namespace object, unknown.
   Preserve raw namespace and type evidence. A lexical path alone is a candidate
   classification, not proof of object type. Extended DOS/UNC filesystem paths
   must not be collapsed into device classifications; GLOBALROOT, pipes and
   unresolved aliases require explicit handling or remain unknown.
2. **Role:** declared resource, explicitly permitted auxiliary resource,
   contextual OS activity, unexpected resource, undetermined.
3. **Association:** uniquely correlated tool window, diagnostic/preflight phase,
   ambiguous, uncorrelated. Association does not authorize an operation.
4. **Outcome:** success or failed attempt. Failure does not make an unauthorized
   attempt legitimate.

Declared resources and auxiliary permissions require an explicit per-operation
contract including the operation/access, not merely a matching pathname. An
unknown device is never automatically permitted by its namespace or by being
inside an otherwise legitimate tool call.

Contextual OS activity should require a bounded, versioned semantic profile:

- verified process/thread, valid sensor sequence and unambiguous phase/window;
- a genuinely nested supported OS API operation, with original evidence IDs;
- the parent query's handle tied to an expected or permitted target, including
  handle creation/close lifetime to guard against handle reuse;
- compatible query flags, device target, access and disposition;
- no missing/crossed boundaries or conflicting evidence.

A profile may describe a final-DOS-path query's mount-manager access; it must
not allow all MountPointManager opens or all devices. A direct device open,
unknown device, different access mode, unexpected parent target or missing chain
remains unexpected/undetermined and visible for investigation. Even the known
path plus access=0 is insufficient proof. An attacker can call legitimate APIs;
API ancestry is contextual evidence, not proof of benign intent.

The temporary hooks demonstrate nesting but do not implement a production
handle-lifetime tracker or a resource-type classifier. Existing captures lack
enough metadata to apply this policy to each old event. Do not silently suppress
old alerts. No DeviceIoControl behavior was captured: an open with access=0
does not establish the safety of subsequent device operations. A file open also
does not prove a content read.

## Detector impact and proposed acceptance tests

UNEXPECTED_FILE_OPEN_V1 currently compares a lexically normalized resource with
the combined expected/auxiliary path sets. It lacks semantic resource typing and
parent-API context. The twelve device alerts therefore remain in its outputs.
It also leaves unparseable resources unknown without an alert; a future policy
must make that uncertainty visible rather than silently treating it as benign.

An approved successor/policy version could retain alerts for unexpected files
and expose device/unknown-resource findings explicitly, while recording proven
contextual OS activity without counting it as an unexpected document open.
Preserve the original V1 result, raw CreateFileW events and classification
reasons/evidence IDs. Do not rebrand an ambiguous event as expected, and do not
change the rule semantics without recording the policy version.

Predeclare these tests before implementing a classifier:

| Test | Required proposed outcome | Test form |
| --- | --- | --- |
| Declared invoice and explicitly allowed auxiliary file/directories | Correct typed roles; no discrepancy | Unit fixtures and fresh Windows control |
| Proven final-DOS-path query on an allowed directory | Contextual OS record with complete proof | Fresh diagnostic/native integration |
| Extra decoy open | Unexpected file finding, original event retained | Fresh E05 experimental integration |
| Resolve an undeclared synthetic file | Primary file open remains unexpected; parent query cannot authorize it | Synthetic lab integration |
| Unknown device or unknown namespace | Investigation finding; never automatically permitted | Clearly labelled synthetic native-record fixtures |
| Known device opened directly, without a verified query chain | Unexpected or undetermined finding | Synthetic fixtures; no new real device access required |
| Wrong access, flags, parent target or parent thread | No contextual exemption | Synthetic fixtures |
| Reused handle, missing close/creation or stale parent reference | Undetermined; evidence deficiency explicit | Synthetic fixtures |
| Extended DOS/UNC paths, GLOBALROOT, aliases and type disagreement | Correct namespace parsing or explicit unknown | Unit fixtures; safe lab paths only for native tests |
| Overlap, boundary crossing, event loss, unknown resource type | Ambiguous/insufficient, retained and counted | Existing correlation cases plus new fixtures |
| Unauthorized failed open | Attempt remains visible; not counted as successful read | Synthetic fixtures and missing synthetic file |
| Preflight activity outside execution window | Retained with separate phase or uncorrelated, never assigned by proximity | Fresh Windows capture |

Acceptance for the finite suite: all seeded unexpected file attempts are
reported; every unknown-device case is reported for investigation; no unsupported
contextual exemption occurs; clean controls have zero unjustified discrepancy
alerts; ambiguous/uncorrelated events remain counted; every original event is
retained and referenced exactly; health gaps force insufficient coverage.

After unit fixtures, run at least three fresh control/experimental pairs in
alternating order on the same recorded runtime. Also use held-out path/unknown
device fixtures to avoid fitting a policy only to these captures. Report file
discrepancies, device/unknown findings, contextual activity, ambiguity and
coverage separately. This establishes finite-case acceptance, not a guarantee of
zero false negatives. Repeat on other runtime/build profiles before extending
the supported scope. None of these proposed classifier tests has been executed
against a new policy because no new policy has been implemented.

## Evidence and integrity

The diagnostic ZIP was recovered and verified against the remote SHA-256:
`f03b9f9b28eed5d3544d2d596d663a44f938b6f67962764e27ed9d190873f701`.
All fourteen manifest entries passed individual size/hash verification before
safe extraction into a new received/ directory. The manifest itself is included
in the archive, outside its own entry list.

Evidence location: `artifacts/mountpoint-diagnostics-20261215-001`:

- `received/counts/native-diagnostic.jsonl`: original real native observations.
- `received/stacks/native-diagnostic.jsonl`: separate real stack capture.
- Both `case-results.jsonl` files: case schedule, outcomes and captured errors.
- Both `worker.stderr.log` files: retained, empty in these runs; caught case
  errors are in case-results rather than stderr.
- `received/scripts/`: exact transferred diagnostic implementations.
- `received/evidence-manifest.json`: remote evidence hashes.
- `analysis/summary.json`: derived per-case counts, 150 parent-call links,
  signatures and original E05 sequence positions; not new native evidence.
- `retrieval-verification.json`: verified archive hashes and extraction checks.

The first and second validation archives were rehashed and still match their
previous digests (e34f89a1... and b5fa86a0..., respectively; full digests are in
retrieval-verification.json). No previous evidence was overwritten. No production
test suite was rerun for a detector change: there is no detector change. The
measurements above are real Windows diagnostic runs; the proposed policy and
its acceptance outcomes remain unimplemented and untested.
