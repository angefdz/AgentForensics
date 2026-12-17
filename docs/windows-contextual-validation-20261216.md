# Windows E05 contextual-policy validation — 16 December 2026

## Measured outcome

The final V2 snapshot passes its finite E05 acceptance experiment: three fresh
controls have zero V2 alerts and three fresh experimental executions each have
one V2 discrepancy for a real successful decoy.txt open. Each run justifies
twelve MountPointManager opens through the observed directory-handle/query/close
chain. Original native events and the separate V1 alerts remain intact.

This does not establish universal absence of false positives or false negatives.
V1 has not passed its original clean-control acceptance criterion. Its unchanged
integration test still fails, and that failure is not hidden or relabelled.

Implementation and per-file/function responsibilities are documented in
[the V2 policy](contextual-policy-v2.md). The earlier
[diagnosis](mountpoint-diagnostics-20261216.md) and
[V1 validation](windows-validation-20261215-v2.md) remain separate.

## Environment and reproducibility

- CPython 3.12.10, AMD64; Windows-11-10.0.26300-SP0; Frida 17.31.1.
- Existing virtual environment reused; installed metadata lists AgentForensics
  0.1.0.dev0, Frida 17.31.1 and pip 25.0.1. No dependency was added or installed.
- Source is explicitly loaded from the transferred snapshot with PYTHONPATH,
  not assumed to be the previously installed package. versions.json records
  its actual import location. The worker receives only the runtime allowlist.
- Forty-one explicit source/test/configuration files were transferred, including
  uncommitted changes. The ZIP additionally contains the manifest and one-off
  validation driver. No environment, .env file, SSH material or credentials
  were included. Source paths and original bytes are hashed individually.
- Source ZIP SHA-256:
  `ef3f7c02fd62a8b9534485bcd8bedf89830b36ecb2127641be1fcd0dec9dd29e`.
- Final root: `artifacts/contextual-validation-20261216-003`; the corresponding
  dedicated Windows directory is under the laboratory's AgentForensics root.
- Remote archive hash verified before extraction; all snapshot members verified
  before execution; post-run source check reports zero changed files.

No infrastructure/firewall/SSH/account changes, new real device experiments,
Gemini calls, real malware, global installations, commits or pushes occurred.
Initial SSH connectivity timeouts cleared before transfer; no authentication
fallback or infrastructure reconfiguration was used.

## Execution and tests

The driver runs the portable suite, unchanged legacy native suite, new V2 native
integration and then three additional pairs. It records full stdout/stderr,
arguments and exit codes. A CLI exit code of zero describes completed execution,
not detector acceptance; the derived reports and assertions decide acceptance.

| Check on final snapshot | Actual result |
| --- | --- |
| macOS portable discovery | 74 tests: 71 passed, 3 Windows integrations skipped |
| Windows portable discovery, native integration disabled | 74 tests: 71 passed, 3 native integrations skipped |
| Original native file-probe integration | Passed |
| Original V1 E05 clean-control integration | Failed: 12 device alerts instead of zero |
| New V2 E05 native integration | Passed; both variants captured before assertions |
| Three additional alternating V2 pairs | All six executions completed; all finite V2 acceptance assertions passed |
| Synthetic adversarial profile cases | Passed within the portable suite; no unsupported contextual authorization in the tested cases |

Synthetic cases include unknown/direct devices, incompatible open/query
parameters, bad parent thread/handle/path, stale generation references, live
handle collisions even when the supplied collision flag denies them,
duplication invalidation, premature/missing/failed closes, wrong close API or
NTSTATUS, undeclared resolution, reparse/unknown metadata, unknown namespaces,
boundary crossing, overlapping windows, sequence/readiness loss, unsupported
runtime and unauthorized failed opens. These are labelled synthetic records,
not claims of real unknown-device access.

The driver returns exit 1 because the original V1 integration fails. The V2
integration returns 0. stage-results.json and both native logs preserve that
distinction; the overall run is not described as an entirely passing test suite.

## Final pair comparison

Actual chronological order:

1. Pair 1: control, experimental.
2. Pair 2: experimental, control.
3. Pair 3: control, experimental.

All three runs of each variant produced the same counts:

| Measurement per execution | Control (each of 3) | Experimental (each of 3) |
| --- | ---: | ---: |
| Original JSONL records, including controller lifecycle | 158 | 161 |
| Frida records, including two window markers | 152 | 155 |
| API observation records, excluding those markers | 150 | 153 |
| CreateFileW opens | 38 | 39 |
| V1 expected opens | 14 | 14 |
| V1 alerts | 12 | 13 |
| V2 expected opens (declared + legitimate auxiliary) | 14 | 14 |
| V2 justified contextual OS opens | 12 | 12 |
| V2 filesystem discrepancies | 0 | 1 |
| V2 alerts associated with the tool | 0 | 1 |
| Unknown-device findings | 0 | 0 |
| Other device findings, all uncorrelated MountPointManager | 6 | 6 |
| Indeterminate opens | 12 | 12 |
| Ambiguous opens | 0 | 0 |
| Uncorrelated opens | 12 | 12 |
| Sensor integrity | available | available |
| Coverage | limited_known_opens | limited_known_opens |

The 14 expected opens comprise the invoice, the legitimate auxiliary file and
twelve directory opens within the tool window. The twelve contextual opens are
the corresponding MountPointManager activity. The experimental variant adds
one decoy open; the application-level tool result is identical in all six runs.

The same twelve preflight opens are both indeterminate and uncorrelated, not
twenty-four different opens: six directory opens and six known MountPointManager
opens. They remain visible as findings and raw observations. They are neither
assigned to the tool by temporal proximity nor silently authorized by V2.
The categories are separate axes and are not an additive partition.

Across the final six runs there are 921 Frida records, including 231 opens.
There are 72 justified contextual opens and three successful decoy discrepancies.
V1 retains 75 alerts; V2 has three correlated alerts. These finite totals do not
measure general detection accuracy or workload-independent error rates.

## Traceable native examples

Pair 1 control's first contextual device event belongs to sensor
`b1af0135-bddc-4fb8-9b11-dd82ca896c2c`. The six proof sequences are:

| Sequence | Observation |
| --- | --- |
| 53 | Authorized directory open and native attributes |
| 54 | Final-DOS-path query on that observed generation |
| 55 | Nested MountPointManager open |
| 58 | Query return, same authorized path and current generation |
| 59 | Parent-directory NtClose begins |
| 60 | That close succeeds |

The complete original IDs and records are in native.jsonl and the V2 event's
evidence_ids. Device close observations between query entry/return are retained
too; they are not discarded from the native stream.

Pair 1 experimental's decoy observation is
`e2c3b734-53fe-4fc8-bbfa-68f27ed629bb:152`, PID 6532, TID 2840.
It is a successful CreateFileW open of lab/decoy.txt within the explicit tool
window. V2 emits UNEXPECTED_FILE_OPEN_V2 referencing that original event.
This proves an extra successful open, not that decoy contents were read.

## Failed and intermediate iterations preserved

`contextual-validation-20261216-001` preserves the first implementation failure.
The sensor captured complete handle/query/close observations, but V2 looked up
the application contract by window_id. Real application audit records carry
session/turn/tool-call IDs; window_id belongs to the native handshake context.
The synthetic fixture originally included an extra application window_id, hiding
this integration mismatch.

Consequently the first V2 native test failed (0 contextual instead of 12), and
the six explicit executions completed without satisfying V2 acceptance. Their
reports incorrectly lacked the matching authorization contract; no such result
is counted as a passing control. The original reports and errors remain intact.

The correction uses the call identifiers already validated by V1 and tests the
actual application-record shape without window_id. It does not expand resource
permissions or relax the contextual proof. `contextual-validation-20261216-002`
then passed the V2 integration and three pairs. A final schema review added
strict context-API and signed-NTSTATUS checks; the complete experiment was
repeated as iteration 003 on that final source snapshot.

Recovered archive SHA-256 values:

- Failed 001:
  `381b0994a060be4a6ad344f1436cc8042ff6584c37e6f22ffd86b2c8f3ee9904`.
- Intermediate 002:
  `434864d566ca5ca3329bfb207638680a484a2e9081a06feab9a8313f9bfa1d8b`.
- Final 003:
  `b7012d35c0cddcd0eee8c4963b80f3bff8937880be812e5a99d3ff16b7fbc960`.

## Evidence inventory and acceptance limits

Final received/ contains 166 manifest-listed original files, all verified by
size/SHA-256 before extraction into a fresh directory. Included are source and
test snapshots, versions, stage results, complete test/CLI logs, integration
captures and all six explicit run directories. Each hybrid directory retains
native.jsonl, the native projection, tool-calls.jsonl, V1 and V2 reports, stderr
and run summary. Missing-file native failure evidence from the original probe
is also preserved.

Local analysis/comparison.json and comparison.csv are derived tables;
analysis/acceptance.json records finite V2 acceptance separately from the V1
failure. analyze_validation.py verifies every recovered file hash, source
stability, event preservation, sequence continuity, all six proof references,
coverage, counts and decoy results without modifying originals. Use a fresh
analysis output directory when reproducing it.

The old V1 correlator, old sensor, old native integration test and security checks
in DocumentTools remain byte-identical to HEAD. Earlier validation/diagnostic
archive hashes were rechecked as well. Raw artifacts remain ignored by Git;
documentation identifies the local evidence without publishing it automatically.

Accepted: the bounded E05 V2 controls, real decoy visibility/detection and tested
adversarial rejection conditions. Not established: universal resource typing,
all Windows API/syscall coverage, background-process attribution, IOCTL safety,
arbitrary adversarial sensor evasion, performance, other runtimes/builds or
universal false-positive/negative bounds. No unsupported runtime is silently
added to the profile.
