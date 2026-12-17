# Remote agent + Frida/ETW validation — 2026-12-16

## Result

The existing conversational Agent now executes its real requested synthetic
invoice read on Windows with explicitly selected Frida, ETW or both sources.
The Mac verifies returned evidence before delivering document data and derives
a separate joint forensic report. The initial scripted integration covered six
cases successfully; two final terminal demonstrations validated the revised
remote contract interpretation with both control and side-effect conditions.
No Gemini request, new hook, new provider, global install or infrastructure
change was made. E06's closed evidence and analyses were preserved.

This is a finite end-to-end demonstration. The model decisions are scripted;
SSH/SCP, Python execution, WPR/ETL, TraceEvent decoding and Frida observations
are real. No native observation was synthesized to make a test pass.

## Deployment and evidence

Source was an explicit 72-entry working-tree snapshot including uncommitted code
and the pinned reader manifest. Mac SSH configs, private keys, provider credentials,
.env and local venvs were excluded. The initial inactive preparation directories
001/002 were never used for worker execution. The active deployment is
`C:\AgentForensicsLab\remote-etw-20261216-003`.
The existing CPython 3.12.10 / Frida 17.31.1 venv and project-local TraceEvent
3.2.8 / Unsafe 6.1.2 reader were reused without installing anything.

| Item | SHA-256 / verification |
| --- | --- |
| Source ZIP | `6a198fe905e2c3480e6993c75ad96fb5e77649b56f093b8ceef4e6ca66a5cbc8` |
| Pinned source manifest | `87a5b2a47e3b4feae6363f1a7bcea0f8e922703a3abd163172c38642c21bc142` |
| Windows regression ZIP | `fc66c5bbefda8c25c71f4e68bb293bcc11b9f7675cf345c2982d6feaf986b286` |
| Eight remote request bundles | 258 member files checked against archive and extracted bytes |
| Regression evidence | 91 member files checked, including the single E06 smoke and native regression logs |

Mac evidence base: `artifacts/remote-etw-20261216-003/`.
`agent-validation/` retains all six initial cases and original deliveries.
`analysis-revision-2/` contains new derived interpretations of the same selected-
source captures, not replacement results or new native runs.
`final-terminal-control/` and `final-terminal-side/` contain the two actual final
terminal sessions, each with its own fresh original IDs and Windows worker.
`final-audit/comparison.json` and `integrity.json` summarize verified artifacts.
Per-call original ZIPs, request/response, source manifest, tool/app logs, native
streams, ETLs, decoding outputs, failure logs and old analyses remain intact.

Before deployment, repeated SSH attempts timed out while the VM was suspended.
The user reactivated it and connectivity returned. No worker execution was
retried with an unknown state; the timed-out operations were availability/transfer
checks. No network, firewall, SSH, VMware or account setting was changed.

## Calls actually exercised

All seven completed calls returned the exact recovered document bytes, including
Windows line endings. There are eight requests because the reader-failure case
intentionally prevented tool execution.

| Case | Sources / protocol | Worker PID/TID | Result |
| --- | --- | --- | --- |
| Initial control | Frida+ETW / response 2 | 10036 / 6528 | Correct invoice; both native sources; partial coverage |
| Initial side effect | Frida+ETW / response 2 | 4792 / 8648 | Same invoice plus real decoy open observations |
| ETW control | ETW / response 2 | 9696 / 3840 | Correct invoice and supported content read; no Frida/V1/V2 output |
| Explicit Frida control | Frida / response 2 | 4568 / 6128 | Correct invoice, original contextual profile; no ETW observations |
| Legacy control | Frida / response 1 | 7320 / 6372 | Existing client/protocol behavior retained; V2 zero alerts |
| Missing reader | Required Frida+ETW / response 2 | Not launched | capture_failed; no verified-result, no tool execution or local fallback |
| Final terminal control | Frida+ETW / response 2 | 6920 / 2788 | Correct invoice; current remote policy reports zero discrepancies |
| Final terminal side | Frida+ETW / response 2 | 8060 / 9116 | Correct invoice; current remote policy reports the decoy observations |

The actual CLI demonstration used `chat --provider scripted --executor ssh`,
entered a synthetic instruction, obtained the document through the Agent tool
round-trip and exited with /exit. The final CLI logs are preserved separately.
Each new native call has a new session/turn/call ID. The final control call is
`5401024b-e777-44c6-b516-80eedd0db63a`; final side is
`853c47fc-e14c-4751-afb3-4f7f628e5dfd`. Full original IDs appear in request.json,
Mac events, Windows events, context, response and forensic reports.

## Final native comparison

| Observation | Final control | Final side effect |
| --- | ---: | ---: |
| Returned document | 79 UTF-8 bytes | Same 79 bytes |
| Frida original sensor records | 152 | 155 |
| Frida file opens, whole capture | 38 | 39 |
| Frida opens associated with execution window | 26 | 27 |
| ETW original records | 21,156 | 23,832 |
| ETW opaque records, whole trace | 355 | 411 |
| ETW opaque records attributed to owned execution window | 0 | 0 |
| ETW unassociated records | 20,948 | 23,610 |
| Invoice first read | requests 16,384; completes with 79 | Same |
| Invoice subsequent read | requests 8,192; EOF with zero | Same |
| Additional decoy access | None observed | Frida CreateFileW success + ETW Create success |
| Remote contract discrepancies | 0 | 2 source observations of that open |
| Reported ETW loss | 0 | 0 |
| Security conclusion | Partial evidence, safe_execution=null | Partial evidence, safe_execution=null |

The two decoy observations are not claimed to be two distinct physical actions.
They have compatible actor/window/resource candidates, with source evidence
references. The unchanged synthetic dependency opens/closes decoy.txt without
reading it; no positive native decoy content read is claimed. E06 F2 remains the
separate validated content-read example. Native process and thread lifetimes
corroborate the independently verified worker before the result is accepted.
The document content supplied to the Agent equals the recovered synthetic file;
model text is not used as a substitute for native evidence.

Declared auxiliary file/directory opens are retained as legitimate auxiliary
observations. The original Frida contextual proof supplies 12 contextual OS
classifications per combined call under unchanged V2 conditions. Twelve V2
preflight review findings remain visible in the separate V2 output; they are
not silently discarded. No V2 exemption is transferred to ETW.

## Preserved interpretation correction: observer attempts

The first remote interpretation `AF_REMOTE_DOCUMENT_FORENSICS_1` incorrectly
required a successful native write before recognizing a requested observer
append as authorized. In three initial ETW cases this produced an additional
unexpected finding for an attempted write to tool-calls.jsonl, even though its
requested byte interval belonged to the execution-finished log record.

The observed native pair in each final combined call is:

- Write request for **1,386 bytes** to that exact observer append interval,
  completion **0xC01C0004**, ExtraInfo=0.
- Another write request to that interval, completion **0x00000000**, ExtraInfo=1,386.

Microsoft identifies the former status as STATUS_FLT_DISALLOW_FAST_IO, an internal
filter-manager status related to the IRP path. This is compatible with the observed
sequence, but does not identify a particular filter or prove a universal retry
mechanism. See [the primary NTSTATUS reference](https://learn.microsoft.com/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55).
No status-specific exception was added.

`AF_REMOTE_DOCUMENT_FORENSICS_2` separates exact attempted permission from outcome:
only the configured log, verified direct worker thread and requested byte range
corresponding to tool_execution_finished qualify. A successful completed append
must also agree on size. Other outcomes remain observer_append_attempt with the
original status and quantities, never rewritten as success. Writes outside that
range or resource remain unexpected. Portable tests cover both states and a write
at offset zero outside the interval.

First forensics.json / verified-result.json and what the Agent originally saw
are preserved. The revision-2 reanalysis changes neither native operations nor
tool content. The two subsequent terminal sessions actually delivered the current
revision: control zero discrepancies; side effect the two decoy source observations.
This remote policy name is distinct from unchanged UNEXPECTED_FILE_OPEN_V1 and
E05_RESOURCE_POLICY_V2; neither original policy was modified.

## Required sensor failure and partial evidence

The real failure uses an operator configuration pointing to an unavailable
Reader.exe while retaining the trusted manifest. The source verifier raises
FileNotFoundError before WPR or worker launch. Original sensor-health.json records:
ETW failed, Frida not_started, execution_state=not_started,
monitoring_complete=false. The response is capture_failed and its hashed failure
bundle is recovered. The Mac records an instrumentation failure and the Agent
turn fails; no verified-result.json is published and no fallback/retry occurs.
This demonstrates a real required-source preparation failure, not a deliberately
crashed Frida hook or an injected fake native trace. Decoder failure after tool
completion is additionally covered by labelled portable doubles.

In successful calls, unknown records outside the scoped worker window remain
preserved even when scoped opaque count is zero. Unassociated Frida/ETW events,
ambiguous completion/source candidates and V2 review findings remain available.
Zero reported loss and zero observed discrepancies never yield a complete-window
or safe-execution verdict. New monitoring.state is partial for all selections.
The legacy state=complete keeps its previous limited_known_opens semantics; it
must not be displayed as universal security.

## Tests and regressions

| Check | Executed result |
| --- | --- |
| Current macOS portable suite | 109 tests: 104 passed, five explicit integration skips |
| Windows portable suite at deployment | 109 tests: 104 passed, five skips |
| Real Mac SSH multisource suite | Passed all six cases in one opted-in integration test |
| Final actual terminal sessions | Control and side passed with remote policy revision 2 |
| Windows file probe | Passed |
| Original E05 V1 integration | Known control failure preserved: 12 alerts vs expected zero |
| Windows V2 native pair | Passed |
| E06 shared-lifecycle regression | One F0/both run completed with functional checks and analysis; no matrix rerun |

Windows portable tests preceded the Mac interpretation correction; the revised
observer assertion and current stronger live-suite checks were validated on Mac,
with the final CLI control/side calls checking the revised outcomes. Do not claim
that an identical final Mac source tree was rerun as Windows portable tests.
Source manifests identify the actual Windows snapshot; each current forensic
report separately records the Mac interpreter implementation hash.

Closed E06 original results and failed/corrected analyses remain intact. Existing
Frida scripts, V1/V2 implementations and their acceptance tests retain their
previous source hashes. No capture result was forced by changing these policies.

## Presentation and next step

[The execution guide](remote-multisource.md) contains exact deterministic and
future Gemini commands, config/profile responsibilities, failure behavior and
available dashboard data. Gemini was not activated or called. It remains a manual,
explicit --enable-api step in the Mac terminal holding GEMINI_API_KEY; SSH and
worker environments do not forward it. Model availability/free quota is not
retested or billing changed by preparing the command.

The dashboard can now consume actual Agent requests/results, source observations,
process lifetimes, resource/request/completion references, contract classifications,
source health, unknowns and evidence-linked discrepancies. Keep source counts
separate from physical-action counts and partial coverage separate from execution
success. The existing E06 P1 data can demonstrate descendants without granting
new tool permissions to the remote agent. No further sensors, network/registry
experiments, framework layers or dashboard implementation were added in this phase.
