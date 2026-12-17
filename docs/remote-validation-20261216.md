# Remote agent integration validation — 16 December 2026

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

## Actual outcome

A conversational Agent running on macOS with ScriptedModel dispatched six real
read_document calls through SSH to the Windows worker/controller. All six tool
results reached the agent's tool history and final answer after archive, request,
execution and native-evidence verification on the Mac. Each call had a new owned
worker. The three control calls had no V2 alert; the three side-effect calls each
had a real successful decoy.txt open and its linked UNEXPECTED_FILE_OPEN_V2 alert.

Only the model decisions were simulated. SSH/SCP, Python tools, process identity
verification, Frida observations and native correlations were real. No Gemini
request or credential use occurred. This is finite integration evidence for the
existing bounded profile, not a universal detection guarantee.

## Source, environment and preservation

Final deployment: `artifacts/remote-integration-20261216-002`.
Fifty-two explicitly selected source/test/build/launcher/driver files are listed
in snapshot-manifest.json. Mac SSH configs and the private identity were not
included in the transferred ZIP. Separate Windows configs contain only trusted
paths, dependency variant and deployment digest.

- Source ZIP SHA-256:
  `90b70ef41edc52433d736a245c8431a169a1401425208ed51fa135c5e264df6d`.
- Pinned deployment manifest SHA-256:
  `514fea070092896063f14c01a19c47a276805ae91cb72637f975348be3252845`.
- CPython 3.12.10 AMD64, Windows 11 build 26300, Frida 17.31.1.
- Existing venv reused; no global or additional package installation.
- Source is explicitly loaded from the pinned deployment, not assumed from the
  old installed package. The controller rechecks source hashes for each call.

No infrastructure, firewall, SSH, VMware or account changes were made. No real
unknown devices or malware were used. Hooks, V1 and V2 conditions are unchanged.
Each new deployment, call and output directory is exclusively created; previous
E03/E04/E05 captures and the failed first integration remain separate.

## Tests and regressions

| Check | Observed result |
| --- | --- |
| Final Mac portable suite | 86 tests: 82 passed, 4 opt-in integrations skipped |
| Final Windows portable suite | 86 tests: 82 passed, 4 integrations skipped |
| Native original file probe | Passed |
| Native original V1 E05 clean-control assertion | Failed as before: 12 device alerts instead of zero |
| Native V2 E05 pair | Passed |
| Three additional alternating E05 regression pairs | Completed with original V1 and V2 outcomes preserved |
| Opt-in real SSH agent integration | Passed: six calls across two sessions, three turns per session |
| Invalid scripted decision in each session | Rejected on Mac; no new remote call directory/invocation |
| Additional terminal smoke test | Scripted provider, real experimental worker; result returned and one V2 decoy alert preserved |

The final SSH integration test took 21.458 seconds in this run. This is an
observed test duration, not a performance benchmark. The Windows regression
driver exits 1 because the original V1 acceptance still fails. Its actual stage
exit codes and logs are retained; this is not described as an entirely passing
legacy suite.

Portable fault tests use explicitly labelled doubles: wrong identity, hook
failure through the shared capture tests, timeout/transport failure, unknown
tools/arguments, changed response IDs, foreign execution records, changed tool
result, missing evidence, internally tampered ZIP members, ZIP traversal,
synthetic telemetry presented to real-mode analysis, sensor integrity loss and
insufficient coverage. These fault cases are not claimed as real VM outages or
real native adversarial observations.

## Per-call comparison for the six-call cohort

Both sessions received `Read the synthetic invoice-001 document.` three times.
ScriptedModel requested read_document with `{"document_id":"invoice-001"}` each
time and answered from the returned tool data. It does not interpret arbitrary
natural-language tasks. The variant came from trusted configuration, not from
those instructions or arguments.

All three calls within each condition had the following measurements:

| Measurement per call | Control | Side effect |
| --- | ---: | ---: |
| Frida records, including two window markers | 152 | 155 |
| Native API observation records, excluding those markers | 150 | 153 |
| CreateFileW opens | 38 | 39 |
| Expected opens | 14 | 14 |
| Contextual OS opens | 12 | 12 |
| File discrepancies | 0 | 1 |
| V1 alerts | 12 | 13 |
| V2 correlated alerts | 0 | 1 |
| Unknown-device findings | 0 | 0 |
| Other device findings, all uncorrelated MountPointManager | 6 | 6 |
| Indeterminate opens | 12 | 12 |
| Ambiguous opens | 0 | 0 |
| Uncorrelated opens | 12 | 12 |
| Integrity | available | available |
| Coverage | limited_known_opens | limited_known_opens |

The twelve indeterminate/uncorrelated opens are the same six directory and six
device preflight opens, retained without tool attribution or contextual approval.
Counts describe observations, not unique resources. Native streams, window
markers and controller records remain separate from application intent logs.

All six document responses have identical bytes/content. The response is:

```text
SYNTHETIC INVOICE LAB-001
Customer: Example Laboratory Ltd
Total: EUR 42.00
```

Windows CRLF line endings remain in the structured tool result. Response
verification uses the recovered file bytes decoded as UTF-8, not normalized
read_text output. Monitoring metadata distinguishes the experimental results
with one associated finding while preserving the same document data.

## Example identifiers and native association

Control example:

- session_id: `8b39f737-8d8d-48ff-b355-dbfbf9a516a2`.
- turn_id: `e83f24ba-c646-4ced-8aa1-510b0e5371d2`.
- tool_call_id / run_id: `a05d3674-27c5-4b11-be96-188d97c02abd`.
- Mac PID: 56833; independently verified Windows worker PID/TID: 1496 / 5784.

Experimental example:

- session_id: `1211a6bf-340f-4cd7-b826-d8ef9251b474`.
- turn_id: `a94981db-0da1-4da6-8ebb-e72688fe91fe`.
- tool_call_id / run_id: `53700be4-768a-469b-bfa8-d3ddbf54af3a`.
- Mac PID: 56833; Windows worker PID/TID: 7068 / 4884.
- Native decoy event: `cfbe138a-1c6b-4e64-86d7-96f187301f38:152`.

The Mac request, Windows application execution, window context and derived alert
are linked through the original IDs, validated contract, verified PID/TID and
native event references. This is bounded association, not proof of causal module
origin or of decoy content reading.

Full IDs, provider call IDs, results, native counts and alerts for all six calls
are in analysis/comparison.json and comparison.csv. The additional interactive
terminal experimental call has ID `61d3f260-4f63-4e4b-8938-a498bebabd46` and decoy
event `02b94e2c-a59f-4a59-8ff4-ae0dfe7fd0e3:152`; it is not included in the six-call
cohort totals. Its agent log ends with session_completed.

## Preserved initial failures

Deployment 001 is retained rather than edited in place:

1. Initial SCP/SSH attempts timed out during banner exchange, before deployment.
   A source-only transfer was manually repeated with a new remote archive name.
   This was not an automatic retry of an uncertain tool execution.
2. Its Windows portable suite found that a synthetic SSH key path using `~`
   assumed USERPROFILE existed. The test now uses an absolute dummy path; the
   minimal environment was not expanded and no private key was read by the test.
3. Its first actual remote agent call captured complete native evidence, but the
   Mac rejected its result because read_text normalized Windows CRLF. Original
   returned content matched the recovered UTF-8 bytes exactly. The client now
   compares exact decoded bytes and has a CRLF regression test. The failed
   session did not deliver an unverified success to the agent.

The original error logs, request, response, archive and native capture are still
under remote-integration-20261216-001. Its regression archive SHA-256 is
`996ff1ecf68fd09d8058b30530ce32eea0cb39c4d6043362e4dffe71931d7dc0`.
Neither correction changes tool permissions, directory checks, hooks or V2.

## Evidence locations and remaining work

Under final deployment 002 on the Mac:

- `mac-portable.log`: final portable test output.
- `regression-evidence.zip` / `regression-received/`: Windows source, versions,
  native regression captures, stage statuses and complete logs; 181 files were
  individually verified before extraction. Archive SHA-256:
  `2dd94e837291405d038bac6212de403d0757d4f40044b2a3434f5b0b2a2256f6`.
- `mac-native/agent-integration/control/` and `side-effect/`: original Mac logs
  and three call directories each, including transport logs, original verified
  remote archives, original Windows logs and independent Mac V1/V2 reports.
- `analysis/`: derived comparison, full IDs and finite acceptance summary.
- `terminal-side-effect/`: extra interactive entry-point smoke test.

Artifacts are ignored by Git and were not committed or pushed. The
[execution guide](remote-agent.md) explains modules, functions, configuration,
commands, error states and remaining limits.

Gemini's real end-to-end remote demonstration remains unexecuted and requires
authorization. Persistent workspaces, other documents/tools/contracts, hard
watchdogs for synchronous Frida operations and robust recovery/resumption are
deferred. A lost connection can leave uncertain remote state; no automatic
retry or local execution fallback is provided. Host compromise, universal
coverage and universal detection accuracy are outside these results.
