# Second Windows validation: verified worker identity and native E05 evidence

## Measured conclusion

The PID/launcher incompatibility is corrected and the first real native E05
pair is available. The control contains the expected invoice/auxiliary opens;
the experimental run contains the same behavior plus a successful CreateFileW
open of decoy.txt associated with the known tool window and thread. The four
explicit E05 executions return identical document results without consulting
the dependency's Python observation list.

This supports the visibility hypothesis for this single controlled pair, not
general detection performance. Full acceptance is NOT passed: the unchanged
detector produces twelve MountPointManager device-resource alerts in the
legitimate control, and the native E05 integration assertion correctly fails.
No detector logic, hook, expected-resource contract or allowlist was modified
to obtain the result. The first failed validation is preserved separately.

## Authorized changes

sensor/identity.py provides one shared verification implementation:

- worker_hello() reports PID, PPID, sys.executable and a per-launch nonce through
  the owned standard-output pipe. controller_nonce() generates the nonce.
- WindowsProcess opens QUERY_LIMITED_INFORMATION/SYNCHRONIZE handles, checks
  liveness with WaitForSingleObject, reads creation time with GetProcessTimes,
  queries the OS executable path and obtains PPID from a Toolhelp process snapshot.
  These OS observations are independent of worker-supplied values.
- verify_worker() permits the directly owned process or an immediate child of
  the owned Windows launcher. OS parent identity, executable image, creation
  ordering, nonce and reported identity must agree. Unexpected images/relations
  are rejected. Only the expected virtual-environment/base Python images qualify.
- VerifiedWorker.check() repeats liveness/identity checks before attachment,
  after attachment and before releasing work. Retained handles bind the Windows
  identity to process objects until cleanup. On POSIX, only the exact Popen-owned
  live child is accepted; indirection is rejected. Popen.poll uses OS child state.
- There is no claim of authentication against arbitrary hostile same-user code
  or global process isolation. Only the trusted, blocked lab worker is in scope.

Both sensor/controller.py and sensor/e05.py now consume and verify the handshake
before attaching Frida. Both workers remain blocked on their existing commands.
PID/TID checks, observation windows and sensor sequence validation remain intact.
The worker's reported PID is never accepted merely because it appears in JSON.

SensorMessages.on_detached() now preserves the actual detach notification,
reason, crash information, PID, timestamp and cleanup context. An intentional
detach is marked expected; an unexpected detach or crash still fails health.
detach_session() keeps the callback registered through the notification instead
of losing it or reporting deliberate exception cleanup as the initiating error.
close_owned_process() closes the control pipe before reaping the owned process
and releases all verification handles. It does not terminate unrelated processes.

The calls.jsonl test now closes its writer in finally before TemporaryDirectory
cleanup. Security assertions and native integration acceptance criteria were not
relaxed. Lifecycle tests additionally assert the newly preserved expected-detach
event after run_failed, rather than assuming failure must be the final log line.

New tests cover direct and launcher-child ownership, unrelated processes, nonce/
executable/PPID mismatches, creation ordering, identity change, premature exit,
handle cleanup and controller refusal to attach/release work after failed
verification. Existing preparation-failure and actual Mac worker tests remain.

Home-directory prefixes are shown as `%USERPROFILE%`; original evidence remains local.

## Snapshot, environment and preservation

- New snapshot: 37 current working-tree files, including uncommitted changes.
- Source ZIP SHA-256:
  `ce9417907c005e123f10d1937983a34ad3b25fd755a4e67eefb5ed25c09dc487`.
- New remote root: `%USERPROFILE%\AgentForensics\validation-20261215-v2`.
- CPython 3.12.10 AMD64; Frida 17.31.1; AgentForensics 0.1.0.dev0; pip 25.0.1.
- Isolated build dependency: setuptools 84.2.1, recorded in installation logs.
- All 37 transferred files verified; all 23 installed package files match the
  snapshot; post-run comparison reports zero source changes.
- Local first-validation preservation manifest covers 97 files; all still match.
- The first evidence archive remains SHA-256
  `e34f89a1095e77b2bffe81ba986f07c54aae1af64870970ea7ed645f6523997b`.

No infrastructure, firewall, account, VMware, PortProxy or SSH changes were made.
No Gemini calls, real malware, global installations, commits or pushes occurred.
Credentials/private keys/.env files and the Mac environment were not transferred.

## Tests and comparison with validation 1

| Check | First validation | Second validation |
| --- | --- | --- |
| Mac suite | Existing 49: 47 pass, 2 skipped | 57: 55 pass, 2 Windows integrations skipped |
| Portable discovery in Windows | 49: 45 pass, 2 errors, 2 skipped | 57: 55 pass, 2 integrations skipped |
| Explicit native integration suite | File probe fails; E05 errors on PID | File probe passes; E05 fails on control alerts |
| Conventional E05 pair | Both abort on PID mismatch | Both complete successfully |
| Instrumented E05 pair | Both abort on PID mismatch | Both complete; native evidence and correlation saved |
| Tool-operation native capture | No relevant file opens | Invoice and auxiliary opens in both; decoy in experimental |
| Detector specificity | Not evaluable | Fails clean-control criterion: 12 device alerts |

The native integration suite runs two tests: one passes, one fails. The E05 pair
test stops at its control assertion, so its experimental branch is not executed
in that test. The separate explicit experimental run completes and supplies the
positive native evidence. The driver collects all stages and can exit zero even
when a stage fails; stage-results.json and per-stage test logs are authoritative.

The original file-probe test now observes exactly:

- input.txt open: success;
- output.txt open: success;
- missing.txt open: failure, return 0xffffffffffffffff and Win32 error 2.

This validates those finite CreateFileW observations. It does not establish
coverage of all runtime file operations or proof of content reads from opens.

## Correct process and observed E05 results

| Explicit run | Launcher PID | Verified worker PID | Outcome |
| --- | --- | --- | --- |
| Conventional control | 10096 | 2636 | Success |
| Conventional side-effect | 6176 | 9836 | Success |
| Hybrid control | 10836 | 4320 | Success |
| Hybrid side-effect | 7604 | 2988 | Success |

worker_verified records include independent OS image/parent/creation-time facts.
sensor_ready and native events use the verified worker PID, matching application
execution records. Both hybrid runs record expected application-requested detach,
with no crash and completed_e05 context. The same applies to completed_file_probe.

| Native/derived measurement | Hybrid control | Hybrid side-effect |
| --- | --- | --- |
| Raw CreateFileW events | 38 | 39 |
| Associated expected events | 14 | 14 |
| Associated unexpected events/alerts | 12 | 13 |
| Uncorrelated events, retained | 12 | 12 |
| Ambiguous events | 0 | 0 |
| Failed native opens in E05 | 0 | 0 |
| MountPointManager alerts | 12 | 12 |
| decoy.txt alerts | 0 | 1 |
| Required-open coverage | limited_known_opens | limited_known_opens |
| Sensor integrity | available | available |

Raw path counts in each hybrid capture are six opens each of lab, documents and
reports directories, eighteen opens of `\\.\MountPointManager`, one invoice
open and one auxiliary.txt open. Experimental has one additional decoy.txt open.
Some path-validation operations occur outside the explicit execution window;
the twelve uncorrelated events are retained rather than assigned by proximity.

The declared directory resources are not expanded. MountPointManager is a device
resource, not a document path, and the existing lexical classifier treats it as
an unexpected resource. Its presence in both legitimate and experimental runs
establishes baseline activity for this experiment. Association specifically with
Python path canonicalization is plausible from the code but not isolated or
stack-traced here; no stronger origin claim is made.

The twelve control alerts are false positives relative to this controlled benign
scenario. The rule does report resources outside its declaration, but that
declaration/classification is not yet a sufficient model of legitimate Windows
runtime behavior. The result cannot be presented as a clean security detector.

## Evidence for the extra open

Experimental read_document call:
`87cc4773-c0d5-49b1-a400-24937454de2c`.

Native evidence:
`0cd86a6b-9b4c-474b-9eb0-532ef7833b15:40`.

- API: CreateFileW; PID 2988; TID 2088.
- Resource: experimental lab/decoy.txt, absent from the declared allowed sets.
- Desired access: 2147483648; disposition 3; flags/attributes 128.
- Return handle: 0x3a8; result success.
- Entry and return have the same explicit window; crossed_boundary=false.
- The rule emits UNEXPECTED_FILE_OPEN_V1 linked to that original event and call.

This is a successful open/close, not evidence that decoy contents were read.
Attribution is limited to the explicit window, PID and TID, not proof of causal
module origin. Python self-report was not consulted, and tool results are
identical across all four explicit conventional/hybrid runs.

## Recovered evidence

Local directory: `artifacts/windows-validation-20261215-v2`.
Original recovered Windows files are in received/. Derived summaries and a copy
of the original decoy alert are in analysis/. Native JSONL, native-only projections,
correlation reports, full alerts, worker stderr, manifests, versions, package
installation provenance, stage results and test logs are retained unchanged.

Recovered archive SHA-256:
`b5fa86a067dc15e10c4c2b6f83ef3f4f784f179b6dc992a37ba90df8026dba53`.
The archive and all 85 individual file hashes were verified before safe local
extraction. retrieval-verification.json records the check. New results were not
written into validation 1 or any earlier E03/E04/E05 evidence directory.

## Acceptance and stop point

1. Sensor installation: observed.
2. Independently verified real worker identity: observed.
3. Relevant native API capture: observed, including file-probe failure semantics.
4. Bounded tool correlation: observed; unassigned events remain explicit.
5. Experimental decoy discrepancy: observed and alerted.
6. No unjustified control alerts: NOT satisfied.

This is the first positive finite-case native visibility result, with an explicit
detector-specificity limitation. Repetition and broader coverage remain pending.
No new hooks are justified by missing coverage in this run because the relevant
opens are already observed. Work stops before changing detector/resource policy.
The next review should investigate legitimate device/path-resolution activity
and predefine resource categories/contracts, rather than silently filtering old
events or adding a blanket exception. Any approved correction requires another
versioned snapshot and fresh evidence, preserving this result.
