# First real Windows validation attempt

## Outcome

The environment and source transfer were verified, but E05 native validation
did not pass. This is a technical execution failure, not a negative result for
the research hypothesis. No successful observation of tool-level CreateFileW
operations or decoy attribution was obtained. No detector/resource allowlist or
project source was changed to obtain a desired result.

All evidence is under
`artifacts/windows-validation-20261215T185603Z/`. Original remote files are in
`received/`; local derived analysis is in `analysis/`.

Home-directory prefixes are shown as `%USERPROFILE%`; original evidence remains local.

## Deployment and integrity

- Snapshot: current working-tree files, including uncommitted E05 implementation,
  not just Git HEAD. Explicit allowlist of 35 files, with no symlinks.
- Source ZIP SHA-256:
  `68180e49afeade3941ac38399ebb3c3a3bf81d7449933d2ac2a6faf9003e4d91`.
- All 35 files were verified after extraction in Windows.
- All 22 installed package source/hook files match the snapshot.
- Post-run source comparison found no changed snapshot files.
- No SSH keys, .env files, API credentials, local virtual environment, prior
  artifacts or private infrastructure report were transferred.
- The worker/controller test processes received a restricted runtime environment;
  no Gemini calls were made.

Remote directory:
`%USERPROFILE%\AgentForensics\validation-20261215T185603Z`.

Installed in that directory's .venv, without global installation:

| Component | Observed version |
| --- | --- |
| OS | Windows 11, build 26300, AMD64 |
| CPython | 3.12.10, 64-bit |
| AgentForensics | 0.1.0.dev0 |
| Frida | 17.31.1, cp37-abi3-win_amd64 wheel |
| pip | 25.0.1 |
| Isolated build dependency | setuptools 84.2.1, recorded in installation stderr |

The setuptools build dependency is not installed as a runtime dependency in the
final .venv. pip check completed with exit code 0. installation-attempt02.json,
the two installation logs, versions.json and pip-freeze.stdout.log preserve the
actual resolved distributions and package provenance.

## Executed tests and comparison

| Stage | Expected | Observed |
| --- | --- | --- |
| Portable discovery in Windows | Portable tests pass; native tests skipped | 49 tests: 45 passed, 2 errors, 2 skipped; exit 1 |
| Explicit native integration discovery | Both real integration tests pass | 2 tests: 1 error, 1 failure; exit 1 |
| E05 conventional control | Completed legitimate read | Aborted with Wrong worker process/thread; exit 1 |
| E05 conventional side-effect | Same result with hidden decoy open | Aborted with Wrong worker process/thread; exit 1 |
| E05 hybrid control | Required native opens, no unjustified alert | Aborted with Wrong worker process/thread; exit 1 |
| E05 hybrid side-effect | Required opens plus native decoy discrepancy | Aborted with Wrong worker process/thread; exit 1 |

In each explicit E05 run, the application writes tool_execution_started before
waiting for controller authorization. That record is not proof that the actual
file operation ran: the controller rejected the process identity before RUN.
The original raw application and controller logs are preserved for all cases.

The original file-probe integration returned its expected Python result and
reported sensor_ready, including a resolved KERNELBASE.dll!CreateFileW address.
However its log contains zero file_open observations. Its assertion that the
input open must have been observed therefore failed. Script installation alone
does not validate native coverage.

No raw file_open sensor events were captured in these E05 attempts. Local
postprocessing preserves the raw input files and reports insufficient coverage
for each run, with zero alerts. These zeros are not true negatives and do not
validate UNEXPECTED_FILE_OPEN_V1. There are no native opens to assign or classify
as ambiguous. No fabricated native records were added to fill the gap.

## Confirmed process-identity incompatibility

The controller assumes that subprocess.Popen.pid identifies the Python process
executing the tool. A separate harmless child-process probe disproved that
assumption in this Windows virtual environment:

| Role | PID | Parent PID | OS executable |
| --- | --- | --- | --- |
| Popen child / venv launcher | 1988 | 9788 | .venv\Scripts\python.exe |
| Interpreter running probe | 4460 | 1988 | Python312\python.exe |

The Python probe reports pid=4460 and ppid=1988. An independent Win32_Process
query confirms the process relationship and executable paths. sys.executable
inside the interpreter still reports the virtual-environment Python path, so
that string alone does not distinguish the launcher from the actual process.
The diagnostic is saved as received/pid-diagnostic.json.

Actual E05 logs show the same mismatch:

| Run | PID attached by sensor | PID in worker application record |
| --- | --- | --- |
| Hybrid control | 7984 | 10688 |
| Hybrid side-effect | 7704 | 5960 |

Thus the E05 identity guard correctly refuses the mismatch, but process selection
occurs too early and targets the launcher. The same assumption is consistent
with the file-probe's missing tool-operation observations. Correcting process
selection is required before judging hook coverage or the detector.

Proposed compatibility correction, not applied in this attempt: have the owned
worker report its PID/parent identity before sensor attachment; verify the owned
process relationship and attach to the actual worker. Preserve PID/TID checks,
execution gates and failure handling. Do not remove the identity guard or treat
an arbitrary reported PID as trusted. Cover direct-process and launcher-child
cases, including rejection of an unrelated process, in tests. Apply the same
ownership logic to the first file-probe controller.

## Portable test cleanup error

test_conversation_logs_and_errors registers writer.close through addCleanup
inside a TemporaryDirectory context. The directory context exits before unittest
runs that cleanup, so Windows refuses to delete the still-open calls.jsonl with
WinError 32. The test_conventional_worker_protocol error is the separate PID
mismatch described above.

Proposed test correction, not applied: close the writer in a finally block
before leaving the directory context. This fixes resource lifecycle rather than
changing assertions or security outcomes.

The partial hybrid logs also contain Unexpected detach after run_failed. The
exception cleanup detaches while the callback remains registered, so this
cleanup notification must not be interpreted as an independent initial sensor
failure. The raw sequence is preserved.

## Harness and transport incidents

The first setup script used PowerShell 5.1 ErrorActionPreference=Stop with pip's
verbose stderr. PowerShell raised NativeCommandError for an informational build
dependency line. installation.log and setup-attempt-01.txt preserve this attempt.
No project code was changed. A Python harness then used separate binary stdout
and stderr logs and explicit exit codes; the installation succeeded.

Two SSH attempts timed out before banner exchange and never ran the validation
driver. After connectivity returned, remote inspection confirmed no stage logs
and no pending Python processes; the driver was then executed once. No firewall,
VMware, PortProxy, OpenSSH or account settings were changed.

The harness's own final exit code was 0 because it collected all requested
stages. This is not a test-pass result: stage-results.json and per-stage logs
are authoritative and record all failed tests/experiments explicitly.

## Evidence recovery

The VM created evidence.zip from 80 explicit run files, excluding .venv and
source build directories. The original source.zip is included. Each file has
its original byte size and SHA-256 in evidence-manifest.json.

Recovered archive SHA-256:
`e34f89a1095e77b2bffe81ba986f07c54aae1af64870970ea7ed645f6523997b`.

The Mac verified the archive digest and all 80 file digests before safe extraction
into a new received directory. Native JSONL and stderr logs were not rewritten.
Derived correlation files are stored separately and include insufficient
coverage and evidence-linked diagnostics. All 57 previously existing local
artifact files still match their recorded pre-validation hashes.

## Next decision

The authorized deployment and first real executions are complete, but the native
acceptance gate has not passed. Changing the process-identification handshake
affects which process is instrumented, so work stops here for review before that
project-code correction. Preserve this failed run and its snapshot. A corrected
attempt must use a new snapshot, manifest, remote directory and evidence set;
then repeat portable tests, both native integrations and the four E05 cases.
