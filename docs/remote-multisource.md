# Remote agent with explicit Frida / ETW monitoring

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

The Mac retains inference, credentials, SSH orchestration and forensic analysis.
Windows retains the existing parameterized synthetic tool worker, owned-process
verification, Frida readiness, WPR and the pinned offline TraceEvent reader.
Only `read_document(invoice-001)` is accepted. Sensor selection and dependency
variant are operator configuration, never model arguments.

## Implementation

`config.sensors` explicitly selects `frida`, `etw`, or `frida+etw`. Its absence
preserves the original protocol, member list and limits. New selections use
`AF_TOOL_RESPONSE_2` with `AF_MULTISOURCE_BUNDLE_1`. No change to the model's
AF_TOOL_REQUEST_1 schema or tool permissions is needed.

- `sensor/multisource.py`: shared lifecycle extracted from E06. `volume_mapping()`
  records the project drive metadata. `capture_sources()` verifies reader assets,
  starts WPR before Popen, reuses capture_tool and its Frida/identity/windows,
  stops only its own session, decodes offline, and saves per-source health and
  failures. E06 and the remote controller use the same orchestration.
- `sensor/traceevent.py`: `verify_reader()` validates the exact five-file local
  deployment before execution; decode_etl rechecks assets and ETL identity.
- `remote/evidence.py`: explicit capability, deployment binding, fixed source-
  specific archive members and limits. No glob or arbitrary path is accepted.
- `remote/controller.py`: retains source-manifest verification, fresh call root,
  existing worker and JSON-stdin request. It chooses the trusted capture capability
  and returns a completed or failed capture envelope with original evidence.
- `remote/client.py`: keeps SSH/SCP environment filtering, no retries/fallback,
  archive verification and exact tool content/request checks. It branches only
  on the operator-selected capability, never accepts a silent source downgrade.
- `remote/forensics.py`: verifies Windows QPC windows, original worker identity,
  selected-source health, original Frida/V2 conditions where applicable and ETW
  input/count/loss/frequency/lifetime evidence. It requires a supported positive
  invoice content read when ETW is selected. `classify()` applies the finite
  document contract and preserves unknowns. V1/V2 implementations stay unchanged.
- `events/etw.py`: reused ETW normalization; Frida's evidence_path parameter binds
  source references to capture/native.jsonl without changing E06's default.
- `tests/test_remote_multisource.py`: labelled portable doubles for selection,
  source failures, exact auxiliary rules, observer byte bounds, no cross-source
  device exemption and archive limits. `tests/test_ssh_multisource.py` is an
  explicitly opted-in real SSH/Windows integration driven by ScriptedModel.

The live validation and retained first-analysis correction are recorded in
[the validation report](remote-multisource-validation-20261216.md).

No new runtime dependency, hook, service or global installation is introduced.
The existing TraceEvent 3.2.8 / Unsafe 6.1.2 project-local assets are reused.

## Result, observation and interpretation are separate

Windows application logs use the original session/turn/call IDs and actual
worker PID/TID. Mac application logs keep their own identity. ETW contains native
process/thread/request data; linking it to a tool call is a derived interpretation
using verified process lifetime and controller QPC windows, not a fabricated
native tool_call_id. Mac and Windows wall clocks are not directly equated.

The contract permits invoice opens/reads, exact auxiliary opens and exact directory
checks. It permits observer writes only to the actual tool-calls.jsonl bytes
corresponding to tool_execution_finished: offset/length must fit that append
interval on the verified direct worker thread. A successful completed write must
agree on size; non-success attempts in the same requested interval remain
observer_append_attempt with their original status, not successful appends. It does not grant general
write access or authorize all files under the lab directory.

Frida MountPointManager observations can retain an original V2 contextual proof
only for that exact original event and validated profile. The proof is referenced,
not reimplemented. It does not authorize an ETW device observation. Opaque ETW
records and unassociated/ambiguous findings remain visible independently.
The original side-effect dependency opens/closes decoy.txt **without reading its
contents**; this integration must not report a decoy content read without native
proof. E06's separate F2 demonstrated content-read visibility.

A successful document result and verified selected-source lifecycle still produce
monitoring.state=`partial`, safe_execution=null and no claim of complete window
reconstruction. No discrepancies observed does not mean safe execution. A required
source preparation/decode/lifecycle failure produces capture_failed; the Mac
recovers its failure bundle but does not publish verified-result.json or deliver
an apparently verified success. Unknown post-dispatch state is never retried.

ETW-only emits no Frida records or V1/V2 report. Frida-only carries no invented
ETW coverage or loss counters. The legacy response path remains unchanged.

## Evidence envelope

Legacy caps remain 16 MiB ZIP / 32 MiB expanded. The distinct multisource profile
caps ZIP at **32 MiB** and expanded data at **192 MiB**. E06's raw per-cell ETW
files measured 48,416,734–87,479,902 bytes, demonstrating why expanded-size limits
must differ. The new profile remains finite and fail-closed; caps are not disabled.

Selected-source required members include original ETL, both tracerpt XML exports,
schema/summary, profile, command stdout/stderr, TraceEvent JSONL/health, reader
manifest, sensor-health.json and volume-map.json as applicable. Unknown events
are retained. Partial failure bundles may lack unfinished members; a purportedly
completed bundle missing required members is rejected before extraction.
Archive/member hashes, duplicate names, symlinks, exact allowlisted membership,
source/deployment identity, request, lab root and capability are verified first.
Raw ETW is system-wide metadata and must remain private to the laboratory.

Each Mac call directory contains the existing request/response, transport logs,
evidence.zip and received/ originals, plus:

| File | Purpose |
| --- | --- |
| observations.jsonl | Common source observations with original evidence references |
| window.json | Original IDs and verified Windows QPC execution bracket |
| multisource-base.json | Preserved E06-style reconstruction, before remote contract interpretation |
| forensics.json | Versioned AF_REMOTE_DOCUMENT_FORENSICS_2 contract ledger, results, uncertainties and discrepancies |
| correlation-v1.json / correlation-v2.json | Original separate policies when Frida/profile is eligible |
| verified-result.json | Exact tool status/data plus partial monitoring summary after receipt checks |
| failure.json | Fatal phase and no-retry status, without masking original evidence |

Reanalysis directories use their evidence-provenance.json to locate the unchanged
original call root. Original delivered reports use received/ relative to their
call directory. The first delivered results and later reviewed results remain
separate; analysis implementation hashes identify the Mac interpretation source.

## Reproduction

Use the reviewed operator configs produced with the deployment; Mac configs
contain SSH identity **paths**, while Windows configs contain only trusted source,
reader, roots, sensor selection and variant. Never transfer the Mac config/private
key, an API key, `.env`, or the local venv. Snapshot current reviewed files including
uncommitted source, hash them, transfer through existing SSH/SCP, verify the ZIP
and source manifest, and deploy to a new dedicated directory. Reuse the existing
Windows venv and reader. No pip or global install is required.

From Proyecto on the Mac, a terminal demonstration with deterministic decisions:

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics chat \
  --provider scripted --model scripted-invoice-read-1 --executor ssh \
  --remote-config artifacts/remote-etw-20261216-003/combined-control-mac.json \
  --run-dir artifacts/remote-demo-scripted-NEW
```

Enter `Read the synthetic invoice-001 document.` then `/exit`. The scripted
provider does not interpret arbitrary natural language; it requests the fixed
invoice and answers from the real returned data. For the side effect, select the
operator's combined-side config. Use a fresh run directory each time. The ordinary
LLM model interface and tool schema remain ready for later Gemini activation.

Portable checks do not initialize native Frida on macOS:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -q
```

The real opt-in suite uses AGENTFORENSICS_SSH_MULTISOURCE_INTEGRATION=1 plus
AGENTFORENSICS_MULTISOURCE_CASES and a fresh AGENTFORENSICS_MULTISOURCE_EVIDENCE
root. Its cases are operator-owned config paths. Scripted decisions are simulated;
SSH, the worker and native evidence are real. It exercises combined control/side,
ETW-only, explicit Frida-only, legacy behavior and a missing required reader.

## Activating Gemini later — manual, not performed here

After explicit authorization, in the Mac terminal already holding GEMINI_API_KEY:

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics chat \
  --provider gemini --model gemini-3.1-flash-lite --enable-api --executor ssh \
  --remote-config artifacts/remote-etw-20261216-003/combined-control-mac.json \
  --run-dir artifacts/remote-demo-gemini-NEW
```

If Gemini answers without requesting a tool, no worker capture is implied; verify
that the Mac log contains tool_requested and a verified remote result.

Use the model previously validated by the user; availability/quota is not retested
by this work. Do not print or put the key on a command line. The explicit API flag
permits the existing adapter to read the environment on the Mac; the key stays
there. SSH and worker environment allowlists do not forward it. Request only a
synthetic invoice summary. `/exit` ends the conversation. Changing model provider
does not change trusted sensor/permission configuration. No billing is enabled
or API call made by preparing these instructions.

## Dashboard-ready data, without implementing a dashboard

Use request.json / agent-mac.jsonl for session/turn/tool/provider-call IDs and user
intent; received/capture/lab/tool-calls.jsonl for actual Windows execution; window.json
for association; observations.jsonl for source observations; forensics.json for
resources, process lifetimes, completion quantities/results, per-source health,
unknowns, discrepancies and relationship candidates. Link every displayed item to
its original evidence reference and preserve the separate V1/V2 reports.

Show execution result, integrity, sensor health and partial coverage as different
states. Source observation counts are not counts of distinct physical actions.
A zero-finding badge must not be labelled safe. Failed/incomplete calls and
unmatched/ambiguous records must remain navigable. System-wide traces should not
be sent to the model merely to display the dashboard. No new sensors, UI framework
or data service is required before that next presentation step.
