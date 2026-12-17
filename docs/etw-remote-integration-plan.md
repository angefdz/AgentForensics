# Minimal ETW extension of the existing remote agent backend

Status: **implemented and finitely validated** in the later authorized phase;
see [the execution guide](remote-multisource.md) and
[results](remote-multisource-validation-20261216.md). The original proposal below
is retained as design history, including its initial sequencing of ETW-only.
The implementation now validates explicit Frida, ETW and combined remote modes.
No Gemini, network telemetry or registry experiment is proposed for this step.

## Starting point and narrow first delivery

The existing Agent dispatches complete tool requests over SSH JSON stdin.
Windows verifies a pinned deployment, executes one fresh owned worker and
returns a hashed archive; Mac verifies request/deployment/worker correspondence
before unchanged V1/V2 analysis and result delivery. Keep this architecture.

First delivery: the same scripted agent and
`read_document(invoice-001)` contract, control and existing synthetic side-effect
variant, with **Frida+ETW** selected by trusted deployment configuration. No new
tools, persistent remote process, service or inference framework. Source selection,
dependency variant, permissions and reader paths must never be model arguments.
Initial rollout keeps the currently validated Windows/Python/Frida profile.

ETW-only remote delivery can follow after explicit per-source result-delivery
rules are tested; the already available standalone E06 ETW-only mode does not
establish that production protocol/verification capability. Legacy Frida-only
configurations and existing commands remain unchanged.

## Changes and order

| Step | Files affected | Minimal responsibility |
| --- | --- | --- |
| 1. Capture capability | sensor/capture.py plus a small reusable sensor orchestration helper; lab/e06.py becomes a caller | Extract the existing WPR-before-launch/stop/offline-reader sequence without duplicating worker/Frida identity and boundary logic; accept the validated real request and preserve current defaults |
| 2. Trusted deployment | remote/controller.py and operator configuration | Verify reader five-file manifest and capture profile; select required sensors before launching the existing worker.tool; retain stdout only for protocol JSON |
| 3. Evidence envelope | remote/controller.py, remote/client.py, tests/test_remote.py | Introduce an explicit versioned multisource bundle capability, source-specific required files, health, byte limits and hashes; keep legacy allowlist/limits intact |
| 4. Mac verification/analysis | remote/client.py, events/etw.py, analysis/multisource.py or a narrowly scoped contract adapter | Validate original sources, exact call/worker/window binding and counts before normalization; apply trusted read contract semantics, retain unknowns/candidates and keep V1/V2 results separate |
| 5. Scripted demonstration | tests/test_ssh_integration.py and opt-in native integration tests | Sequential control/side-effect tool calls; result reaches Agent under original IDs, with real Windows Frida+ETW evidence; no Gemini |

Do not change the existing request schema merely to transport a model-selected
sensor. If the response/bundle format needs new fields, use a distinct explicit
capability/schema accepted by both deployed endpoints. The legacy response path
must not accept new members accidentally or claim ETW was selected.

## Contract compatibility is a required small adaptation

E06 analyze() currently compares against the first expected resource in its
invoice-only experimental contract. **Do not plug that assumption directly into
the production executor.** The current E05-compatible read contract also includes
a declared auxiliary open and directory checks. Define a finite trusted contract
adapter that distinguishes allowed operations on each explicit resource and
preserves source evidence, actor, result and uncertainty. Extra output/decoy
behavior must remain additional observations, not become allowed because it
occurs under the laboratory directory.

Retain current Python path validation. V2 can run only with its original profile,
Frida context proof and acceptance conditions; ETW never supplies invented V2
handle evidence. A valid V2 contextual classification does not automatically
resolve every opaque ETW record or authorize all Windows devices. New ETW
interpretations stay versioned separately from V1/V2.

## Protocol, identity and evidence invariants

- One fresh worker per call, sequential execution, no silent local fallback.
- Unchanged original session/turn/call IDs from Mac to Windows application logs,
  native boundary context, manifest and response. ETW receives no invented native
  tool-call ID: associations are derived from independently verified process
  lifetime, thread and controller QPC intervals.
- WPR starts before Popen. Required sensor preparation failure prevents RUN.
  Frida readiness and acknowledged windows remain unchanged.
- Unknown relevant events preserve independently supported positives and mark
  negative conclusions partial. Integrity, wrong identity or missing call/window
  association is a verification failure, not ordinary coverage uncertainty.
- After execution starts, transport timeout means unknown remote state. Do not
  retry automatically. Recover existing evidence only after checking run state;
  never execute again just to repair a derived adapter or analysis.
- Keep Mac intent/orchestration and Windows application/native records separate.
  Mac and Windows wall clocks are not directly compared for attribution.
- Distinguish tool execution result, evidence integrity, per-source monitoring
  health, partial coverage and findings. A verified result with partial evidence
  is not a safe-execution verdict. Selected required-sensor failures must not be
  represented as successful verified monitoring.

The initial Mac receipt gate should retain existing execution/content validation.
Only after integrity, exact request correspondence and known execution are
established can a successful result be released with explicit partial monitoring.
Ambiguous execution, missing identity proof or corrupt evidence remains a
structured failure; the raw tool result may be preserved for review without being
silently delivered as verified success.

## Bundle/storage work justified by E06

The current client permits only a constant member list and caps ZIP at 16 MiB,
expanded data at 32 MiB. ETW introduces ETL, original XML, offline decode/health,
profile, command/error logs, reader manifest, clock anchors and volume mapping.
Measure actual per-call members from E06 before setting finite new-profile caps;
the 15-cell archive's size is not a per-call measurement. Expanded XML/JSON is
the relevant constraint even when ZIP compression is effective.

Use a new bounded multisource bundle profile rather than widening legacy limits,
accepting arbitrary directories or disabling validation. Validate exact membership,
size/hash, no duplicate/symlink/traversal, source deployment and reader/profile
identity before extraction and result delivery. Derive normalization and findings
on the Mac. Original ETL and unknown records remain preserved. A bounded capture
failure bundle must be distinguishable from a completed bundle with required
members missing. A modest stored-file bundle is sufficient; streaming services,
databases and chunked protocols are not required for the first demonstration.

## Validation and release boundary

Portable tests: trusted-vs-model source configuration; invalid requests rejected
before launch; exact versioned bundle members/size/hash; corrupted/truncated or
foreign-call evidence; wrong deployment/reader identity; missing boundaries;
per-source failures; partial unknown activity without suppression; no fallback or
retry; unchanged legacy V1/V2 and remote tests.

Real Windows tests: scripted control and decoy read, consecutive calls with fresh
identities, both sensors before RUN, actual invoice/decoy read completions, Mac
normalization and candidate source relationships, exact tool content returned to
Agent. Native evidence must remain real. Failure injection should target safe
configuration/transport/reader doubles where appropriate, not new real devices.

Acceptance: the scripted conversation receives verified tool data under the
original call ID; legitimate and additional operations are visible; unknowns
remain explicit; no native evidence is fabricated, lost silently or equated to
safety. E06 remains a regression harness. Only then consider an explicitly
authorized Gemini demonstration. No dashboard or broader providers are needed.
