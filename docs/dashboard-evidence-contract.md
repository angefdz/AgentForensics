# Dashboard evidence contract — existing files, first version

This document identifies existing evidence formats and real inputs. It does not
introduce a UI, ingestion service, new engine schema or interpretation policy.
Paths are relative to the repository root (`Proyecto/`). Evidence is local to the
synthetic laboratory; raw system-wide ETW metadata is not a public demo dataset.

## Start from these real datasets

The primary end-to-end dataset is:

`artifacts/gemini-remote-20261216-001/demonstrations/`

Its `manifest.json` binds 128 demonstration files. Model metadata and actual
provider requests/responses are retained. The corrected offline audit and compact
comparison are in the sibling `offline-audit-002/` directory. Do not select the
initial failed offline audit as the current comparison.

| Variant | Session directory | Internal call directory under that session |
| --- | --- | --- |
| Legitimate | `control/` | `calls/b972becc-7477-4280-beb1-16d6a24a937f/` |
| Synthetic dependency side effect | `side-effect/` | `calls/6f1c3cb8-bd91-40ae-a8bc-645235ea99cb/` |

Both contain real Gemini decisions and native Windows captures. No scripted model
is used in those two conversations. Distinguish these from earlier scripted-model
remote validations, whose Windows evidence is real but model decisions simulated.

Complementary real native E06 data remains in:

- `artifacts/e06-pilots-20261216-002/received/`: preserved original captures.
- `artifacts/e06-pilots-20261216-002/derived-adapter-v2/<case>/observations.jsonl`:
  corrected normalized observations with original evidence references.
- `artifacts/e06-pilots-20261216-002/final-analysis-001/<case>/analysis.json`:
  final reviewed per-cell analysis. The case names include `F0-frida-etw`,
  `F1-frida-etw`, `F2-frida-etw`, `F3-frida-etw`, `P1-frida-etw`, and corresponding
  single-sensor cases.
- `final-analysis-001/comparison.json`, `integrity.json`, and the root
  `closure-manifest.json`: comparison and integrity provenance.

Use F1 versus F2 to illustrate open versus content read, F3 for write quantities,
and P1 for supported descendant lifetimes and activity. These are experiments,
not extra Gemini conversations. Keep their sensor/mode/decision provenance visible.

## Session and call input files

| File, relative to session or call | Existing format / discriminant | Consumer responsibility |
| --- | --- | --- |
| `provider.jsonl` (session) | experiment recorder `kind=gemini_request`, `gemini_response`, or `gemini_request_failed` | Show real proposed function name/arguments, sent functionResponse and final provider text; never infer private reasoning from thought signatures. Exclude opaque signatures from normal UI text. |
| `conversation.json` (session) | ordered agent message array | Conversation reconstruction; tool messages use provider call IDs, not internal UUIDs. |
| `agent-mac.jsonl` (session) | application `schema_version=2`, `source=agent` | User instruction, session/turn/call IDs, dispatch and delivery events; preserve failures. |
| `outcome.json` (session) | experiment summary, `model_simulated=false` | Completion and actual counts; not a native evidence source. |
| `request.json` (call) | `schema=AF_TOOL_REQUEST_1` | Identity spine, tool name and validated arguments. |
| `response.json` (call) | `schema=AF_TOOL_RESPONSE_2`, `bundle_profile=AF_MULTISOURCE_BUNDLE_1` | Remote capture state, original request, selected sensors, deployment and archive hashes/size. |
| `verified-result.json` (call) | result envelope with `status`, `data`, `monitoring` | Returned document result and independently stated partial monitoring. Absence of this file must not be presented as a verified success. |
| `window.json` (call) | context plus Windows `begin`, `end` QPC bounds | Bind original session/turn/call to worker PID/TID, window UUID and trusted resources. |
| `observations.jsonl` (call) | `schema=AF_OBSERVATION_1` | Source-specific normalized observations; not a list of independent actions. |
| `multisource-base.json` (call) | `policy=E06_PARTIAL_1` | Conservative reconstruction and source correspondence candidates before remote contract interpretation. |
| `forensics.json` (call) | `policy=AF_REMOTE_DOCUMENT_FORENSICS_2` | Derived operations, resource classification, findings, source health, process lifetimes, uncertainties and provenance. |
| `correlation-v1.json` / `correlation-v2.json` (call) | existing independent V1/V2 reports | Keep policies distinct. V2 has `policy_version=E05_RESOURCE_POLICY_V2` and is eligible only in its validated profile. |
| `failure.json`, transport logs (call) | phase/error/no-retry state, original SSH/SCP output | Preserve failed, incomplete, unverified and unknown remote states. |

These are the existing versioned JSON/JSONL formats, not newly generated formal
JSON Schema documents. Some reports use a policy discriminator rather than a
`schema` field; consumers must not require an invented schema tag or silently
interpret a future incompatible version.

## Identity and provenance rules

The exact real control request is:

```json
{
  "schema": "AF_TOOL_REQUEST_1",
  "session_id": "cb5c5186-a464-4a1c-91d0-5a406400e68c",
  "turn_id": "767e7839-18a9-41fe-9fa9-5bb72b3d9cc0",
  "tool_call_id": "b972becc-7477-4280-beb1-16d6a24a937f",
  "tool": "read_document",
  "arguments": {"document_id": "invoice-001"},
  "provider_call_id": "call_11677848903733512970"
}
```

Use `session_id → turn_id → tool_call_id` as the application navigation hierarchy.
Map `provider_call_id` explicitly to the real functionCall/functionResponse; it is
not the internal operation UUID. `run_id` on normalized remote observations is
this internal call UUID. A raw ETW event does not acquire a native session ID by
being displayed under a session: attribution remains derived from process/thread
lifetimes and verified execution windows.

PID alone is not a stable process identity. ETW `processes` / `process_lifetimes`
include start/end, parent and process key, plus original start/end references.
Show the parent relationship and its evidence. Frida observations contain actual
PID/TID and controller-bound window IDs; raw controller records retain verified
launcher/worker identities. Do not equate Mac and Windows wall-clock or monotonic
values. Use the existing Windows QPC bracket and trace frequency; display source
wall-clock timestamps with their source and uncertainty.

`AF_OBSERVATION_1` contains:

- `source`, `sensor_id`, `observation_id`, and `evidence[]` (path + line or ordinal).
- `pid`, `tid`, `timestamp`, `qpc` (nullable), `operation`, `resource` (nullable).
- `result`, `quantities.requested` and `quantities.offset` (nullable/source-specific).
- `quality`, `coverage`, `uncertainties`, and source-specific fields such as
  `window_id`, `window_candidates`, `payload`, `native_name`, `opcode`.

Preserve original string quantities/addresses, nullable values and opaque payloads.
A typed parser filename candidate is not automatically an established resource.
ETW quantity completion is reconstructed through the IRP/operation evidence, not
inferred from a successful Python return or requested byte count.

In `forensics.json`, `operations[]` links each ETW request to its supported
completion or completion candidates, path evidence, actor/lifetime support,
association, requested size, offset, result and uncertainties. `classifications[]`
adds the source observation role and traceable basis. Nature/contextual proof for
Frida remains in the referenced original V2 event, with resource nature, role,
association, operation result and evidence quality kept separate.

Resolve call observations' `evidence[].path` from `received/`, using the report's
`evidence_root`; resolve derived ETW request/completion IDs through the normalized
observation index. Reanalysis artifacts elsewhere may require their explicit
`evidence-provenance.json` instead. Never guess a different source root by filename.

## Original evidence and integrity

Each call's `received/` contains the exact recovered original bundle members:

- `request.json`, `deployment.json`, `source-manifest.json`,
  `evidence-manifest.json`, `capture.json`, sensor health and volume mapping.
- `capture/native.jsonl`: original controller/Frida events; Frida contextual
  records use `schema=E05_CONTEXT_1`. Keep non-file-open context/close records.
- `capture/lab/tool-calls.jsonl`: Windows application events (`schema_version=2`),
  independent of Mac application logs. Execution fields are top-level on
  tool_execution_started/finished; do not assume a nested `context` there.
- `etw/original.etl`: original binary trace, an audit/download artifact rather
  than browser JSON. Raw system-wide activity may include non-agent metadata.
- `etw/decoded/events.jsonl`, `health.json`: typed/opaque TraceEvent output,
  record identities, original QPC and UTC, PID/TID, provider/opcode/version,
  decoded fields or raw unhandled payload, decoder counters and ETL hashes.
- Both tracerpt XML exports, schema, summary, WPR profile and command logs; reader
  deployment manifest and stdout/stderr. These back the normalization, clock and
  loss checks and are not interchangeable with model/application results.

Verify the archive SHA-256 from `response.json`, member hashes and exact membership
from `evidence-manifest.json`, and ETL identity against the decoder before ingestion.
For these demonstrations the offline audit verified 46 members per archive, 92 in
total, plus byte equality with extracted members. Invalid evidence is not silently
omitted from a successful view. Keep the failed state and validation explanation.

## Separate result, discrepancies and coverage

Recommended independent view states, using existing fields:

1. Tool outcome: actual success/error/rejection and returned document.
2. Evidence integrity and association: verified, failed, or unknown.
3. Per-source lifecycle: Frida selective-complete versus ETW decoded-partial,
   disabled, failed or not started. Lifecycle success does not imply full coverage.
4. Positive native operations with their results and byte counts where supported.
5. Resource discrepancies and contextual justifications, with policy versions.
6. Unknown/opaque, unassociated, ambiguous and original review findings.
7. Coverage/conclusions: partial, complete reconstruction false, safety unknown.

Do not convert missing counters to zero. The low-level WPR health file has nullable
loss counters; authoritative zero losses for these runs come from the retained
EventTrace/Header `EventsLost`, `BuffersLost` and TraceEvent's `events_lost` check.
Zero reported loss does not mean all opcodes are decoded. Zero associated opaque
window records does not establish that global unattributed unknowns are irrelevant.

The actual delivered experimental monitoring summary has `finding_count=2` and
`counting_unit=source_observations_not_distinct_actions`. Its detailed report has
one Frida decoy-open observation and one successful ETW decoy-Create operation.
`relationships[]` links the Frida record to exactly one ETW candidate with
`merged=false`. Display **one decoy-open discrepancy supported by two sources**,
with the candidate nature exposed; do not show "two malicious actions". The engine
does not supply a universal physical-action counter. Keep repeated ambiguous
path checks separate and never merge by path alone.

The experimental V2 report independently has one `UNEXPECTED_FILE_OPEN_V2` alert;
V1 has 13 alerts under its unchanged older semantics. Neither should be summed
with the two multisource discrepancy observations. Original V2 review findings
include uncorrelated records and remain inspectable. A zero-discrepancy control
must display "no discrepancies observed within partial coverage", not "safe".

## Boundaries for the first visual demonstration

Load the two Gemini sessions first; show user instruction, real model call,
Windows worker and source timelines, returned document, model answer, and the
unexpected decoy-open evidence. Add the preserved E06 F2/F3/P1 data as separately
labelled experiments for content quantities and descendant behavior. Do not imply
that these operations occurred in either Gemini demonstration.

The full ETW JSONL files are substantially larger than the compact derived reports.
A future UI can start with the reviewed reports and resolve raw evidence on demand;
this document does not require adding a database or service. Keep originals local,
read-only from the UI, and exclude `.env`, SSH configs and credentials entirely.


## Implemented presentation projection

The dashboard adds `AF_DASHBOARD_VIEW_1`, documented in `dashboard.md` and
`schemas/dashboard-view-v1.schema.json`. It is a selected display projection,
not a replacement for any original schema. Public derivatives in
`results/dashboard-demo-v1/` contain original source hashes and redacted excerpts;
Local Lab verifies explicitly registered source files before projecting them.
No viewer operation reruns the forensic engine.
