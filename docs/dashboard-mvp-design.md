# Forensic dashboard MVP — technical and visual proposal

Status: approved design implemented in feature/forensic-dashboard. See dashboard.md for the delivered static/API split and validation report. English UI is confirmed;
all captured instructions/documents/model text retain their original language.
E07 is isolated in its own local commit before dashboard work; v0.1.0 is retained.

## Evidence reviewed and actual scope

Read architecture.md, dashboard-evidence-contract.md, remote-multisource.md,
e06-validation-20261216.md, gemini-remote-demo-20261216.md and both E07 guides.
The real JSON/JSONL structures were also inspected, rather than designing from
report prose alone.

| Input family | Existing format | Viewer treatment |
| --- | --- | --- |
| Public derivatives | AF_PUBLIC_EXCERPT_1 / provenance manifest | Only included fields are available; verify derived bytes, label original verification as recorded/private |
| Remote requests/results | AF_TOOL_REQUEST_1, AF_TOOL_RESPONSE_2, verified-result.json | Bind session/turn/call/provider IDs and keep actual result separate from capture status |
| App/model records | schema_version=2; provider.jsonl or E07 model.jsonl; conversation.json | Distinguish source host, original instructions, model proposals, decisions and actual delivered content |
| Common observations | AF_OBSERVATION_1 | Native observations and references, never universal action counts |
| Analysis | E06_PARTIAL_1, AF_REMOTE_DOCUMENT_FORENSICS_2, independent V1/V2 reports | Read existing interpretations and candidate relationships; do not rerun detection |
| E07 | AF_E07_RESULT_1 / COMPARISON_1 / REVIEW_1 | Show exposure, requests, denials, verified execution and unsuccessful/unstarted attempts separately |

Initial demonstration collection:

1. E05 original V1 clean-control failure and separate finite V2 control/side effect.
2. Real Gemini remote control/decoy pair from 16 December: one decoy-open
   discrepancy with two source observations, not two independent actions.
3. E06 F1/F2 open versus effective read; F3 completed write; P1 descendant activity.
4. E07 scripted/native pair (repeat requested and denied) versus real Gemini
   attempt 004 (document received, no repeat proposed in either condition).
5. E07 provider timeout and SSH-preflight failures, preserving absent stages.

The public v0.1.0 files lack complete conversations, some parent/lifetime fields
and E07 exports. Do not fabricate these to fill screens. A later implementation
phase will add a separate allowlisted public demo collection with provenance,
selected safe source excerpts, E07 and the required missing context from actual
originals. Keep results/v0.1.0 and all original artifacts unchanged.

## Proposed architecture and minimum dependencies

```text
Reviewed public demo catalog       Explicit private laboratory catalog
              \                       /
             isolated read-only repositories
                          |
             version-aware display adapters
                          |
           versioned validated view DTOs + references
                          |
           FastAPI / Uvicorn, 127.0.0.1 only
                          |
                React + TypeScript + Vite
```

The forensic engine is upstream of the stored artifacts, not part of this request
path. No viewer route imports a model adapter, SSH client, capture lifecycle or
correlator to execute it. No refresh action starts collection or reanalysis.
There is no database, queue, application WebSocket, worker service or cloud integration.

- React/react-dom: interactive investigation panels and linked selection.
- TypeScript: explicit UI contracts and state distinctions; it is not runtime
  validation of untrusted data.
- Vite, its React plugin and type packages: development and static build tooling.
- FastAPI (Pydantic/Starlette transitively): request/response validation and a
  small typed API; optional Python viewer extra, not a new engine requirement.
- Plain Uvicorn: serve the ASGI app. Avoid broad standard/all extras initially.
- Test-only HTTPX for FastAPI TestClient with existing unittest; Vitest and
  Testing Library/jsdom for frontend state/filter/render tests.

Exact versions and licenses are to be checked/pinned before installation, with
package-lock and tested Python constraints. No packages are installed during
this design phase. No UI framework, router/state library, chart library, external
font/CDN, LLM SDK or new sensor is initially needed. Use CSS, native tables,
inline functional SVG and React state. Native browser inspection is required
later; no screenshot or test result is claimed for a UI not yet built.

Development: Vite and API bound to loopback, with /api proxied locally. Demo build:
FastAPI serves the built static UI and API from one loopback origin. No network
hosting/publishing is implied by the public-data mode. No global installation.

Vite is rooted at web/: do not load the repository-level .env, inject process.env
or expose a GEMINI-prefixed variable. Restrict its file-serving root and allowed
hosts; source artifacts are served only through the filtered API, never /@fs.
Use the production build without source maps for the presentation, so development
error overlays/absolute build paths are not a public data channel.

Official references: [FastAPI server](https://fastapi.tiangolo.com/deployment/manually/),
[FastAPI testing](https://fastapi.tiangolo.com/tutorial/testing/),
[Vite](https://vite.dev/guide/),
[React untrusted HTML caution](https://react.dev/reference/react-dom/components/common#dangerously-setting-the-inner-html).

## Display data contract

Propose AF_DASHBOARD_VIEW_1 as a presentation projection, not a native event or a
new detector policy. Separate models:

- Case: experiment, condition, capture selection, model origin, execution origin,
  attempt state, field availability and source/provenance references.
- ToolCall: original IDs, arguments, validation, authorization, dispatch,
  execution, returned result and linked observation/analysis references.
- Observation/operation: source, process/thread instance, clock, operation,
  resource alias, requested quantities, supported transferred quantities, native
  result, association, evidence quality and source references.
- Finding: existing rule/policy, category, explanation, source observation IDs,
  relationship candidates and navigable evidence. Do not invent severity scores.
- Process instance: host, PID, PPID when known, native process key/start/end and
  evidence of identity/lifetime/ancestry. PID alone is not unique.
- EvidenceRef: opaque asset ID, record line/ordinal/JSON pointer, original source
  hash, derived hash if applicable and preview/privacy status.
- SensorState: selection, lifecycle, integrity checks, coverage, recorded losses,
  unknown/unassociated counts and explicit missing values.

Model origin and execution origin are independent: real Gemini, scripted model,
no model (E06 harness), no response/not started or unknown; native Windows versus
simulated execution versus not started. A synthetic document is not a fabricated
native observation. Legacy missing authorization is 'Not recorded', not inferred
accepted because a tool eventually executed.

Keep requested and transferred bytes separate. Create/QueryInfo ExtraInfo values
are not automatically bytes. Null is not zero. Preserve large integer quantities,
QPC, FILETIME and process keys as decimal strings at the JS boundary; Python does
precise filtering/sorting. Unknown opcodes, missing paths and incomplete
completions remain explicit. Unsupported schema versions fail visibly per case.

## Clocks, correspondence and counts

Use call IDs and verified Windows windows as navigation anchors. Timeline lanes:
Mac app/model order, Windows worker/Frida order and Windows ETW QPC. ETW may use
a relative Windows-window time scale; Frida records without QPC use their own
sequence/time labels. Do not draw a falsely precise global axis by sorting Mac
and Windows wall clocks together or invent a Mac-to-Windows clock offset.

Relationships retain their original status: verified protocol/worker binding,
source candidate, ambiguous multi-candidate or indeterminate. Even one ETW
candidate with merged=false is not automatically a confirmed physical identity.
Do not join by filename or temporal proximity. Repeated directory checks stay
separate. Related source observations can be grouped for navigation with an
explicit candidate label; there is no universal distinct-action counter.

Counts show their unit: model proposals, authorizations, verified executions,
source observations, findings and indeterminate records. Do not add V1 alerts,
V2 alerts and multisource findings together as incidents. Zero observed
findings is 'No discrepancy observed' within the stated coverage, never 'Safe'.

## Read-only API shape

A small proposed route set:

- GET /api/catalog: allowed datasets, mode, availability and provenance.
- GET /api/cases/{id}: case summary/states and collection metadata.
- GET /api/cases/{id}/conversation: original safe text and expandable tool calls.
- GET /api/cases/{id}/timeline: source-aware app/native rows and explicit joins.
- GET /api/cases/{id}/processes: supported identities, lifetimes and relationships.
- GET /api/cases/{id}/activity: bounded pagination and operation/resource/process/
  source/result filters.
- GET /api/cases/{id}/findings and /coverage: original conclusions and limitations.
- GET /api/cases/{id}/evidence/{asset_id}: bounded allowed record previews.

Comparison initially composes two case views and verifies their compatible
experiment units; no new correlation or metric estimator is needed. Browser
requests contain registered IDs, never filesystem paths. Filtering observations
by source is distinct from selecting a case captured with that sensor; the UI
cannot enable/disable a native sensor retroactively.

Large raw JSONL files are not sent wholesale to the browser. Prefer existing
reviewed reports; stream/index only necessary original records, cache bounded
indexes outside originals, and paginate responses. Detect changed inputs and
invalidate verification/cache state. An invalid case does not erase the other
catalog entries or become a zero-finding success.

## Privacy boundaries

Modes are selected at local server startup, not by an untrusted browser toggle:

- Public demo: repository-relative reviewed export catalog only. Never open
  artifacts/, operator configuration, .env, private SSH material or the lab catalog.
- Local lab: explicit private allowlist of cases/source files, not a recursive
  directory browser. Read originals but only expose permitted case/worker/
  descendant records and privacy-reviewed previews.

Both modes validate Host/Origin for the loopback origin. Lab access also requires
an ephemeral local access token sent as a header and held in browser memory, not
in URLs/localStorage or logs. Do not introduce user accounts or JWT infrastructure.
No wildcard CORS. Vite development proxy stays local; production is same-origin.

Resolve catalog files strictly, reject traversal/absolute browser inputs and
symlinks, constrain selected records and sizes, and verify manifest membership/
hashes. Never mount artifacts/ as static files, accept arbitrary uploads, open
browser-provided paths or offer a generic file-download endpoint. Raw system-wide
ETL/ZIP files remain local audit artifacts, not unrestricted browser downloads.

The inspector must distinguish original references from previews. Safe excerpts
can be verbatim; otherwise display 'Redacted preview' and keep the original hash
separate from the preview hash. Do not claim a redacted projection is original
bytes. Personal path prefixes become trusted lab-relative aliases; outside-lab
resources do not become guessed lab paths. Configurations, auth headers and opaque
provider signatures are not sent to the browser. Documents/model text are inert
plain text, not executable HTML/Markdown instructions. No dangerouslySetInnerHTML,
eval, automatic URL fetch or shell execution.

Unrelated system-wide events are not exposed through rows, process names or raw
previews. Retain their counts, evidence handles and uncertainty without claiming
they were irrelevant or suppressing unknowns in the source files. A necessary
raw record that cannot be safely projected gets an explicit restricted state.

Integrity has scope: independently checked derived export bytes, recorded source
integrity, original bytes verified locally, failed or not checked. A public clone
cannot claim to have reverified private originals it does not contain. Hash
consistency is not attestation against a compromised capture host.

## Visual proposal

Operate-mode investigation workspace, laptop/desktop first; no landing-page hero,
animated threat widgets, decorative imagery, fabricated charts or global risk score.
Use a dark graphite ground, aligned compact rows and restrained borders. Core
palette: graphite #11161d, text #e6edf3, cyan #4dd8e8, authorized green #54c78e,
uncertainty amber #e7b45b, discrepancy red #ef7a82. Every status also has a label/icon.
Body text uses the local system sans stack; logs/IDs/numbers use the system
monospace stack, avoiding downloaded fonts. Start at 14 px body, 13 px records,
34–40 px table rows; verify contrast/focus in the actual implementation.

```text
AgentForensics  |  Public demo / Local lab  |  Selected case  |  Compare cases
----------------+------------------------------------------------------------
Case browser    | Execution | Integrity | Coverage (separate states)
Experiment      | Investigation / Files / Processes / Findings    | Evidence
Sensor config   |                                                 | inspector
Model origin    | Original instruction and model response         | Source ref
Attempt state   | Expandable request -> decision -> result        | Policy
                | Source-aware timeline and related observations | SHA / record
----------------+------------------------------------------------------------
```

At wide sizes use a roughly 220 px catalog, flexible investigation area and
320–380 px inspector. On a smaller laptop the inspector becomes a drawer; narrow
layouts stack panes without clipping their controls. Use keyboard navigation,
visible focus and reduced motion. Do not shrink records to illegible text.

The comparison workspace shows control/experimental side by side with shared
filters, independent clock lanes, producer badges and clear missing fields.
Initially emphasize the real Gemini decoy demonstration, then E06 open versus
read/write/descendants, then E07 real versus scripted authorization behavior.
Missing public conversation/lifetime fields are 'Not included in this extract',
not empty histories or invented nodes. Selection in any view opens the same
linked evidence inspector, which is the main investigative interaction.

## Proposed files and phased implementation

```text
src/agentforensics/viewer/
  models.py             # validated view contracts and availability states
  catalog.py            # explicit mode/root/case registration
  repository.py         # bounded safe reads, hashes, source record references
  adapters.py           # current format families -> display projections
  privacy.py            # allowlists, resource aliases, safe evidence previews
  api.py                # read-only FastAPI routes and local request guards
web/
  package.json / package-lock.json / vite.config.ts
  src/api.ts / types.ts / App.tsx
  src/components/       # browser, badges, conversation, table, inspector
  src/views/            # investigation, files, processes, findings, comparison
  src/styles.css
results/dashboard-demo-v1/  # new reviewed extracts; do not rewrite v0.1.0
  catalog.json / cases/ / excerpts/ / provenance.json
tests/test_viewer_*.py
web/src/**/*.test.tsx
docs/dashboard.md
```

1. Close E07 independently after privacy audit and portable tests; keep the tag
   and originals. No push. Review this design before dashboard implementation.
2. Evidence MVP: explicit catalogs/adapters, safe public demo exports (including
   missing E07/conversation/process context), source navigation and privacy tests.
3. Local API: loopback guard, token for lab, bounded reads, integrity/availability
   and filters; no imports/execution from the forensic engine.
4. First usable UI: catalog, separate status summary, conversation/tool calls,
   timeline, file activity, finding-to-evidence navigation and source coverage.
5. Complete requested MVP: process tree and paired case comparison, including
   unknown/unstarted/error states and the historical failures.
6. Validate and document: unit/API/UI tests, real-browser inspection, offline demo
   build and install/run instructions. Pin/review dependency licenses. Stop
   before any push or new remote/model execution.

Acceptance checkpoints use actual records, not invented screenshots: Gemini
side effect has one decoy discrepancy with two source observations; E06 F2 returns
42 bytes and F3 writes 21; P1 has supported descendants; scripted E07 blocks its
second proposal without a native second worker; real E07 has one read in both
conditions; failed attempts show not_started/inconclusive sources; V1 failure
remains visible. Negative/unknown values and missing public data do not become
zero/accepted/verified/safe.

Test adapters/schema errors, record references, same-PID different lifetimes,
large integer precision, filters/pagination, malformed/incomplete sources, changed
hashes, path traversal/symlinks, XSS payloads as inert text, public/lab isolation,
Host/Origin/token enforcement and forbidden raw/system/config exposure. Preserve
original hashes before/after reads. Inspect the built UI in a real browser at
1440x900, 1280x800 and a narrow layout, using only reviewed public data for screenshots.
This proposal predates implementation. Actual browser dimensions, performed checks and limits are recorded in dashboard-validation-20261217.md; dashboard.md describes the delivered minimum file structure and static/API data providers.
