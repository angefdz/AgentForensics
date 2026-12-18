# Session Security Overview

A presentation-only summary in Live Monitoring. No backend, detector, hook,
credential handling or historical evidence changes. Existing palette and identity
are retained. Semantic green/red/amber use the existing accessible tokens.

## Metric contract

- Events: unique application delivery records, keyed by session and original
  event_id (sequence fallback). Native observations are not added. Historical
  views count unique Application-lane entries in the available extract; they
  cannot establish the total original session size.
- Authorized / Blocked: accepted/rejected tool_authorization decisions, unique
  per session/turn/call. Argument-validation rejection is not an authorization
  block. Recorded views use the stored per-call authorization field. When authorization data is absent or partly missing, both counters use — with
  Information not available. Zero is used only for a complete set of known
  stored call decisions. `not_recorded` remains visible on the call.
- Findings: unique current derived finding records per case/id. Multiple native
  source observations do not inflate a resource finding. Historical-policy
  summaries (including V1) remain separately inspectable and are excluded from
  this counter. The UI does not reconstruct the number of raw V1 alerts from a
  summarized record and does not invent severity.

Live counts are session-wide, including all retrieved verified case projections,
not just the last tool call. Unretrieved case projections and dispatched calls
without accepted analysis keep evidence/analysis pending. Failed sessions retain
an incomplete state. Simulation explicitly has no native analysis. Recorded
extracts are labelled partial. No findings is never a safety verdict.

## Interaction

Click an indicator to select its activity; click again or Clear security filter
to reset. Findings selects derived analysis/application associations and related
native operation IDs. A finding exposes its actual rule, original detail,
association and every evidence reference. Show related activity highlights
case/call associations without asserting finer-grained causality; native rows
are highlighted through the finding's operation_ids. Evidence opens its original
source pointer/hash and selected redacted preview. Historical V1 remains in a
separate disclosure.

The bar is outside the independently scrolling panel bodies; it is sticky for
stacked/narrow layouts. Counters do not reset when a filter is changed, but new
sessions clear case/filter state. Archived sessions use retained events and
verified case projections. Native capture/analysis timing is unchanged.

## Files

- web/src/security-overview.tsx: display metrics, deduplication, icons, controls.
- web/src/LiveConsole.tsx: session-wide case loading, analysis state, filters,
  relation highlighting and finding/evidence navigation.
- web/src/style.css: scoped compact bar and semantic relation styles only.
- web/src/security-overview.test.tsx and live.test.tsx: portable metric/control
  tests and recorded-evidence navigation regression.

## Validation — 18 December 2026

38 frontend tests passed. Python regression: 156 discovered, 151 passed and 5
native/SSH integrations skipped. Static and Local Lab builds passed. Browser
inspection used real packaged Gemini side-effect evidence in Recorded Session;
verified related-activity filtering and retained independent panel layout at the
available 915px desktop viewport. Screenshot:
artifacts/security-overview-20261218-001/overview.jpg.

No real Gemini call or Windows capture was made. Dynamic and duplicate-event
cases were tested portably, not claimed as new native experiments. Safari and a
full responsive visual matrix were not rerun. No commits or pushes.

## Contrast refinement — 18 December 2026

Four equal-width semantic indicators replace the compact button row. Selected
filters keep an inset mark, and Clear appears only while selected. Unknown and
pending values are explicit. Deep burgundy navigation and distinct panel headers
frame white technical surfaces; anomalous findings have an amber evidence block.
No severity was inferred from color. Association text remains the actual stored
value (including candidate). The header/status area is more compact.

Browser review covered the complete recorded console at the available 915px
viewport, the finding filter and source evidence inspector. New screenshots are
in artifacts/security-contrast-20261218-001/. Safari was not revalidated.
No provider, Windows, detector, source evidence or infrastructure changes.
