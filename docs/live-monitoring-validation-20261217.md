# Live console validation — 17 December 2026

## What was implemented and what was not executed

The existing Agent, ScriptedModel/GeminiModel interface, tool validation, OneReadPerTurn, SSH transport, Windows controller, sensors and forensic policies are reused. The local service now manages bounded sessions, streams genuine application events through authenticated SSE, saves session evidence and projects accepted remote results. Public Demo remains static and execution-disabled.

**This iteration did not call Gemini, use SSH, launch a Windows worker, start Frida/ETW or perform a new native capture.** The new real-provider/Windows console path is implemented but awaits separately authorized end-to-end validation. Previous native observations remain historical evidence, not proof that this new path has been exercised.

## Automated results

- Full Python discovery: **148 tests total: 143 passed, 5 native/SSH integrations skipped**, no failures. Integration opt-in environment variables were explicitly removed for this run.
- New session suite: **12 portable tests**, using the existing Agent and local synthetic tools plus clearly injected provider/transport/sensor failure doubles. No synthetic native telemetry is manufactured.
- Frontend: **21 tests passed** across preserved historical contracts/views and new console/provider/SSE tests.
- Public and Local Lab TypeScript/Vite builds succeeded. The final public JS bundle is approximately 270 kB (82 kB gzip); no new runtime dependency was introduced.
- Manual Impeccable source detector returned an empty finding list. Review used the approved graphite palette and existing typography, with task-oriented hierarchy and details under disclosures.

Tests cover two consecutive turns with original session/turn/call IDs; second-read authorization denial before dispatch; invalid requests without execution; the global in-process sequential lock; provider failures without retry; injected sensor/transport uncertainty; credential-shaped text redaction; save/reload integrity; strict authenticated/origin-checked JSON endpoints; SSE cursors, sequence gaps and identity mismatches; truncated delivery; no automatic instruction retry; uncertain POST outcome locking with read-only refresh; static mode without local API requests; and preserved historical comparison/filter/evidence navigation.

A separate test preserves verified-call presentation when the final model response fails. That test uses an explicit filesystem/dispatcher marker and a mocked presentation method: **it is not native evidence or a successful Windows integration**.

## Browser observations

The in-app browser exercised:

1. Public Recorded Session: original Spanish instruction, actual Gemini request/result, decoy discrepancy with two source candidates, retained V1 historical result and contextual evidence selection.
2. Local Lab: viewer-token authentication, Portable simulation creation, Spanish instruction submission, actual scripted proposal, accepted OneReadPerTurn decision, real local synthetic invoice read, scripted response and SSE application events. All external components were shown as **Not used**; no native result was invented.
3. Navigation away from and back to the console without losing the active session.
4. Save → Session History → saved activity, then service restart and retrieval of the same integrity-checked read-only snapshot. Saved review does not reconnect to a live stream or redispatch work.
5. The preserved advanced investigation, including comparison, original references, process/file views and source-clock boundaries, remains accessible below the overview.

The simulation answered with the actual synthetic invoice text. It does not interpret or translate natural language like Gemini, so its fixed English fixture response is not represented as a real LLM response to the Spanish request.

Visual review checked the default approximately 900px in-app viewport, a 1440 × 950 local console and 390 × 844 mobile layout. At mobile size the document and viewport widths both measured 390px. Desktop keeps the three requested panels; mobile stacks them. Panel bodies scroll independently, with the input retained in the conversation panel. Screenshots are retained under `artifacts/live-console-validation-20261217-001/screenshots/`. They distinguish recorded real evidence from the portable simulation.

## Integrity, privacy and regressions

All **78 previously selected source hashes** and all **26 public case hashes** remained unchanged. Existing captures, corrected E06 analysis, incomplete E07 attempts and v0.1.0 results are preserved. No hook, V1/V2 implementation, worker, remote command or network/infrastructure configuration changed. The historical V1 limitation remains visible; the new console does not reinterpret absence of findings as safety.

The API's execution capability is opt-in. The validation service had neither `--enable-execution` nor `--enable-gemini`. SSH/config/provider credentials were not sent to the browser or Windows. Session/turn logs and private tokens remain ignored by Git. Public builds copy only the existing reviewed public dataset. No commit or push was made; v0.1.0 and the independent E07 commit are unchanged.

## Remaining limits and acceptance boundary

- Real Gemini → SSH → Windows → Frida/ETW → Mac through this console is **pending authorization and execution**. Portable success is not a native integration pass.
- SSH exposes blocking completion/recovery boundaries, not real-time Windows worker or sensor internals. Frida observations arrive after archive recovery; ETW remains offline ETL decoding. Unknown indicators are intentional.
- Full forensic presentation follows a per-turn snapshot. A final model failure preserves already verified calls; incomplete or incompatible evidence still fails closed and remains locally reviewable.
- The backend supports one process and one active turn at a time; it is not a multi-instance execution coordinator. Sessions are bounded, no background scheduler/database is introduced, and no global lifecycle cancellation is claimed.
- Saved sessions are read-only after restart. Unsaved interrupted runs remain flagged for manual review rather than silently resumed. SHA manifests are consistency checks, not signatures against coordinated replacement.
- Only the validated combined-sensor invoice-read profile is enabled for future real execution. The browser cannot broaden tools, permissions, paths, fixtures or dependency variants.
- Visual/accessibility review was manual in this chat, not an independent usability study or exhaustive accessibility/security audit.

Reproduction, component responsibilities, timing semantics and future operator activation are documented in [live-monitoring.md](live-monitoring.md). A real validation must be explicitly authorized before enabling execution or using Gemini.
