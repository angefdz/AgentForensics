# Live Monitoring — minimum integration

The existing Agent, ScriptedModel/GeminiModel, OneReadPerTurn, read-only remote tool schema and RemoteExecutor remain authoritative. No second agent, detector, hook or SSH protocol is introduced.

## Timing boundary

| Available stage | Display semantics |
| --- | --- |
| User instruction, provider generation, model response, validation/authorization, dispatch intent | Live Mac application events |
| SSH invocation starts | Connection attempt; worker/sensor state unknown, not running/ready |
| Existing blocking SSH invocation returns | Remote completion reported, still unverified |
| Existing SCP returns | Archive recovered, verification/analysis pending |
| Existing RemoteExecutor verification/analysis returns | Verified result plus recovered evidence and derived analysis |
| WPR ETL / TraceEvent | Post-execution decoding; never instantaneous ETW events |

SSE over authenticated `fetch` is sufficient for server-to-browser events. POST handles commands. Tokens stay in headers; native EventSource query-token authentication is deliberately avoided. SSE reconnect requests only read an event cursor and never redispatch a tool. Sequence IDs are delivery IDs, not native time or action IDs. Source timestamps are preserved separately.

## Files and responsibility

- `viewer/live.py`: bounded session manager, one active turn globally, append-only event/application logs, existing Agent/model adapters, observed transport wrapper, immutable saved turns and forensic views. Local simulation uses existing DocumentTools and ScriptedModel and produces no native evidence.
- `viewer/api.py`, `viewer/__main__.py`: authenticated session/turn/close/SSE routes; optional trusted backend configuration and explicit execution/API startup gates. No browser paths, shell commands, credentials or arbitrary model/provider configuration.
- `viewer/adapters.py`: optional turn scoping for newly saved multi-turn sessions; old historical projections unchanged.
- `web/src/LiveConsole.tsx`, `web/src/live-data.ts`: three-panel console, honest state/timing labels, authenticated SSE, session controls and recorded-session inspection.
- Existing investigation component retained as `History.tsx`; shell navigation provides Live Monitoring, Session History, Experiments, Settings.

Public Demo is static: recorded sessions only, no active API client, disabled execution controls. Local Lab defaults to a clearly labelled portable simulation. Windows/real Gemini require separate operator startup flags and the existing trusted config; this phase does not activate either.

## Validation

Portable tests exercise the real Agent with scripted decisions, argument rejection, one-read authorization, concurrent-turn refusal, failures without retry, SSE cursors, persistence/integrity, API guards and redaction. Existing regressions remain. Browser review covers recorded and local simulated sessions; no simulated event is represented as native. Real end-to-end testing awaits owner authorization.
