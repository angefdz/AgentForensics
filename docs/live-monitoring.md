# Live Monitoring console

AgentForensics now opens with a task-oriented three-panel console: conversation, execution activity, and findings/contextual evidence. The complete historical workbench remains available through **Open full investigation**. Navigation is **Live Monitoring**, **Session History**, **Experiments**, **Settings**. Public Demo presents **Recorded Session**, never a simulated live replay.

This iteration validates the active console with portable scripted decisions only. Real Gemini/SSH/Windows/Frida/ETW execution through the new console is implemented behind explicit operator gates but **has not been validated in this iteration**. No Gemini request or new Windows capture was made.

## Start Public Demo

```sh
npm --prefix web ci
npm --prefix web run build
npm --prefix web run preview -- --port 4173
```

Open `http://127.0.0.1:4173/`. All 26 existing cases remain packaged and hash-checked. The default recorded case relates the original Spanish instruction, the actual Gemini tool proposal, the verified Windows result and the decoy discrepancy. Two candidate source observations are not counted as two physical actions. Historical V1 failures and inconclusive E07 attempts remain available.

No local API is called by the public build. Execution controls are disabled. The static build retains relative asset/data URLs and fragment run selection for future GitHub Pages deployment; no deployment is performed here. Recorded sessions are displayed immediately as records, not animated to resemble live events.

## Start Local Lab — portable simulation

From the repository root with the existing viewer environment/dependencies:

```sh
npm --prefix web run build:lab
PYTHONPATH=src .venv/bin/python -m agentforensics.viewer \
  --root . \
  --catalog artifacts/dashboard-validation-20261217-001/catalog-private.json \
  --ui web/dist-lab \
  --sessions-dir artifacts/live-sessions \
  --token-file artifacts/live-console-session-001.token
```

The catalog above is the existing private catalog in this laboratory; it is deliberately absent from a public clone. Choose a new token-file name each launch; existing tokens/evidence are not overwritten. Open `http://127.0.0.1:8765/`, select **Settings**, and paste the viewer token from its private local file. No Gemini key is entered in the browser.

1. Select **Portable simulation** and **Start session**.
2. Enter a synthetic invoice instruction and send it once.
3. Observe actual Mac application events: scripted tool proposal, validation/authorization, local synthetic tool result and scripted response.
4. Open an activity to inspect its original application identifiers and event data.
5. **Save session**, then review it in **Session History**. The saved view does not reconnect to a live stream or allow another instruction.

The simulation uses the existing `Agent`, `ScriptedModel`, `DocumentTools`, `validate_request`, `read_schemas` and `OneReadPerTurn`. It does not interpret arbitrary natural language like Gemini; it requests the fixed invoice read. It creates a new synthetic local fixture, performs an actual harmless local read and records application activity. **It creates no Windows worker, native observations, ETL, Frida events or security detection claims.** Application schema names inherited from remote dispatch are visibly qualified as simulation in this mode.

## Timing and transport semantics

| UI event | Evidence actually available at that time |
| --- | --- |
| Instruction / generation / model response | Mac application event, not token-by-token inference streaming |
| Tool proposal / authorization / dispatch | Actual existing Agent boundary; validation/authorization precede execution |
| SSH attempt | Existing transport invoked; no worker identity or sensor readiness can yet be claimed |
| Remote completion reported | The existing blocking SSH process returned an envelope; it is not yet a verified execution |
| Archive recovered | Existing SCP returned; bundle integrity/identity/coverage checks and analysis are pending |
| Verified tool result | Existing RemoteExecutor returned after its original verification/analysis gates |
| Forensic presentation available | Verified stored reports have been projected for this call and turn; observations are recovered after execution and findings are derived |

Windows controller preparation still starts ETW before the worker and prepares Frida before releasing it. The SSH protocol is unchanged, so the Mac cannot observe those internal steps as they happen. Indicators remain unknown/pending until evidence supports a stronger statement. ETW remains WPR → ETL → TraceEvent offline decoding. No progress percentages, inferred sensor-ready events, synthetic latency or synchronized cross-host clock are introduced.

The existing executor may finish verification before the final model reply. Accepted sensor/result status can then be shown as recovered, while the full case view follows the saved turn snapshot. If the final model request fails, previously verified tool evidence is still registered for investigation. A failure before verification retains logs and uncertain state without creating a successful case.

## Why SSE

Commands use bounded JSON POST requests. Application events flow server-to-browser through SSE consumed by authenticated `fetch`. Native `EventSource` cannot provide the custom viewer-token header, and putting the token in a URL would expose it to URL/history/log handling. A WebSocket adds a bidirectional protocol when the needed command endpoints already exist.

SSE IDs are session-local delivery sequences. Application/native timestamps and identifiers are not replaced by those IDs. Heartbeat comments mean only that the connection is alive; they are not tool or sensor activity. Reconnect requests read from a known cursor and never resubmit an instruction. Gaps, mismatched identities and truncated event blocks are errors; there is no silent fallback or automatic tool retry.

## Security and limits

- Backend binds only to IPv4 loopback, keeps Host/Origin checks and header authentication. Static and private evidence access remain separate.
- Active POST routes accept only a profile identifier, an instruction, or an empty save command. Extra fields, duplicate JSON keys, oversized bodies and invalid requests are rejected. No path, command, credential, policy or dependency variant is chosen by the browser/model.
- Trusted SSH/deployment configuration is supplied only by the operator at startup. The existing JSON-stdin request, transport environment filtering, bundle pins, worker identity, execution windows and V1/V2/profile restrictions are unchanged.
- Only `read_document(invoice-001)` is exposed. Existing `OneReadPerTurn` rejects additional authorized reads before dispatch, including after an unknown remote outcome. Validation failures do not execute the tool.
- At most eight generation requests per session; no generation retry/fallback. Up to eight in-memory sessions, 4096 delivery events per session and one active turn globally. A failed provider/tool conversation cannot continue.
- A browser disconnect cancels only event delivery. It does not cancel or retry remote work. Busy sessions cannot be saved/closed as if execution had stopped. Navigating among pages retains the active console; known in-process sessions can be inspected/resumed without redispatch.
- Session directories are owner-only. Original application JSONL is append-only; each turn conversation, forensic case and final saved snapshot uses exclusive creation. Credential-shaped content is redacted before persistence; provider credentials, headers and private configuration are never serialized to the UI. Treat all input as synthetic only: redaction is not universal DLP.
- Saved snapshots and case files have SHA-256 integrity references. Corrupt/incomplete saved sessions remain listed as `integrity_failed` or `interrupted_not_saved`; they are not silently labelled successful. Hashes do not protect against coordinated malicious replacement.
- Sessions survive service restarts as saved **read-only** snapshots; the service deliberately does not resume a provider conversation or redispatch work after a restart. Unsaved interrupted originals remain local for manual review.
- Sensor state, functional result, evidence integrity, coverage and findings remain separate. `safe_execution` stays null. No findings is never a safety verdict.

## Implementation map

| File / component | Responsibility |
| --- | --- |
| `viewer/live.py` / `SessionManager` | Fixed trusted capabilities, bounded sessions, a global sequential-turn lock, saved snapshot/case integrity and lookup |
| `Session` | One existing Agent; original IDs, application state/transcript, immutable turn snapshots, preserved failures and verified per-call presentation |
| `ApplicationWriter` | Tee the existing application's real JSONL records into privacy-filtered SSE delivery events |
| `ObservedModel` | Wrap the existing model, record actual generation boundaries/response and enforce the fixed budget; no fabricated decisions |
| `ObservedTransport` | Wrap existing blocking SSH/SCP methods; expose only known boundary transitions, without command/protocol changes |
| `SimulatedDispatch` | Reuse existing bounded local tools for explicit portable simulation; no native evidence |
| `viewer/api.py` | Historical read endpoints plus optional authenticated strict session/turn/save/read/SSE endpoints |
| `viewer/__main__.py` | Local-only startup, new token, trusted session storage/config and separate execution/Gemini gates |
| `viewer/adapters.py` | Optional turn/conversation scoping for multi-turn live sessions; existing historical projection defaults remain unchanged |
| `web/src/live-data.ts` | Live DTO checks, header-authenticated POST/GET/SSE and cursor validation; no automatic instruction retry |
| `web/src/LiveConsole.tsx` | Three-panel session UI, source/timing labels, checked-versus-unknown indicators and linked context |
| `web/src/App.tsx` | Four-section navigation, backend login, descriptive recorded-case overview and saved-session selection |
| `web/src/History.tsx` | Preserved full historical workbench: source lanes, filters, processes, findings, comparison and original evidence inspector |
| `tests/test_live.py`, `web/src/live.test.tsx` | Portable manager/API/stream/UI integration and explicitly injected failure tests |

No new runtime dependency, network protocol on Windows, hook, forensic classifier or second agent is added.

## Real end-to-end activation — requires separate authorization

**Do not run the following activation until the owner authorizes the real validation.** The current portable tests do not establish that the new console's Windows/Gemini path works end-to-end.

After authorization, use the existing reviewed combined-sensor SSH/deployment configuration. Make the existing Gemini key available only in the Mac backend process environment through the operator's approved local method. The viewer does not automatically source `.env` and does not accept a key from the browser.

```sh
# FUTURE AUTHORIZED VALIDATION ONLY. Replace with your reviewed local config path.
PYTHONPATH=src .venv/bin/python -m agentforensics.viewer \
  --root . \
  --catalog artifacts/dashboard-validation-20261217-001/catalog-private.json \
  --ui web/dist-lab \
  --sessions-dir artifacts/live-sessions \
  --token-file artifacts/live-console-authorized-001.token \
  --remote-config config/reviewed-combined-remote.json \
  --enable-execution --enable-gemini
```

The model is fixed to the existing validated `gemini-3.1-flash-lite`. First test **Scripted decisions / real Windows**, then a bounded **Gemini / real Windows** turn. Dependency variant/fixtures/sensors come from trusted configuration, not the model or browser. Both execution flags are absent during this implementation's validation. Review original results, failure cases and per-call source association before claiming success.

## Reproduction and validation

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -p test_live.py -v
npm --prefix web test
npm --prefix web run build
npm --prefix web run build:lab
```

See `live-monitoring-validation-20261217.md` for measured results. Previous dashboard/E05/E06/E07 reports and original captures remain intact.

## 18 December update — independent model and environment

The original activation instructions above describe the initial three-profile
console. They are superseded for the current UI by
[the redesign and startup guide](console-redesign-20261218.md).
Gemini/local simulation is now supported independently of Windows activation.
Legacy profile IDs and saved session attribution remain compatible. Real API
and Windows validation of the revised console remain separate authorization gates.

## Navigation separation

See [the current navigation guide](navigation.md). Saved user sessions now open
inside Session History, independently of the active console. All historical
research has moved to Experiments; Public Demo highlights only the two existing
real Gemini demonstrations. Earlier descriptions of the combined run selector
and research-session history refer to the initial console and are superseded.
