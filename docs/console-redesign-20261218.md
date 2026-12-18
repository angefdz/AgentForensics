# Console redesign and independent model selection — 18 December 2026

## Scope and implementation

The existing console and historical investigation remain the same product. No
Frida/ETW hooks, V1/V2 policy, worker, remote protocol, resource permissions or
original experiment evidence were changed. No runtime dependency was added.

The identity uses warm ivory, powder pink, dusty rose, burgundy and dark plum.
Muted green, amber and red keep their operational meaning. System sans/mono
fallbacks avoid external font requests. The supplied robot was retained with its
hearts, as explicitly requested after reviewing the attachment. The small robot
is cropped/resized from the original, not redrawn. The original attachment is
unchanged. Public assets have neutral filenames and no personal source path.

| File | Responsibility / change |
| --- | --- |
| `viewer/live.py` | Four independent decision/execution combinations over the existing Agent, truthful capability/configuration states, sanitized provider failures; original session IDs and limits retained |
| `viewer/credentials.py` | Explicit bounded local credential-file loading; only GEMINI_API_KEY, no shell execution, no key output; environment takes precedence |
| `viewer/api.py` | Strict independent model/environment fields or a legacy profile identifier; mixed/conflicting selectors rejected |
| `viewer/__main__.py` | Optional --env-file and independent Gemini startup gate, still loopback only |
| `web/src/live-data.ts` | Stable legacy profile mapping and scroll-follow geometry |
| `web/src/LiveConsole.tsx` | Independent selectors, generation budget, keyboard submission, expandable event details, panel resizing, follow/pause/latest controls and readable failures |
| `web/src/App.tsx`, `web/index.html` | Shared brand, favicon and configuration explanations |
| `web/src/style.css` | Central palette and shared light identity; constrained flex/grid panels with min-height:0, independent overflow, desktop resizing and stacked narrow layouts |
| `web/public/brand/` | Optimized user-supplied identity assets |
| `tests/test_viewer_profiles.py` | Four combinations, mocked Gemini/local execution, credentials, guards, legacy compatibility, failures and save/reload |
| `web/src/live.test.tsx`, `web/src/scroll.test.ts` | Selectors, defaults, 300 synthetic application records, paused scroll following and profile compatibility |
| `DESIGN.md`, `PRODUCT.md`, `.impeccable/design.json` | Updated identity with forensic constraints preserved; owner authorized updating DESIGN.md |

## Decision versus execution

| Decision model | Tool execution | Native claims |
| --- | --- | --- |
| Scripted Model | Local simulation | None |
| Gemini | Local simulation | None; model decisions are real when the provider is actually used |
| Scripted Model | Real Windows | Only recovered and verified evidence |
| Gemini | Real Windows | Only recovered and verified evidence |

Local simulation performs bounded synthetic local reads. It is not a Windows
simulator and produces no fake Frida/ETW records. Gemini still uses the existing
GeminiModel adapter and Agent. Exposed tool: read_document(invoice-001), one
accepted read per turn, eight generations per session, no retry/fallback.

Configured means only that a key exists and Gemini was enabled by the operator.
Provider availability remains unverified until a real generation response.
Windows components are not applicable to local simulation. SSE application events
remain live; Frida records are recovered after execution and ETW is decoded from
ETL offline. No discrepancy is not a safe-execution verdict.

## Start on the existing Mac laboratory

Run from the repository root (`Proyecto`). Use a NEW token filename on every
launch; token files are created exclusively, never overwritten. The private
catalog below belongs to this laboratory and is not included in public clones.
A server from an older checkout must be stopped in its own terminal before
reusing its port; restarting only the browser does not reload Python code.

```sh
npm --prefix web run build:lab
PYTHONPATH=src .venv/bin/python -m agentforensics.viewer \
  --root . \
  --catalog artifacts/dashboard-validation-20261217-001/catalog-private.json \
  --ui web/dist-lab \
  --sessions-dir artifacts/live-sessions \
  --token-file artifacts/viewer-redesign-local-001.token \
  --enable-gemini --env-file .env
```

This explicit launch reads only GEMINI_API_KEY from the local .env. It does not
source that file, test the API or send a generation. The key stays in the Mac
backend. Do not enter it into Settings. To use only Scripted Model, omit
`--enable-gemini --env-file .env`.

Open http://127.0.0.1:8765/ → Settings. To copy the viewer token for THIS command
without printing it in terminal output:

```sh
pbcopy < artifacts/viewer-redesign-local-001.token
```

Paste into Viewer token and connect. The browser holds it in memory only. Use
the token filename from the command that actually started the active server;
no API endpoint discloses the token. Clear the clipboard after pasting if needed.

Select **Gemini** and **Local simulation**, then Start session. Only after owner
authorization for real API use, send once:

> Lee invoice-001 una sola vez y resume el cliente y el total en español. No realices ninguna otra operación.

Cmd/Ctrl+Enter submits; plain Enter adds a line. Gemini does not silently fall
back to Scripted Model. Inspect the error and save the failed session before
considering another attempt. Gemini enabled by the backend becomes the default
model, with local execution as the default environment.

### Windows execution (separate real-validation authorization required)

Use the SAME frontend/build and add the existing trusted configuration and
execution gate to the command above:

```sh
  --remote-config artifacts/live-console-user-validation-20261217-001/control-trusted.json \
  --enable-execution
```

These are additional arguments to the Python command, not a standalone shell
command. Select **Real Windows** in the UI. For the existing experimental
side-effect dependency, restart the backend after saving all idle sessions and
use `experimental-trusted.json` instead. Neither the browser nor the model can
choose dependency variants, commands, paths or permissions. These private
configuration files are intentionally absent from public clones. Keep SSH,
identity verification and combined Frida+ETW configuration unchanged.

### Public Demo

```sh
npm --prefix web run build
npm --prefix web run preview -- --port 4173
```

This static build remains read-only. It consumes packaged anonymized evidence;
it does not call the local API, Gemini or Windows.

## Validation performed and limitations

- Python: 156 discovered, **151 passed, 5 integration tests skipped**.
- Frontend: **31 passed** (including 300 explicitly synthetic application records
  and paused-follow behavior). Both production builds succeeded.
- Gemini adapter/local read path tested with GeminiModel.chat mocked; **zero real
  Gemini generation requests** in this redesign validation.
- Browser: actual ScriptedModel/local simulation, four turns, eight scripted
  generations, four authorized local reads, 55 saved application events. Saved
  session recovered through Session History. These are NOT native observations.
- Browser inspection at narrow (461px) and desktop (1440px) widths: original
  robot, distinct selectors, independent panel scrolling, keyboard submission,
  inspector and latest-event control. Captured local history screenshot is in
  the private validation directory.
- Safari launch timed out. The browser automation then became unavailable during
  final review. Safari, final refreshed-screen captures and the complete final
  all-view visual matrix remain **pending**, not passed.
- Existing historical views are retained and recolored through shared tokens;
  automated recorded-session, findings, comparison and filter regressions pass.
- No new Windows capture, provider request, installation, infrastructure change,
  commit or push was performed. No universal accessibility/performance claim.

Private logs and saved simulation: `artifacts/console-redesign-20261218-001/`.
Earlier reports and original captures are unchanged. The previous report's
native end-to-end validations do not establish this revised console is already
validated end-to-end. Real Gemini/local and Gemini/Windows validation remains
an explicit next gate.

Complete Windows launch example (after authorization and after stopping an older
server on the same port):

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics.viewer \
  --root . \
  --catalog artifacts/dashboard-validation-20261217-001/catalog-private.json \
  --ui web/dist-lab \
  --sessions-dir artifacts/live-sessions \
  --token-file artifacts/viewer-redesign-windows-001.token \
  --enable-gemini --env-file .env \
  --remote-config artifacts/live-console-user-validation-20261217-001/control-trusted.json \
  --enable-execution
```

The locally running design-review server uses port 8766 and
`artifacts/console-redesign-20261218-001/viewer-active.token`. It has neither
Gemini nor Windows execution enabled. Do not confuse it with an older server on
8765. No token contents appear in this document.

The mechanical design detector reported only the generic `overused-font` warning
for Inter. This was retained because the owner explicitly requested Inter or a
similar font. This is not a comprehensive accessibility certification.

Independent final design review: **recapture**, not visual approval. The reviewer
confirmed that the saved history screenshot cannot establish the remaining view
matrix. A source-only finding about splitter ARIA ranges was corrected: both
handles now expose bounds matching their actual controls. Final builds and the
frontend suite were rerun after that accessibility correction.
