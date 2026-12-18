# Console navigation — 18 December 2026

AgentForensics observes and investigates agent behavior. The currently integrated
subject is this project's bounded document agent. Compatibility with arbitrary
external agents is not implemented. This change only reorganizes presentation;
Frida, ETW, V1/V2, correlation, SSH and authorization limits are unchanged.

## Local Lab

- **Live Monitoring** is the default screen. It has independent decision-model
  and execution-environment selection, conversation, application activity,
  recovered native evidence, findings, component states and Save session.
  It contains no historical research selector and does not preload a research
  case as the active session.
- **Session History** lists closed/saved local user sessions only. Selecting a
  saved session opens a separate read-only console in this section. Its events,
  conversation, verified operations/findings and evidence references are reused.
  Advanced investigation is restricted to that selected user case; it is not
  populated with the research catalog. Interrupted/integrity-failed local records
  retain their backend status and cannot be silently resumed.
- **Experiments** contains all 26 existing research records: E05, E06, E07 and
  the real Gemini demonstrations, including failures/inconclusive attempts.
  Filter by experiment, scenario, model and sensor configuration; eight results
  per page bound the list. Advanced investigation preserves the original timeline,
  file filters, process tree, evidence inspector, V1 results and comparisons.
- **Settings** retains existing viewer-token authentication, model/execution
  capability descriptions and operator gates. It does not accept API keys,
  arbitrary paths or dependency variants from the browser.

The active LiveConsole has a stable React identity and stays mounted while its
screen is hidden. SSE delivery and the active draft/session continue during
navigation. Opening a saved session uses a different component instance, rather
than replacing the live instance. Returning to Live Monitoring does not create
or redispatch anything. Explicit Disconnect browser still clears browser auth;
this is different from ordinary navigation and does not cancel remote work.

Sessions remain saved by the existing backend. No browser localStorage, database,
auto-resume after service restart or silent re-execution was added. Reloading the
browser does not preserve the in-memory token/draft; the navigation guarantee is
within the running application, not a new restart-recovery guarantee.

## Static Public Demo

The landing navigation label is **Public Demo**. Only two highlighted recorded
Gemini sessions are shown: `gemini-control` (Legitimate execution) and
`gemini-side-effect` (Unexpected file operation). The execution controls remain
disabled, and no local API, Gemini, SSH or Windows is contacted. Selecting a
featured session is an evidence read, not an execution or animated live replay.

All other research remains under Experiments. Public Session History explicitly
has no private user history. Existing non-featured case hash links open the
Experiments investigation instead of expanding the public landing selection.
Source clocks, uncertainty, source hashes and partial evidence are unchanged.

## Implementation and validation

- `web/src/App.tsx`: navigation, stable active-console identity, separate saved
  session view, scoped investigation providers and two-case public selection.
- `web/src/Experiments.tsx`: read-only four-dimension filters, pagination and
  descriptive historical metadata. This uses the existing catalog/provider.
- `web/src/style.css`: featured-session controls and catalog layout using existing
  tokens, plus the saved investigation layout. Palette/logo are unchanged.
- `web/src/live.test.tsx`: public-only two-case selection/no API requests, all 26
  experiment availability/pagination/filtering, and mocked local navigation
  preserving the active session/draft while reviewing a closed session.

44 frontend tests passed. Python: 156 discovered, 151 passed and 5 native/SSH
integrations omitted. Both Public Demo and Local Lab builds passed. Browser
inspection checked the two-case landing screen, the separate paginated catalog,
and empty public user history. Screenshots/logs are retained privately under
`artifacts/navigation-20261218-001/`.

No real Gemini call, Windows capture, infrastructure change, commit or push.
Local session persistence/navigation was checked with injected portable test
responses; it is not a new native end-to-end validation. Safari and a complete
responsive visual matrix were not rerun.

## Reproduction

```sh
npm --prefix web test
npm --prefix web run build
npm --prefix web run build:lab
npm --prefix web run preview -- --port 4173
```

Local Lab startup and credential gates remain in
[the public-clone guide](publication-local-setup.md) and
[the local console guide](console-redesign-20261218.md).
