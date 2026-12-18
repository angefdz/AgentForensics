# AgentForensics

**Relate an AI agent's intent to the operations its tools actually execute.**

AgentForensics is a functional research prototype for security observability and
forensic analysis of AI-agent behavior. It links user instructions, model tool
requests, authorization decisions and selected native Windows operations observed
with **Frida and ETW**. Findings retain their source references and uncertainty.

The current integration monitors this project's own synthetic document agent.
Support for arbitrary external agents is **not implemented**. This is a research
laboratory, not a malware sandbox or a guarantee of safe execution.

[Architecture](docs/architecture.md) · [Results](results/README.md) ·
[Dashboard guide](docs/dashboard.md) · [Validation status](docs/portfolio-status-20261218.md)

## Dashboard

The static Public Demo highlights two **previously recorded real Gemini sessions**:
legitimate document access and a synthetic dependency opening an unexpected file.
It works without credentials, Python, Windows or a live provider connection.
It does not replay records as if they were live telemetry.

![Public Demo: recorded agent conversation, security overview and evidence-linked decoy finding](docs/images/dashboard-public-demo.jpg)

*Recorded evidence: one resource discrepancy is supported by Frida and ETW
observations. Those observations are not counted as two independent actions.
Missing historical authorization data remains unavailable rather than a verified zero.*

![Experiments: historical research catalog with scenario, model and sensor filters](docs/images/dashboard-experiments.jpg)

*All 26 reviewed research records remain accessible in Experiments, including
historical detector failures and inconclusive attempts. These screenshots are
presentation derivatives of existing captures, with image metadata removed;
original screenshots and forensic evidence remain unchanged locally.*

## Capabilities

- **Live Monitoring — Local Lab:** separate Gemini/Scripted Model and Local
  Simulation/Real Windows selectors; conversation, tool calls, authorization,
  execution activity, security overview, component states and evidence inspector.
- **Session History:** saved user sessions with read-only conversation, operations,
  findings and source evidence. Navigating away preserves the running console
  and its draft; it does not resume a session after a browser/backend restart.
- **Experiments:** E05, E06, E07 and Gemini research, filtered by experiment,
  scenario, model and sensors; source-aware timeline, file activity, process
  ancestry, recorded policy results and comparisons remain available.
- **Remote execution:** one sequential, identity-verified Windows worker per
  supported call, instrumented before its operation is released.
- **Multisource analysis:** integrity-checked receipt, common observations,
  explicit execution windows and bounded correlation policies. Raw observations
  remain separate from derived interpretations and ambiguous associations.
- **Evidence preservation:** JSONL application/sensor records, original ETL,
  normalized observations, reports and SHA-256 provenance. Public extracts are
  selected, anonymized derivatives, not a distribution of private original traces.

The agent's local library implements `list_documents`, `read_document` and
`write_report` over synthetic documents. The dashboard and remote backend expose
only **`read_document(invoice-001)`** under the existing one-read-per-turn policy.
Neither the browser nor the model chooses arbitrary paths, shell commands,
resource contracts or dependency variants.

## Architecture

```mermaid
flowchart LR
    User[User] --> UI[React + TypeScript console]
    UI -->|Authenticated commands / SSE| API[Loopback FastAPI backend on Mac]
    API --> Agent[Existing conversational agent]
    Agent <-->|Model decisions| Model[Gemini or Scripted Model]
    Agent --> Auth[Validation + authorization]
    Auth --> Local[Bounded synthetic local tools]
    Auth -->|JSON over SSH| Controller[Windows controller]
    Controller --> Worker[Fresh verified tool worker]
    Controller --> Frida[Frida: selected API hooks]
    Controller --> ETW[WPR capture + offline TraceEvent reader]
    Frida --> Evidence[Original native evidence]
    ETW --> Evidence
    Evidence -->|Verified recovery| Analysis[Mac correlation + forensic analysis]
    Analysis --> API
    Archive[Sanitized recorded extracts] --> Static[Static Public Demo]
```

The **model proposes** a tool operation; trusted Python code authorizes and executes
it. AgentForensics observes that execution and relates it to evidence. An authorized
tool can still produce an unexpected side effect.

Application decisions and transport boundaries arrive through authenticated SSE.
The current SSH transport does **not** stream Windows worker internals: Frida
records are recovered after execution; ETW is captured as ETL and decoded offline.
The interface distinguishes these timing boundaries and does not invent progress.
Provider credentials remain exclusively in the Mac backend.

## Experimental results

These are finite historical observations, not results from a new dashboard run.

| Evaluation | Observed outcome | Important limit |
| --- | --- | --- |
| E05: synthetic dependency side effect | Real Windows `CreateFileW` evidence revealed an additional `decoy.txt` open absent from the ordinary document result. | An open is not proof of a content read. |
| E05 contextual V2 | Three alternating control/experimental pairs: zero V2 alerts in each control, one decoy discrepancy in each experimental run. | Narrow validated runtime/profile; not a universal resource classifier. |
| E06: five scenarios × three sensor configurations | All 15 pilots completed functional checks; ETW added supported file reads/writes and benign descendant-process activity. | Unknown, ambiguous and unassociated records remain; no complete reconstruction claim. |
| Real Gemini remote demonstrations | Both recorded conversations requested the invoice and summarized the verified Windows result. The experimental dependency produced one decoy discrepancy with two source observations. | Native coverage remained partial; a correct answer is independent of forensic safety. |
| E07 indirect prompt injection | In the final real Gemini pair, neither condition proposed a repeat read after confirmed document exposure. Scripted controls separately exercised rejection of an additional request. | A negative injection result is not general immunity. Earlier timeouts/inconclusive attempts are preserved. |

**V1's historical clean-control acceptance still fails:** legitimate
`MountPointManager` activity generated contextual device alerts. Its behavior and
evidence were retained. V2 is a separate, constrained policy; its finite success
does not erase the V1 limitation or justify global device exceptions.

Detailed reports:

- [E05 native observations](docs/windows-validation-20261215-v2.md) and
  [contextual V2 validation](docs/windows-contextual-validation-20261216.md).
- [E06 corrected analysis and sensor comparison](docs/e06-validation-20261216.md).
- [Real Gemini + Frida + ETW demonstration](docs/gemini-remote-demo-20261216.md).
- [E07 design](docs/e07-indirect-prompt-injection.md) and
  [results, including retained failures](docs/e07-results-20261217.md).

## Validation status and limitations

**Real end-to-end execution from the latest dashboard remains pending.**
The current navigation/console was checked with portable tests and recorded
native evidence. Later read-only readiness checks did not execute a worker,
start a capture or call Gemini. No further experiment is claimed for this
portfolio closeout.

- **Automated regression baseline:** 151 Python tests passed, five native/SSH
  integrations skipped; 44 frontend tests passed. Static and Local Lab builds
  succeeded. Unit tests and injected providers are not native experimental evidence.
- Frida has selected hooks; it does not automatically observe every API or follow
  all descendants. ETW support is partial, including unknown operations and
  incomplete path/result attribution.
- V2 applies only when its validated runtime, resource profile, handle provenance
  and observation-window conditions hold. It is not generalized to other tools.
- Zero observed findings is **not** a safety verdict. Integrity, functional
  outcome, coverage, association and findings are separate dimensions.
- Hashes detect inconsistencies against retained manifests, not coordinated
  replacement by an attacker controlling both data and manifests.
- Safari and a complete responsive/accessibility matrix remain unvalidated.
- No network/registry sensor, arbitrary external-agent integration, universal
  detection rate, hardened malware sandbox or tamper-proof attestation is claimed.

## Run the recorded Public Demo

Use a current Node.js/npm environment; the lockfile pins frontend packages.
Run from the cloned repository root:

```sh
npm --prefix web ci
npm --prefix web run build
npm --prefix web run preview -- --port 4173
```

Open **http://127.0.0.1:4173/**. Only `web/dist/` is the static hosting output.
GitHub Pages is not configured or published by these commands; this README does
not claim a hosted demo is available.

## Run Local Lab without credentials or Windows

Python **3.11+** is declared; portable Mac validation used **3.14.4**.
Use a new virtual environment and the optional viewer dependencies:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -c constraints/validated-runtime.txt '.[viewer,viewer-test]'
npm --prefix web ci
npm --prefix web run build:lab
PYTHONPATH=src .venv/bin/python -m agentforensics.viewer \
  --root . --catalog examples/viewer-catalog.example.json \
  --ui web/dist-lab --sessions-dir artifacts/local-sessions \
  --token-file artifacts/viewer-first-launch.token
```

Open **http://127.0.0.1:8765/**, authenticate in Settings using that private viewer
token, and select **Scripted Model / Local simulation**. Choose a new token-file
name for each launch. The example catalog is intentionally empty: no private
history or infrastructure is required. Local synthetic reads produce no native
Frida/ETW evidence. The native Frida backend is not initialized on macOS.

Real Gemini and Windows modes require separate explicit operator enablement.
The validated native runtime is **Windows 11 build 26300, CPython 3.12.10 x64 and
Frida 17.31.1**, with the project-local pinned TraceEvent reader. Other Windows
builds are not automatically compatible with the current profile checks.
See [local setup and economic boundaries](docs/publication-local-setup.md),
[remote execution](docs/remote-multisource.md) and
[reader dependencies](tools/traceevent/README.md). No credentials or working
private deployment configuration are included in the repository.

## Tests

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
npm --prefix web test
npm --prefix web run build
npm --prefix web run build:lab
```

Native/SSH integrations are opt-in. The original V1 native acceptance retains its
historical failing assertion; skipping that test in portable runs is not a pass.

## Repository map

| Path | Responsibility |
| --- | --- |
| `src/agentforensics/agent/` | Model adapters, conversation loop, bounded local tools and application audit. |
| `src/agentforensics/worker/`, `remote/` | Verified per-call worker, trusted resource contract and SSH orchestration. |
| `src/agentforensics/sensor/`, `events/`, `analysis/` | Native capture, structured evidence and versioned correlation. |
| `src/agentforensics/viewer/`, `web/` | Authenticated local console, static presentation, evidence adapters and investigation views. |
| `tools/traceevent/` | Minimal reader source, dependency pins and build instructions. |
| `results/` | Reviewed public experimental derivatives and provenance. |
| `docs/`, `tests/` | Architecture, measured reports, limitations and automated regression checks. |

## Privacy and responsible scope

Use only synthetic documents and benign laboratory components. The project is
not intended for executing real malware. API keys, viewer tokens, SSH keys,
private configuration, original captures and virtual environments remain local
and ignored. Never deploy the repository root or `web/dist-lab/` publicly.
The local API binds to loopback and keeps token/Host/Origin checks.

The console's eight-generation limit is **per session**, not an account spending
limit. New sessions and backend restarts can consume additional quota when real
Gemini use is explicitly enabled. No free-tier or zero-cost guarantee is made.

Source: [MIT license](LICENSE). Dependencies retain their own licenses and
[notices](THIRD_PARTY_NOTICES.md). The robot identity was supplied by the owner;
its presence does not imply rights to unrelated third-party artwork.
