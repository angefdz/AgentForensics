# AgentForensics

AgentForensics is an experimental security observability toolkit for AI agents.
It compares tool-call requests with native operations observed using Frida and
ETW in a Windows 11 laboratory. The sensors provide partial telemetry, not
isolation or complete protection. Real E05 and E06 observations demonstrate
additional file/process visibility; broad coverage and detector specificity
remain unvalidated.

## Current scope

The prototype includes a conversational tool-calling agent, three synthetic
file tools, structured application monitoring, a dedicated instrumentable worker,
a Windows Frida sensor and a conservative correlator. Gemini and optional local
Ollama adapters are separate from tool execution. E05 runs without an LLM.

**Frida now captures real `CreateFileW` operations in Windows.** Validation used
CPython 3.12.10 x64 and Frida 17.31.1. The control captures the invoice and benign
auxiliary activity; the experimental variant adds a successful `decoy.txt` open
that is absent from conventional tool results and linked to its tool-call window.
Worker PID/PPID, executable image, process lifetime and ownership are verified
before attachment, including the Windows virtual-environment launcher case.

The detector is still experimental: the unchanged V1 rule reports 12 benign
`\\.\MountPointManager` device-resource alerts in the control and the same 12
plus one decoy alert in the experimental run. The separate contextual V2 profile
passed its finite validation; V1 retains its historical control failure.
Unexpected operations are not automatically malware.

See the [second Windows validation report](docs/windows-validation-20261215-v2.md)
for real results and limitations, and the [first attempt](docs/windows-validation-20261215.md)
for the preserved failed baseline. Raw local evidence is excluded from Git.

- [Conversational agent](docs/document-agent.md): model setup, terminal use and boundaries.
- [Security experiments](docs/security-experiments.md): synthetic scenarios and application monitoring.
- [E05 native correlation](docs/e05-native-correlation.md): commands, evidence sources and attribution limits.
- [Initial file probe](docs/windows-experiment.md): basic Windows file-open experiment.
- [Initial ETW pilot](docs/etw-pilot-20261216.md): historical WPR capture and
  tracerpt read/write decoding failure, with original evidence preserved.
- [TraceEvent evaluation](docs/traceevent-reader-20261216.md): the same ETL now
  supports two reads and one write; an opaque worker FileIO event remains an
  attribution gap in that historical pilot.
- [E06 final validation](docs/e06-validation-20261216.md): 15 real file/process
  pilots across Frida, ETW and both sources, corrected offline analysis and
  explicit uncertainty; no complete-reconstruction or safe-execution claim.
- [E06 architecture and commands](docs/e06-multisource.md), and the original
  [minimal remote ETW extension](docs/etw-remote-integration-plan.md).
- [Remote multisource execution](docs/remote-multisource.md): explicit Frida,
  ETW or combined monitoring, terminal/Gemini instructions and dashboard data.
  [Real remote validation](docs/remote-multisource-validation-20261216.md) records
  successful scripted calls, the required-reader failure and original regressions.

Development takes place on macOS. Native instrumentation runs locally inside a
Windows VM; it is deliberately not initialized on macOS. No remote Frida server
or LLM/API credentials are needed for E05. A read-only forensic dashboard is available; see [dashboard setup](docs/dashboard.md).

## Setup

Use Python 3.11 or newer. The existing Mac environment uses Python 3.14.4;
the real Windows validation used CPython 3.12.10 x64 and Frida 17.31.1.
Run all commands from the repository root (`Proyecto/` in the current workspace).

macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints/validated-runtime.txt .
python -m agentforensics doctor
python -m unittest discover -s tests -v
```

Windows PowerShell (activation is not required):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints/validated-runtime.txt .
.\.venv\Scripts\python.exe -m agentforensics doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Reinstall with `python -m pip install -c constraints/validated-runtime.txt .` after changing source code.

`agentforensics doctor` is also installed as a console command. It emits JSON
with runtime details, the Frida version and import availability. Exit
code 0 means these installation checks passed; 1 means they did not. The field
`instrumentation_validated` remains false: installation diagnostics do not establish native coverage; consult the
versioned experiment reports for actual observations. A diagnostic may include local paths; review it
before sharing.

Frida is the only runtime dependency. `setuptools` builds the package; tests use
Python's standard-library `unittest`. No LLM SDK, web UI or JavaScript package
manager is needed at this stage. Dependency bounds are in `pyproject.toml`;
they are not an exact reproducibility lock. Record exact versions for each
experiment and create platform-specific dependency snapshots once validated.
The optional `frida-tools` CLI suite is not required by the Python controller.
See the [official Frida installation guide](https://frida.re/docs/installation/).

## Repository guide

| Path | Purpose |
| --- | --- |
| `pyproject.toml` | Package metadata, Python requirement, dependency and CLI entry point. |
| `src/agentforensics/__init__.py` | Declares the importable package. |
| `src/agentforensics/__main__.py` | Delegates `python -m agentforensics` to the CLI. |
| `src/agentforensics/cli.py` | `inspect_environment()` collects diagnostics; `main()` parses arguments, prints JSON and returns an exit status. |
| `tests/test_cli.py` | `DoctorTests` checks success, a missing dependency and a failing import using test doubles; `run_doctor()` captures output. These are not Frida integration tests. |
| `docs/architecture.md` | Component boundaries, implementation order and acceptance gates. |
| `docs/lab-setup.md` | VM preparation and the next instrumentation experiment. |
| `.gitignore` | Excludes environments, credentials, build products and local evidence. |

## Milestones

- Before 18 December 2026: working fellowship prototype; target readiness on 17 December.
- 31 December 2026: diploma delivery with reproducible evaluation and limitations.

The device-resolution mechanism has been investigated. V1 retains its original
device alerts; the separately versioned, opt-in V2 profile has a finite Windows
validation described below. Keep uncorrelated events explicit.

Use synthetic data and harmless simulators only. Do not commit credentials or
raw sensitive logs. Commits and pushes require the repository owner's explicit
authorization.

## E05 native integration and correlation

The conventional worker runs on macOS; native and hybrid modes reject macOS
before importing Frida. Unit tests use labelled synthetic fixtures, while the
Windows reports document real observations separately.

Historical V1 validation status (15 December 2026):

| Check | Result |
| --- | --- |
| Portable suite on macOS | 55 passed; 2 Windows integrations skipped |
| Portable suite on Windows | 55 passed; 2 integrations skipped until explicitly enabled |
| Real Windows file-probe integration | Passed, including a failed missing-file open |
| Explicit E05 conventional/hybrid runs | Both variants completed with identical tool results |
| Real E05 integration acceptance | Failed: benign device-resource alerts in the control |

See [E05 native correlation](docs/e05-native-correlation.md) for execution and
[measured Windows results](docs/windows-validation-20261215-v2.md) for evidence.

## Opt-in contextual policy V2

V2 retains the original V1 sensor/correlator and adds a bounded handle/query/close
profile. Use `e05 --policy v2` to capture compatible evidence and obtain both
`correlation.json` (unchanged V1) and `correlation-v2.json` (V2).

On 16 December 2026, the final snapshot's macOS and Windows portable suites each
passed 71 tests with 3 native integrations skipped. The new native V2 integration
passed, as did the original file probe. In three fresh alternating E05 pairs,
each control had zero V2 alerts and each experimental run had one real decoy.txt
discrepancy. Twelve preflight opens per run remain indeterminate/uncorrelated.
The original V1 E05 integration still fails its clean-control assertion; its
test and alerts have not been weakened or suppressed.

See [policy, code responsibilities and commands](docs/contextual-policy-v2.md)
and [actual results, failed iteration and evidence](docs/windows-contextual-validation-20261216.md).
These are finite results for the pinned laboratory runtime, not universal
false-positive or false-negative guarantees.

## Remote conversational-agent execution

The agent now supports an explicit SSH executor: the model and credentials stay
on the Mac, a fresh verified Windows worker executes each supported read under
Frida, and the Mac verifies and correlates the recovered evidence before
delivering tool data. The first backend supports only the validated synthetic
invoice read; it has no local fallback or automatic retry.

The scripted provider was validated with six real SSH/Windows/Frida calls:
three controls had zero V2 alerts and three side-effect calls each retained one
decoy discrepancy. Model decisions were simulated; native observations were
real. Final portable suites passed 82 tests with 4 integrations skipped on both
Mac and Windows. The original V1 native acceptance still fails and remains
unchanged. This historical Frida-only stage used scripted decisions; the later real Gemini multisource demonstrations are documented below.

See [remote execution, modules and commands](docs/remote-agent.md) and
[measured results, IDs and preserved failures](docs/remote-validation-20261216.md).


## First functional release — 0.1.0

The existing agent now performs real Gemini tool calling through the SSH backend
with combined Frida and ETW capture. In two authorized real conversations, Gemini
requested the synthetic invoice, received the verified Windows result and
summarized it correctly. The side-effect variant produced one decoy-open
discrepancy supported by two sensor observations, not two independent actions.
The control had no observed discrepancy; both runs retain partial coverage and
unknown safety. The dashboard reads stored evidence only. No network sensor or registry sensor is implemented.

- [Current release status and requirements](docs/release-status.md).
- [Real Gemini demonstration](docs/gemini-remote-demo-20261216.md).
- [Public privacy-reduced experimental extracts](results/README.md).
- [Dashboard evidence formats](docs/dashboard-evidence-contract.md).
- [Dependency licenses and redistribution scope](THIRD_PARTY_NOTICES.md).

A public clone includes source, tools, tests, documentation and derived results.
It deliberately excludes original traces, deployment manifests, private SSH
configuration, `.env`, keys, binary dependencies and virtual environments.
Historical commands referencing local `artifacts/` collections require those
private originals; they are not downloadable public example captures. A clean
clone supports portable tests and generating new synthetic experiments, but
native and remote runs require the documented Windows environment and locally
prepared trusted configuration. No infrastructure is provisioned automatically.

AgentForensics source is available under the [MIT license](LICENSE). Third-party
dependencies retain their own licenses; see THIRD_PARTY_NOTICES.md.


## Offline forensic dashboard

The React/TypeScript workbench links user instructions, tool proposals, authorization,
native observations, process ancestry, findings and source evidence. It includes 26
reviewed real-evidence cases, preserving simulated-model labels, historical V1
failures, incomplete E07 attempts and partial coverage.

```sh
npm --prefix web ci
npm --prefix web run build
npm --prefix web run preview -- --port 4173
```

Public Demo is a complete static build with packaged anonymized JSON and no Python
API. Local Lab uses the same components with an optional authenticated loopback
API over explicitly registered private evidence. See [installation, architecture,
privacy and reproduction](docs/dashboard.md) and [validation](docs/dashboard-validation-20261217.md).


## Interactive monitoring console

The interface now opens with **Live Monitoring** in Local Lab and a clearly
labelled **Recorded Session** in Public Demo. Conversation, execution activity
and findings appear side by side. Session History and Experiments retain the
complete historical investigation tools.

The local console defaults to **Portable simulation** using the existing Agent
and ScriptedModel. Real Gemini/Windows execution is separately gated and is not
validated in this console iteration. Application events stream through SSE;
Frida/ETW evidence is recovered after execution and ETW is decoded offline.

See [console setup, timing, security and operator gates](docs/live-monitoring.md)
and [portable/browser validation](docs/live-monitoring-validation-20261217.md).
No Gemini key belongs in the browser or the Windows worker.

The revised console supports independent **Gemini / Scripted Model** and
**Local simulation / Real Windows** selection, with a warm editorial identity.
See [startup, token handling and validation limits](docs/console-redesign-20261218.md).
A configured provider key is not proof of provider availability; local simulation
produces no native Frida/ETW evidence.

For a public clone without private artifacts or infrastructure, follow
[Public Demo and local simulation setup](docs/publication-local-setup.md).
The example local catalog is empty by design. Gemini and remote Windows execution
require explicit local enablement and are not capabilities of the static demo.
