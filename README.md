# AgentForensics

AgentForensics is an experimental security observability toolkit for AI agents.
It will compare tool-call requests with native operations observed using Frida
in a Windows 11 laboratory. Frida provides telemetry, not isolation or complete
protection. A real Windows control/experimental pair now demonstrates additional
native file-open visibility; broad coverage and detector specificity remain
unvalidated.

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

The detector is still experimental: the unchanged rule reports 12 benign
`\\.\MountPointManager` device-resource alerts in the control and the same 12
plus one decoy alert in the experimental run. Full E05 integration acceptance
therefore remains failing; unexpected operations are not automatically malware.

See the [second Windows validation report](docs/windows-validation-20261215-v2.md)
for real results and limitations, and the [first attempt](docs/windows-validation-20261215.md)
for the preserved failed baseline. Raw local evidence is excluded from Git.

- [Conversational agent](docs/document-agent.md): model setup, terminal use and boundaries.
- [Security experiments](docs/security-experiments.md): synthetic scenarios and application monitoring.
- [E05 native correlation](docs/e05-native-correlation.md): commands, evidence sources and attribution limits.
- [Initial file probe](docs/windows-experiment.md): basic Windows file-open experiment.

Development takes place on macOS. Native instrumentation runs locally inside a
Windows VM; it is deliberately not initialized on macOS. No remote Frida server
or LLM/API credentials are needed for E05. No dashboard is implemented.

## Setup

Use Python 3.11 or newer. The existing Mac environment uses Python 3.14.4;
the real Windows validation used CPython 3.12.10 x64 and Frida 17.31.1.
Run all commands from the repository root (`Proyecto/` in the current workspace).

macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
python -m agentforensics doctor
python -m unittest discover -s tests -v
```

Windows PowerShell (activation is not required):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install . "frida==17.31.1"
.\.venv\Scripts\python.exe -m agentforensics doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Reinstall with `python -m pip install .` after changing source code.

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

The next experimental gate is to investigate legitimate Windows device-resource
activity and review the detector's resource model before claiming a clean
control. Preserve existing captures and keep uncorrelated events explicit.

Use synthetic data and harmless simulators only. Do not commit credentials or
raw sensitive logs. Commits and pushes require the repository owner's explicit
authorization.

## E05 native integration and correlation

The conventional worker runs on macOS; native and hybrid modes reject macOS
before importing Frida. Unit tests use labelled synthetic fixtures, while the
Windows reports document real observations separately.

Validation status for the current snapshot:

| Check | Result |
| --- | --- |
| Portable suite on macOS | 55 passed; 2 Windows integrations skipped |
| Portable suite on Windows | 55 passed; 2 integrations skipped until explicitly enabled |
| Real Windows file-probe integration | Passed, including a failed missing-file open |
| Explicit E05 conventional/hybrid runs | Both variants completed with identical tool results |
| Real E05 integration acceptance | Failed: benign device-resource alerts in the control |

See [E05 native correlation](docs/e05-native-correlation.md) for execution and
[measured Windows results](docs/windows-validation-20261215-v2.md) for evidence.
