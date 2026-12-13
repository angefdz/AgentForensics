# AgentForensics

AgentForensics is an experimental security observability toolkit for AI agents.
It will compare tool-call requests with native operations observed using Frida
in a Windows 11 laboratory. Frida provides telemetry, not isolation or complete
protection. The research hypothesis has not yet been evaluated.

## Current scope

Phase 1 provides packaging and import diagnostics. Phase 2 adds a harmless
file-operation worker, a Windows Frida controller, one observational file-open
hook, structured JSONL evidence, portable unit tests and an opt-in Windows
integration test. Native Windows coverage remains unvalidated. No agent,
policy engine, UI or detection engine is implemented.

See [the Windows experiment guide](docs/windows-experiment.md) for execution,
synchronization, event semantics and a function-by-function implementation map.

Development takes place on macOS. Instrumentation experiments will run locally
inside a Windows 11 VM on another computer. A successful Mac diagnostic does
not validate Windows instrumentation. No remote Frida service is required.

## Setup

Use Python 3.11 or newer. The existing Mac environment uses Python 3.14.4;
compatibility with the Windows runtime must be checked independently.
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
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m agentforensics doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Reinstall with `python -m pip install .` after changing source code.

`agentforensics doctor` is also installed as a console command. It emits JSON
with runtime details, the Frida version and import availability. Exit
code 0 means these installation checks passed; 1 means they did not. The field
`instrumentation_validated` remains false: only a separate controlled experiment
can establish hook coverage. A diagnostic may include local paths; review it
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

The next gate is to execute the implemented file-operation simulator and Frida
file sensor on Windows and review real native evidence. Only after the observed API and its return value match independently
verified effects should tool-call monitoring and an AI agent be added.

Use synthetic data and harmless simulators only. Do not commit credentials or
raw sensitive logs. Commits and pushes require the repository owner's explicit
authorization.
