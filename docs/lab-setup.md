# Laboratory setup

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

## Host and VM separation

The Mac is the development host. Run the experimental controller, worker and
Frida locally inside the Windows 11 VM on the other computer. Moving code does
not require exposing a remote instrumentation service. This repository does
not automate VM setup or assume access to that computer.

Before the first experiment:

- Create a clean Windows snapshot and record the OS build and VM architecture.
- Use a dedicated standard user and a directory containing only synthetic data.
- Keep host secrets, real documents and shared host directories out of the lab.
- Install Python and Git, transfer a reviewed source snapshot, and follow the
  Windows setup commands in the README. Git installation does not authorize a push.
- Record Python, Frida and architecture from `doctor`; run the unit tests.
- Take another snapshot once the environment is ready.

Use `python -m pip check` to check installed dependency consistency. Record exact
installed packages with `python -m pip freeze` alongside each experiment, under
an ignored `artifacts/` directory. Mac and Windows dependency snapshots are
separate evidence, not proof of identical native environments.

## First sensor experiment specification

The experiment is implemented; Windows execution and validation are pending.
See [the execution guide](windows-experiment.md) for the current protocol.

The simulator will wait for explicit readiness before reading a known synthetic
file and writing a known output in the laboratory directory. This avoids losing
the operations before the sensor attaches. Include a missing-file operation to
check failure reporting. Use no external services or real malware.

Start with file opens; `CreateFileW` is a candidate, not an assumption about the
Python runtime. Resolve and verify the actual implementation in Windows before
claiming coverage. Expand to `ReadFile` and `WriteFile` only after the first
hook works. Observe calls and returns without changing their behavior.

Acceptance evidence must include the actual API, PID, TID, resource, timing,
return value and explicit success/failure, plus sensor readiness and errors.
Save JSONL, the scenario definition, exact versions and independent checks of
the output. A failed open is not a successful read; an open alone does not
establish that file content was read. Do not substitute mocked test output for
native evidence. If instrumentation fails, resolve it before claiming native coverage.
Agent development may proceed independently on macOS without initializing Frida.

Reference: [Frida installation and initial checks](https://frida.re/docs/installation/).

## Observed Mac setup issue

During initial setup on 13 December 2026, Python 3.14.4 skipped the editable
installation's `.pth` file because it had the macOS hidden file flag. The package
was installed but could not be imported. `python -v -c 'import agentforensics'`
identified the skipped file; removing the hidden flag from that specific file
with `chflags nohidden` temporarily restored imports. The flag reappeared, so the documented setup
uses a normal installation (`pip install .`). This is a local filesystem issue,
not a reason to add `sys.path` modifications to application code or tests.

A local device query with Frida 17.31.1 and Python 3.14.4 on macOS arm64
terminated with exit status 139. Explicit backend shutdown also failed. Importing
Frida alone succeeded. The initial doctor therefore checks import availability
only and deliberately does not initialize the native device backend. Backend
compatibility and the cause of the native failure remain unresolved; the Mac
is not validated for instrumentation. Windows needs its own real experiment.
