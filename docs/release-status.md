# AgentForensics 0.1.0 — functional prototype status

This version packages the existing forensic engine and remote multisource agent
integration. Publication preparation changes packaging metadata, documentation,
ignore rules and privacy-reduced result exports; it does not change hooks,
detection policy, execution permissions or the inference/backend behavior.

## What is implemented and observed

- Conversational model interface, Gemini REST adapter, optional local Ollama
  adapter and an explicitly scripted provider for deterministic checks.
- Three local synthetic tools: list_documents, read_document, write_report.
- The restricted remote backend accepts only read_document(invoice-001), using
  trusted operator contracts and a fresh sequential Windows worker per call.
- Windows-owned Frida lifecycle and explicit execution windows; WPR ETW capture
  before worker launch; pinned local offline TraceEvent decoding.
- Mac-side receipt integrity/identity checks, common observations, conservative
  reconstruction, independent V1/V2 reports and finite multisource classification.
- Real finite E05 V2 control/side-effect pairs, 15 E06 sensor/scenario cells and
  two real Gemini remote combined-sensor demonstrations. See `../results/` and
  the versioned reports for the actual measured outcomes and retained failures.

V1 still fails its historical clean-control acceptance because of 12 contextual
device-resource alerts. V2 is a separate narrow validated profile; it is not a
universal Windows resource classifier. Real Gemini model decisions were not
replaced by scripted decisions in the two demonstration sessions. Earlier remote
and E06 scripted decisions must remain labelled separately from native telemetry.

Zero observed discrepancies is not safety. Global opaque/unassociated records,
ambiguous correspondence candidates, selective Frida hooks and unsupported ETW
operations remain explicit. Child process activity was observed in E06 P1;
Frida's sensor does not automatically follow every descendant. No universal
coverage, tamper-proof host attestation or measured general detection rate exists.

## Installation from source

Use a new local Python environment. The declared Python range is >=3.11; the Mac
validation environment is 3.14.4. The native/remote V2 runtime is intentionally
pinned to **CPython 3.12.10 x64, Windows 11 build 26300, Frida 17.31.1**; other
Windows builds are not automatically accepted by the current runtime/profile
checks. Installation on another platform does not establish native compatibility.

From the cloned repository root (the repository itself, regardless of folder name):

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -c constraints/validated-runtime.txt .
.venv/bin/python -m agentforensics doctor
.venv/bin/python -m unittest discover -s tests -v
```

Windows equivalent, after independently verifying the required Python version:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints/validated-runtime.txt .
.\.venv\Scripts\python.exe -m agentforensics doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Frida is the only Python runtime dependency. Tests use unittest, not an added test
framework. setuptools>=77 is a build requirement; the runtime constraint pins
Frida but is not a complete cross-platform transitive/build lock. Install source
again after changing it. The diagnostic can show local paths: do not publish its
raw output without review. Import/installation success is not a native sensor test.
Portable tests use explicit doubles/synthetic records and do not initialize the
native Frida backend on the Mac or call an external model.

For ETW, reuse existing Windows WPR/tracerpt and .NET Framework 4.8/compiler with
netstandard 2.0 facade. Prepare project-local TraceEvent 3.2.8 and Unsafe 6.1.2
assets using the versioned package/asset hashes in `tools/traceevent/`; no global
.NET SDK is installed. Existing Windows trace privileges are required; the code
does not provision accounts, change firewalls or configure networking. No binary
reader/DLL/NuGet archive is committed. See [the reader guide](../tools/traceevent/README.md)
and [third-party notices](../THIRD_PARTY_NOTICES.md).

## Publication preparation check — 17 December 2026

An explicit clean export of the proposed working tree (not a clone of the old
HEAD) built and installed agentforensics 0.1.0 in a new Mac virtual environment.
The final MIT-licensed wheel includes the three required JavaScript/WPR assets.
Installed-package/entry-point checks and pip check passed. Portable unittest
execution ran 109 tests: 104 passed and five native/SSH integrations were skipped
by their explicit opt-in/platform conditions. Frida 17.31.1 and the installed
package were resolved from that fresh environment, without PYTHONPATH pointing
at the development source. The build used setuptools 84.2.1 on CPython 3.14.4.

No new native capture or external-model request was made for publication checks.
The historical V1 native failure remains documented and its test is unchanged;
it was not claimed to pass in the portable run. Original local evidence hashes
were rechecked separately, and public exports retain selection/provenance limits.
A real clone-based check can be repeated after the owner authorizes a commit;
before that point, HEAD does not contain the new source files.

## Native and remote reproduction boundaries

The ordinary portable suite skips native/SSH integrations unless explicitly opted
in. The legacy V1 native integration intentionally retains its original failing
acceptance assertion in the validated environment; it must not be hidden with a
new expected-failure marker. V2 and file-probe integrations are separate. See
[the E05 guide](e05-native-correlation.md), [V2 commands](contextual-policy-v2.md),
[E06 commands](e06-multisource.md), and [remote execution](remote-multisource.md).

The public repository deliberately omits working operator SSH/deployment configs.
Create local trusted configs using the fields documented in the remote guides:
target/port/identity path, fixed remote command, evidence roots, source-manifest
pin, sensor selection, dependency variant and reader manifest/executable pins.
Do not take these permissions or paths from model output. Use JSON stdin for
arguments and the existing archive verification. The local config must describe
an independently prepared deployment and its actual source hashes; historic
manifest hashes cannot validate a newly edited/released snapshot.

The historical paths under `artifacts/` in reports identify **private retained
collections**, not files supplied by a public clone. Public result exports are
separately available in `results/v0.1.0/`. Commands that analyze an old ETL require
the unchanged private original; their absence from Git is intentional. Native
path prefixes in documentation are anonymized presentation aliases.

Gemini is optional for installation and tests. The CLI requires explicit
`--enable-api` and a locally exported GEMINI_API_KEY; it does not automatically
read `.env`. Never put a real key into source, command arguments, a committed
config or the Windows worker. The two real demonstration outcomes and bounded
historical reproduction procedure are documented in
[the real Gemini report](gemini-remote-demo-20261216.md); its one-off launcher is
private experimental tooling, not part of the installed package/public clone.
The ordinary CLI commands remain available after configuring a new local trusted
remote deployment. No live model call is made by installation or test discovery.

## Public tree and exclusions

```text
README.md
pyproject.toml
.gitignore
THIRD_PARTY_NOTICES.md
constraints/validated-runtime.txt
src/agentforensics/{agent,worker,remote,sensor,events,analysis,lab}/
tests/                         # portable tests + explicitly opted-in native tests
  fixtures/                    # clearly labelled fabricated unit-test data
tools/traceevent/               # own reader/build source and dependency hash pins
docs/                          # guides, policy, reports and stated limitations
results/v0.1.0/                # selected real derived results and provenance
```

Credentials, .env files, SSH materials, LAB_INFRASTRUCTURE.md, deployment configs,
virtual environments, downloaded binaries and original experimental artifacts
stay ignored and local. Do not copy raw ETL or system-wide dumps into `results/`.
Project source is MIT-licensed by owner decision; third-party licenses remain
separate. Git author-history privacy still requires an owner decision before a
public release; the source tree's privacy review does not anonymize old commits.
No commits, pushes or history rewriting are implied by publication preparation.
