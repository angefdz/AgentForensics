# Remote agent execution: minimal SSH integration

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

This document describes the preserved legacy Frida protocol. Explicit Frida,
ETW and combined selection is now implemented through a separate versioned
capability; see [multisource execution](remote-multisource.md) and its
[real validation](remote-multisource-validation-20261216.md). Legacy configs
without `sensors` keep the behavior documented below.

## Scope

The Mac hosts the conversational Agent, ChatModel adapter, provider credentials,
SSH client and offline analysis. Windows hosts the fixed controller entry point,
one owned worker per request and the existing Frida sensor. No Frida backend is
initialized on macOS. No new hooks, Python dependencies or network service are
introduced. Agent decisions can be scripted while tool execution and Windows
instrumentation remain real.

The remote backend deliberately supports only `read_document(invoice-001)` with
contract `E05_COMPATIBLE_INVOICE_READ_1`: the original synthetic invoice, explicit
auxiliary open and directory checks. This is a callable agent execution backend,
not a wrapper that silently discards model requests and runs the fixed E05 CLI.
It accepts the agent's request and original IDs. Unsupported tools/identifiers
are rejected, with no silent local fallback. Stateful reports and other tool
contracts are deferred. V2 conditions and both sensor scripts remain unchanged.

## Execution and trust boundaries

1. Agent creates session/turn/call IDs and gets an assistant tool proposal.
2. Its injected dispatcher validates the complete bounded request. Invalid tool
   arguments produce Mac rejection records without SSH or worker execution.
3. SSH launches a fixed, operator-configured project command. Only the JSON
   request is sent on stdin. Tool arguments never appear in that command.
4. The Windows entry point verifies the pinned source manifest and creates a
   new UUID-named run directory exclusively. Existing IDs cannot be replayed
   into an old directory. Dependency variant, root and contract are trusted
   deployment configuration, never model arguments.
5. Shared capture launches the parameterized worker with a fresh nonce and
   independently verifies its actual Windows process identity. It loads the
   unchanged V2 sensor and requires readiness before PREPARE.
6. The worker's independent preflight validation uses unchanged DocumentTools
   checks. Its execution-start handshake blocks until the controller opens and
   acknowledges the native window, then sends RUN.
7. Auxiliary/dependency work executes in that worker. The end handshake closes
   and acknowledges the window before final completion and sensor cleanup.
8. Windows packages original logs, synthetic fixtures, request, deployment and
   result with per-member SHA-256 hashes. The SSH response binds the archive
   digest to the original request and deployment.
9. Mac derives the SCP path from trusted configuration and the validated UUID,
   verifies size, archive/member hashes, membership, source manifest, deployment,
   Windows lab root, request, execution records, native windows and returned data.
10. Mac runs unchanged V1 and V2 over the recovered Windows records. A successful
    tool result is delivered only with adequate integrity and known-open coverage.
    The tool message keeps the original provider call ID; internal UUIDs remain
    independent of provider identifiers and signed Gemini parts stay on the Mac.

The worker receives only the runtime environment allowlist. The SSH/SCP client
also receives an explicit local environment allowlist; model credentials are
not inherited by these subprocesses. Agent forwarding and interactive/password
authentication are disabled in client options; host-key checking remains strict.
No SSH server or network configuration is changed.

## Protocol and evidence

`AF_TOOL_REQUEST_1` contains schema, session_id, turn_id, tool_call_id, tool,
arguments and an optional bounded provider_call_id. Internal IDs are canonical
UUIDs. Duplicate JSON keys, nonfinite values, oversized messages and unexpected
fields, including permissions or variant, are rejected.

`AF_TOOL_RESPONSE_1` contains the exact original request, run_id (the internal
tool_call_id), deployment digest, capture state, archive digest and size.
stdout is reserved for that JSON object; stderr is preserved independently.

Each Mac call directory contains:

| File | Meaning |
| --- | --- |
| request.json / response.json | Original application request and remote protocol response |
| ssh.stdout.json / ssh.stderr.log / scp.log | Original transport outputs |
| evidence.zip / received/ | Verified remote archive and extracted originals |
| correlation-v1.json / correlation-v2.json | Separate Mac-derived analyses |
| verified-result.json | Result accepted after evidence verification |
| failure.json | Fatal failure phase; originals remain available and no retry is attempted |

Windows originals inside received/ include request/deployment/source manifests,
capture.json, native.jsonl, native projection, worker stderr, worker application
JSONL, fixture manifest and synthetic files. ZIP members must belong to a fixed
allowlist; duplicates, symlinks, extra paths, missing completed-capture members
and oversized archives are rejected before extraction.

`agent-mac.jsonl` is intent/dispatch/result evidence, with the actual Mac PID/TID.
`received/capture/lab/tool-calls.jsonl` is execution evidence, with the actual
Windows worker PID/TID. The latter is the correlator input. Neither clock is
compared against the other for attribution. No Mac execution-start event is
fabricated to represent Windows execution.

Delivered results preserve the tool's status/data and add monitoring state,
coverage, integrity, policy, run_id and associated finding references. The current
`finding_count` field counts correlated V2 alerts, not every unattributed review
finding. The full V2 report retains indeterminate/unassigned observations; zero
associated alerts never means universal safety.

File contents are compared to recovered UTF-8 bytes without universal-newline
conversion. Windows CRLF is preserved in the actual tool response.

## Failure behavior

- Invalid requests: validation rejection, no remote tool execution.
- Identity/hook/readiness failure: RUN is not released; partial originals persist.
- Worker validation rejection: no execution window; explicit rejected result,
  with monitoring not_applicable_rejected rather than a clean security result.
- Executed tool failure: original structured error remains separate from capture
  state. Inadequate coverage/integrity prevents a verified success response.
- Sensor loss, foreign IDs/contracts, mismatched data or corrupt/incomplete
  evidence: fatal error; no result is accepted as verified.
- Lost SSH after dispatch: execution state is uncertain. No automatic retry or
  fallback occurs. Inspect/recover that UUID's remote run before any new action.
- Capture failure with an available archive: recover originals first, then fail.

Sequential dispatch is enforced by a local lock; each call uses a fresh process.
The first backend is read-only and uses a fresh synthetic lab each time. It does
not provide a persistent cross-call filesystem or distributed exactly-once
execution guarantees. Exclusive directories reject ordinary duplicate IDs.

## Implementation responsibilities

| Module | Functions/classes and purpose |
| --- | --- |
| sensor/capture.py | `capture_tool()` owns launch, process verification, sensor lifecycle, handshakes and capture. `WindowMessages` validates stream order/health and acknowledges boundaries. `worker_environment()` restricts inherited variables. |
| sensor/e05.py | `run_e05()` preserves the original fixed experiment and its V1/V2 reports over shared capture. Existing test assertions remain; only mock target paths moved with implementation. |
| worker/protocol.py | `decode()` bounds/parses strict JSON; `validate_request()` limits IDs/tool/arguments; `resource_contract()` derives trusted paths; `check_context()` compares announced IDs/contracts; `read_schemas()` advertises the supported read; `exchange()` implements the existing blocking pipe handshake. |
| worker/tool.py | `run_worker()` creates the harmless fixtures, executes the requested read through the unchanged dependency/tools and records Windows events. `main()` receives the bounded JSON request on the owned stdin. |
| remote/controller.py | `verify_source()` verifies deployment bytes; `compatible_runtime()` gates the pinned runtime; `handle_request()` controls one call; `bundle()` packages only known artifacts; `write_json()` exclusively creates records; `main()` is the fixed SSH entry point. |
| remote/client.py | `SSHTransport.invoke()/fetch()` handle fixed-command SSH/SCP and retained logs. `verify_bundle()` checks integrity and deployment/call binding. `RemoteExecutor` enforces sequential dispatch, verifies original execution/window/result correspondence and performs Mac analysis. `RemoteFailure` identifies fatal phase without fallback/retry. |
| agent/audit.py | `record_event()` shares application evidence formatting without constructing a model-less Agent in the new worker. `execute_observed()` retains the validation/execution boundary. |
| agent/runner.py | Optional complete-request dispatch preserves IDs and provider response association; the existing local executor path remains available explicitly. |
| agent/scripted.py | `ScriptedModel.chat()` requests a fixed invoice read and answers from the real tool result. It does not interpret arbitrary natural language and is not an LLM. |
| agent/terminal.py / cli.py | Explicit local/SSH executor selection and scripted/Gemini/Ollama provider selection; remote mode does not construct local document tools. Gemini activation still requires its separate explicit API option and credentials. |

## Reproduction on the validated deployment

Portable tests require no SSH, inference or native Frida backend:

```bash
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

The actual validation saved trusted Mac configs in the ignored artifact directory.
They reference the local SSH identity path only; the private key is never copied.
Use a NEW session directory:

```bash
PYTHONPATH=src .venv/bin/python -m agentforensics chat \
  --provider scripted --model scripted-invoice-read-1 \
  --executor ssh \
  --remote-config artifacts/remote-integration-20261216-002/mac-control.json \
  --run-dir artifacts/new-remote-control-session
```

Enter `Lee el documento sintético invoice-001.` and then `/exit`. The scripted
provider always requests the fixed synthetic invoice, regardless of phrasing.
For the harmless side effect use mac-side-effect.json and another new directory.
Do not pass --enable-api or select Gemini in this validation phase.

The configs are deployment-specific: target, port, local identity_file, fixed
command, evidence_prefix, windows_runs_root, variant, deployment_sha256, timeout.
Only Windows runtime/configuration files and explicit source/test files are
transferred. launch.py pins the source import path. A changed deployment requires
a new source manifest/hash and a fresh deployment directory; never edit an old
experimental snapshot to bypass source verification.

Opt-in real Mac-to-Windows integration, with another NEW evidence root:

```bash
PYTHONPATH=src \
AGENTFORENSICS_SSH_INTEGRATION=1 \
AGENTFORENSICS_SSH_CONTROL_CONFIG=artifacts/remote-integration-20261216-002/mac-control.json \
AGENTFORENSICS_SSH_SIDE_CONFIG=artifacts/remote-integration-20261216-002/mac-side-effect.json \
AGENTFORENSICS_SSH_EVIDENCE_ROOT=artifacts/new-ssh-integration \
.venv/bin/python -m unittest discover -s tests -p test_ssh_integration.py -v
```

Windows E05 regressions retain the existing explicit native-integration opt-in.
The legacy V1 clean-control test still fails on its original device alerts;
this is not suppressed or relabelled by the new integration.

## Remaining limits

The laboratory and remote host are trusted development infrastructure, not an
adversarial sandbox. SSH and hashes protect transport/binding; they are not
attestation against a compromised Windows host. Source manifests do not prove
all runtime memory behavior. Instrumentation and classification retain all V2
scope limitations. No child/background-process or arbitrary syscall coverage
is claimed.

Synchronous Frida attach/load/RPC still lack an independent hard watchdog. The
SSH deadline limits the Mac wait, not guaranteed remote process termination.
Ordinary controller cleanup targets only its owned worker; a stalled backend or
lost connection may require manual recovery. No resumption, automatic retry,
background service, new hooks, dashboard or persistent multi-tool workspace is
introduced. Gemini integration uses the same dispatch boundary but its real
end-to-end demonstration remains unexecuted and requires authorization.
