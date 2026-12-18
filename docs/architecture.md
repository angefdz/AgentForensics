# Architecture and implementation gates

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

## Current decision

Use a `src` Python package so installation, rather than the working directory,
determines imports. Add components only when a phase gives them executable
behavior and tests. The diagnostic CLI needs no persistent state. Phase 2 adds `SensorMessages`
for callback health/drain state and `JsonlWriter` for synchronized persistence.
Historical experiment workers live in `lab/`; the bounded parameterized read
worker now lives in `worker/`, with SSH orchestration in `remote/` and shared
capture in `sensor/capture.py`. Python controls instrumentation; JavaScript hooks run inside the
selected laboratory process through Frida.

Current remote integration and finite Windows evidence are documented in
[remote execution](remote-agent.md) and its [validation report](remote-validation-20261216.md).
The incremental gates and original phase descriptions below retain their
historical context; the Windows validations supersede their earlier pending
status, without claiming general coverage or a passing V1 clean control.

The supplied planning documents use two naming schemes. This implementation
follows the technical design's responsibilities, nested under `agentforensics`,
and postpones unused directories:

| Planned component | Responsibility |
| --- | --- |
| `worker/` | Execute one known laboratory tool at a time in a separate process. |
| `sensor/` | Manage Frida lifecycle and observational JavaScript hooks. |
| `events/` | Validate and collect evidence with source and sensor health. |
| `security/` | Independently authorize requests before executing tools. |
| `analysis/` | Correlate evidence and apply explicit detection rules. |
| `agent/` | Run real model tool calling behind an injected model interface. |
| `ui/` | Display evidence, uncertainty and alerts. |

An AI model proposes a tool name and structured arguments. Local code performs
the actual operation. Middleware can reject that proposal before execution;
a native sensor can observe selected effects of code that does execute. These
sources answer different questions and must retain their origins.

## Incremental gates

1. Environment: package installs, diagnostics run, unit tests pass on the Mac;
   repeat installation checks on Windows before claiming VM readiness.
2. Sensor: run a harmless file simulator in Windows. Attach before its file
   actions, record the APIs actually used and distinguish success from failure.
   Verify paths, file contents and return values independently. Save real JSONL
   evidence, runtime versions and limitations.
3. Events and worker: establish the evidence schema, lifecycle and sequential
   execution with explicit sensor readiness and disconnect reporting.
4. Middleware: allow and deny deterministic tool requests; denied operations
   must never reach the worker.
5. Analysis: correlate sequential calls using identifiers, PID and intervals.
   Keep ambiguous evidence unassigned; time proximity alone is not causality.
6. Agent: the development order has been revised to advance real conversational
   tool calling on macOS independently of Windows validation. Scripted model
   responses are unit-test doubles only. Add UI and evaluation afterwards.

Do not treat an unobserved event as proof that no operation happened. Record
coverage gaps. Native Python stacks may not identify the responsible Python
library. Hooks provide no guarantee for child processes or uninstrumented APIs.
No general performance or detection-rate claims have been established.

## Phase 2 implementation status

The first worker, sensor and minimal collector are implemented. The worker's
stdin gate is independent of Frida startup. Hooks must install successfully
before GO; completion uses an explicit sensor message barrier before detaching.
See [the experiment guide](windows-experiment.md) for contracts and limitations.
Portable test success is separate from pending Windows native integration.

## Independent conversational agent track

The current development order deliberately permits the macOS agent to advance
while the Windows sensor is unvalidated. See [the agent guide](document-agent.md).
The model boundary, sequential executor and application-generated call IDs
prepare later monitoring and worker integration without implementing those
components now. JsonlWriter is reused, but the native event validator is not:
agent records and native evidence have different schemas and sources.

## E05 worker and explicit sensor windows

The E05 integration now uses a dedicated tool process, not the model process.
The existing application executor records execution boundaries and waits for
sensor marker acknowledgement. Correlation uses ordered sensor windows plus
PID/TID; it does not compare Python and JavaScript timestamps. Native evidence,
application logs and derived analysis remain separate. See
[E05 native correlation](e05-native-correlation.md) for mode comparisons,
Windows commands, function responsibilities and pending validation.

## E06 multisource status

The standalone E06 harness now selects Frida, ETW or both. It reuses owned-worker
capture and explicit windows, starts the existing WPR profile before launch and
decodes offline with the pinned TraceEvent reader. Original sources, common
observations and derived interpretations remain separate. Known positive
operations coexist with opaque/unassociated records; no complete-window or
safe-execution inference is made. Frida's hooks and V1/V2 remain unchanged.
See [the final 15-pilot validation](e06-validation-20261216.md) and
[component responsibilities](e06-multisource.md). The remote agent now has an
explicit versioned multisource capability, with Windows capture and Mac-side
verification/interpretation. The [execution guide](remote-multisource.md) and
[real validation](remote-multisource-validation-20261216.md) describe all three
selections, legacy compatibility, failures and remaining partial coverage.


## Read-only forensic dashboard

The optional `agentforensics.viewer` package projects stored evidence into
`AF_DASHBOARD_VIEW_1`; it imports no capture, model, transport or detector
implementation. A static Public Demo provider and an authenticated loopback
Local Lab provider share the React presentation. They preserve separate source
clocks, candidate links, original references and partial coverage. See
[dashboard architecture and reproduction](dashboard.md).

## Active console boundary

The historical evidence provider remains read-only. The local service can also
own bounded sessions through `viewer.live.SessionManager`, reusing the existing
Agent and RemoteExecutor. This optional execution boundary is enabled explicitly
by the operator; the default portable profile uses ScriptedModel and synthetic
local reads with no native monitoring. Browser commands are fixed JSON operations,
never SSH commands or paths. SSE delivers application stages; Windows native
records remain post-execution evidence and analysis. See
[live console architecture and activation gates](live-monitoring.md).
