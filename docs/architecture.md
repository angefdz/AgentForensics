# Architecture and implementation gates

## Current decision

Use a `src` Python package so installation, rather than the working directory,
determines imports. Add components only when a phase gives them executable
behavior and tests. The diagnostic CLI needs no persistent state. Phase 2 adds `SensorMessages`
for callback health/drain state and `JsonlWriter` for synchronized persistence.
The harmless worker lives in `lab/`; a general tool worker is still deferred. Python controls instrumentation; JavaScript hooks will run inside the
selected laboratory process through Frida.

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
| `agent/` | Adapt a deterministic simulator, then a model's tool calling. |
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
6. Agent: integrate a model behind the same tool interface only after the
   deterministic path works. Add UI and controlled evaluation afterwards.

Do not treat an unobserved event as proof that no operation happened. Record
coverage gaps. Native Python stacks may not identify the responsible Python
library. Hooks provide no guarantee for child processes or uninstrumented APIs.
No experimental performance or detection claims have been measured.

## Phase 2 implementation status

The first worker, sensor and minimal collector are implemented. The worker's
stdin gate is independent of Frida startup. Hooks must install successfully
before GO; completion uses an explicit sensor message barrier before detaching.
See [the experiment guide](windows-experiment.md) for contracts and limitations.
Portable test success is separate from pending Windows native integration.
