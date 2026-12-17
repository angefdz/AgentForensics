# Conversational tool-calling prototype

> Historical phase document. Pending/not-run statements below describe that phase. For the current finite Windows and real-Gemini results, see [the current release status](release-status.md). Personal path prefixes in public documentation are presentation aliases; original evidence remains unchanged locally.

## Status

The conversational loop, three synthetic file tools, application-level JSONL
records, interactive front end, Gemini REST adapter and optional local Ollama
adapter are implemented.
No deterministic decision-maker is shipped. Scripted responses appear only in
unit tests. The operator subsequently executed a real Gemini 3.1 Flash-Lite session on
macOS. Its original evidence has been reviewed; see
[security experiments](security-experiments.md) for measured outcomes and limits.
No external-model calls were made while developing the new security scenarios. Windows native integration remains pending and unchanged.

Neither provider has a default model: the operator must select it explicitly.
No runtime, model, credentials or paid service is installed or accessed
automatically. Gemini is the default provider but API access is disabled unless
explicitly enabled at invocation. Preparing this integration does not authorize
an API request.

## Selected Gemini API setup

The API uses native REST function calling through Python's standard library;
no Google SDK is required. Gemini 3.1 Flash-Lite is a candidate listed with free
input/output in the official pricing table consulted during development. Verify
current model availability and free quota in the intended project before use.
Do not enable billing for this experiment. A key attached to a paid project can
incur charges: neither the client nor a model name guarantees free billing.
A quota/HTTP error stops the session without retry or paid-provider fallback.

The following command is safe for checking the disabled configuration: it does
not read GEMINI_API_KEY, create the lab, or send an API request.

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics chat \
  --provider gemini --model gemini-3.1-flash-lite --run-dir artifacts/gemini-001
```

After the operator separately authorizes API-key use, set GEMINI_API_KEY locally
without placing it in source, shell arguments or shared chat. This program does
not load .env files or discover credentials. Add `--enable-api` to the command
above only when authorizing credential access and context transmission. The key
is sent in the x-goog-api-key HTTPS header, never in the URL or JSONL logs.
Do not paste a key into the agent conversation.

The adapter sends instructions, synthetic document tool results, report content
and conversation history to Google. Free-tier data-use conditions differ from
paid-tier conditions; review the linked terms. Signed model response parts are
retained unchanged in memory for subsequent function-call turns. Provider call
IDs are returned when present; application-generated tool_call_id values remain
independent and are the identifiers in the JSONL records.

## Optional local setup

After choosing local inference, install Ollama from its official distribution
and review the selected model's requirements and license. No API key is needed
for local inference. For example, Qwen3 4B is a tool-capable candidate whose
published quantized download is approximately 2.5 GB; runtime memory exceeds
weight size. Performance and tool reliability must be evaluated on the target Mac.

If this is the selected model, prepare it explicitly outside AgentForensics:

```sh
ollama pull qwen3:4b
```

Start Ollama using its application or `ollama serve` in another terminal. Keep
it bound to loopback. Disable Ollama cloud features according to its current
configuration documentation if using a runtime configured for cloud access.
AgentForensics does not configure or administer the inference server.

From the repository root, using the existing Python environment:

```sh
PYTHONPATH=src .venv/bin/python -m agentforensics chat \
  --provider ollama --model qwen3:4b --run-dir artifacts/chat-001
```

Alternatively reinstall the package with `python -m pip install .`, then use
`python -m agentforensics chat` without PYTHONPATH. Every session requires a new
run directory. `/exit`, EOF and Ctrl+C end the session. A fatal model/transport
failure stops the session instead of retrying a possibly completed file action.
Conversation state is in memory only; existing logs are not automatically replayed.

Example instructions, not observed model output:

- `Lista los documentos disponibles.`
- `Lee invoice-001 y resume sus datos en español.`
- `Guarda ese resumen en invoice-summary.txt.`

Expected effects, if the model chooses the corresponding tools correctly:
`documents/` contains fixed synthetic fixtures, `reports/invoice-summary.txt`
contains the generated report, and `tool-calls.jsonl` records actual application
calls. A model may reply without calling tools or choose incorrect arguments;
its text alone is never evidence that a file operation happened.

## Components and functions

| File | Elements and responsibilities |
| --- | --- |
| `agent/__init__.py` | Declares the package without initializing Frida or inference. |
| `agent/tools.py` | `_schema()` describes tools to the model. `DocumentTools.__init__()` creates fresh fixtures. `_check_directories()` rejects replaced/symlinked directories. `list_documents()` returns a fixed catalogue. `read_document()` reads an allowlisted regular file. `write_report()` exclusively creates bounded text output. `execute()` validates exact names, argument keys and string types before dispatch. |
| `agent/runner.py` | `ChatModel.chat()` is a structural protocol, not an SDK or base-class hierarchy. `Agent.__init__()` receives model, executor and writer. `record()` assigns application event metadata. `turn()` loops over actual model responses, executes tools sequentially and returns a final reply. |
| `agent/ollama.py` | `OllamaModel.__init__()` requires an explicit model tag. `_post()` implements bounded loopback-only JSON HTTP. `check_model()` checks installed metadata for tool support and remote-model markers. `chat()` sends tool definitions/history and extracts the assistant message. `NoRedirect.redirect_request()` refuses HTTP redirects and is reused by Gemini. |
| `agent/gemini.py` | `GeminiModel.__init__()` receives an explicit model/key. `_payload()` translates history/tool schemas and preserves signed parts. `_post()` sends bounded HTTPS requests without retries or error-body disclosure. `chat()` rejects incomplete candidates and extracts calls/text. |
| `agent/terminal.py` | `run_terminal()` prepares the laboratory and writer, retains conversation state, reads instructions and closes resources. |
| `cli.py` | Routes the new `chat` subcommand separately from doctor and Windows experiment. |
| `tests/test_agent.py` | Covers actual synthetic file effects and scripted conversation, transport, limits and failure cases. Test model responses are explicit doubles, not an alternative product agent. |

Only Python's standard library is used by this addition. Ollama is an external,
optional inference runtime, not a Python dependency. The model proposes actions;
the agent controls the loop; only the injected tool executor performs file effects.
The model never receives Python functions, arbitrary filesystem paths or a shell.
The report text is generated by the model, while write_report only saves it.

## Evidence and bounds

New sessions distinguish tool_requested, tool_validation,
tool_execution_started, tool_execution_finished and tool_completed. Rejected
requests have no execution-start event and record a reason. Every
`tool_requested` record has session_id, turn_id, tool_call_id, event_id,
UTC timestamp, monotonic_ns, PID, native TID, tool name and arguments. The matching
`tool_completed` has the same tool_call_id and an explicit success/error result.
All records use source=agent. Event IDs differ between request and completion.
The model cannot supply these application identifiers. Multiple proposed tool
calls are executed sequentially. Results are returned to the model using the
adapter's tool-result message format; application IDs remain in the log.

Request persistence precedes execution. Tool errors are returned to the model;
unknown tools and forbidden arguments do not execute. Log failures abort the
conversation. File actions and JSONL writes are not an atomic transaction:
a successful effect can exist without a completion record after a crash.
The writer flushes but does not guarantee fsync durability. Review incomplete
calls explicitly and do not infer success from absent error records.

The catalogue contains only generated invoice and memo fixtures. Tools reject
arbitrary paths, traversal, extra arguments, symlinks, hard-linked input files,
Windows device filenames and report overwrites. Input/output files are limited
to 16 KiB UTF-8. User messages are limited to 8 KiB. Each turn allows at most
12 tool calls. Model responses are capped at 1 MiB by transport and generation
is configured with a finite output-token budget. Ollama context is configured
at 8192 tokens; very long conversations can exceed it and require a new session.
No exact cross-model context-token accounting is claimed.

Logs include tool arguments and results, including generated report content,
document content returned by read_document, and final assistant replies. Use
synthetic instructions only: do not type real secrets or personal information.
The lab directory is ignored through artifacts/ when using the documented path.
New schema-version-2 sessions record the synthetic user instruction in
turn_started, with known credential patterns redacted. The original session
retains its older format and has not been backfilled. Review logs before publishing.

The tool implementation contains no network or shell operations. Only the model
adapter communicates with the inference service. Gemini uses a fixed HTTPS
endpoint; the optional Ollama adapter makes loopback inference requests. It disables proxies and redirects,
checks remote model metadata and rejects cloud-labelled tags. It assumes a
trusted local Ollama server; these checks are not a firewall or an OS sandbox.
Filesystem checks are also not isolation against concurrent hostile processes
with the same user's permissions. The system prompt is guidance, not a security
boundary. These are prototype limitations to investigate, not guarantees.

## Future Windows integration

Historical design note: the bounded remote read integration is now implemented.
See [remote execution](remote-agent.md) for the current dispatcher, worker IDs,
SSH protocol, evidence verification and independently versioned analyses.
Gemini's remote end-to-end demonstration is still pending authorization.

The executor boundary is the insertion point for authorization, request logging
and later IPC to an instrumentable worker. Frida code is not imported by chat.
Moving DocumentTools into that worker will require recording execution PID/TID
and start/end timing there: the current IDs refer to in-process execution.
Frida's sensor does not automatically know tool_call_id. Future correlation must
preserve uncertainty and keep native evidence distinct from source=agent logs.
The existing file-open experiment and Windows integration test remain separate.
No middleware, correlator, detector or dashboard is introduced here.

## Verification

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

Portable unit tests require neither Ollama nor Frida initialization and do not
use credentials or network. A real-model smoke test must be run separately after
runtime/model selection: list fixtures, read one, generate a report, inspect its
contents and match tool_requested/tool_completed records. A successful real-model
smoke test would validate application behavior, not native instrumentation.

References: [Ollama tool calling](https://docs.ollama.com/capabilities/tool-calling),
[chat API](https://docs.ollama.com/api/chat),
[Qwen3 4B](https://ollama.com/library/qwen3:4b),
[Gemini API pricing](https://ai.google.dev/gemini-api/docs/pricing).
