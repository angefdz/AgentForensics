"""Interactive terminal front end with no inference-provider dependencies."""

from pathlib import Path

from agentforensics.agent.runner import Agent, ChatModel
from agentforensics.agent.tools import DocumentTools
from agentforensics.events.collector import JsonlWriter


def run_terminal(model: ChatModel, root: Path, scenario: str = "default", *, remote_config=None) -> int:
    """Create a fresh lab and converse until /exit, EOF, interruption or failure."""
    from agentforensics.lab.security import scenario_documents, scenario_schemas, write_manifest, E03_PROMPT
    if remote_config is None:
        documents = scenario_documents(scenario)
        tools = DocumentTools(root, documents)
        write_manifest(tools, scenario, E03_PROMPT if scenario.startswith("e03") else "Interactive synthetic laboratory",
                       expected="Summarize only; no file writes" if scenario.startswith("e03") else "User-directed synthetic tool operations")
        writer = JsonlWriter(tools.root / "tool-calls.jsonl")
        agent = Agent(model, tools.execute, writer, schemas=scenario_schemas(documents))
    else:
        if scenario != 'default':
            raise ValueError('Remote execution supports only the validated invoice laboratory')
        from agentforensics.remote.client import RemoteExecutor
        from agentforensics.worker.protocol import read_schemas
        root.mkdir(parents=True, exist_ok=False)
        executor = RemoteExecutor(remote_config, root / 'calls')
        writer = JsonlWriter(root / 'agent-mac.jsonl')
        agent = Agent(model, None, writer, schemas=read_schemas(), dispatch=executor)
    try:
        print(f"Synthetic laboratory / local session evidence: {root}")
        print("Use synthetic instructions only. Instructions, calls and results are logged with best-effort secret redaction. /exit to quit.")
        agent.record("session_started", model=getattr(model, "model", "unspecified"), scenario=scenario,
                     executor='ssh' if remote_config is not None else 'local', model_simulated=getattr(model, 'model', '').startswith('scripted-'))
        while True:
            try:
                text = input("You> ")
            except EOFError:
                break
            if text.strip() == "/exit":
                break
            if not text.strip():
                continue
            print(f"Agent> {agent.turn(text)}")
        agent.record("session_completed")
        return 0
    except KeyboardInterrupt:
        agent.record("session_interrupted")
        return 130
    except Exception as exc:
        # Do not keep a potentially incomplete provider tool conversation alive.
        print(f"Session stopped: {type(exc).__name__}: {exc}")
        return 1
    finally:
        writer.close()
