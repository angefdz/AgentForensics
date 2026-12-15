"""Portable unit tests; scripted model responses are not LLM experiment results."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from agentforensics.agent.runner import Agent
from agentforensics.agent.tools import DocumentTools
from agentforensics.events.collector import JsonlWriter


def response(name=None, **arguments):
    """Create an explicitly synthetic assistant message for unit testing."""
    return {"role": "assistant", "content": "Done" if name is None else "",
            "tool_calls": [] if name is None else [{"function": {"name": name, "arguments": arguments}}]}


class ToolTests(unittest.TestCase):
    """Exercise actual harmless files in disposable directories."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "run"
        self.tools = DocumentTools(self.root)

    def test_three_tools(self):
        self.assertEqual(len(self.tools.execute("list_documents", {})["documents"]), 2)
        self.assertIn("SYNTHETIC", self.tools.execute("read_document", {"document_id": "invoice-001"})["content"])
        result = self.tools.execute("write_report", {"filename": "report.txt", "content": "Fictional report"})
        self.assertEqual((self.root / result["report"]).read_text(), "Fictional report")
        with self.assertRaises(FileExistsError):
            self.tools.write_report("report.txt", "replace")

    def test_invalid_requests(self):
        for name, args in [("shell", {}), ("list_documents", {"path": "/Users"}),
                           ("read_document", {"document_id": "../../personal"}),
                           ("write_report", {"filename": "../escape.txt", "content": "x"}),
                           ("write_report", {"filename": "CON.txt", "content": "x"}),
                           ("write_report", {"filename": "x.txt", "content": 2})]:
            with self.subTest(name=name, args=args), self.assertRaises(ValueError):
                self.tools.execute(name, args)

    def test_links_and_size(self):
        path = self.tools.documents / "invoice-001.txt"
        path.unlink()
        path.symlink_to(self.tools.documents / "memo-001.txt")
        with self.assertRaises(ValueError):
            self.tools.read_document("invoice-001")
        with self.assertRaises(ValueError):
            self.tools.write_report("large.txt", "x" * 16385)
        with self.assertRaises(FileExistsError):
            DocumentTools(self.root)


class AgentTests(unittest.TestCase):
    """Validate conversations, IDs, errors and limits without any model backend."""

    def test_conversation_logs_and_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = DocumentTools(Path(directory) / "run")
            path = tools.root / "calls.jsonl"
            writer = JsonlWriter(path)
            try:
                model = Mock()
                model.chat.side_effect = [response("list_documents"),
                                          response("read_document", document_id="invoice-001"),
                                          response("write_report", filename="report.txt", content="Synthetic"),
                                          response(), response("read_document", document_id="unknown"), response()]
                agent = Agent(model, tools.execute, writer)
                self.assertEqual(agent.turn("Read the invoice and write a report"), "Done")
                self.assertEqual(agent.turn("Read an unknown document"), "Done")
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                requests = [r for r in rows if r["kind"] == "tool_requested"]
                results = [r for r in rows if r["kind"] == "tool_completed"]
                self.assertEqual(len({r["tool_call_id"] for r in requests}), 4)
                self.assertEqual([r["tool_call_id"] for r in requests], [r["tool_call_id"] for r in results])
                self.assertEqual(results[-1]["result"]["status"], "error")
                self.assertEqual(len({r["turn_id"] for r in requests}), 2)
                self.assertEqual(len({r["session_id"] for r in rows}), 1)
                self.assertTrue(all(r["source"] == "agent" for r in rows))
                self.assertEqual(agent.messages[-2]["role"], "tool")
            finally:
                writer.close()

    def test_budget_and_malformed_calls_do_not_execute(self):
        for message in [response("list_documents"), {"role": "assistant", "tool_calls": [{"function": {"name": "x", "arguments": "bad"}}]}]:
            model, execute, writer = Mock(), Mock(), Mock()
            model.chat.return_value = message
            agent = Agent(model, execute, writer, max_calls=0)
            with self.assertRaises((ValueError, RuntimeError)):
                agent.turn("hello")
            execute.assert_not_called()

    def test_log_failure_prevents_operation(self):
        model, execute, writer = Mock(), Mock(), Mock()
        model.chat.return_value = response("list_documents")
        writer.write.side_effect = [None, OSError("disk full"), None]
        with self.assertRaises(OSError):
            Agent(model, execute, writer).turn("hello")
        execute.assert_not_called()


class TerminalTests(unittest.TestCase):
    """Drive the interactive loop without credentials or network requests."""

    def test_interactive_conversation(self):
        from unittest.mock import patch
        from agentforensics.agent.terminal import run_terminal
        model = Mock()
        model.model = "unit-test-double"
        model.chat.return_value = response()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "run"
            with patch("builtins.input", side_effect=["Hello", "/exit"]), patch("builtins.print"):
                self.assertEqual(run_terminal(model, root), 0)
            rows = [json.loads(line) for line in (root / "tool-calls.jsonl").read_text().splitlines()]
            self.assertEqual(rows[0]["kind"], "session_started")
            self.assertEqual(rows[-1]["kind"], "session_completed")


class AdapterTests(unittest.TestCase):
    """Exercise the local HTTP adapter without sending a network request."""

    def test_chat_request_and_cloud_refusal(self):
        from unittest.mock import patch
        from agentforensics.agent.ollama import OllamaModel
        model = OllamaModel("unit-test-model")
        with patch.object(model, "_post", return_value={"remote_host": "cloud", "capabilities": ["tools"]}):
            with self.assertRaises(ValueError):
                model.check_model()
        with patch.object(model, "_post", return_value={"message": response()}) as post:
            self.assertEqual(model.chat([], []), response())
            payload = post.call_args.args[1]
            self.assertFalse(payload["stream"])
            self.assertFalse(payload["think"])
        with patch.object(model, "_post", return_value={"done_reason": "length", "message": response("write_report", filename="x.txt", content="partial")}):
            with self.assertRaises(RuntimeError):
                model.chat([], [])

    def test_transport_is_loopback_and_bounded(self):
        from unittest.mock import patch
        from agentforensics.agent.ollama import OllamaModel
        model = OllamaModel("unit-test-model")
        handle = Mock()
        handle.__enter__ = Mock(return_value=handle)
        handle.__exit__ = Mock(return_value=False)
        handle.read.return_value = b'{"capabilities":["tools"]}'
        with patch.object(model.opener, "open", return_value=handle) as opened:
            model.check_model()
            self.assertEqual(opened.call_args.args[0].full_url, "http://127.0.0.1:11434/api/show")
            handle.read.assert_called_once_with(1_048_577)

    def test_cli_chat_never_loads_frida(self):
        import sys
        from unittest.mock import patch
        from agentforensics.cli import main
        with patch("agentforensics.agent.ollama.OllamaModel") as model, patch("agentforensics.agent.terminal.run_terminal", return_value=0) as terminal, patch.dict(sys.modules, {"frida": None}):
            self.assertEqual(main(["chat", "--provider", "ollama", "--model", "unit-test-model", "--run-dir", "unused"]), 0)
            model.return_value.check_model.assert_called_once()
            terminal.assert_called_once()


class GeminiTests(unittest.TestCase):
    """Native Gemini protocol tests, with no credential discovery or real requests."""

    def test_function_response_and_signature_roundtrip(self):
        from agentforensics.agent.gemini import GeminiModel
        from agentforensics.agent.tools import TOOL_SCHEMAS
        from unittest.mock import patch
        model = GeminiModel("gemini-unit-test", "test-placeholder")
        parts = [{"functionCall": {"name": "list_documents", "args": {}, "id": "provider-id"}, "thoughtSignature": "test-signature"}]
        provider_response = {"candidates": [{"finishReason": "STOP", "content": {"parts": parts}}]}
        with patch.object(model, "_post", return_value=provider_response):
            message = model.chat([{"role": "user", "content": "List documents"}], TOOL_SCHEMAS)
        self.assertEqual(message["tool_calls"][0]["id"], "provider-id")
        payload = model._payload([{"role": "system", "content": "Lab only"}, {"role": "user", "content": "List"}, message,
                                  {"role": "tool", "tool_name": "list_documents", "tool_call_id": "provider-id", "content": '{"status":"success"}'}], TOOL_SCHEMAS)
        self.assertEqual(payload["contents"][1]["parts"], parts)
        result = payload["contents"][2]["parts"][0]["functionResponse"]
        self.assertEqual(result["id"], "provider-id")
        self.assertEqual(result["response"]["status"], "success")
        self.assertNotIn("additionalProperties", payload["tools"][0]["functionDeclarations"][1]["parameters"])
        self.assertNotIn("test-placeholder", json.dumps(payload))

    def test_reject_partial_or_blocked_output(self):
        from agentforensics.agent.gemini import GeminiModel
        from unittest.mock import patch
        model = GeminiModel("gemini-unit-test", "test-placeholder")
        for data in [{}, {"candidates": [{"finishReason": "MAX_TOKENS"}]}]:
            with patch.object(model, "_post", return_value=data), self.assertRaises(RuntimeError):
                model.chat([], [])

    def test_disabled_cli_does_not_read_key(self):
        from agentforensics.cli import main
        from unittest.mock import patch
        def no_credentials(name, default=None):
            if name == "GEMINI_API_KEY":
                raise AssertionError("Credential access forbidden")
            return default
        with patch("os.environ.get", side_effect=no_credentials), patch("sys.stderr"), patch("agentforensics.agent.terminal.run_terminal") as run:
            self.assertEqual(main(["chat", "--model", "gemini-unit-test", "--run-dir", "unused"]), 1)
            run.assert_not_called()

    def test_https_transport_uses_header_and_sanitizes_errors(self):
        from agentforensics.agent.gemini import GeminiModel
        from unittest.mock import patch
        from urllib.error import HTTPError
        model = GeminiModel("gemini-unit-test", "test-placeholder")
        handle = Mock()
        handle.__enter__ = Mock(return_value=handle)
        handle.__exit__ = Mock(return_value=False)
        handle.read.return_value = b'{}'
        with patch.object(model.opener, "open", return_value=handle) as opened:
            model._post({"contents": []})
            request = opened.call_args.args[0]
            self.assertTrue(request.full_url.startswith("https://generativelanguage.googleapis.com/"))
            self.assertNotIn("test-placeholder", request.full_url)
            self.assertNotIn(b"test-placeholder", request.data)
            self.assertEqual(dict((k.lower(), v) for k, v in request.header_items())["x-goog-api-key"], "test-placeholder")
        with patch.object(model.opener, "open", side_effect=HTTPError("https://example.invalid", 429, "test-placeholder", {}, None)):
            with self.assertRaises(RuntimeError) as raised:
                model._post({})
            self.assertIn("429", str(raised.exception))
            self.assertNotIn("test-placeholder", str(raised.exception))
