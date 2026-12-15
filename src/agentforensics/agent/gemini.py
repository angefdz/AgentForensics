"""Gemini REST adapter; no environment access or requests during import/setup."""

import copy
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from agentforensics.agent.ollama import NoRedirect


class GeminiModel:
    """Translate the small agent contract to native Gemini function calling."""

    def __init__(self, model: str, api_key: str, timeout: float = 60):
        """Receive an explicitly authorized key; never discover credentials."""
        if not re.fullmatch(r"gemini-[A-Za-z0-9._-]+", model) or not api_key or timeout <= 0:
            raise ValueError("An explicit Gemini model, API key and positive timeout are required")
        self.model = model
        self._api_key = api_key
        self.timeout = timeout
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def _payload(self, messages: list[dict], tools: list[dict]) -> dict:
        """Translate history, keeping opaque signed model parts unchanged."""
        contents = []
        system = []
        for message in messages:
            role = message["role"]
            if role == "system":
                system.append({"text": message["content"]})
                continue
            if role == "assistant":
                role = "model"
                parts = copy.deepcopy(message.get("_gemini_parts", []))
                if not parts:
                    parts = [{"text": message.get("content", "")}]
            elif role == "tool":
                role = "user"
                result = {"name": message["tool_name"], "response": json.loads(message["content"])}
                if message.get("tool_call_id"):
                    result["id"] = message["tool_call_id"]
                parts = [{"functionResponse": result}]
            else:
                parts = [{"text": message["content"]}]
            if contents and contents[-1]["role"] == role:
                contents[-1]["parts"].extend(parts)
            else:
                contents.append({"role": role, "parts": parts})
        declarations = []
        for tool in tools:
            declaration = copy.deepcopy(tool["function"])
            # Gemini's OpenAPI-style parameters do not require this JSON Schema keyword.
            declaration["parameters"].pop("additionalProperties", None)
            if not declaration["parameters"]["properties"]:
                declaration.pop("parameters")
            declarations.append(declaration)
        return {"systemInstruction": {"parts": system}, "contents": contents,
                "tools": [{"functionDeclarations": declarations}],
                "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
                "generationConfig": {"maxOutputTokens": 4096}}

    def _post(self, payload: dict) -> dict:
        """Use HTTPS and an auth header; do not retry quota or transport failures."""
        request = Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "x-goog-api-key": self._api_key},
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read(1_048_577)
        except HTTPError as exc:
            # Do not expose echoed API keys or provider error response bodies.
            code = exc.code
            exc.close()
            raise RuntimeError(f"Gemini HTTP {code}; check access, model and quota") from None
        except URLError:
            raise RuntimeError("Gemini connection failed") from None
        if len(body) > 1_048_576:
            raise ValueError("Gemini response exceeds 1 MiB")
        return json.loads(body)

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """Extract tool calls and final text, rejecting blocked/truncated responses."""
        response = self._post(self._payload(messages, tools))
        candidates = response.get("candidates", [])
        if len(candidates) != 1 or candidates[0].get("finishReason") != "STOP":
            raise RuntimeError("Gemini returned no complete, unblocked candidate")
        parts = candidates[0].get("content", {}).get("parts", [])
        if not parts:
            raise ValueError("Gemini returned empty content")
        calls, text = [], []
        for part in parts:
            if "functionCall" in part:
                function = part["functionCall"]
                call = {"function": {"name": function["name"], "arguments": function.get("args", {})}}
                if function.get("id"):
                    call["id"] = function["id"]
                calls.append(call)
            elif "text" in part and not part.get("thought"):
                text.append(part["text"])
        return {"role": "assistant", "content": "\n".join(text),
                "tool_calls": calls, "_gemini_parts": copy.deepcopy(parts)}
