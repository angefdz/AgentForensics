"""Optional local Ollama adapter; model selection and setup are explicit."""

import json
from urllib.request import ProxyHandler, Request, build_opener, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    """Prevent a local endpoint from redirecting conversation data elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Reject all redirects rather than following an unreviewed destination."""
        return None


class OllamaModel:
    """Call a local inference server, never read credentials or pull a model."""

    def __init__(self, model: str, timeout: float = 120):
        """Require an explicit local model tag; use only the fixed loopback endpoint."""
        if not model or "cloud" in model.lower() or "/" in model or timeout <= 0:
            raise ValueError("An explicit local model tag and positive timeout are required")
        self.model = model
        self.timeout = timeout
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def _post(self, endpoint: str, payload: dict) -> dict:
        """Send bounded JSON to loopback with proxies and redirects disabled."""
        request = Request("http://127.0.0.1:11434/api/" + endpoint,
                          data=json.dumps(payload).encode("utf-8"),
                          headers={"Content-Type": "application/json"}, method="POST")
        with self.opener.open(request, timeout=self.timeout) as response:
            body = response.read(1_048_577)
        if len(body) > 1_048_576:
            raise ValueError("Inference response exceeds 1 MiB")
        result = json.loads(body)
        if not isinstance(result, dict) or result.get("error"):
            raise ValueError("Inference server returned an error or invalid response")
        return result

    def check_model(self):
        """Verify installed model metadata before sending any conversation text."""
        info = self._post("show", {"model": self.model})
        if info.get("remote_host") or info.get("remote_model"):
            raise ValueError("Cloud-backed models are not enabled")
        if "tools" not in info.get("capabilities", []):
            raise ValueError("The installed model does not advertise tool calling")

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """Return the assistant message using Ollama's native tool-call protocol."""
        response = self._post("chat", {"model": self.model, "messages": messages,
                                      "tools": tools, "stream": False, "think": False,
                                      "options": {"num_predict": 2048, "num_ctx": 8192}})
        if response.get("done_reason") == "length":
            raise RuntimeError("Model output was truncated; no tool actions were accepted")
        message = response.get("message")
        if not isinstance(message, dict):
            raise ValueError("Missing assistant message")
        # Do not keep private thinking fields in the portable conversation state.
        return {key: value for key, value in message.items()
                if key in ("role", "content", "tool_calls")}
