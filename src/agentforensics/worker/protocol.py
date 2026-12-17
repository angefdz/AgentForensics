"""Small JSON protocol and trusted contract for the validated E05-compatible read."""

import copy
import json
import sys
from pathlib import PureWindowsPath
from uuid import UUID

from agentforensics.agent.tools import TOOL_SCHEMAS

SCHEMA = "AF_TOOL_REQUEST_1"
CONTRACT = "E05_COMPATIBLE_INVOICE_READ_1"
IDS = ("session_id", "turn_id", "tool_call_id")
MAX_MESSAGE = 65_536


def exchange(message, expected):
    """Publish a worker message and remain blocked until the controller releases it."""
    print(json.dumps(message), flush=True)
    if sys.stdin.readline().strip() != expected:
        raise RuntimeError(f'Expected controller command {expected}')


def decode(text):
    """Reject oversized, duplicate-key, nonfinite or non-object protocol messages."""
    if len(text.encode("utf-8")) > MAX_MESSAGE:
        raise ValueError("Protocol message too large")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    def invalid(value):
        raise ValueError("Nonfinite JSON value")
    value = json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(value, dict):
        raise ValueError("Protocol object required")
    return value


def validate_request(request):
    """Allow only canonical IDs and the validated invoice read, never permissions."""
    required = {"schema", *IDS, "tool", "arguments"}
    if not isinstance(request, dict) or not required <= request.keys() or request.keys() - required - {"provider_call_id"}:
        raise ValueError("Unexpected request fields")
    if request["schema"] != SCHEMA:
        raise ValueError("Unsupported request schema")
    for field in IDS:
        if not isinstance(request[field], str) or str(UUID(request[field])) != request[field]:
            raise ValueError("Canonical UUID required: " + field)
    provider = request.get("provider_call_id")
    if provider is not None and (not isinstance(provider, str) or not 1 <= len(provider) <= 128):
        raise ValueError("Invalid provider call ID")
    if request["tool"] != "read_document" or request["arguments"] != {"document_id": "invoice-001"}:
        raise ValueError("Remote backend supports only the validated invoice-001 read")
    decode(json.dumps(request, allow_nan=False))


def resource_contract(root, request):
    """Derive exact Windows paths from a trusted root, never from model permissions."""
    validate_request(request)
    root = PureWindowsPath(str(root))
    return {"expected_resources": [str(root / 'documents' / 'invoice-001.txt'), str(root / 'auxiliary.txt')],
            "permitted_auxiliary_resources": [str(root), str(root / 'documents'), str(root / 'reports')]}


def check_context(context, request, root):
    """Bind the worker announcement to the original call and trusted contract."""
    for key in (*IDS, "tool", "arguments"):
        if context.get(key) != request[key]:
            raise ValueError("Worker request mismatch: " + key)
    for key, value in resource_contract(root, request).items():
        if context.get(key) != value:
            raise ValueError("Worker resource contract mismatch")


def read_schemas():
    """Advertise only the tool and identifier supported by this remote backend."""
    schema = copy.deepcopy(TOOL_SCHEMAS[1])
    schema['function']['parameters']['properties']['document_id']['enum'] = ['invoice-001']
    return [schema]
