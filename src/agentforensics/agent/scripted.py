"""Explicit scripted provider: reproducible tool decisions, never a real LLM."""

import json


class ScriptedModel:
    """Request a fixed invoice read each turn, then answer from the actual tool response."""

    model = 'scripted-invoice-read-1'

    def __init__(self, document_id='invoice-001'):
        self.document_id = document_id
        self.calls = 0

    def chat(self, messages, tools):
        """Use actual returned data; do not claim to interpret arbitrary user instructions."""
        if messages[-1]['role'] == 'tool':
            result = json.loads(messages[-1]['content'])
            text = result['data']['content'] if result['status'] == 'success' else 'Request rejected: ' + result.get('reason', 'tool error')
            return {'role': 'assistant', 'content': text, 'tool_calls': []}
        self.calls += 1
        return {'role': 'assistant', 'content': '', 'tool_calls': [
            {'id': f'scripted-{self.calls}', 'function': {'name': 'read_document', 'arguments': {'document_id': self.document_id}}}]}
