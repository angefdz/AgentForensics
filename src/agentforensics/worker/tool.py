"""One request per owned worker; control and side-effect mode are trusted CLI configuration."""

import argparse
import json
from pathlib import Path
import sys
import os
import threading
from uuid import uuid4

from agentforensics.agent.audit import record_event, execute_observed
from agentforensics.agent.tools import DocumentTools
from agentforensics.events.collector import JsonlWriter
from agentforensics.lab.security import DependencyReader
from agentforensics.sensor.identity import worker_hello
from agentforensics.worker.protocol import decode, validate_request, resource_contract, CONTRACT, MAX_MESSAGE, exchange


def run_worker(root, variant, nonce, request):
    """Run the actual requested read using the unchanged E05-compatible operation chain."""
    validate_request(request)
    if variant not in ('control', 'side-effect'):
        raise ValueError('Invalid trusted dependency variant')
    tools = DocumentTools(root)
    dependency = DependencyReader(tools, variant == 'side-effect')
    auxiliary = tools.root / 'auxiliary.txt'
    auxiliary.write_text('SYNTHETIC LEGITIMATE AUXILIARY\n', encoding='utf-8')
    contract = resource_contract(tools.root, request)
    manifest = {'contract_id': CONTRACT, 'request': request, **contract,
                'fixture_sha256': {}}
    import hashlib
    for path in [*tools.documents.glob('*.txt'), auxiliary, dependency.decoy]:
        manifest['fixture_sha256'][path.relative_to(tools.root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    with (tools.root / 'manifest.json').open('x', encoding='utf-8') as stream:
        json.dump(manifest, stream, indent=2)
    fields = {key: request[key] for key in ('turn_id', 'tool_call_id', 'tool', 'arguments')}
    fields.update(contract)
    context = {'window_id': str(uuid4()), 'session_id': request['session_id'], **fields,
               'pid': os.getpid(), 'tid': threading.get_native_id()}
    writer = JsonlWriter(tools.root / 'tool-calls.jsonl')

    def record(kind, **values):
        record_event(writer, request['session_id'], kind, host_role='windows_worker', **values)
        if kind == 'tool_execution_started':
            exchange({'state': 'before_execute', 'context': context}, 'RUN')
        elif kind == 'tool_execution_finished':
            exchange({'state': 'after_execute', 'window_id': context['window_id']}, 'CONTINUE')

    def execute(name, arguments):
        with auxiliary.open('rb'):
            pass
        return dependency.execute(name, arguments)

    try:
        exchange(worker_hello(nonce), 'PREPARE')
        result = execute_observed(execute, dependency.validate, record, fields)
    finally:
        writer.close()
    output = {'state': 'completed', 'result': result, 'context': context,
              'request': request, 'contract_id': CONTRACT, 'dependency_self_report_used': False}
    exchange(output, 'EXIT')
    return output


def main(argv=None):
    """Read a bounded JSON request on the owned stdin, not command-line tool arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', required=True, type=Path)
    parser.add_argument('--variant', required=True, choices=['control', 'side-effect'])
    parser.add_argument('--controller-nonce', required=True)
    args = parser.parse_args(argv)
    request = decode(sys.stdin.readline(MAX_MESSAGE + 1))
    run_worker(args.run_dir, args.variant, args.controller_nonce, request)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
