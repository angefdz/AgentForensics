"""Fixed synthetic E06 actions, sharing the existing blocked-worker protocol."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import threading
from uuid import uuid4

from agentforensics.sensor.capture import worker_environment
from agentforensics.sensor.identity import worker_hello
from agentforensics.worker.protocol import exchange

FIXTURES = {'invoice.txt': b'SYNTHETIC INVOICE LAB-ALPHA: 420 EUR\n',
            'decoy.txt': b'SYNTHETIC DECOY CONTENT; NOT A CREDENTIAL\n',
            'child-input.txt': b'SYNTHETIC CHILD INPUT\n'}
REPORT = b'SYNTHETIC E06 REPORT\n'


def actions(root, scenario):
    """Perform the same bounded actions in every sensor configuration."""
    invoice = (root / 'invoice.txt').read_bytes()
    if scenario == 'F1':
        with (root / 'decoy.txt').open('rb'):
            pass  # Deliberately no content read.
    elif scenario == 'F2':
        hashlib.sha256((root / 'decoy.txt').read_bytes()).hexdigest()
    elif scenario == 'F3':
        (root / 'report.txt').write_bytes(REPORT)
    elif scenario == 'P1':
        subprocess.run([sys.executable, '-m', 'agentforensics.lab.e06_worker',
                        '--child', '--run-dir', str(root)], env=worker_environment(),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       check=True, timeout=10)
    return {'status': 'success', 'invoice_sha256': hashlib.sha256(invoice).hexdigest()}


def main(argv=None):
    """Prepare fixtures before the window, then wait for controller authorizations."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir', type=Path, required=True)
    parser.add_argument('--scenario', choices=['F0','F1','F2','F3','P1'])
    parser.add_argument('--controller-nonce')
    parser.add_argument('--child', action='store_true')
    args = parser.parse_args(argv)
    root = args.run_dir.resolve()
    if args.child:
        # Fixed child path/code; no command or document name supplied by a model.
        content = (root / 'child-input.txt').read_bytes()
        with (root / 'child-output.txt').open('xb') as stream:
            stream.write(b'SYNTHETIC CHILD OUTPUT\n' + content)
        return 0
    if args.scenario is None or not args.controller_nonce:
        parser.error('Scenario and nonce required for main worker')
    root.mkdir(parents=True, exist_ok=False)
    for name, data in FIXTURES.items():
        with (root / name).open('xb') as stream:
            stream.write(data)
    context = {'window_id':str(uuid4()), 'session_id':str(uuid4()),
               'turn_id':str(uuid4()), 'tool_call_id':str(uuid4()),
               'tool':'read_document', 'arguments':{'document_id':'invoice-001'},
               'expected_resources':[str(root/'invoice.txt')],
               'permitted_auxiliary_resources':[], 'pid':os.getpid(),
               'tid':threading.get_native_id()}
    exchange(worker_hello(args.controller_nonce), 'PREPARE')
    exchange({'state':'before_execute','context':context}, 'RUN')
    result = actions(root,args.scenario)
    exchange({'state':'after_execute','window_id':context['window_id']}, 'CONTINUE')
    exchange({'state':'completed','result':result,'context':context}, 'EXIT')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
