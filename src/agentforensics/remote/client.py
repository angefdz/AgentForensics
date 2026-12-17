"""Mac execution boundary: SSH/SCP, preserved originals, verification and offline analysis."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
import threading
import zipfile

from agentforensics.analysis.correlator import correlate_files
from agentforensics.analysis.contextual import correlate_context_files
from agentforensics.remote.controller import ARTIFACTS
from agentforensics.remote import evidence
from agentforensics.worker.protocol import decode, validate_request, check_context, IDS, CONTRACT, MAX_MESSAGE


class RemoteFailure(RuntimeError):
    """Fatal infrastructure/evidence error; callers must not silently retry or fall back."""

    def __init__(self, phase, message):
        self.phase = phase
        super().__init__(f'{phase}: {message}')


class SSHTransport:
    """Fixed trusted command; the model request is exclusively JSON on stdin."""

    def __init__(self, config):
        self.config = config
        if not re.fullmatch(r'[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+', config['target']):
            raise ValueError('Use an explicit SSH user and target')
        if type(config['port']) is not int or not 1 <= config['port'] <= 65535:
            raise ValueError('Invalid SSH port')
        if not re.fullmatch(r'[A-Za-z0-9_./-]+', config['evidence_prefix']) or '..' in PurePosixPath(config['evidence_prefix']).parts:
            raise ValueError('Invalid trusted evidence prefix')
        if not isinstance(config['command'], str) or not config['command'] or '\n' in config['command'] or '\r' in config['command']:
            raise ValueError('Fixed trusted remote command required')
        self.options = ['-i', str(Path(config['identity_file']).expanduser()), '-o', 'IdentitiesOnly=yes',
                        '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
                        '-o', 'ForwardAgent=no', '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no',
                        '-o', 'ConnectTimeout=15']
        self.env = {k: os.environ[k] for k in ('PATH', 'HOME', 'SSH_AUTH_SOCK', 'LANG', 'LC_CTYPE', 'TMPDIR', 'USER', 'LOGNAME') if k in os.environ}

    def invoke(self, request, directory):
        """Retain stdout/stderr even on timeout; a lost connection means uncertain execution."""
        command = ['ssh', '-T', *self.options, '-p', str(self.config['port']), self.config['target'], self.config['command']]
        with (directory / 'ssh.stdout.json').open('xb') as out, (directory / 'ssh.stderr.log').open('xb') as error:
            try:
                result = subprocess.run(command, input=(json.dumps(request) + '\n').encode('utf-8'),
                                        stdout=out, stderr=error, env=self.env, timeout=self.config.get('timeout', 90))
            except (subprocess.TimeoutExpired, OSError):
                raise RemoteFailure('transport', 'Remote execution state unknown; no retry was attempted') from None
        if result.returncode != 0:
            raise RemoteFailure('transport', 'SSH failed or remote request rejected; inspect retained logs')
        path = directory / 'ssh.stdout.json'
        if path.stat().st_size > MAX_MESSAGE:
            raise RemoteFailure('protocol', 'Oversized remote response')
        return decode(path.read_text(encoding='utf-8'))

    def fetch(self, run_id, destination, directory):
        """Derive a single remote archive path from trusted configuration and a validated UUID."""
        remote = self.config['target'] + ':' + self.config['evidence_prefix'] + '/' + run_id + '/evidence.zip'
        with (directory / 'scp.log').open('xb') as log:
            try:
                result = subprocess.run(['scp', *self.options, '-P', str(self.config['port']), remote, str(destination)],
                                        stdout=log, stderr=subprocess.STDOUT, env=self.env, timeout=self.config.get('timeout', 90))
            except (subprocess.TimeoutExpired, OSError):
                raise RemoteFailure('recovery', 'Evidence recovery failed; remote originals retained') from None
        if result.returncode != 0:
            raise RemoteFailure('recovery', 'SCP failed; no tool result accepted')


def verify_bundle(archive_path, response, request, config, destination):
    """Verify archive/member integrity and exact request/deployment binding before extraction."""
    sensors=evidence.selected(config)
    allowed=evidence.members(ARTIFACTS,sensors)
    if archive_path.stat().st_size > (evidence.ZIP_LIMIT if sensors is not None else 16_777_216) or archive_path.stat().st_size != response['archive_size']:
        raise ValueError('Archive size mismatch/limit')
    if hashlib.sha256(archive_path.read_bytes()).hexdigest() != response['archive_sha256']:
        raise ValueError('Archive hash mismatch')
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        if len(set(names)) != len(names) or set(names) - set(allowed) - {'evidence-manifest.json'}:
            raise ValueError('Unexpected or duplicate archive member')
        if response.get('state') == 'capture_complete' and not set(allowed) <= set(names):
            raise ValueError('Completed capture has missing evidence members')
        if sum(item.file_size for item in archive.infolist()) > (evidence.EXPANDED_LIMIT if sensors is not None else 33_554_432):
            raise ValueError('Expanded archive exceeds limit')
        for item in archive.infolist():
            if (item.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError('Archive symlink forbidden')
        manifest = json.loads(archive.read('evidence-manifest.json'))
        if len({f['path'] for f in manifest['files']}) != len(manifest['files']) or set(names) != {f['path'] for f in manifest['files']} | {'evidence-manifest.json'}:
            raise ValueError('Evidence manifest membership mismatch')
        for item in manifest['files']:
            data = archive.read(item['path'])
            if len(data) != item['size'] or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise ValueError('Evidence member hash mismatch')
        if json.loads(archive.read('request.json')) != request:
            raise ValueError('Archive belongs to a different tool call')
        deployment = json.loads(archive.read('deployment.json'))
        expected_lab = str(PureWindowsPath(config['windows_runs_root']) / request['tool_call_id'] / 'capture' / 'lab')
        if deployment != evidence.deployment(config,request,expected_lab):
            raise ValueError('Deployment or laboratory binding mismatch')
        if hashlib.sha256(archive.read('source-manifest.json')).hexdigest() != config['deployment_sha256']:
            raise ValueError('Archived source manifest differs from deployment')
        destination.mkdir(exist_ok=False)
        archive.extractall(destination)  # Every accepted name is in the constant allowlist.


class RemoteExecutor:
    """Sequential request dispatcher; only verified Windows execution supplies tool data."""

    validate = staticmethod(validate_request)

    def __init__(self, config, root, *, transport=None):
        if config['variant'] not in ('control', 'side-effect') or not re.fullmatch(r'[a-f0-9]{64}', config['deployment_sha256']):
            raise ValueError('Pinned deployment and dependency variant required')
        evidence.selected(config)
        from agentforensics.worker.fixtures import configured
        configured(config)
        self.config, self.root = config, Path(root)
        self.root.mkdir(parents=True, exist_ok=False)
        self.transport = SSHTransport(config) if transport is None else transport
        self.busy = False
        self.lock = threading.Lock()

    def __call__(self, request):
        """Deliver a tool result only after all integrity, association and coverage gates."""
        validate_request(request)
        if not self.lock.acquire(blocking=False):
            raise RemoteFailure('dispatch', 'Concurrent dispatch is not supported')
        directory = self.root / request['tool_call_id']
        self.busy = True
        created = False
        try:
            directory.mkdir(exist_ok=False)
            created = True
            (directory / 'request.json').write_text(json.dumps(request, indent=2), encoding='utf-8')
            response = self.transport.invoke(request, directory)
            (directory / 'response.json').write_text(json.dumps(response, indent=2), encoding='utf-8')
            sensors=evidence.selected(self.config)
            if sensors is not None and (response.get('sensors')!=sensors or response.get('bundle_profile')!=evidence.PROFILE):
                raise RemoteFailure('protocol','Wrong multisource capability')
            if response.get('schema') != (evidence.SCHEMA if sensors is not None else 'AF_TOOL_RESPONSE_1') or response.get('request') != request or response.get('run_id') != request['tool_call_id'] or response.get('deployment_sha256') != self.config['deployment_sha256']:
                raise RemoteFailure('protocol', 'Remote response belongs to another request/deployment')
            archive = directory / 'evidence.zip'
            self.transport.fetch(request['tool_call_id'], archive, directory)
            received = directory / 'received'
            verify_bundle(archive, response, request, self.config, received)
            if response.get('state') != 'capture_complete':
                raise RemoteFailure('instrumentation', 'Remote capture failed; original evidence recovered')
            summary = json.loads((received / 'capture.json').read_text(encoding='utf-8'))
            completed = summary['worker_result']
            if completed.get('request') != request or completed.get('contract_id') != CONTRACT:
                raise RemoteFailure('correspondence', 'Worker result belongs to another request')
            lab = received / 'capture/lab'
            rows = [json.loads(line) for line in (lab / 'tool-calls.jsonl').read_text(encoding='utf-8').splitlines()]
            if not rows or any(any(r.get(k) != request[k] for k in IDS) or r.get('tool') != request['tool'] or r.get('arguments') != request['arguments'] for r in rows):
                raise RemoteFailure('correspondence', 'Execution log contains another call or changed arguments')
            finishes = [r for r in rows if r['kind'] == 'tool_completed']
            if len(finishes) != 1 or finishes[0]['result'] != completed['result']:
                raise RemoteFailure('correspondence', 'Tool result and execution evidence disagree')
            expected_lab = PureWindowsPath(self.config['windows_runs_root']) / request['tool_call_id'] / 'capture' / 'lab'
            check_context(completed['context'], request, expected_lab)
            manifest = json.loads((lab / 'manifest.json').read_text(encoding='utf-8'))
            if manifest.get('request') != request or manifest.get('contract_id') != CONTRACT:
                raise RemoteFailure('correspondence', 'Laboratory manifest belongs to another request')
            check_context({**request, **manifest}, request, expected_lab)
            from agentforensics.worker.fixtures import verify
            verify(lab, manifest, self.config)
            for record in rows:
                if record['kind'] in ('tool_execution_started', 'tool_execution_finished'):
                    check_context(record, request, PureWindowsPath(self.config['windows_runs_root']) / request['tool_call_id'] / 'capture' / 'lab')
            raw = [json.loads(line) for line in (received / 'capture/native.jsonl').read_text(encoding='utf-8').splitlines()]
            if not completed['result'].get('rejected'):
                windows = [r for r in raw if r.get('kind') in ('window_begin', 'window_end')]
                if (sensors is None or 'frida' in sensors) and (len(windows) != 2 or any(r.get('context') != completed['context'] for r in windows)):
                    raise RemoteFailure('correspondence', 'Native windows differ from the announced execution')
                if completed['result'].get('status') == 'success' and completed['result'].get('data') != {
                        'document_id': 'invoice-001', 'content': (lab / 'documents/invoice-001.txt').read_bytes().decode('utf-8')}:
                    raise RemoteFailure('correspondence', 'Tool result differs from the recovered synthetic document')
            if sensors is not None:
                from agentforensics.remote.forensics import verify_and_analyze
                delivered=verify_and_analyze(received,directory,request,self.config,summary,completed,raw)
                (directory/'verified-result.json').write_text(json.dumps(delivered,indent=2),encoding='utf-8')
                return delivered
            v1 = correlate_files(lab / 'tool-calls.jsonl', received / 'capture/native.jsonl', directory / 'correlation-v1.json')
            v2 = correlate_context_files(lab / 'tool-calls.jsonl', received / 'capture/native.jsonl', directory / 'correlation-v2.json')
            if v1['sensor_integrity'] != 'available' or v2['sensor_integrity'] != 'available':
                raise RemoteFailure('instrumentation', 'Sensor integrity insufficient')
            result = completed['result']
            rejected = result.get('rejected') is True
            if not rejected and v2['coverage'] != 'limited_known_opens':
                raise RemoteFailure('coverage', 'Required native coverage insufficient; no verified tool result delivered')
            monitoring = {'state': 'not_applicable_rejected' if rejected else 'complete',
                          'coverage': v2['coverage'], 'sensor_integrity': v2['sensor_integrity'],
                          'policy': v2['policy_version'], 'finding_count': len(v2['alerts']),
                          'findings': [{'rule_id': finding['rule_id'], 'native_event_id': finding['native_event_id']} for finding in v2['alerts']],
                          'run_id': request['tool_call_id']}
            delivered = {**result, 'monitoring': monitoring}
            (directory / 'verified-result.json').write_text(json.dumps(delivered, indent=2), encoding='utf-8')
            return delivered
        except RemoteFailure as exc:
            if created and not (directory / 'failure.json').exists():
                (directory / 'failure.json').write_text(json.dumps({'phase': exc.phase, 'error': str(exc), 'no_retry': True}), encoding='utf-8')
            raise
        except Exception as exc:
            if created and not (directory / 'failure.json').exists():
                (directory / 'failure.json').write_text(json.dumps({'phase': 'evidence', 'error_type': type(exc).__name__, 'no_retry': True}), encoding='utf-8')
            raise RemoteFailure('evidence', 'Evidence verification failed; no tool result accepted') from exc
        finally:
            self.busy = False
            self.lock.release()
