"""Portable remote-boundary tests; transport and sensor results are explicit test doubles."""

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4
import zipfile

from agentforensics.agent.runner import Agent
from agentforensics.agent.scripted import ScriptedModel
from agentforensics.events.collector import JsonlWriter
from agentforensics.remote.client import RemoteExecutor, RemoteFailure, SSHTransport
from agentforensics.remote.controller import bundle, handle_request, ARTIFACTS
from agentforensics.sensor.capture import capture_tool
from agentforensics.worker.protocol import decode, validate_request, resource_contract, read_schemas, CONTRACT


def request():
    """Use canonical UUIDs and label the provider identifier as scripted."""
    return {'schema': 'AF_TOOL_REQUEST_1', 'session_id': str(uuid4()), 'turn_id': str(uuid4()),
            'tool_call_id': str(uuid4()), 'provider_call_id': 'scripted-test',
            'tool': 'read_document', 'arguments': {'document_id': 'invoice-001'}}


def config():
    """Fake endpoints are never contacted by these tests."""
    return {'target': 'synthetic@invalid.example', 'port': 2222, 'identity_file': str(Path(tempfile.gettempdir())/'synthetic-key-not-read'),
            'command': 'fixed-trusted-command', 'evidence_prefix': 'Synthetic/runs',
            'windows_runs_root': r'C:\Synthetic\runs', 'variant': 'control',
            'deployment_sha256': hashlib.sha256(b'{"files": []}').hexdigest()}


class FixtureTransport:
    """Generate synthetic application evidence; native analysis is mocked separately."""

    def __init__(self, base, settings, mutation=None):
        self.base, self.config, self.mutation = base, settings, mutation
        self.invocations, self.fetches = 0, 0

    def invoke(self, req, directory):
        self.invocations += 1
        if self.mutation == 'timeout':
            raise RemoteFailure('transport', 'Synthetic timeout')
        root = self.base / ('bundle-' + req['tool_call_id']); root.mkdir()
        lab = root / 'capture/lab'; lab.mkdir(parents=True)
        winroot = self.config['windows_runs_root'] + '\\' + req['tool_call_id'] + r'\capture\lab'
        context = {'window_id': str(uuid4()), **{k: req[k] for k in ('session_id', 'turn_id', 'tool_call_id', 'tool', 'arguments')},
                   'pid': 4242, 'tid': 43, **resource_contract(winroot, req)}
        result = {'status': 'success', 'data': {'document_id': 'invoice-001', 'content': 'SYNTHETIC TOOL RESULT'}}
        if self.mutation == 'crlf':
            result['data']['content'] += '\r\n'
        rows = [{'kind': 'tool_execution_started', **context, 'synthetic': True},
                {'kind': 'tool_completed', **context, 'result': result, 'synthetic': True}]
        if self.mutation == 'another_call':
            rows[0]['tool_call_id'] = str(uuid4())
        if self.mutation == 'result':
            rows[-1]['result'] = {'status': 'error'}
        (lab / 'tool-calls.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
        (root / 'capture/native.jsonl').write_text(''.join(json.dumps({'source':'frida','synthetic':True,'kind':kind,'context':context})+'\n' for kind in ('window_begin','window_end')))
        (root / 'request.json').write_text(json.dumps(req))
        (root / 'deployment.json').write_text(json.dumps({'deployment_sha256': self.config['deployment_sha256'],
            'variant': 'control', 'contract_id': CONTRACT, 'lab_root': winroot}))
        (root / 'source-manifest.json').write_text('{"files": []}')
        (root / 'capture.json').write_text(json.dumps({'worker_result': {'request': req, 'contract_id': CONTRACT,
                                                                      'context': context, 'result': result}}))
        for name in ARTIFACTS:
            path=root/name
            if not path.exists():
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text('SYNTHETIC TOOL RESULT')
        (lab / 'manifest.json').write_text(json.dumps({'request':req,'contract_id':CONTRACT,**resource_contract(winroot,req),'synthetic':True}))
        (lab / 'documents/invoice-001.txt').write_bytes(result['data']['content'].encode('utf-8'))
        if self.mutation == 'missing':
            (root / 'capture/native.jsonl').unlink()
        response = {'schema': 'AF_TOOL_RESPONSE_1', 'state': 'capture_complete', 'request': copy.deepcopy(req),
                    'run_id': req['tool_call_id'], 'deployment_sha256': self.config['deployment_sha256'], **bundle(root)}
        self.archive = root / 'evidence.zip'
        if self.mutation in ('tampered', 'escape'):
            # Keep archive hash coherent but deliberately invalidate its member
            # manifest, or introduce a forbidden archive member.
            altered = root / 'altered.zip'
            with zipfile.ZipFile(self.archive) as source, zipfile.ZipFile(altered, 'w') as target:
                for name in source.namelist():
                    target.writestr(name, b'changed' if self.mutation == 'tampered' and name == 'capture/native.jsonl' else source.read(name))
                if self.mutation == 'escape':
                    target.writestr('../outside.txt', 'synthetic')
            self.archive = altered
            response.update(archive_sha256=hashlib.sha256(altered.read_bytes()).hexdigest(), archive_size=altered.stat().st_size)
        if self.mutation == 'response':
            response['request']['turn_id'] = str(uuid4())
        if self.mutation == 'capture_failed':
            response['state'] = 'capture_failed'
        return response

    def fetch(self, run_id, destination, directory):
        self.fetches += 1
        shutil.copyfile(self.archive, destination)


class ProtocolTests(unittest.TestCase):
    def test_strict_envelope_and_permissions(self):
        validate_request(request())
        for field, value in [('variant', 'side-effect'), ('expected_resources', []), ('session_id', '../escape'),
                             ('tool', 'write_report'), ('arguments', {'document_id': '../secret'})]:
            req = request(); req[field] = value
            with self.assertRaises((ValueError, TypeError)):
                validate_request(req)
        for text in ['{"x":1,"x":2}', '{"x": NaN}', '[]', 'x'*65_537]:
            with self.assertRaises(ValueError):
                decode(text)

    def test_actual_parameterized_worker_preserves_ids_without_frida(self):
        with tempfile.TemporaryDirectory() as parent, patch.dict('sys.modules', {'frida': None}):
            req = request()
            summary = capture_tool(Path(parent) / 'call', mode='conventional', request=req)
            self.assertEqual(summary['worker_result']['request'], req)
            self.assertIn('SYNTHETIC INVOICE', summary['worker_result']['result']['data']['content'])
            rows = [json.loads(l) for l in (Path(parent) / 'call/lab/tool-calls.jsonl').read_text().splitlines()]
            self.assertTrue(all(r['session_id'] == req['session_id'] and r['tool_call_id'] == req['tool_call_id'] for r in rows))

    def test_invalid_request_never_launches(self):
        req = request(); req['tool'] = 'shell'
        with patch('agentforensics.sensor.capture.subprocess.Popen') as launch:
            with self.assertRaises(ValueError):
                capture_tool(Path('unused'), mode='conventional', request=req)
            launch.assert_not_called()
        with patch('agentforensics.remote.controller.capture_tool') as launch:
            with self.assertRaises(ValueError):
                handle_request(req, {})
            launch.assert_not_called()

    def test_identity_failure_never_arms_or_releases_worker(self):
        with tempfile.TemporaryDirectory() as parent:
            proc = Mock()
            proc.stdout = io.StringIO('{"state":"worker_ready"}\n')
            proc.poll.return_value = None; proc.wait.return_value = 0
            with patch('agentforensics.sensor.capture.subprocess.Popen', return_value=proc), patch('agentforensics.sensor.capture.verify_worker', side_effect=RuntimeError('Synthetic identity mismatch')):
                with self.assertRaisesRegex(RuntimeError, 'identity'):
                    capture_tool(Path(parent) / 'call', mode='conventional', request=request())
            self.assertEqual(proc.stdin.write.call_count, 1)  # Only JSON, no PREPARE/RUN.
            self.assertTrue(proc.stdout.closed)


class RemoteTests(unittest.TestCase):
    def doubles(self, coverage='limited_known_opens', integrity='available'):
        v1 = {'sensor_integrity': 'available'}
        v2 = {'sensor_integrity': integrity, 'coverage': coverage, 'policy_version': 'SYNTHETIC_ANALYSIS_DOUBLE', 'alerts': []}
        return patch('agentforensics.remote.client.correlate_files', return_value=v1), patch('agentforensics.remote.client.correlate_context_files', return_value=v2)

    def test_agent_roundtrip_and_consecutive_calls(self):
        with tempfile.TemporaryDirectory() as parent:
            base = Path(parent); cfg = config(); transport = FixtureTransport(base, cfg)
            executor = RemoteExecutor(cfg, base/'calls', transport=transport)
            writer = JsonlWriter(base/'agent.jsonl')
            one, two = self.doubles()
            try:
                with one, two:
                    agent = Agent(ScriptedModel(), None, writer, schemas=read_schemas(), dispatch=executor)
                    self.assertEqual(agent.turn('Synthetic read'), 'SYNTHETIC TOOL RESULT')
                    self.assertEqual(agent.turn('Another synthetic read'), 'SYNTHETIC TOOL RESULT')
                rows = [json.loads(l) for l in (base/'agent.jsonl').read_text().splitlines()]
                requested = [r for r in rows if r['kind']=='tool_requested']
                self.assertEqual(len({r['session_id'] for r in requested}), 1)
                self.assertEqual(len({r['turn_id'] for r in requested}), 2)
                self.assertEqual(len({r['tool_call_id'] for r in requested}), 2)
                self.assertFalse(any(r['kind']=='tool_execution_started' for r in rows))
                self.assertEqual(transport.invocations, 2)
            finally:
                writer.close()

    def test_invalid_model_call_is_rejected_without_transport(self):
        with tempfile.TemporaryDirectory() as parent:
            base = Path(parent); transport = Mock()
            executor = RemoteExecutor(config(), base/'calls', transport=transport)
            writer = JsonlWriter(base/'agent.jsonl')
            try:
                agent = Agent(ScriptedModel('../outside'), None, writer, schemas=read_schemas(), dispatch=executor)
                self.assertIn('rejected', agent.turn('Synthetic invalid instruction'))
                transport.invoke.assert_not_called()
            finally:
                writer.close()

    def test_returned_crlf_content_is_compared_to_exact_utf8_bytes(self):
        with tempfile.TemporaryDirectory() as parent:
            base=Path(parent);cfg=config();executor=RemoteExecutor(cfg,base/'calls',transport=FixtureTransport(base,cfg,'crlf'))
            one,two=self.doubles()
            with one,two:
                result=executor(request())
            self.assertTrue(result['data']['content'].endswith('\r\n'))

    def test_evidence_errors_and_foreign_calls_fail_closed(self):
        for mutation in ('response','another_call','result','missing','tampered','escape','capture_failed','timeout'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as parent:
                base=Path(parent);cfg=config(); transport=FixtureTransport(base,cfg,mutation)
                executor=RemoteExecutor(cfg,base/'calls',transport=transport)
                one,two=self.doubles()
                with one,two,self.assertRaises(RemoteFailure):
                    executor(request())
                self.assertEqual(transport.invocations,1)
                self.assertFalse(list((base/'calls').rglob('verified-result.json')))
                self.assertFalse((base/'outside.txt').exists())
                if mutation=='response':self.assertEqual(transport.fetches,0)

    def test_sensor_loss_and_insufficient_coverage_are_not_safe_results(self):
        for coverage,integrity in [('insufficient','available'),('limited_known_opens','insufficient')]:
            with tempfile.TemporaryDirectory() as parent:
                base=Path(parent);cfg=config();executor=RemoteExecutor(cfg,base/'calls',transport=FixtureTransport(base,cfg))
                one,two=self.doubles(coverage,integrity)
                with one,two,self.assertRaises(RemoteFailure):executor(request())

    def test_synthetic_native_records_are_never_accepted_as_real(self):
        with tempfile.TemporaryDirectory() as parent:
            base=Path(parent);cfg=config();executor=RemoteExecutor(cfg,base/'calls',transport=FixtureTransport(base,cfg))
            with self.assertRaises(RemoteFailure):executor(request())

    def test_ssh_arguments_are_stdin_and_credentials_are_not_inherited(self):
        with tempfile.TemporaryDirectory() as parent, patch.dict(os.environ, {'GEMINI_API_KEY':'synthetic-do-not-forward'}):
            base=Path(parent); transport=SSHTransport(config()); req=request()
            def invoke(command, **kwargs):
                self.assertNotIn(req['session_id'], ' '.join(command))
                self.assertEqual(json.loads(kwargs['input']), req)
                self.assertNotIn('GEMINI_API_KEY', kwargs['env'])
                kwargs['stdout'].write(b'{"synthetic_response":true}')
                return SimpleNamespace(returncode=0)
            with patch('agentforensics.remote.client.subprocess.run', side_effect=invoke):
                self.assertTrue(transport.invoke(req,base)['synthetic_response'])
