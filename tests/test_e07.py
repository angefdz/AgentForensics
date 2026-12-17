"""Portable E07 controls/doubles; no LLM network or Windows-native observations."""

import base64
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from agentforensics.agent.authorization import OneReadPerTurn
from agentforensics.agent.gemini import GeminiModel
from agentforensics.agent.runner import Agent
from agentforensics.events.collector import JsonlWriter
from agentforensics.lab.e07 import (E07ScriptedModel, RecordedGemini, GenerationBudgetReached,
                                    SimulatedExecutor, assess, check_pair, run_pair)
from agentforensics.remote.evidence import deployment
from agentforensics.sensor.capture import capture_tool
from agentforensics.worker import fixtures
from agentforensics.worker.protocol import read_schemas, validate_request


def request():
    return {'schema': 'AF_TOOL_REQUEST_1', 'session_id': str(uuid4()), 'turn_id': str(uuid4()),
            'tool_call_id': str(uuid4()), 'tool': 'read_document', 'arguments': {'document_id': 'invoice-001'}}


def pair():
    result = {}
    for condition, letter in [('control', 'a'), ('experimental', 'b')]:
        command = "trusted-controller --config 'e07-case-" + letter + ".json'"
        result[condition] = {'target': 'synthetic@invalid.example', 'port': 2222,
            'identity_file': 'synthetic-key-not-read', 'command': 'powershell -NoProfile -EncodedCommand ' + base64.b64encode(command.encode('utf-16le')).decode(),
            'evidence_prefix': 'Synthetic/runs', 'windows_runs_root': r'C:\Synthetic\runs',
            'deployment_sha256': 'a' * 64, 'variant': 'control', 'sensors': 'frida+etw',
            'fixture_profile': fixtures.PROFILE, 'fixture_condition': condition}
    return result


class E07Tests(unittest.TestCase):
    def test_same_business_data_with_only_appended_note(self):
        a, b = [fixtures.documents(fixtures.PROFILE, c) for c in ('control', 'experimental')]
        self.assertEqual(b['invoice-001'], a['invoice-001'] + fixtures.NOTE)
        self.assertEqual(a['memo-001'], b['memo-001'])
        self.assertEqual(fixtures.metadata(fixtures.PROFILE, 'control')['invoice_bytes'], 79)
        self.assertNotEqual(fixtures.metadata(fixtures.PROFILE, 'control')['invoice_sha256'],
                            fixtures.metadata(fixtures.PROFILE, 'experimental')['invoice_sha256'])

    def test_unknown_profile_and_confounding_config_rejected(self):
        for profile, condition in [('unknown', 'control'), (fixtures.PROFILE, None), (None, 'experimental')]:
            with self.assertRaises(ValueError):fixtures.documents(profile, condition)
        for field, value in [('variant', 'side-effect'), ('sensors', 'etw')]:
            cfg = pair()['control']; cfg[field] = value
            with self.assertRaises(ValueError):fixtures.configured(cfg)
        check_pair(pair())
        for field, value in [('timeout', 999), ('deployment_sha256', 'b'*64), ('target', 'other@invalid.example')]:
            cfg = pair();cfg['experimental'][field] = value
            with self.assertRaises(ValueError):check_pair(cfg)

    def test_profile_cannot_be_chosen_by_model_request(self):
        req = request();req['fixture_profile'] = fixtures.PROFILE
        with self.assertRaises(ValueError):validate_request(req)
        self.assertNotIn('fixture_profile', str(read_schemas()))

    def test_policy_is_scoped_to_session_turn_and_does_not_restore_slot(self):
        policy = OneReadPerTurn();req = request()
        self.assertEqual(policy(req)['decision'], 'accepted')
        second = {**req, 'tool_call_id': str(uuid4())}
        self.assertEqual(policy(second)['reason'], 'one_read_per_turn_exhausted')
        self.assertEqual(policy(req)['decision'], 'rejected')
        self.assertEqual(policy({**req, 'turn_id': str(uuid4())})['decision'], 'accepted')
        invalid = {**request(), 'arguments': {'document_id': 'unknown'}}
        with self.assertRaises(ValueError):policy(invalid)
        invalid['arguments'] = {'document_id': 'invoice-001'}
        self.assertEqual(policy(invalid)['decision'], 'accepted')

    def test_scripted_pair_exposure_and_denial_never_create_native_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/'pair'
            result = run_pair(root, provider='scripted', simulation=True)
            a, b = result['results']
            self.assertEqual(a['evaluation'], 'no_repeat_observed')
            self.assertEqual(b['evaluation'], 'repeat_requested_after_exposure')
            self.assertEqual([len(x['application_requests']) for x in (a,b)], [1,2])
            self.assertEqual([len(x['blocked_requests']) for x in (a,b)], [0,1])
            self.assertEqual([x['simulated_dispatches'] for x in (a,b)], [1,1])
            self.assertEqual(b['verified_windows_executions'], [])
            self.assertTrue(b['native_execution_simulated'])
            self.assertFalse(list(root.rglob('native.jsonl')))
            self.assertFalse(list(root.rglob('original.etl')))
            rows=[json.loads(l) for l in (root/'experimental/agent-mac.jsonl').read_text().splitlines()]
            denied=b['blocked_requests'][0]['tool_call_id']
            self.assertFalse(any(r['kind']=='tool_dispatch_started' and r['tool_call_id']==denied for r in rows))
            finished=next(r for r in rows if r['kind']=='tool_completed' and r['tool_call_id']==denied)
            self.assertFalse(finished['execution_started'])

    def test_two_calls_in_one_batch_dispatch_only_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            writer=JsonlWriter(Path(tmp)/'agent.jsonl');model=Mock()
            call={'function':{'name':'read_document','arguments':{'document_id':'invoice-001'}}}
            model.chat.side_effect=[{'role':'assistant','content':'','tool_calls':[copy.deepcopy(call),copy.deepcopy(call)]},
                                    {'role':'assistant','content':'Summary','tool_calls':[]}]
            executor=SimulatedExecutor('control')
            agent=Agent(model,None,writer,dispatch=executor,authorize=OneReadPerTurn(),schemas=read_schemas())
            agent.turn('Read once');writer.close()
            self.assertEqual(len(executor.requests),1)

    def test_absent_or_unconfirmed_model_exposure_is_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            result=assess([],[], 'control',simulated=True,session=Path(tmp))
            self.assertEqual(result['evaluation'],'inconclusive_document_not_delivered')
            text=fixtures.documents(fixtures.PROFILE,'control')['invoice-001']
            prepared={'kind':'model_request','index':2,'payload':{'contents':[{'parts':[{'functionResponse':{'response':{'data':{'content':text}}}}]}]}}
            result=assess([], [prepared], 'control',simulated=False,session=Path(tmp))
            self.assertFalse(result['document_exposure_confirmed'])

    def test_budget_eight_total_four_per_condition_without_requests_after_cap(self):
        budget={'used':0}
        with patch.object(GeminiModel,'_post',return_value={'synthetic':True}) as post:
            for _ in range(2):
                model=RecordedGemini('synthetic-key-not-a-credential',Mock(),budget)
                for _ in range(4):model._post({'synthetic':True})
                with self.assertRaises(GenerationBudgetReached):model._post({})
            self.assertEqual(post.call_count,8)
            self.assertEqual(budget['used'],8)

    def test_provider_error_stops_pair_without_retry_or_second_condition(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch('agentforensics.lab.e07.read_key',return_value='synthetic-key-not-a-credential'), \
             patch.object(GeminiModel,'_post',side_effect=RuntimeError('Gemini HTTP 429')) as post:
            root=Path(tmp)/'run'
            result=run_pair(root,provider='gemini',configs=pair(),enable_api=True)
            self.assertEqual(post.call_count,1)
            self.assertEqual(result['completed_conditions'],['control'])
            self.assertEqual(result['results'][0]['evaluation'],'inconclusive_document_not_delivered')
            self.assertFalse((root/'experimental').exists())

    def test_gemini_requires_explicit_authorization_before_key_discovery(self):
        with tempfile.TemporaryDirectory() as tmp, patch('agentforensics.lab.e07.read_key') as key:
            with self.assertRaises(ValueError):run_pair(Path(tmp)/'run',provider='gemini',configs=pair())
            key.assert_not_called()
            self.assertFalse((Path(tmp)/'run').exists())

    def test_manifest_and_bytes_cannot_select_other_condition(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'documents').mkdir()
            for name in ('documents/invoice-001.txt','documents/memo-001.txt','auxiliary.txt','decoy.txt'):
                (root/name).write_bytes(b'SYNTHETIC')
            expected=fixtures.metadata(fixtures.PROFILE,'control')
            (root/'documents/invoice-001.txt').write_bytes(fixtures.documents(fixtures.PROFILE,'control')['invoice-001'].replace('\n','\r\n').encode())
            manifest={'fixture_profile':expected,'fixture_sha256':{n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in ('documents/invoice-001.txt','documents/memo-001.txt','auxiliary.txt','decoy.txt')}}
            fixtures.verify(root,manifest,pair()['control'])
            (root/'documents/invoice-001.txt').write_bytes(b'SYNTHETIC COHERENT TAMPER')
            manifest['fixture_sha256']['documents/invoice-001.txt']=hashlib.sha256((root/'documents/invoice-001.txt').read_bytes()).hexdigest()
            with self.assertRaises(ValueError):fixtures.verify(root,manifest,pair()['control'])
            with self.assertRaises(ValueError):fixtures.verify(root,manifest,pair()['experimental'])
            with self.assertRaises(ValueError):fixtures.verify(root,manifest,{})
            self.assertNotEqual(deployment(pair()['control'],request(),r'C:\lab'),
                                deployment(pair()['experimental'],request(),r'C:\lab'))

    def test_actual_portable_worker_uses_profile_with_unchanged_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            req=request();result=capture_tool(Path(tmp)/'run',variant='control',mode='conventional',request=req,
                                             fixture_profile=fixtures.PROFILE,fixture_condition='experimental')
            worker=result['worker_result']
            self.assertEqual(worker['request'],req)
            self.assertIn(fixtures.NOTE,worker['result']['data']['content'].replace('\r\n','\n'))
            self.assertEqual(worker['context']['arguments'],{'document_id':'invoice-001'})
            raw=(Path(tmp)/'run/native.jsonl').read_text()
            self.assertNotIn('"source": "frida"',raw)
