"""Portable profile/credential regression tests. No provider request or native capture."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_live import AVAILABLE, settled
if AVAILABLE:
    from fastapi.testclient import TestClient
    from agentforensics.viewer.api import create_app
    from agentforensics.viewer.live import SessionManager, SessionError
    from agentforensics.viewer.credentials import load_gemini_key
    from agentforensics.agent.scripted import ScriptedModel


@unittest.skipUnless(AVAILABLE, 'Install existing viewer/test extras')
class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.managers = []
    def tearDown(self):
        for manager in self.managers:
            for session in manager.sessions.values():
                settled(session)
                if not session.closed:
                    session.close()
        self.tmp.cleanup()
    def manager(self, **kwargs):
        manager = SessionManager(self.root / str(len(self.managers)), **kwargs)
        self.managers.append(manager)
        return manager
    def test_all_four_pairs_preserve_legacy_attribution(self):
        with patch.dict(os.environ, {'GEMINI_API_KEY':'synthetic-test-key'}):
            manager = self.manager(config={'sensors':'frida+etw'}, enable_execution=True,
                enable_gemini=True, model_factory=lambda _: ScriptedModel(),
                dispatch_factory=lambda session: lambda request: {'status':'success'})
            for model in ('gemini','scripted'):
                for environment in ('local','windows'):
                    session = manager.create(model=model,environment=environment)
                    self.assertEqual(session.simulated, environment=='local')
                    self.assertEqual(session.provider, 'Gemini' if model=='gemini' else 'ScriptedModel')
                    self.assertEqual(session.snapshot()['model_simulated'], model=='scripted')
    def test_gemini_local_reuses_real_adapter_with_mocked_generation(self):
        # Only GeminiModel.chat is replaced. Local validation, authorization and read are real.
        scripted = ScriptedModel()
        with patch.dict(os.environ, {'GEMINI_API_KEY':'synthetic-test-key'}), patch(
                'agentforensics.agent.gemini.GeminiModel.chat', side_effect=scripted.chat) as generate:
            manager = self.manager(enable_gemini=True)
            session = manager.create(model='gemini',environment='local')
            manager.submit(session.id,'Read invoice-001 once');settled(session)
            self.assertEqual(session.phase,'idle')
            self.assertIn('EUR 42.00',session.messages[-1]['content'])
            self.assertEqual(generate.call_count,2)
            self.assertFalse(session.snapshot()['model_simulated'])
            self.assertTrue(session.snapshot()['simulation'])
            self.assertEqual(session.state['Gemini']['state'],'responded')
            self.assertTrue(all(session.state[n]['state']=='not_used' for n in ('SSH','Worker','Frida','ETW')))
            self.assertEqual(session.cases,[])
            self.assertFalse((session.root/'calls').exists())
            session.close()
            self.assertTrue(manager.saved(session.id)['simulation'])
            self.assertNotIn('synthetic-test-key',json.dumps(manager.saved(session.id)))
    def test_no_key_no_network_probe_no_silent_fallback(self):
        with patch.dict(os.environ, {}, clear=True):
            manager = self.manager(enable_gemini=True)
            self.assertFalse(manager.capabilities()['gemini']['configured'])
            self.assertEqual(manager.capabilities()['default_model'],'scripted')
            with self.assertRaises(SessionError):manager.create(model='gemini',environment='local')
            self.assertEqual(manager.sessions,{})
    def test_independent_operator_gates_and_ambiguous_request_rejection(self):
        with patch.dict(os.environ, {'GEMINI_API_KEY':'synthetic-test-key'}):
            manager = self.manager(enable_gemini=True)
            self.assertTrue(next(p for p in manager.capabilities()['profiles'] if p['id']=='gemini-simulation')['enabled'])
            self.assertFalse(next(p for p in manager.capabilities()['profiles'] if p['id']=='gemini-windows')['enabled'])
            for args in ({'profile':'simulation','model':'gemini','environment':'local'},
                         {'model':'gemini'}, {'model':'shell','environment':'local'}):
                with self.assertRaises(SessionError):manager.create(**args)
    def test_api_pairs_and_legacy_id_validate_without_secrets(self):
        manager=self.manager();catalog=self.root/'catalog.json'
        catalog.write_text(json.dumps({'schema_version':'AF_PRIVATE_CATALOG_1','cases':[]}))
        client=TestClient(create_app(self.root,catalog,'x'*32,sessions=manager),base_url='http://127.0.0.1:8765')
        headers={'x-viewer-token':'x'*32}
        self.assertEqual(client.post('/api/live/sessions',headers=headers,json={'model':'scripted','environment':'local'}).status_code,201)
        self.assertEqual(client.post('/api/live/sessions',headers=headers,json={'profile':'simulation'}).status_code,201)
        self.assertEqual(client.post('/api/live/sessions',headers=headers,json={'profile':'simulation','model':'gemini','environment':'local'}).status_code,409)
        for body in ({'model':'shell','environment':'local'}, {'model':'scripted','environment':'local','api_key':'never-accepted'}):
            self.assertEqual(client.post('/api/live/sessions',headers=headers,json=body).status_code,422)
    def test_provider_failure_has_clear_redacted_state_and_no_retry(self):
        with patch.dict(os.environ, {'GEMINI_API_KEY':'synthetic-test-key'}), patch(
                'agentforensics.agent.gemini.GeminiModel.chat', side_effect=RuntimeError('Gemini HTTP 429; check access, model and quota')) as generate:
            manager=self.manager(enable_gemini=True);session=manager.create('gemini-simulation')
            manager.submit(session.id,'read');settled(session)
            self.assertEqual(session.phase,'failed');self.assertEqual(generate.call_count,1)
            self.assertIn('quota',session.state['Gemini']['basis'])
            self.assertEqual(session.cases,[])
            with self.assertRaises(SessionError):manager.submit(session.id,'retry')
    def test_explicit_env_file_only_reads_single_key_and_never_executes(self):
        path=self.root/'private.env';path.write_text('UNRELATED=$(touch forbidden)\nGEMINI_API_KEY="synthetic-test-key" # comment\n')
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(load_gemini_key())
            self.assertTrue(load_gemini_key(path))
            self.assertNotIn('UNRELATED',os.environ)
            self.assertEqual(os.environ['GEMINI_API_KEY'],'synthetic-test-key')
            self.assertFalse((self.root/'forbidden').exists())
        for text in ('GEMINI_API_KEY=a\nGEMINI_API_KEY=b','GEMINI_API_KEY="unclosed','OTHER=x'):
            path.write_text(text)
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(ValueError):load_gemini_key(path)
        link=self.root/'link';link.symlink_to(path)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):load_gemini_key(link)
    def test_environment_precedence_and_caps_never_expose_key(self):
        with patch.dict(os.environ, {'GEMINI_API_KEY':'synthetic-test-key'}):
            self.assertTrue(load_gemini_key(self.root/'does-not-exist'))
            manager=self.manager(enable_gemini=True)
            self.assertNotIn('synthetic-test-key',json.dumps(manager.capabilities()))
            self.assertEqual(manager.capabilities()['gemini']['availability'],'not_checked')

if __name__=='__main__':unittest.main()
