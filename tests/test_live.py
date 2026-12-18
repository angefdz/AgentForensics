"""Portable integration: existing Agent, scripted decisions and synthetic local tools.

Remote/sensor failures below are explicitly injected doubles, never native evidence.
"""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
try:
    from fastapi.testclient import TestClient
    from agentforensics.viewer.api import create_app
    from agentforensics.viewer.live import SessionManager, SessionError, ObservedTransport
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


def settled(s):
    deadline=time.monotonic()+3
    while s.busy and time.monotonic()<deadline:time.sleep(.005)
    if s.busy:raise AssertionError('Portable test turn did not settle')


class RepeatModel:
    """Intentionally request two reads; the real OneReadPerTurn must reject one."""
    def __init__(self):self.n=0
    def chat(self,messages,tools):
        self.n+=1
        if self.n<=2:return {'role':'assistant','content':'','tool_calls':[{'id':'synthetic-'+str(self.n),'function':{'name':'read_document','arguments':{'document_id':'invoice-001'}}}]}
        return {'role':'assistant','content':'The second request was rejected.','tool_calls':[]}


@unittest.skipUnless(AVAILABLE,'Install viewer and viewer-test extras')
class LiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.manager=SessionManager(self.root/'sessions')
    def tearDown(self):
        for s in self.manager.sessions.values():
            settled(s)
            if not s.closed:s.close()
        self.tmp.cleanup()
    def test_existing_agent_conversation_and_multiple_turn_ids(self):
        s=self.manager.create('simulation')
        for _ in range(2):self.manager.submit(s.id,'Read invoice-001');settled(s)
        data=s.snapshot();self.assertEqual(data['status'],'idle');self.assertEqual(data['generations_used'],4)
        self.assertIn('EUR 42.00',data['messages'][-1]['content'])
        requests=[e['data'] for e in data['events'] if e['kind']=='tool_requested']
        self.assertEqual(len({r['tool_call_id'] for r in requests}),2);self.assertEqual(len({r['turn_id'] for r in requests}),2)
        self.assertTrue(all(r['session_id']==s.id for r in requests))
        self.assertEqual(data['cases'],[]);self.assertEqual(data['coverage'],'not_observed')
        self.assertTrue(all(c['state']=='not_used' for c in data['components'].values()))
        self.assertFalse(any((s.root/'calls').glob('*')))
    def test_second_proposal_denied_before_dispatch(self):
        self.manager.model_factory=lambda _:RepeatModel();s=self.manager.create('simulation')
        self.manager.submit(s.id,'Read only once');settled(s)
        rows=s.events;self.assertEqual(sum(r['kind']=='tool_requested' for r in rows),2)
        self.assertEqual(sum(r['kind']=='tool_dispatch_started' for r in rows),1)
        self.assertTrue(any(r['kind']=='tool_authorization' and r['data']['decision']=='rejected' for r in rows))
        self.assertEqual(s.cases,[])
    def test_invalid_request_rejected_without_tool_execution(self):
        class Invalid(RepeatModel):
            def chat(self,messages,tools):
                if messages[-1]['role']=='tool':return {'role':'assistant','content':'Rejected','tool_calls':[]}
                return {'role':'assistant','tool_calls':[{'function':{'name':'write_report','arguments':{'filename':'x.txt','content':'fake'}}}]}
        self.manager.model_factory=lambda _:Invalid();s=self.manager.create('simulation');self.manager.submit(s.id,'Invalid test');settled(s)
        self.assertTrue(any(e['kind']=='tool_validation' and e['data']['decision']=='rejected' for e in s.events))
        self.assertFalse(any(e['kind']=='tool_dispatch_started' for e in s.events))
    def test_global_sequential_lock_and_no_cancellation(self):
        entered=threading.Event();release=threading.Event()
        class Slow(RepeatModel):
            def chat(self,messages,tools):entered.set();release.wait(2);return {'role':'assistant','content':'done'}
        self.manager.model_factory=lambda _:Slow();a=self.manager.create('simulation');b=self.manager.create('simulation')
        self.manager.submit(a.id,'wait');self.assertTrue(entered.wait(1))
        try:
            with self.assertRaises(SessionError):self.manager.submit(b.id,'concurrent')
            with self.assertRaises(SessionError):a.close()
        finally:release.set();settled(a)
    def test_provider_failure_has_no_retry_and_blocks_further_turns(self):
        class Broken:
            def chat(self,*args):raise RuntimeError('private detail must not be sent')
        self.manager.model_factory=lambda _:Broken();s=self.manager.create('simulation');self.manager.submit(s.id,'read');settled(s)
        self.assertEqual(s.phase,'failed');self.assertEqual(s.agent.model.used,1)
        self.assertNotIn('private detail',json.dumps(s.snapshot()))
        with self.assertRaises(SessionError):self.manager.submit(s.id,'retry')
    def test_sensor_and_transport_failures_are_uncertain_not_successful(self):
        from agentforensics.remote.client import RemoteFailure
        for phase in ('instrumentation','transport'):
            def fail(_):raise RemoteFailure(phase,'synthetic injected failure')
            fail.validate=lambda r:None
            self.manager.dispatch_factory=lambda s:fail
            s=self.manager.create('simulation');self.manager.submit(s.id,'read');settled(s)
            self.assertEqual(s.phase,'failed');self.assertEqual(s.cases,[])
            self.assertEqual(s.snapshot()['coverage'],'not_observed');self.assertIsNone(s.snapshot()['safe_execution'])
    def test_verified_evidence_is_presented_even_if_final_model_response_fails(self):
        # Explicit dispatcher/filesystem double: no Windows or synthetic native records.
        from agentforensics.viewer.live import Session
        class FinalResponseFails:
            def chat(self,messages,tools):
                if messages[-1]['role']=='tool':raise RuntimeError('synthetic final-response failure')
                return {'role':'assistant','tool_calls':[{'id':'synthetic-call','function':{'name':'read_document','arguments':{'document_id':'invoice-001'}}}]}
        def dispatch_factory(session):
            def dispatch(request):
                directory=session.root/'calls'/request['tool_call_id'];directory.mkdir(parents=True)
                (directory/'verified-result.json').write_text('{"synthetic_test_marker":true}')
                return {'status':'success','data':{'content':'synthetic test result'}}
            from agentforensics.worker.protocol import validate_request
            dispatch.validate=validate_request
            return dispatch
        manager=SessionManager(self.root/'injected',enable_execution=True,config={'sensors':'frida+etw','variant':'control'},
                               model_factory=lambda _:FinalResponseFails(),dispatch_factory=dispatch_factory)
        with patch.object(Session,'register_case') as presentation:
            session=manager.create('scripted-windows');manager.submit(session.id,'synthetic test');settled(session)
            self.assertEqual(session.phase,'failed');presentation.assert_called_once()
            self.assertTrue(list((session.root/'turns').glob('*/conversation.json')))
            session.close()
    def test_original_application_ids_and_redaction(self):
        s=self.manager.create('simulation');self.manager.submit(s.id,'Synthetic api_key=pretend-credential');settled(s)
        rows=[json.loads(line) for line in (s.root/'agent-mac.jsonl').read_text().splitlines()]
        e=next(e for e in rows if e['kind']=='turn_started')
        published=next(e['data'] for e in s.events if e['kind']=='turn_started')
        self.assertEqual(e['event_id'],published['event_id']);self.assertEqual(e['session_id'],s.id)
        self.assertNotIn('pretend-credential',json.dumps(s.snapshot()))
        self.assertTrue(all('pretend-credential' not in p.read_text() for p in (s.root/'turns').glob('*/conversation.json')))
    def test_save_reload_integrity_and_no_resume_redispatch(self):
        s=self.manager.create('simulation');self.manager.submit(s.id,'read');settled(s);s.close()
        again=SessionManager(self.manager.root);self.assertEqual(again.list()[0]['id'],s.id)
        self.assertEqual(again.saved(s.id)['status'],'saved')
        with self.assertRaises(SessionError):again.submit(s.id,'must not redispatch')
        p=s.root/'saved-session.json';p.write_text('{}')
        with self.assertRaises(ValueError):again.saved(s.id)
        self.assertEqual(again.list()[0]['status'],'integrity_failed')
    def test_execution_disabled_and_untrusted_paths_not_accepted(self):
        for profile in ('gemini-windows','scripted-windows','../../.env'):
            with self.assertRaises(SessionError):self.manager.create(profile)
        with self.assertRaises(ValueError):self.manager.snapshot('../outside')
        with self.assertRaises(SessionError):self.manager.create('simulation').manager.submit(next(iter(self.manager.sessions)),'🙂'*3000)
    def test_transport_stages_are_only_boundary_observations(self):
        s=self.manager.create('simulation')
        class Transport:
            def invoke(self,r,d):return {'state':'capture_complete'}
            def fetch(self,*args):pass
        transport=ObservedTransport(Transport(),s)
        transport.invoke({'tool_call_id':'synthetic-test'},self.root);transport.fetch('synthetic-test',self.root,self.root)
        self.assertEqual([e['kind'] for e in s.events][-4:],['ssh_attempt_started','remote_completion_reported','evidence_recovery_started','archive_recovered'])
        self.assertFalse(any(e['kind']=='forensic_analysis_available' for e in s.events))
        self.assertEqual(s.state['ETW']['state'],'pending_verification')
    def test_api_strict_bodies_auth_origin_and_disabled_profiles(self):
        catalog=self.root/'catalog.json';catalog.write_text(json.dumps({'schema_version':'AF_PRIVATE_CATALOG_1','cases':[]}))
        client=TestClient(create_app(self.root,catalog,'x'*32,sessions=self.manager),base_url='http://127.0.0.1:8765');h={'x-viewer-token':'x'*32}
        self.assertEqual(client.post('/api/live/sessions',json={'profile':'simulation'}).status_code,401)
        self.assertEqual(client.post('/api/live/sessions',headers={**h,'origin':'https://example.test'},json={}).status_code,403)
        self.assertEqual(client.post('/api/live/sessions',headers=h,json={'profile':'simulation','command':'bad'}).status_code,422)
        self.assertEqual(client.post('/api/live/sessions',headers=h,json={'profile':'gemini-windows'}).status_code,409)
        self.assertEqual(client.post('/api/live/sessions',headers={**h,'content-type':'application/json'},content='{"profile":"simulation","profile":"simulation"}').status_code,422)
        response=client.post('/api/live/sessions',headers=h,json={'profile':'simulation'});self.assertEqual(response.status_code,201);id=response.json()['id']
        self.assertEqual(client.post(f'/api/live/sessions/{id}/turns',headers=h,json={'instruction':'read','remote_config':'bad'}).status_code,422)
        self.assertEqual(client.post(f'/api/live/sessions/{id}/turns',headers=h,json={'instruction':'read'}).status_code,202);settled(self.manager.get(id))
        self.assertEqual(client.post(f'/api/live/sessions/{id}/save',headers=h,json={'command':'bad'}).status_code,422)
        self.assertEqual(client.post(f'/api/live/sessions/{id}/save',headers=h,json={}).status_code,200)
        with client.stream('GET',f'/api/live/sessions/{id}/events?after=0',headers=h) as r:
            text=''.join(r.iter_text());self.assertEqual(r.status_code,200);self.assertIn('event: observation',text)
        count=len(self.manager.get(id).events)
        self.assertNotIn('data:',client.get(f'/api/live/sessions/{id}/events',headers={**h,'last-event-id':str(count)}).text)
        self.assertEqual(client.get(f'/api/live/sessions/{id}/events?after=99999',headers=h).status_code,409)
        self.assertEqual(client.post('/api/live/sessions',headers=h,content='x'*33000).status_code,413)

if __name__=='__main__':unittest.main()
