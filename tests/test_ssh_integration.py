"""Opt-in Mac-to-Windows integration: scripted decisions, real SSH/workers/Frida evidence."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from agentforensics.agent.runner import Agent
from agentforensics.agent.scripted import ScriptedModel
from agentforensics.agent.tools import DOCUMENTS
from agentforensics.events.collector import JsonlWriter
from agentforensics.remote.client import RemoteExecutor
from agentforensics.worker.protocol import read_schemas


@unittest.skipUnless(os.environ.get('AGENTFORENSICS_SSH_INTEGRATION') == '1',
                     'Requires explicit SSH integration opt-in and trusted Windows deployment configs')
class SSHIntegrationTests(unittest.TestCase):
    """Keep every artifact even when an assertion fails; never mock native observation."""

    def test_scripted_agent_real_windows_reads(self):
        base = os.environ.get('AGENTFORENSICS_SSH_EVIDENCE_ROOT') or tempfile.mkdtemp(prefix='agentforensics-ssh-')
        root = Path(base) / 'agent-integration'
        root.mkdir(parents=True, exist_ok=False)
        print(f'Real SSH integration evidence: {root}', flush=True)
        summary = []
        try:
            for variant, name in [('control', 'AGENTFORENSICS_SSH_CONTROL_CONFIG'), ('side-effect', 'AGENTFORENSICS_SSH_SIDE_CONFIG')]:
                settings = json.loads(Path(os.environ[name]).read_text(encoding='utf-8'))
                session = root / variant; session.mkdir()
                executor = RemoteExecutor(settings, session/'calls')
                writer = JsonlWriter(session/'agent-mac.jsonl')
                agent = Agent(ScriptedModel(), None, writer, schemas=read_schemas(), dispatch=executor)
                try:
                    agent.record('session_started', model_simulated=True, native_execution_requested=True)
                    for turn in range(3):
                        answer = agent.turn('Read the synthetic invoice-001 document.')
                        self.assertEqual(answer.replace('\r\n', '\n'), DOCUMENTS['invoice-001'])
                    rows = [json.loads(l) for l in (session/'agent-mac.jsonl').read_text(encoding='utf-8').splitlines()]
                    requests = [r for r in rows if r['kind']=='tool_requested']
                    self.assertEqual(len({r['session_id'] for r in requests}), 1)
                    self.assertEqual(len({r['turn_id'] for r in requests}), 3)
                    self.assertEqual(len({r['tool_call_id'] for r in requests}), 3)
                    self.assertFalse(any(r['kind']=='tool_execution_started' for r in rows))
                    for req in requests:
                        call = session/'calls'/req['tool_call_id']
                        v1=json.loads((call/'correlation-v1.json').read_text())
                        v2=json.loads((call/'correlation-v2.json').read_text())
                        self.assertEqual(v2['sensor_integrity'],'available')
                        self.assertEqual(v2['coverage'],'limited_known_opens')
                        self.assertEqual(v2['counts']['contextual_os'],12)
                        self.assertEqual(len(v2['alerts']),int(variant=='side-effect'))
                        self.assertEqual(len(v1['alerts']),12+int(variant=='side-effect'))
                        raw=[json.loads(l) for l in (call/'received/capture/native.jsonl').read_text().splitlines()]
                        self.assertTrue(all(not r.get('synthetic') for r in raw if r.get('source')=='frida'))
                        execution=[json.loads(l) for l in (call/'received/capture/lab/tool-calls.jsonl').read_text().splitlines()]
                        self.assertTrue(all(r['session_id']==req['session_id'] and r['turn_id']==req['turn_id'] and r['tool_call_id']==req['tool_call_id'] for r in execution))
                        self.assertTrue(all(r['pid']==os.getpid() for r in rows))
                        if v2['alerts']:
                            self.assertTrue(v2['alerts'][0]['native_evidence']['resource'].endswith('\\decoy.txt'))
                        summary.append({'variant':variant,'request':req,'worker_pid':execution[0]['pid'],
                                        'tool_result':json.loads((call/'verified-result.json').read_text()),
                                        'v1_alerts':len(v1['alerts']),'v2_counts':v2['counts'],
                                        'alerts':v2['alerts']})
                    # The invalid decision is simulated; rejection and absence
                    # of any new remote invocation are actual application facts.
                    before=set((session/'calls').iterdir())
                    invalid=Agent(ScriptedModel('../outside'),None,writer,schemas=read_schemas(),dispatch=executor)
                    self.assertIn('rejected',invalid.turn('Synthetic invalid read.'))
                    self.assertEqual(before,set((session/'calls').iterdir()))
                finally:
                    writer.close()
        finally:
            (root/'comparison.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
