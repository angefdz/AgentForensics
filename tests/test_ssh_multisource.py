"""Opt-in real SSH flow: scripted model only; Windows sensors/evidence are real."""

import json
import os
from pathlib import Path
import unittest

from agentforensics.agent.runner import Agent
from agentforensics.agent.scripted import ScriptedModel
from agentforensics.agent.tools import DOCUMENTS
from agentforensics.events.collector import JsonlWriter
from agentforensics.remote.client import RemoteExecutor,RemoteFailure
from agentforensics.worker.protocol import read_schemas


@unittest.skipUnless(os.environ.get('AGENTFORENSICS_SSH_MULTISOURCE_INTEGRATION')=='1',
    'Requires trusted configurations and explicit real SSH multisource opt-in')
class RealMultisourceTests(unittest.TestCase):
    def test_scripted_agent_real_selected_sources_and_failure(self):
        manifest=json.loads(Path(os.environ['AGENTFORENSICS_MULTISOURCE_CASES']).read_text())
        root=Path(os.environ['AGENTFORENSICS_MULTISOURCE_EVIDENCE']);root.mkdir(parents=True,exist_ok=False)
        summaries=[]
        try:
            for case in manifest['cases']:
                cfg=json.loads(Path(case['config']).read_text())
                session=root/case['label'];session.mkdir()
                executor=RemoteExecutor(cfg,session/'calls')
                writer=JsonlWriter(session/'agent-mac.jsonl')
                agent=Agent(ScriptedModel(),None,writer,schemas=read_schemas(),dispatch=executor)
                try:
                    if case.get('expect_sensor_failure'):
                        with self.assertRaises(RemoteFailure):agent.turn('Read the synthetic invoice-001 document.')
                        self.assertFalse(list((session/'calls').rglob('verified-result.json')))
                        call=next((session/'calls').iterdir())
                        response=json.loads((call/'response.json').read_text())
                        self.assertEqual(response['state'],'capture_failed')
                        health=json.loads((call/'received/sensor-health.json').read_text())
                        self.assertEqual(health['execution_state'],'not_started')
                        summaries.append({'case':case['label'],'expected_sensor_failure_observed':True,
                            'call':str(call),'sensor_health':health})
                        continue
                    answer=agent.turn('Read the synthetic invoice-001 document.')
                    self.assertEqual(answer.replace('\r\n','\n'),DOCUMENTS['invoice-001'])
                    call=next((session/'calls').iterdir())
                    result=json.loads((call/'verified-result.json').read_text())
                    req=json.loads((call/'request.json').read_text())
                    row={'case':case['label'],'request':req,'result':result,'call':str(call)}
                    if 'sensors' in cfg:
                        f=json.loads((call/'forensics.json').read_text())
                        self.assertEqual(f['request'],req)
                        self.assertEqual(result['monitoring']['state'],'partial')
                        self.assertIsNone(f['safe_execution'])
                        self.assertFalse(f['complete_window_reconstruction'])
                        decoy=[d for d in f['discrepancies'] if d['resource'].lower().endswith('decoy.txt')]
                        self.assertEqual(bool(decoy),cfg['variant']=='side-effect')
                        if cfg['variant']=='control':self.assertEqual(f['discrepancies'],[])
                        else:self.assertEqual(decoy,f['discrepancies'])
                        self.assertTrue(all(f['window']['context'][k]==req[k] for k in ['session_id','turn_id','tool_call_id']))
                        if 'etw' in cfg['sensors']:
                            self.assertTrue(any(op['operation']=='FileIO/Read' and op['result']['status']=='0x0' for op in f['operations']))
                        if 'frida' not in cfg['sensors']:
                            self.assertFalse((call/'correlation-v2.json').exists())
                        row['forensics']={k:f[k] for k in ['policy','sensors','discrepancies','opaque_window_events','unassociated_counts']}
                    summaries.append(row)
                finally:writer.close()
        finally:
            (root/'comparison.json').write_text(json.dumps(summaries,indent=2),encoding='utf-8')
