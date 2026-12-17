"""Portable multisource boundary tests; synthetic doubles are not native evidence."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from agentforensics.remote import evidence
from agentforensics.remote.forensics import classify
from agentforensics.sensor.multisource import capture_sources
from agentforensics.worker.protocol import resource_contract,validate_request
from test_remote import request


class MultisourceRemoteTests(unittest.TestCase):
    def test_explicit_capability_and_legacy_members(self):
        legacy=('capture/native.jsonl','capture/native-view.json')
        self.assertIsNone(evidence.selected({}))
        self.assertEqual(evidence.members(legacy,None),legacy)
        self.assertNotIn('capture/native-view.json',evidence.members(legacy,'etw'))
        self.assertIn('etw/original.etl',evidence.members(legacy,'frida+etw'))
        with self.assertRaises(ValueError):evidence.selected({'sensors':'anything'})
        req=request();req['sensors']='etw'
        with self.assertRaises(ValueError):validate_request(req)

    def test_reader_preflight_failure_never_launches_worker(self):
        with tempfile.TemporaryDirectory() as parent:
            root=Path(parent)
            with patch('agentforensics.sensor.multisource.verify_reader',side_effect=RuntimeError('SYNTHETIC unavailable reader')), \
                 patch('agentforensics.sensor.multisource.capture_tool') as launch, \
                 patch('agentforensics.sensor.multisource.WprRecorder') as wpr:
                result=capture_sources(root,'etw',reader=Path('Reader.exe'),reader_manifest=Path('manifest.json'))
            launch.assert_not_called();wpr.assert_not_called()
            self.assertFalse(result['monitoring_complete'])
            self.assertEqual(result['execution_state'],'not_started')
            self.assertEqual(result['sensor_health']['etw']['state'],'failed')

    def test_decoder_failure_after_execution_stays_failed(self):
        with tempfile.TemporaryDirectory() as parent:
            root=Path(parent);(root/'etw').mkdir();(root/'etw/original.etl').write_bytes(b'SYNTHETIC NOT ETL')
            manifest=root/'manifest.json';manifest.write_text('{"files":[]}')
            recorder=Mock();recorder.running=True;recorder.instance='SYNTHETIC'
            capture={'worker_result':{'synthetic':True}}
            with patch('agentforensics.sensor.multisource.verify_reader',return_value=[]), \
                 patch('agentforensics.sensor.multisource.WprRecorder',return_value=recorder), \
                 patch('agentforensics.sensor.multisource.decode_etl',return_value={'usable':False}):
                result=capture_sources(root,'etw',reader=Path('Reader.exe'),reader_manifest=manifest,
                    capture_function=lambda *a,**k:capture)
            self.assertEqual(result['execution_state'],'completed')
            self.assertFalse(result['monitoring_complete'])
            self.assertEqual(result['sensor_health']['etw']['state'],'failed')

    def test_contract_allows_exact_auxiliary_not_general_writes(self):
        req=request();context=resource_contract(r'C:\lab',req)
        def op(resource,operation,offset=None,size=None):
            return {'request':resource+operation,'resource':resource,'operation':operation,
                'association':'direct_worker_thread','offset':offset,'requested':size,
                'result':{'status':'0x0','extra_info':size},'uncertainties':[]}
        base={'operations':[op(r'C:\lab\auxiliary.txt','FileIO/Create'),
            op(r'C:\lab\auxiliary.txt','FileIO/Write','0','1'),
            op(r'C:\lab\decoy.txt','FileIO/Create')],'frida_window_opens':[]}
        rows=classify(base,context,{},b'')
        self.assertEqual([r['role'] for r in rows],['legitimate_auxiliary','unexpected','unexpected'])

    def test_observer_append_has_exact_byte_bounds(self):
        req=request();ctx=resource_contract(r'C:\lab',req)
        lines=[json.dumps({'kind':kind}).encode()+b'\r\n' for kind in ['tool_execution_started','tool_execution_finished','tool_completed']]
        start=len(lines[0]);size=len(lines[1]);resource=r'C:\lab\tool-calls.jsonl'
        op={'request':'SYNTHETIC','resource':resource,'operation':'FileIO/Write','association':'direct_worker_thread',
            'offset':str(start),'requested':str(size),'result':{'status':'0x0','extra_info':str(size)},'uncertainties':[]}
        base={'operations':[op],'frida_window_opens':[]}
        self.assertEqual(classify(base,ctx,{},b''.join(lines))[0]['role'],'observer_append')
        op['result']={'status':'0xc01c0004','extra_info':'0'}
        classified=classify(base,ctx,{},b''.join(lines))[0]
        self.assertEqual(classified['role'],'observer_append_attempt')
        self.assertEqual(classified['result']['status'],'0xc01c0004')
        op['offset']='0'
        self.assertEqual(classify(base,ctx,{},b''.join(lines))[0]['role'],'unexpected')

    def test_v2_context_proof_is_not_transferred_to_etw(self):
        ctx=resource_contract(r'C:\lab',request())
        f={'observation_id':'frida:SYNTHETIC','resource':r'\\.\MountPointManager','result':{'status':'success'},'uncertainties':[]}
        e={'request':'etw:SYNTHETIC','resource':f['resource'],'operation':'FileIO/Create','association':'direct_worker_thread','result':{},'uncertainties':[]}
        v2={'events':[{'native_event_id':'SYNTHETIC','resource_role':'contextual_os','evidence_ids':['synthetic-proof']} ]}
        result=classify({'operations':[e],'frida_window_opens':[f]},ctx,{},b'',v2)
        self.assertEqual([r['role'] for r in result],['unexpected','contextual_os'])

    def test_completed_bundle_missing_selected_source_is_rejected(self):
        import hashlib,zipfile
        from agentforensics.remote.client import verify_bundle
        with tempfile.TemporaryDirectory() as parent:
            root=Path(parent);archive=root/'incomplete.zip'
            with zipfile.ZipFile(archive,'x') as stream:
                stream.writestr('request.json',json.dumps(request()))
            response={'archive_size':archive.stat().st_size,'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'state':'capture_complete'}
            with self.assertRaisesRegex(ValueError,'missing evidence'):
                verify_bundle(archive,response,request(),{'sensors':'frida+etw'},root/'received')
            self.assertFalse((root/'received').exists())

    def test_multisource_expanded_cap_is_enforced_before_extraction(self):
        import hashlib,zipfile
        from agentforensics.remote.client import verify_bundle
        with tempfile.TemporaryDirectory() as parent:
            root=Path(parent);archive=root/'oversized.zip'
            with zipfile.ZipFile(archive,'x') as stream:stream.writestr('request.json','SYNTHETIC DATA')
            response={'archive_size':archive.stat().st_size,'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'state':'capture_failed'}
            with patch('agentforensics.remote.evidence.EXPANDED_LIMIT',1),self.assertRaisesRegex(ValueError,'Expanded archive'):
                verify_bundle(archive,response,request(),{'sensors':'etw'},root/'received')
            self.assertFalse((root/'received').exists())
