"""Synthetic partial-evidence tests; these are not native sensor observations."""

import unittest
import tempfile
import json
from unittest.mock import patch
from pathlib import Path
from agentforensics.analysis.multisource import analyze, candidates, canonical
from agentforensics.lab.e06 import run_e06
from agentforensics.events.etw import normalize_frida, normalize_etw


def event(name,time,**fields):
    row={'source':'etw','operation':name,'qpc':str(time),'pid':10,'tid':11,
        'observation_id':str(time),'payload':{},'resource':None,'quantities':{'requested':None,'offset':None},'result':{'status':None}}
    row.update(fields);return row


class PartialEvidenceTests(unittest.TestCase):
    def test_native_format_window_field_and_crossed_boundary(self):
        # Full effective E05_CONTEXT_1 structure, sanitized and labelled synthetic.
        fixture=Path(__file__).parent/'fixtures/e06-frida-window-synthetic.jsonl'
        synthetic=json.loads(fixture.read_text())
        self.assertTrue(synthetic['synthetic'])
        self.assertNotIn('context',synthetic)
        with tempfile.TemporaryDirectory() as root:
            p=Path(root)/'native.jsonl';p.write_text(json.dumps(synthetic)+'\n')
            self.assertEqual(list(normalize_frida(p))[0]['window_id'],'test')
            synthetic.update(end_window_id='other',crossed_boundary=True)
            p.write_text(json.dumps(synthetic)+'\n')
            row=list(normalize_frida(p))[0]
            self.assertIsNone(row['window_id'])
            self.assertTrue(row['uncertainties'])

    def test_truncated_decoder_output_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root);(p/'decoded').mkdir()
            (p/'decoded/events.jsonl').write_text('')
            (p/'decoded/health.json').write_text(json.dumps({'emitted_records':1,'source_callbacks':1}))
            with self.assertRaisesRegex(RuntimeError,'integrity mismatch'):
                list(normalize_etw(p))

    def test_unknown_does_not_discard_positive_request(self):
        rows=[event('Process/Start',1,payload={'ParentID':'9','UniqueProcessKey':'7'}),
              event('Thread/Start',2),event('FileIO/Create',11,payload={'IrpPtr':'5','FileObject':'6'},resource='C:\\lab\\invoice.txt'),
              event('FileIO/OperationEnd',12,payload={'IrpPtr':'5'},result={'status':'0x0','extra_info':'1'}),
              event('unknown',13),event('Thread/Stop',25),event('Process/Stop',30,payload={'UniqueProcessKey':'7'})]
        window={'begin':10,'end':20,'context':{'pid':10,'tid':11,'window_id':'test','expected_resources':['C:\\lab\\invoice.txt']}}
        result=analyze(rows,window,{}, {})
        self.assertEqual(len(result['operations']),1)
        self.assertEqual(result['relevant_opaque_events'],['13'])
        self.assertFalse(result['conclusions']['complete_window_reconstruction'])
        self.assertIsNone(result['conclusions']['safe_execution'])

    def test_irp_reuse_and_ambiguous_ends(self):
        request=event('FileIO/Read',10,payload={'IrpPtr':'1'})
        first=event('FileIO/OperationEnd',11,payload={'IrpPtr':'1'})
        again=event('FileIO/Write',12,payload={'IrpPtr':'1'})
        last=event('FileIO/OperationEnd',13,payload={'IrpPtr':'1'})
        self.assertEqual(candidates(request,[request,first,again,last]),[first])
        self.assertEqual(len(candidates(request,[request,first,event('FileIO/OperationEnd',12,payload={'IrpPtr':'1'})])),2)

    def test_recorded_volume_mapping_only(self):
        self.assertEqual(canonical('C:\\lab\\x',{'C:':'\\Device\\HarddiskVolume3'}),'\\device\\harddiskvolume3\\lab\\x')
        self.assertNotEqual(canonical('Z:\\lab\\x',{}),canonical('C:\\lab\\x',{}))

    def test_mac_guard_does_not_initialize_backends(self):
        with patch('agentforensics.lab.e06.platform.system',return_value='Darwin'):
            with self.assertRaises(RuntimeError):run_e06(Path('unused'),'F0','frida+etw')

    def test_partial_run_persists_observations_and_summary(self):
        with tempfile.TemporaryDirectory() as parent:
            root=Path(parent)/'run'
            def partial(*args,**kwargs):
                (root/'run').mkdir()
                (root/'run/native.jsonl').write_text('')
                return None  # Synthetic incomplete capture, no native evidence.
            with patch('agentforensics.lab.e06.platform.system',return_value='Windows'), \
                 patch('agentforensics.lab.e06.volume_mapping',return_value={}), \
                 patch('agentforensics.lab.e06.capture_tool',side_effect=partial):
                result=run_e06(root,'F0','frida')
            self.assertTrue((root/'observations.jsonl').exists())
            self.assertTrue((root/'summary.json').exists())
            self.assertEqual(result['functional']['status'],'not_completed')
