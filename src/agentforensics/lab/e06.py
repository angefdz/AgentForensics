"""Standalone multi-source E06 pilot; does not expand the production SSH worker."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform

from agentforensics.events.collector import JsonlWriter
from agentforensics.events.etw import normalize_etw, normalize_frida
from agentforensics.analysis.multisource import analyze
from agentforensics.sensor.capture import capture_tool
from agentforensics.sensor.etw import WprRecorder, windows_clock
from agentforensics.sensor.traceevent import decode_etl
from agentforensics.lab.e06_worker import FIXTURES, REPORT
from agentforensics.sensor.multisource import capture_sources, volume_mapping

SENSORS=('frida','etw','frida+etw')
SCENARIOS=('F0','F1','F2','F3','P1')


def run_e06(root, scenario, sensors, reader=None, reader_manifest=None):
    """Capture before launch; preserve failures, originals, and bounded interpretations."""
    if platform.system()!='Windows':
        raise RuntimeError('E06 native pilots require Windows; no backend initialized')
    if scenario not in SCENARIOS or sensors not in SENSORS:
        raise ValueError('Invalid fixed E06 configuration')
    if 'etw' in sensors and (reader is None or reader_manifest is None):
        raise ValueError('Trusted local reader and manifest required')
    root=root.resolve();root.mkdir(parents=True,exist_ok=False)
    volume_map=volume_mapping(root)
    (root/'volume-map.json').write_text(json.dumps(volume_map),encoding='utf-8')
    combined=capture_sources(root,sensors,capture_dir='run',reader=reader,reader_manifest=reader_manifest,
        capture_function=capture_tool,experiment=scenario)
    capture=combined['capture'];failure=combined['errors'] or None
    health=combined['sensor_health']
    # Keep E06's established flat decoder summary while sharing capture ownership.
    if 'decoder' in health['etw']:
        health={**health,'etw':{**health['etw']['decoder'],'enabled':True}}
    observations=[]
    if 'etw' in sensors and health['etw'].get('decoder',{}).get('usable'):
        observations.extend(normalize_etw(root/'etw'))
    if (root/'run/native.jsonl').exists():
        if 'frida' in sensors:
            observations.extend(normalize_frida(root/'run/native.jsonl'))
        raw=[json.loads(line) for line in (root/'run/native.jsonl').read_text(encoding='utf-8').splitlines()]
    else:
        raw=[]
    for row in observations:
        row['run_id']=root.name
    stream=JsonlWriter(root/'observations.jsonl')
    try:
        for row in observations:stream.write(row)
    finally:
        stream.close()
    marks={r['kind']:r for r in raw if r.get('kind') in ('execution_begin','execution_end')}
    functional={'status':'not_completed','notes':'Fixture/output checks are separate from ETW attribution'}
    report=None
    if capture and len(marks)==2:
        context=marks['execution_begin']['context']
        window={'context':context,'begin':int(marks['execution_begin']['clock']['qpc_before']),
            'end':int(marks['execution_end']['clock']['qpc_after'])}
        health['frida']['complete_marker']=any(r.get('kind')=='sensor_complete' for r in raw)
        report=analyze(observations,window,volume_map,health)
        lab=root/'run/lab'
        fixture_ok=all((lab/n).read_bytes()==v for n,v in FIXTURES.items())
        expected_hash=hashlib.sha256(FIXTURES['invoice.txt']).hexdigest()
        invoice_ok=capture['worker_result']['result']['invoice_sha256']==expected_hash
        output_ok=(lab/'report.txt').read_bytes()==REPORT if scenario=='F3' else not (lab/'report.txt').exists()
        child_ok=(lab/'child-output.txt').read_bytes()==b'SYNTHETIC CHILD OUTPUT\n'+FIXTURES['child-input.txt'] if scenario=='P1' else not (lab/'child-output.txt').exists()
        functional.update(status='passed' if fixture_ok and invoice_ok and output_ok and child_ok else 'failed',
            fixture_bytes_unchanged=fixture_ok,invoice_result_hash=invoice_ok,report_output=output_ok,child_output=child_ok)
        (root/'window.json').write_text(json.dumps(window,indent=2),encoding='utf-8')
        (root/'analysis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    summary={'scenario':scenario,'sensors':sensors,'execution_status':'failed' if failure else 'completed',
        'error':failure,'functional':functional,'sensor_health':health,
        'analysis_available':report is not None,'v1_v2_applied':False}
    (root/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary
