"""Mac-side multisource verification and finite trusted document-contract adapter."""

import hashlib
import json
from pathlib import Path, PureWindowsPath
import xml.etree.ElementTree as ET

from agentforensics.analysis.correlator import correlate_files
from agentforensics.analysis.contextual import correlate_context_files
from agentforensics.analysis.multisource import analyze, canonical
from agentforensics.events.collector import JsonlWriter
from agentforensics.events.etw import normalize_etw, normalize_frida
from agentforensics.worker.protocol import resource_contract

POLICY='AF_REMOTE_DOCUMENT_FORENSICS_2'


def write(path,value):
    """Exclusively preserve one Mac-derived report; never replace an older analysis."""
    with path.open('x',encoding='utf-8') as stream:json.dump(value,stream,indent=2)


def classify(base, context, volume, application_bytes, v2=None):
    """Authorize exact resource/operation pairs, not all activity of a valid tool."""
    expected=context['expected_resources'];dirs=context['permitted_auxiliary_resources']
    permitted={canonical(expected[0],volume):{'FileIO/Create','FileIO/Read','file_open'},
               canonical(expected[1],volume):{'FileIO/Create','file_open'}}
    for path in dirs:permitted[canonical(path,volume)]={'FileIO/Create','file_open'}
    observer=canonical(str(PureWindowsPath(dirs[0])/'tool-calls.jsonl'),volume)
    offset=0;begin=end=None
    for line in application_bytes.splitlines(keepends=True):
        entry=json.loads(line)
        offset+=len(line)
        if entry['kind']=='tool_execution_started':begin=offset
        if entry['kind']=='tool_execution_finished':end=offset
    proof={r['native_event_id']:r for r in (v2 or {}).get('events',[])}
    ledger=[]
    for op in base['operations']:
        key=canonical(op['resource'],volume);role='indeterminate' if key is None else 'unexpected'
        basis=[]
        if key in permitted and op['operation'] in permitted[key]:
            role='declared' if key==canonical(expected[0],volume) else 'legitimate_auxiliary'
            basis=['exact_trusted_contract_resource_and_operation']
        if key==observer and op['operation']=='FileIO/Write' and begin is not None and end is not None:
            try:
                start=int(op['offset']);size=int(op['requested'])
                if begin<=start and start+size<=end and op['association']=='direct_worker_thread':
                    # Permission concerns the exact attempted append. Its outcome
                    # remains independent, including non-success native statuses.
                    successful=(op['result']['status']=='0x0' and int(op['result']['extra_info'])==size)
                    role='observer_append' if successful else 'observer_append_attempt'
                    basis=['exact_execution_finished_log_requested_byte_interval',begin,end]
            except (TypeError,ValueError):pass
        ledger.append({'source':'etw','observation_id':op['request'],'resource':op['resource'],
            'operation':op['operation'],'role':role,'basis':basis,'association':op['association'],
            'result':op['result'],'uncertainties':op['uncertainties']})
    for op in base['frida_window_opens']:
        key=canonical(op['resource'],volume);role='unexpected';basis=[]
        if key in permitted and 'file_open' in permitted[key]:
            role='declared' if key==canonical(expected[0],volume) else 'legitimate_auxiliary'
            basis=['exact_trusted_contract_resource_and_operation']
        item=proof.get(op['observation_id'].removeprefix('frida:'))
        if item and item['resource_role']=='contextual_os':
            role='contextual_os';basis=[{'policy':'UNEXPECTED_FILE_OPEN_V2','evidence_ids':item['evidence_ids']}]
        ledger.append({'source':'frida','observation_id':op['observation_id'],'resource':op['resource'],
            'operation':'file_open','role':role,'basis':basis,'association':'verified_worker_window',
            'result':op['result'],'uncertainties':op['uncertainties']})
    return ledger


def verify_and_analyze(received,directory,request,config,summary,completed,raw):
    """Reject corrupt/incomplete sources; preserve partial-but-supported semantics."""
    from agentforensics.remote.client import RemoteFailure
    sensors=config['sensors'];context=completed['context']
    combined=summary['multisource'];health=combined['sensor_health']
    if not combined['monitoring_complete'] or combined['errors']:
        raise RemoteFailure('instrumentation','Selected source lifecycle incomplete')
    marks=[r for r in raw if r.get('kind') in ('execution_begin','execution_end')]
    if len(marks)!=2 or [r['kind'] for r in marks]!=['execution_begin','execution_end'] or any(r['context']!=context for r in marks):
        raise RemoteFailure('correspondence','Windows clock windows differ from original call')
    window={'context':context,'begin':int(marks[0]['clock']['qpc_before']),'end':int(marks[1]['clock']['qpc_after'])}
    if window['begin']>=window['end'] or marks[0]['clock']['frequency']!=marks[1]['clock']['frequency']:
        raise RemoteFailure('correspondence','Invalid Windows clock bracket')
    identity=[r for r in raw if r.get('kind')=='worker_verified']
    if len(identity)!=1 or identity[0]['worker']['pid']!=context['pid']:
        raise RemoteFailure('identity','Original worker OS verification missing/mismatched')
    if any(r.get('synthetic') for r in raw):raise RemoteFailure('evidence','Synthetic native records forbidden')
    volume=json.loads((received/'volume-map.json').read_text(encoding='utf-8'))
    observations=[];v2=None
    if 'frida' in sensors:
        if health['frida']['state']!='complete_selective':raise RemoteFailure('instrumentation','Frida incomplete')
        v1=correlate_files(received/'capture/lab/tool-calls.jsonl',received/'capture/native.jsonl',directory/'correlation-v1.json')
        v2=correlate_context_files(received/'capture/lab/tool-calls.jsonl',received/'capture/native.jsonl',directory/'correlation-v2.json')
        if v1['sensor_integrity']!='available' or v2['sensor_integrity']!='available' or v2['coverage']!='limited_known_opens':
            raise RemoteFailure('coverage','Original V2 profile/coverage not satisfied')
        observations.extend(normalize_frida(received/'capture/native.jsonl',evidence_path='capture/native.jsonl'))
    elif any(r.get('source')=='frida' for r in raw):
        raise RemoteFailure('correspondence','Unselected Frida observations')
    if 'etw' in sensors:
        if health['etw']['state']!='decoded_partial' or not health['etw']['decoder']['usable']:
            raise RemoteFailure('instrumentation','ETW reader incomplete')
        pin=hashlib.sha256((received/'reader-deployment.json').read_bytes()).hexdigest()
        if pin!=config['reader_manifest_sha256']:raise RemoteFailure('evidence','Reader pin mismatch')
        reader=json.loads((received/'etw/decoded/health.json').read_text())
        digest=hashlib.sha256((received/'etw/original.etl').read_bytes()).hexdigest()
        if (digest!=reader['etl_sha256'] or digest!=reader['etl_sha256_after'] or reader['field_errors']!=0
                or reader['state']!='decoded_unvalidated'):
            raise RemoteFailure('evidence','ETL/decoder integrity insufficient')
        ns={'e':'http://schemas.microsoft.com/win/2004/08/events/event'}
        for _,event in ET.iterparse(received/'etw/events.xml',events=['end']):
            if event.tag=='{'+ns['e']+'}Event':
                header={x.get('Name'):x.text for x in event.findall('e:EventData/e:Data',ns)};break
        if int(header['EventsLost'])!=0 or int(header['BuffersLost'])!=0 or reader['events_lost']!=0:
            raise RemoteFailure('coverage','Reported ETW loss; no verified complete monitoring')
        if int(header['PerfFreq'])!=int(marks[0]['clock']['frequency']):
            raise RemoteFailure('correspondence','Clock frequency mismatch')
        observations.extend(normalize_etw(received/'etw'))
    writer=JsonlWriter(directory/'observations.jsonl')
    try:
        for row in observations:writer.write({**row,'run_id':request['tool_call_id']})
    finally:writer.close()
    base=analyze(observations,window,volume,health)
    if 'etw' in sensors:
        lives=[p for p in base['process_lifetimes'] if p['pid']==context['pid'] and p['start']<window['begin'] and p['end'] and p['end']>window['end']]
        if len(lives)!=1 or lives[0]['parent']!=identity[0]['worker']['ppid']:
            raise RemoteFailure('identity','ETW lifecycle does not corroborate the verified worker')
        expected=canonical(context['expected_resources'][0],volume)
        positive=[op for op in base['operations'] if op['operation']=='FileIO/Read' and canonical(op['resource'],volume)==expected
            and op['association']=='direct_worker_thread' and op['process_lifetime_supported'] and op['thread_lifetime_supported']
            and op['result']['status']=='0x0' and int(op['result']['extra_info'] or 0)>0]
        if not positive:raise RemoteFailure('coverage','No supported native invoice content read')
    application=(received/'capture/lab/tool-calls.jsonl').read_bytes()
    ledger=classify(base,context,volume,application,v2)
    report={'policy':POLICY,'request':request,'window':window,'evidence_root':'received',
        'analysis_implementation_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'sensors':health,'observations_ref':'observations.jsonl','operations':base['operations'],
        'processes':base['process_lifetimes'],'relationships':base['cross_source_candidates'],
        'classifications':ledger,'discrepancies':[r for r in ledger if r['role']=='unexpected'],
        'indeterminate':[r for r in ledger if r['role']=='indeterminate'],
        'opaque_window_events':base['relevant_opaque_events'],'unassociated_counts':base['counts'],
        'v2_review_findings':(v2 or {}).get('findings',[]),
        'coverage':'partial','complete_window_reconstruction':False,'safe_execution':None,
        'no_observed_discrepancies':not any(r['role']=='unexpected' for r in ledger),
        'limitations':base['limitations']+['Exact observer byte interval is auxiliary, not general write permission',
            'Frida V2 contextual proof does not authorize an ETW device observation']}
    write(directory/'multisource-base.json',base);write(directory/'forensics.json',report)
    write(directory/'window.json',window)
    monitoring={'state':'partial','coverage':'partial','sensor_integrity':'verified_selected_sources',
        'sensors':sensors,'policy':report['policy'],'finding_count':len(report['discrepancies']),
        'counting_unit':'source_observations_not_distinct_actions','opaque_event_count':len(report['opaque_window_events']),
        'run_id':request['tool_call_id'],'forensic_report':'forensics.json','safe_execution':None}
    return {**completed['result'],'monitoring':monitoring}
