"""Diagnostic comparison for the preserved pilot, not production ETW policy.

Uses typed TraceEvent fields and the successfully decoded tracerpt Create subset.
Never infers file paths from worker results or decodes opaque binary offsets.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

N = {'e':'http://schemas.microsoft.com/win/2004/08/events/event',
     't':'http://schemas.microsoft.com/win/2004/08/events/trace'}


def values(row):
    """Return copied invariant payload strings; missing/error fields stay absent."""
    return {k:v.get('value') for k,v in row['payload'].items() if 'error' not in v}


def completion_candidates(request, rows):
    """Bound an IRP generation by its next known request, preserving ambiguity.

    This is a finite-pilot diagnostic: it does not authorize unknown operations.
    Only same-actor completions qualify; cross-thread completions remain unknown.
    """
    irp = values(request).get('IrpPtr')
    if not irp:
        return []
    later = [r for r in rows if int(r['qpc']) > int(request['qpc'])
             and values(r).get('IrpPtr') == irp]
    next_requests = [int(r['qpc']) for r in later
                     if r['event_name'].startswith('FileIO/')
                     and r['event_name'] not in ('FileIO/OperationEnd', 'FileIO/Close')]
    bound = min(next_requests, default=float('inf'))
    return [r for r in later if r['event_name'] == 'FileIO/OperationEnd'
            and int(r['qpc']) < bound and r['pid'] == request['pid']
            and r['tid'] == request['tid']]


def inspect(original, decoded):
    """Cross-check this pilot's original hash, clocks, lifetimes and file chains."""
    etl = original / 'etw/original.etl'
    sha = hashlib.sha256(etl.read_bytes()).hexdigest()
    health = json.loads((decoded / 'health.json').read_text())
    if sha != 'd873f05a92d7e628e5fc6570eda6372ecdadb25dc714050be09a6c94a9f4894f':
        raise ValueError('This diagnostic requires the unchanged original pilot ETL')
    if health['etl_sha256'] != sha or health['etl_sha256_after'] != sha:
        raise ValueError('Decoder input identity mismatch')
    rows = [json.loads(line) for line in (decoded / 'events.jsonl').read_text().splitlines()]
    outcome = json.loads((original / 'pilot-result.json').read_text())
    pid = outcome['identity']['worker_pid']
    clocks = {r['kind']:r['clock'] for r in map(json.loads,(original/'pilot-controller.jsonl').read_text().splitlines())}
    lo, hi = int(clocks['before_go']['qpc_before']), int(clocks['after_operations']['qpc_after'])
    xml = []
    for _, e in ET.iterparse(original/'etw/events.xml', events=['end']):
        if e.tag != '{'+N['e']+'}Event':
            continue
        def text(p):
            return e.findtext(p,namespaces=N)
        execution = e.find('e:System/e:Execution',N)
        xml.append({'ordinal':len(xml)+1,
            'qpc':int(e.find('e:System/e:TimeCreated',N).get('RawTime')),
            'opcode':int(text('e:System/e:Opcode')), 'version':int(text('e:System/e:Version')),
            'family':text('t:ExtendedTracingInfo/t:EventGuid'),
            'pid':int(execution.get('ProcessID')),'tid':int(execution.get('ThreadID')),
            'data':{x.get('Name'):x.text for x in e.findall('e:EventData/e:Data',N)},
            'error':text('e:ProcessingErrorData/e:ErrorCode'),
            'error_payload':text('e:ProcessingErrorData/e:EventPayload')})
        e.clear()
    compatible = lambda a,b: int(a['qpc'])==b['qpc'] and a['opcode']==b['opcode'] and a['version']==b['version']
    ordering_matches = len(rows)==len(xml) and all(compatible(a,b) for a,b in zip(rows,xml))
    if not ordering_matches:
        raise ValueError('Ordinal comparison invalid; no associations emitted')
    native_creates = {x['ordinal']:x for x in xml if x['family']=='{90cbdc39-4a3e-11d1-84f4-0000f80464e3}' and x['opcode']==64 and not x['error']}
    operations=[]
    for row in rows:
        if row['pid'] != pid or not lo<=int(row['qpc'])<=hi or row['event_name'] not in ('FileIO/Read','FileIO/Write'):
            continue
        p = values(row); start = int(row['qpc'])
        # Latest object creation globally, not a forever map of pointer -> path.
        previous = [r for r in rows if int(r['qpc'])<start
                    and r['event_name']=='FileIO/Create'
                    and values(r).get('FileObject')==p['FileObject']]
        create = max(previous,key=lambda r:int(r['qpc'])) if previous else None
        ends = completion_candidates(row,rows)
        native = native_creates.get(create['record_id']) if create else None
        trusted_path = None
        if native and create['pid']==pid:
            d = native['data']; cp=values(create)
            if int(d['IrpPtr'],0)==int(cp['IrpPtr']) and int(d['FileObject'],0)==int(cp['FileObject']) and native['tid']==row['tid']:
                trusted_path = d['OpenPath']
        create_ends = completion_candidates(create,rows) if create else []
        create_success = len(create_ends)==1 and int(values(create_ends[0])['NtStatus'])==0
        invalidated = [r for r in rows if create and int(create['qpc'])<int(r['qpc'])<start
            and r['event_name'] in ('FileIO/Close','FileIO/Cleanup')
            and values(r).get('FileObject')==p['FileObject']]
        end=ends[0] if len(ends)==1 else None
        process_starts=[r for r in rows if r['pid']==pid and r['event_name']=='Process/Start']
        process_stops=[r for r in rows if r['pid']==pid and r['event_name']=='Process/Stop']
        thread_starts=[r for r in rows if r['pid']==pid and r['tid']==row['tid'] and r['event_name']=='Thread/Start']
        thread_stops=[r for r in rows if r['pid']==pid and r['tid']==row['tid'] and r['event_name']=='Thread/Stop']
        lifespan_supported = False
        if end and all(len(x)==1 for x in (process_starts,process_stops,thread_starts,thread_stops)):
            ps,pe,ts,te=process_starts[0],process_stops[0],thread_starts[0],thread_stops[0]
            lifespan_supported = (values(ps).get('UniqueProcessKey')==values(pe).get('UniqueProcessKey')
                and int(values(ps)['ParentID'])==outcome['identity']['launcher_pid']
                and int(ps['qpc'])<int(ts['qpc'])<=start<int(end['qpc'])<int(te['qpc'])<int(pe['qpc']))
        opaque_between=[r['record_id'] for r in rows if end and r['unhandled'] and r['pid']==pid
            and r['tid']==row['tid'] and start<=int(r['qpc'])<=int(end['qpc'])]
        original_event=xml[row['record_id']-1]
        binary_match=original_event['error_payload']==row['raw_payload_hex']
        operations.append({'request_record':row['record_id'],'completion_candidates':[e['record_id'] for e in ends],
            'create_record':create['record_id'] if create else None,'create_completion_candidates':[e['record_id'] for e in create_ends],
            'path_evidence':'tracerpt Create OpenPath + exact cross-reader event/IRP/FileObject match',
            'native_path':trusted_path,'parser_derived_path':p.get('FileName'),
            'pid':pid,'tid':row['tid'],'qpc':row['qpc'],'operation':row['event_name'],
            'irp':p['IrpPtr'],'file_object':p['FileObject'],'file_key':p['FileKey'],
            'offset':p['Offset'],'requested_size':p['IoSize'],
            'status_hex':hex(int(values(end)['NtStatus'])&0xffffffff) if end else None,
            'completion_extra_info':values(end)['ExtraInfo'] if end else None,
            'original_error_payload_matches_decoder_payload':binary_match,
            'object_invalidations':[r['record_id'] for r in invalidated],
            'opaque_records_inside_request_completion':opaque_between,
            'process_thread_lifespans_supported':lifespan_supported,
            'positive_association_supported':bool(trusted_path and create_success and end and lifespan_supported and not invalidated and not opaque_between and binary_match)})
    opaque=[{'record':r['record_id'],'qpc':r['qpc'],'name':r['event_name'],
        'original_family':xml[r['record_id']-1]['family'],'pid':r['pid'],'tid':r['tid'],
        'resource':None,'irp':None,'result':None} for r in rows if r['unhandled'] and r['pid']==pid and lo<=int(r['qpc'])<=hi]
    return {'scope':'Preserved pilot diagnostic; not production normalization or E06 findings',
        'etl_sha256':sha,'decoder_health':health,'xml_events':len(xml),'traceevent_events':len(rows),
        'all_ordinal_qpc_opcode_version_matches':ordering_matches,
        'tracerpt_processing_errors':dict(Counter(x['error'] for x in xml if x['error'])),
        'traceevent_unhandled':health['unhandled_records'],'operations':operations,
        'worker_lifecycle':[r for r in rows if r['pid'] in [pid,outcome['identity']['launcher_pid']] and
            r['event_name'] in ('Process/Start','Process/Stop','Thread/Start','Thread/Stop')],
        'opaque_worker_window_events':opaque,
        'decision':'STOP_ATTRIBUTION_GAP' if opaque else 'REVIEW_REQUIRED',
        'reason':'An unhandled FileIO operation inside the worker window has no typed resource, IRP or result; do not assume contextual/legitimate activity.',
        'e06':'not_started; no new capture or profile change'}


if __name__=='__main__':
    print(json.dumps(inspect(Path(sys.argv[1]),Path(sys.argv[2])),indent=2))
