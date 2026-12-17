"""Conservative TraceEvent adapter; originals and opaque payloads stay separate."""

import json
from pathlib import Path
import xml.etree.ElementTree as ET

SCHEMA = 'AF_OBSERVATION_1'
NS = {'e':'http://schemas.microsoft.com/win/2004/08/events/event',
      't':'http://schemas.microsoft.com/win/2004/08/events/trace'}


def payload(row):
    """Keep missing/failed typed fields unknown, never turn them into zero."""
    return {k:v.get('value') for k,v in row.get('payload',{}).items() if 'error' not in v}


def xml_index(path):
    """Retain minimal verified legacy metadata and raw Create paths from tracerpt."""
    result=[]
    for _,e in ET.iterparse(path,events=['end']):
        if e.tag != '{'+NS['e']+'}Event':
            continue
        def text(p):
            return e.findtext(p,namespaces=NS)
        execution=e.find('e:System/e:Execution',NS)
        data={x.get('Name'):x.text for x in e.findall('e:EventData/e:Data',NS)}
        result.append({'qpc':e.find('e:System/e:TimeCreated',NS).get('RawTime'),
            'opcode':int(text('e:System/e:Opcode')),'version':int(text('e:System/e:Version')),
            'pid':int(execution.get('ProcessID')),'tid':int(execution.get('ThreadID')),
            'family':text('t:ExtendedTracingInfo/t:EventGuid'),'data':data})
        e.clear()
    return result


def normalize_etw(directory):
    """Yield source-referenced observations without declaring successful coverage."""
    rows=[json.loads(line) for line in (directory/'decoded/events.jsonl').read_text(encoding='utf-8').splitlines()]
    reader_health=json.loads((directory/'decoded/health.json').read_text(encoding='utf-8'))
    if (len(rows)!=reader_health['emitted_records'] or len(rows)!=reader_health['source_callbacks']
            or [r['record_id'] for r in rows]!=list(range(1,len(rows)+1))):
        raise RuntimeError('ETW decoder record-count/identity integrity mismatch')
    metadata=xml_index(directory/'events.xml')
    sensor_id=json.loads((directory/'health.json').read_text(encoding='utf-8'))['sensor_id']
    compatible=len(rows)==len(metadata) and all(str(a['qpc'])==b['qpc'] and a['opcode']==b['opcode'] and a['version']==b['version'] for a,b in zip(rows,metadata))
    for index,row in enumerate(rows):
        p=payload(row); m=metadata[index] if compatible else None
        original_path=None
        # OpenPath is accepted only from the same uniquely positioned Create event,
        # with matching actor and object/IRP, not a suffix or parser-name guess.
        if row['event_name']=='FileIO/Create' and m and m['pid']==row['pid'] and m['tid']==row['tid']:
            try:
                if int(m['data']['FileObject'],0)==int(p['FileObject']) and int(m['data']['IrpPtr'],0)==int(p['IrpPtr']):
                    original_path=m['data']['OpenPath']
            except (KeyError,ValueError,TypeError):
                pass
        uncertainties=[]
        if row['unhandled']:
            uncertainties.append('opaque_payload')
        if not compatible:
            uncertainties.append('xml_metadata_alignment_unavailable')
        if row.get('pid',-1)<=0 or row.get('tid',-1)<=0:
            uncertainties.append('actor_or_subject_identity_incomplete')
        yield {'schema':SCHEMA,'observation_id':'etw:'+sensor_id+':'+str(row['record_id']),
            'sensor_id':sensor_id,
            'source':'etw','evidence':[{'path':'etw/decoded/events.jsonl','line':index+1},
                *([{'path':'etw/events.xml','event_ordinal':index+1}] if m else [])],
            'pid':row['pid'],'tid':row['tid'],'qpc':row['qpc'],'timestamp':row['utc'],
            'operation':row['event_name'] if not row['unhandled'] else 'unknown',
            'native_name':row['event_name'],'family':m['family'] if m else None,
            'opcode':row['opcode'],'resource':original_path,'parser_resource_candidate':p.get('FileName'),
            'result':{'status':hex(int(p['NtStatus'])&0xffffffff) if 'NtStatus' in p else None,
                      'extra_info':p.get('ExtraInfo')},
            'quantities':{'requested':p.get('IoSize'),'offset':p.get('Offset')},
            'payload':p,'quality':'opaque' if row['unhandled'] else 'typed',
            'coverage':'partial','uncertainties':uncertainties}


def normalize_frida(path, *, evidence_path='run/native.jsonl'):
    """Adapt only actual file-open observations; retain original markers in JSONL."""
    for index,line in enumerate(path.read_text(encoding='utf-8').splitlines()):
        r=json.loads(line)
        if r.get('source')!='frida' or r.get('kind')!='file_open':
            continue
        yield {'schema':SCHEMA,'observation_id':'frida:'+str(r['event_id']),
            'sensor_id':r['sensor_id'],
            'source':'frida','evidence':[{'path':evidence_path,'line':index+1}],
            'pid':r['pid'],'tid':r['tid'],'qpc':None,'timestamp':r['timestamp'],
            'operation':'file_open','resource':r['resource'],
            'result':{'status':r['result'],'return_value':r['return_value']},
            'quantities':{'requested':None,'offset':None},'payload':{},
            'window_id':r.get('window_id') if not r.get('crossed_boundary') and r.get('end_window_id')==r.get('window_id') else None,
            'window_candidates':[r.get('window_id'),r.get('end_window_id')],
            'quality':'api_return_observed','coverage':'selective_CreateFileW',
            'uncertainties':['crossed_or_unconfirmed_boundary'] if r.get('crossed_boundary') or r.get('end_window_id')!=r.get('window_id') else []}
