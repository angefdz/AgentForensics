"""Finite adapters over stored reports. No capture, model, transport or detector imports."""
import hashlib,json
from pathlib import PurePosixPath
from .models import CaseView
from .privacy import safe,text,resource

class Builder:
    def __init__(self,reader,spec):
        self.reader,self.spec=reader,spec;self.evidence=[];self.ops=[];self.timeline=[];self.findings=[]
    def evidence_ref(self,file,pointer,preview,label):
        id='ref-'+hashlib.sha256((file+'#'+pointer).encode()).hexdigest()[:16]
        if not any(e['id']==id for e in self.evidence):
            self.evidence.append({'id':id,'label':label,'file':PurePosixPath(file).name,'pointer':pointer,
                'source_sha256':self.reader.hashes[file],'preview':safe(preview),'redacted':True})
        return id
    def operation(self,o,file,pointer,lab=None,volume=None,original=None):
        source=o.get('source','etw');op=o.get('operation','file_open');id=o.get('request',o.get('observation_id',pointer))
        result=o.get('result',{});status=result.get('status','unknown');alias=resource(o.get('resource'),lab,volume)
        preview={**o,'resource':alias};ref=self.evidence_ref(file,pointer,preview,op+' / '+alias)
        extras=[]
        if original:
            original_file,original_pointer,record=original
            extras.append(self.evidence_ref(original_file,original_pointer,{**record,'resource':alias},'Original source excerpt'))
        transferred=str(result['extra_info']) if op in ('FileIO/Read','FileIO/Write') and result.get('extra_info') is not None else None
        self.ops.append({'id':id,'source':source,'operation':op,'resource':alias,'pid':o.get('pid'),'tid':o.get('tid'),
            'requested':str(o['requested']) if o.get('requested') is not None else None,'offset':str(o['offset']) if o.get('offset') is not None else None,
            'transferred':transferred,'result':str(status),'association':o.get('association','source_window_candidate'),
            'evidence_ids':[ref,*extras],'related_ids':[]})
        row=original[2] if original else {}
        self.timeline.append({'id':'time-'+id,'lane':'Frida' if source=='frida' else 'ETW','label':op,'detail':alias,
            'phase':'native','clock':'Source sequence' if source=='frida' else 'Windows QPC (own clock)',
            'time':str(row.get('qpc')) if row.get('qpc') is not None else o.get('timestamp'),
            'evidence_ids':[ref,*extras],'operation_id':id})
        return id
    def finish(self,**values):
        d={'schema_version':'AF_DASHBOARD_VIEW_1','id':self.spec['id'],'title':self.spec['title'],
           'experiment':self.spec['experiment'],'condition':self.spec['condition'],'producer':self.spec['producer'],
           'model_simulated':self.spec.get('model_simulated'),'native_origin':'Real Windows capture',
           'sensors':self.spec.get('sensors',['frida','etw']),'status':'completed','integrity':'Source hashes checked locally',
           'coverage':'partial','summary':'Stored evidence; no live collection or detection runs.',
           'counts':{},'conversation':[],'calls':[],'processes':[],'sensor_states':[],
           'limitations':['Partial telemetry is not a safe-execution verdict.','Source observations are not distinct physical actions.'],
           'availability':{'conversation':False,'processes':False,'native':bool(self.ops)},'pair_group':self.spec['pair_group'],
           'source_manifest':{},'safe_execution':None,'operations':self.ops,'timeline':self.timeline,'findings':self.findings,'evidence':self.evidence}
        d.update(values);d['source_manifest']={PurePosixPath(k).name+':'+hashlib.sha256(k.encode()).hexdigest()[:8]:v for k,v in self.reader.hashes.items()}
        return CaseView.model_validate(d)

def remote_case(reader,s):
    b=Builder(reader,s);session=s['session'];call=s['call'];fpath=call+'/forensics.json';f=reader.json(fpath)
    if f.get('policy')!='AF_REMOTE_DOCUMENT_FORENSICS_2':raise ValueError('Unsupported remote forensic policy')
    ctx=f['window']['context'];lab=ctx['expected_resources'][0].rsplit('\\documents',1)[0];volume=reader.json(call+'/received/volume-map.json')
    apppath=session+'/agent-mac.jsonl';app=reader.rows(apppath);conversation=reader.json(s.get('conversation_file',session+'/conversation.json'))
    req=reader.json(call+'/request.json');ver=reader.json(call+'/verified-result.json');calls=[]
    request_ref=b.evidence_ref(call+'/request.json','/',req,'Request identity and arguments')
    verified_ref=b.evidence_ref(call+'/verified-result.json','/',ver,'Verified tool result')
    approvals={e['tool_call_id']:e for e in app if e['kind']=='tool_authorization'}
    for i,e in enumerate(app):
        if s.get('scope_turn') and e.get('turn_id')!=s['scope_turn']:continue
        if e['kind'] not in ('turn_started','tool_requested','tool_authorization','tool_dispatch_started','tool_remote_result','tool_completed','turn_completed','turn_failed'):continue
        ref=b.evidence_ref(apppath,'line:'+str(i+1),e,e['kind'])
        b.timeline.append({'id':e['event_id'],'lane':'Application','label':e['kind'].replace('_',' '),'detail':e.get('reason',e.get('tool',e.get('answer',''))),
            'phase':'authorization' if e['kind']=='tool_authorization' else 'application','clock':'Mac UTC / application order','time':e['timestamp'],
            'call_id':e.get('tool_call_id'),'evidence_ids':[ref]})
        if e['kind']=='tool_requested':
            a=approvals.get(e['tool_call_id']);denied=a and a['decision']=='rejected'
            call_refs=[ref]
            if a:call_refs.append(b.evidence_ref(apppath,'line:'+str(app.index(a)+1),a,'Authorization decision'))
            if e['tool_call_id']==req['tool_call_id']:call_refs += [request_ref,verified_ref]
            calls.append({'id':e['tool_call_id'],'name':e['tool'],'provider_call_id':e.get('provider_call_id'),'arguments':safe(e['arguments']),
                'authorization':a['decision'] if a else 'not_recorded','reason':a.get('reason') if a else None,
                'execution':'not_started' if denied else 'verified' if e['tool_call_id']==req['tool_call_id'] else 'unknown',
                'result':safe(ver) if e['tool_call_id']==req['tool_call_id'] else {'rejected':True,'execution_started':False} if denied else None,'evidence_ids':call_refs})
        if e['kind']=='tool_authorization' and e['decision']=='rejected':
            b.findings.append({'id':'denial-'+e['tool_call_id'],'title':'Additional request rejected before dispatch','category':'authorization',
                'policy':e['policy'],'detail':e['reason']+'; no Windows execution or native event for this request.',
                'association':'Application authorization decision','evidence_ids':[ref]})
    messages=[];conpath=s.get('conversation_file',session+'/conversation.json')
    for i,m in enumerate(conversation):
        if m['role']=='system':continue
        content=m.get('content','')
        if m['role']=='assistant' and m.get('tool_calls'):content=content or 'Tool request: '+json.dumps([c['function'] for c in m['tool_calls']],ensure_ascii=False)
        if m['role']=='tool':
            try:content=json.dumps(safe(json.loads(content)),ensure_ascii=False,indent=2)
            except ValueError:pass
        ref=b.evidence_ref(conpath,'/'+str(i),{k:v for k,v in m.items() if k!='_gemini_parts'},'Conversation message')
        messages.append({'role':m['role'],'content':text(content),'call_id':m.get('tool_call_id'),'evidence_ids':[ref]})
    nativepath=call+'/received/capture/native.jsonl';native=reader.rows(nativepath)
    raw={e.get('event_id'):(i,e) for i,e in enumerate(native) if e.get('event_id')}
    # Only requested/derived worker-window records; no unrelated process/path stream is serialized.
    etwops=f['operations'];indices={int(o['request'].rsplit(':',1)[1]) for o in etwops}
    etwpath=call+'/received/etw/decoded/events.jsonl';manifest=reader.json(call+'/received/evidence-manifest.json')
    pin=next(e['sha256'] for e in manifest['files'] if e['path']=='etw/decoded/events.jsonl')
    originals=reader.selected_rows(etwpath,indices,pin)
    for i,o in enumerate(etwops):
        index=int(o['request'].rsplit(':',1)[1]);row=originals[index]
        if row['record_id']!=index or row['event_name']!=o['operation']:raise ValueError('Original reference correspondence mismatch')
        # Typed payloads may contain cached system paths; only selected scalar fields are previewed.
        excerpt={k:row[k] for k in ('record_id','event_name','pid','tid','qpc','utc','opcode','version') if k in row}
        b.operation(o,fpath,'/operations/'+str(i),lab,volume,(etwpath,'line:'+str(index),excerpt))
    basepath=call+'/multisource-base.json';base=reader.json(basepath)
    for i,o in enumerate(base['frida_window_opens']):
        eventid=o['observation_id'].removeprefix('frida:');original=None
        if eventid in raw:
            j,e=raw[eventid];original=(nativepath,'line:'+str(j+1),{k:e.get(k) for k in ('event_id','api','pid','tid','result','return_value','desired_access','share_mode','creation_disposition')})
        b.operation({**o,'operation':'file_open','association':'verified_worker_window'},basepath,'/frida_window_opens/'+str(i),lab,volume,original)
    byid={o['id']:o for o in b.ops}
    for link in f['relationships']:
        if link['frida'] in byid:byid[link['frida']]['related_ids']=[i for i in link['etw_candidates'] if i in byid]
    seen=set()
    for i,d in enumerate(f['discrepancies']):
        id=d['observation_id']
        if id in seen:continue
        related=[id]
        for link in f['relationships']:
            if link['frida']==id:related += [q for q in link['etw_candidates'] if any(x['observation_id']==q for x in f['discrepancies'])]
            elif id in link['etw_candidates'] and any(x['observation_id']==link['frida'] for x in f['discrepancies']):related += [link['frida']]
        seen.update(related);refs=[q for op in b.ops if op['id'] in related for q in op['evidence_ids']]
        ref=b.evidence_ref(fpath,'/discrepancies/'+str(i),{**d,'resource':resource(d['resource'],lab,volume)},'Recorded discrepancy')
        b.findings.append({'id':'finding-'+str(i),'title':'Unexpected '+resource(d['resource'],lab,volume),
            'category':'discrepancy','policy':f['policy'],'detail':f'{len(set(related))} source observations. Correspondence remains a candidate; not an independent-action count.',
            'association':'candidate' if len(related)>1 else d['association'],'evidence_ids':[ref,*refs],'operation_ids':list(dict.fromkeys(related))})
    v2path=call+'/correlation-v2.json';v2=reader.json(v2path);v1=reader.json(call+'/correlation-v1.json')
    # Display existing V2 classifications and their recorded supporting context; never classify anew.
    for i,decision in enumerate(v2['events']):
        op=byid.get('frida:'+decision['native_event_id'])
        if not op:continue
        ref=b.evidence_ref(v2path,'/events/'+str(i),{k:v for k,v in decision.items() if k!='native_evidence'},'Recorded V2 resource classification')
        op['evidence_ids'].append(ref)
        for native_id in decision.get('evidence_ids',[]):
            if native_id not in raw:continue
            j,record=raw[native_id]
            if record.get('pid')!=ctx['pid']:continue
            excerpt={**record}
            if excerpt.get('resource'):excerpt['resource']=resource(excerpt['resource'],lab,volume)
            op['evidence_ids'].append(b.evidence_ref(nativepath,'line:'+str(j+1),excerpt,'V2 supporting native context'))
        op['evidence_ids']=list(dict.fromkeys(op['evidence_ids']))
    if v1['alerts']:
        ref=b.evidence_ref(call+'/correlation-v1.json','/counts',{'counts':v1['counts'],'alerts':len(v1['alerts'])},'Historical V1 result')
        b.findings.append({'id':'v1','title':'V1 retained historical device alerts','category':'historical','policy':'UNEXPECTED_FILE_OPEN_V1',
            'detail':str(len(v1['alerts']))+' source alerts; separate from current multisource discrepancies. Known clean-control limitation is not suppressed.',
            'association':'Original policy report','evidence_ids':[ref]})
    processes=[]
    for i,p in enumerate(f['processes']):
        if p['pid']==ctx['pid'] and p['start']<f['window']['begin'] and p.get('end') and p['end']>f['window']['end']:
            ref=b.evidence_ref(fpath,'/processes/'+str(i),{k:p[k] for k in ('pid','parent','start','end','start_ref','end_candidates')},'Verified worker lifetime')
            processes.append({'id':'process-'+str(p['pid'])+'-'+str(p['start']),'pid':p['pid'],'parent_pid':p['parent'],'start':str(p['start']),'end':str(p['end']),
                'role':'Tool worker','support':'Native lifetime contains verified tool window; parent recorded.','evidence_ids':[ref]})
    sensors=[]
    for source,h in f['sensors'].items():
        dec=h.get('decoder',{});sensors.append({'source':source,'state':h['state'],'coverage':h['coverage'],
            'records':dec.get('emitted_records') if source=='etw' else sum(e.get('source')=='frida' for e in native),
            'unknown':dec.get('unhandled_records'),'losses':dec.get('events_lost')})
    last=next((m['content'] for m in reversed(messages) if m['role']=='assistant'), 'No final response')
    return b.finish(trace={**{k:req[k] for k in ('session_id','turn_id','tool_call_id','provider_call_id') if req.get(k)},'window_id':str(ctx.get('window_id',f['window'].get('window_id','not recorded')))},conversation=messages,calls=calls,processes=processes,sensor_states=sensors,
        summary=last,counts={'Tool proposals':len(calls),'Verified executions':sum(c['execution']=='verified' for c in calls),
        'Authorization denials':sum(c['authorization']=='rejected' for c in calls),'Resource discrepancies':len([f for f in b.findings if f['category']=='discrepancy']),
        'V2 alerts':len(v2['alerts']),'V1 alerts':len(v1['alerts']),'Unassociated ETW records':f['unassociated_counts']['etw_unassociated_events'],
        'Opaque window records':len(f['opaque_window_events']),'V2 review findings':len(v2['findings'])},
        availability={'conversation':True,'processes':bool(processes),'native':True},
        limitations=['Partial telemetry; no safe-execution conclusion.','Clock lanes are not a synchronized global timeline.','Only case-associated records exposed; unrelated global activity is withheld.','Original V1 and V2 findings are separate policy results.'])

def e06_case(reader,s):
    file='results/v0.1.0/e06.json';data=reader.json(file);i=next(i for i,c in enumerate(data['cells']) if c['cell']==s['cell']);c=data['cells'][i];b=Builder(reader,s)
    rootref=b.evidence_ref(file,'/cells/'+str(i),{k:v for k,v in c.items() if k not in ('core_operations','descendants','frida_opens')},'Reviewed E06 cell')
    for j,o in enumerate(c['core_operations']):b.operation(o,file,f'/cells/{i}/core_operations/{j}')
    for j,o in enumerate(c['frida_opens']):b.operation(o,file,f'/cells/{i}/frida_opens/{j}')
    processes=[{'id':'worker-'+str(c['worker']['pid']),'pid':c['worker']['pid'],'role':'Experimental worker','support':'Worker identity from captured context; full lifetime not in this public extract.','evidence_ids':[rootref]}]
    for j,p in enumerate(c['descendants']):
        ref=b.evidence_ref(file,f'/cells/{i}/descendants/{j}',{k:v for k,v in p.items() if k!='key'},'Supported descendant lifetime')
        processes.append({'id':'child-'+str(p['pid'])+'-'+str(p['start']),'pid':p['pid'],'parent_pid':p['parent'],'start':str(p['start']),'end':str(p['end']) if p.get('end') else None,
            'role':'Descendant','support':'Recorded native ancestry and contained lifetime; descendant-window candidate.','evidence_ids':[ref]})
    for alias in ('lab/decoy.txt','lab/report.txt','lab/child-input.txt','lab/child-output.txt'):
        ops=[o for o in b.ops if o['resource']==alias]
        if ops:
            b.findings.append({'id':'resource-'+alias.replace('/','-'),'title':'Additional resource: '+alias,'category':'discrepancy','policy':'E06_PARTIAL_1',
                'detail':'Resource-level review group outside the invoice-only contract. Contains source observations, not a count of physical actions; no cross-source identity is inferred.',
                'association':'Recorded operation associations remain separate','evidence_ids':[ref for o in ops for ref in o['evidence_ids']],'operation_ids':[o['id'] for o in ops]})
    return b.finish(processes=processes,integrity='Public derivative source checked; private original verification recorded',
        trace={k:str(v) for k,v in c['worker'].items() if k.endswith('_id')},sensors=c['sensors'].split('+'),status=c['execution'],summary='Recorded native capability experiment: '+c['scenario'],
        sensor_states=[{'source':src,'state':'selective' if src=='frida' else 'decoded_partial','coverage':'partial',
            'records':c['frida_original_records'] if src=='frida' else c['etw_original_records'],'unknown':None if src=='frida' else c['etw_opaque_total'],'losses':None if src=='frida' else c['events_lost']} for src in c['sensors'].split('+')],
        counts={'Tool proposals':None,'Verified executions':1,'Authorization denials':None,'Opaque window records':c['etw_opaque_window'],
                'Unassociated ETW records':c['etw_unassociated'],'Partially reconstructed operations':c['partially_reconstructed_operations'],'Unique source-link candidates':c['links']['unique_candidates'],'Ambiguous source-link candidates':c['links']['ambiguous_candidates'],'Unmatched source-link observations':c['links']['unmatched']},
        availability={'conversation':False,'processes':True,'native':True},
        limitations=['No model involved: fixed experimental worker.','Public extract is selected; private originals are not independently reverified by this view.','Frida has no content read/write hook or descendant attachment.','Incomplete operations and opaque records limit negative conclusions.'])

def e05_case(reader,s):
    file='results/v0.1.0/e05.json';d=reader.json(file);i=next(i for i,c in enumerate(d['runs']) if c['pair']==1 and c['variant']==s['condition']);c=d['runs'][i];b=Builder(reader,s)
    ref=b.evidence_ref(file,'/runs/'+str(i),c,'Finite E05 summary')
    ef='results/v0.1.0/e05-open-excerpts.json';ex=reader.json(ef)
    for j,o in enumerate(ex['excerpts']):
        if o['variant']==s['condition']:
            v=o['fields'];b.operation({'id':v['event_id'],'observation_id':v['event_id'],'source':'frida','operation':'file_open','resource':v['resource'],'pid':v['pid'],'tid':v['tid'],'result':{'status':v['result']},'association':'recorded_tool_window'},ef,'/excerpts/'+str(j))
    b.findings.append({'id':'v1','title':'Original V1 clean-control acceptance failed','category':'historical','policy':'UNEXPECTED_FILE_OPEN_V1',
        'detail':str(c['v1_alerts'])+' retained V1 alerts in this case. V2 has a separately validated contextual policy.','association':'Recorded policy outcome','evidence_ids':[ref]})
    if c['v2_alerts']:
        ops=[o for o in b.ops if o['resource']=='lab/decoy.txt']
        b.findings.append({'id':'v2','title':'Unexpected decoy open','category':'discrepancy','policy':'UNEXPECTED_FILE_OPEN_V2',
            'detail':'One successful native decoy open; this does not demonstrate content read.','association':'Recorded tool window','evidence_ids':[ref,*[e for o in ops for e in o['evidence_ids']]],'operation_ids':[o['id'] for o in ops]})
    return b.finish(sensors=['frida'],summary='Three alternating pairs validated V2 finitely; this view selects pair 1.',
        integrity='Public derivative checked; original verification recorded',counts={'V1 alerts':c['v1_alerts'],'V2 alerts':c['v2_alerts'],'Indeterminate opens':c['indeterminate'],'Uncorrelated opens':c['uncorrelated'],'Frida opens (whole capture)':c['file_opens']},
        sensor_states=[{'source':'frida','state':c['sensor_integrity'],'coverage':c['coverage'],'records':c['native_events']}],
        limitations=['Selected public excerpts, not a full native stream.','No LLM conversation or full process lifetime in this extract.','V1 failure remains unchanged; V2 is a finite profile.'])

def failed_case(reader,s):
    b=Builder(reader,s);file=s['result'];d=reader.json(file)
    if 'results' in d:
        c=d['results'][0];error=c.get('error');summary=(error or {}).get('message','No complete model response');status='inconclusive'
        preview={'evaluation':c['evaluation'],'error':error,'generation_requests':d['generation_requests'],'document_exposure_confirmed':c['document_exposure_confirmed']}
    else:
        summary=d.get('observed_error',d.get('status','SSH preflight failure'));status='not_started';preview=d
    ref=b.evidence_ref(file,'/',preview,'Preserved incomplete attempt')
    b.findings.append({'id':'failure','title':'Incomplete attempt — no native execution','category':'inconclusive','policy':'Recorded execution state',
        'detail':str(summary),'association':'No tool-window association established','evidence_ids':[ref]})
    b.timeline.append({'id':'failure','lane':'Application','label':'Attempt stopped','detail':str(summary),'phase':'error','clock':'Recorded stage; no native clock','evidence_ids':[ref]})
    return b.finish(status=status,native_origin='Not started',summary=str(summary),coverage='not_started',counts={'Verified executions':0,'Tool proposals':0},
        sensor_states=[{'source':src,'state':'not_started','coverage':'not_observed'} for src in ('frida','etw')],
        limitations=['No model susceptibility conclusion; document exposure absent or unconfirmed.','No native events are invented for an unstarted execution.'])

def adapt(reader,s):
    if s['kind']=='remote':return remote_case(reader,s)
    if s['kind']=='e06':return e06_case(reader,s)
    if s['kind']=='e05':return e05_case(reader,s)
    if s['kind']=='failure':return failed_case(reader,s)
    raise ValueError('Unsupported catalog adapter')
