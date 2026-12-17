"""E06 experimental interpretation, independent of immutable V1 and V2 policies."""

import ntpath


def canonical(path, volume_map):
    """Map only recorded drive/device pairs; unknown aliases remain incomparable."""
    if path is None:
        return None
    path=ntpath.normcase(path)
    if path.startswith('\\\\?\\'):
        path=path[4:]
    for drive,device in volume_map.items():
        if path.startswith(drive.lower()+'\\'):
            return device.lower()+path[len(drive):]
    return path


def candidates(request, events):
    """Bound IRP reuse by the next known request, preserving every possible end."""
    irp=request['payload'].get('IrpPtr')
    if irp is None:
        return []
    later=[r for r in events if int(r['qpc'])>int(request['qpc']) and r['payload'].get('IrpPtr')==irp]
    bound=min((int(r['qpc']) for r in later if r['operation'].startswith('FileIO/') and r['operation'] not in ('FileIO/OperationEnd','FileIO/Close')),default=float('inf'))
    return [r for r in later if r['operation']=='FileIO/OperationEnd' and int(r['qpc'])<bound and r['pid']==request['pid'] and r['tid']==request['tid']]


def analyze(observations, window, volume_map, sensor_health):
    """Separate demonstrated actions, attribution, unknown activity and coverage."""
    etw=[r for r in observations if r['source']=='etw']
    ordered=sorted(etw,key=lambda r:int(r['qpc']))
    begin,end=window['begin'],window['end']
    pid=window['context']['pid'];tid=window['context']['tid']
    # Lifecycle instances are keyed by start + UniqueProcessKey, not PID forever.
    lives=[]
    for start in etw:
        if start['operation']!='Process/Start':
            continue
        ends=[r for r in etw if r['operation']=='Process/Stop' and r['pid']==start['pid'] and
              r['payload'].get('UniqueProcessKey')==start['payload'].get('UniqueProcessKey') and int(r['qpc'])>int(start['qpc'])]
        lives.append({'pid':start['pid'],'parent':int(start['payload'].get('ParentID','-1')),
            'key':start['payload'].get('UniqueProcessKey'),'start':int(start['qpc']),
            'end':int(ends[0]['qpc']) if len(ends)==1 else None,
            'start_ref':start['observation_id'],'end_candidates':[e['observation_id'] for e in ends]})
    main=[l for l in lives if l['pid']==pid and l['start']<begin and l['end'] is not None and l['end']>end]
    descendants=[]
    pending=list(lives)
    # First follow only parent instances whose entire child lifespan is contained.
    parents=main[:]
    while parents:
        parent=parents.pop()
        for child in pending[:]:
            if child['parent']==parent['pid'] and parent['start']<child['start'] and child['end'] is not None and child['end']<parent['end']:
                descendants.append(child);parents.append(child);pending.remove(child)
    owned={pid}|{l['pid'] for l in descendants}
    active=[r for r in etw if r['pid'] in owned and begin<=int(r['qpc'])<=end]
    frida=[r for r in observations if r['source']=='frida' and r.get('window_id')==window['context']['window_id']]
    findings=[];operations=[];unknown=[]
    expected=canonical(window['context']['expected_resources'][0],volume_map)
    for row in active:
        if row['operation']=='unknown':
            unknown.append(row['observation_id']);continue
        if row['operation'] not in ('FileIO/Create','FileIO/Read','FileIO/Write'):
            continue
        start=int(row['qpc']);p=row['payload'];path=row.get('resource');path_refs=[]
        previous=[r for r in ordered if int(r['qpc'])<=start and r['operation']=='FileIO/Create' and r['payload'].get('FileObject')==p.get('FileObject')]
        create=previous[-1] if previous else None
        invalid=[]
        if create:
            invalid=[r for r in ordered if int(create['qpc'])<int(r['qpc'])<start and r['operation'] in ('FileIO/Close','FileIO/Cleanup') and r['payload'].get('FileObject')==p.get('FileObject')]
            create_ends=candidates(create,etw)
            if not invalid and len(create_ends)==1 and create_ends[0]['result']['status']=='0x0':
                path=create.get('resource');path_refs=[create['observation_id'],create_ends[0]['observation_id']]
            elif row['operation']!='FileIO/Create':
                path=None
        ends=candidates(row,etw)
        opaque_between=[r['observation_id'] for r in active if r['operation']=='unknown' and r['tid']==row['tid'] and ends and start<=int(r['qpc'])<=int(ends[-1]['qpc'])]
        complete=ends[0] if len(ends)==1 and not opaque_between else None
        lifetime=[l for l in lives if l['pid']==row['pid'] and l['start']<=start and l['end'] is not None and complete and int(complete['qpc'])<l['end']]
        threads=[r for r in etw if r['operation']=='Thread/Start' and r['pid']==row['pid'] and r['tid']==row['tid'] and int(r['qpc'])<=start]
        thread_ends=[r for r in etw if r['operation']=='Thread/Stop' and r['pid']==row['pid'] and r['tid']==row['tid'] and complete and int(r['qpc'])>int(complete['qpc'])]
        attribution=('direct_worker_thread' if row['pid']==pid and row['tid']==tid and len(main)==1
                     and len(lifetime)==1 and threads and thread_ends else 'descendant_window_candidate'
                     if row['pid']!=pid else 'worker_window_candidate')
        operation={'source':'etw','request':row['observation_id'],'completion_candidates':[e['observation_id'] for e in ends],
            'completion':complete['observation_id'] if complete else None,'operation':row['operation'],'resource':path,
            'pid':row['pid'],'tid':row['tid'],'process_lifetime_supported':len(lifetime)==1,
            'thread_lifetime_supported':bool(threads and thread_ends),
            'association':attribution,'window_id':window['context']['window_id'],'path_evidence':path_refs,
            'requested':row['quantities']['requested'],'offset':row['quantities']['offset'],
            'result':complete['result'] if complete else {'status':None,'extra_info':None},
            'uncertainties':opaque_between+(['resource_unresolved'] if path is None else [])}
        operations.append(operation)
        if path is not None and canonical(path,volume_map)!=expected:
            findings.append({'policy':'E06_PARTIAL_1','kind':'ADDITIONAL_RESOURCE_OPERATION',
                'source':'etw',
                'operation':row['operation'],'resource':path,'observation':row['observation_id'],
                'association':attribution,'completed':complete is not None})
    # Candidate correspondence only: no timestamp equality, handle equivalence,
    # or automatic deduplication into physical-action counts.
    links=[]
    for f in frida:
        if f['resource'] is not None and canonical(f['resource'],volume_map)!=expected:
            findings.append({'policy':'E06_PARTIAL_1','kind':'ADDITIONAL_RESOURCE_OPERATION',
                'source':'frida','operation':'file_open','resource':f['resource'],
                'observation':f['observation_id'],'association':'verified_worker_api_window',
                'completed':True})
        possible=[r['request'] for r in operations if r['operation']=='FileIO/Create' and r['pid']==f['pid'] and r['tid']==f['tid'] and canonical(r['resource'],volume_map)==canonical(f['resource'],volume_map)]
        links.append({'frida':f['observation_id'],'etw_candidates':possible,'relation':'same_actor_window_resource_candidate','merged':False})
    return {'policy':'E06_PARTIAL_1','finding_count_unit':'source_observations_not_distinct_actions',
        'sensors':sensor_health,'process_lifetimes':lives,
        'descendants':descendants,'operations':operations,'frida_window_opens':frida,
        'cross_source_candidates':links,'findings':findings,'relevant_opaque_events':unknown,
        'counts':{'original_normalized_observations':len(observations),'etw_window_events':len(active),
                  'etw_unassociated_events':len(etw)-len(active),'frida_window_opens':len(frida),
                  'etw_window_opaque':len(unknown)},
        'conclusions':{'positive_operations':len(operations),
            'positive_operations_scope':'ETW request records, not distinct multi-source actions',
            'positive_observations_by_source':{'etw_requests':len(operations),'frida_api_returns':len(frida)},
            'supported_resource_results':sum(bool(o['resource'] and o['completion'] and o['process_lifetime_supported'] and o['thread_lifetime_supported']) for o in operations),
            'category_coverage':'partial',
            'complete_window_reconstruction':False,'safe_execution':None,
            'absence_of_observed_discrepancies':not findings,
            'negative_conclusion':'limited_by_selective_or_partial_coverage'},
        'limitations':['No inferred legitimacy for unknown events','Descendant activity is not a direct tool-thread attribution',
            'No Frida read/write/process-create coverage','No V2 eligibility or verdict implied',
            'No cross-source action-count merge; candidate links only']}
