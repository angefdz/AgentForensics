"""Explicit multisource envelope; legacy archive policy remains unchanged."""

PROFILE='AF_MULTISOURCE_BUNDLE_1'
SCHEMA='AF_TOOL_RESPONSE_2'
ZIP_LIMIT=32*1024*1024
EXPANDED_LIMIT=192*1024*1024
ETW=('etw/profile.wprp','etw/health.json','etw/commands.json','etw/original.etl',
     'etw/events.xml','etw/events-summary-pass.xml','etw/schema.xml','etw/summary.txt',
     'etw/traceevent.stdout.log','etw/traceevent.stderr.log','etw/traceevent-command.json',
     'etw/decoded/events.jsonl','etw/decoded/health.json')+tuple(
    f'etw/{i:02d}-{name}.{stream}.log' for i,name in enumerate(
        ['profile-list','start','running-status','stop-help','final-status','stop','decode-raw','decode-summary'],1)
    for stream in ('stdout','stderr'))


def selected(config):
    """Absent selection is the unchanged legacy protocol, not an implicit upgrade."""
    value=config.get('sensors')
    if value is not None and value not in ('frida','etw','frida+etw'):
        raise ValueError('Invalid trusted sensor selection')
    return value


def members(legacy,sensors):
    """Exact per-capability members, without directory globs or dynamic paths."""
    if sensors is None:return tuple(legacy)
    names=[n for n in legacy if n!='capture/native-view.json' or 'frida' in sensors]
    names+=['volume-map.json','sensor-health.json']
    if 'etw' in sensors:names+=['reader-deployment.json',*ETW]
    return tuple(names)


def deployment(config,request,lab):
    """Bind trusted source selection and reader pin to this laboratory/call."""
    from agentforensics.worker.protocol import CONTRACT
    result={'deployment_sha256':config['deployment_sha256'],'variant':config['variant'],
        'contract_id':CONTRACT,'lab_root':str(lab)}
    sensors=selected(config)
    if sensors is not None:
        result.update(sensors=sensors,bundle_profile=PROFILE,
            reader_manifest_sha256=config.get('reader_manifest_sha256') if 'etw' in sensors else None)
    from agentforensics.worker.fixtures import configured
    profile = configured(config)
    if profile is not None:
        result['fixture_profile'] = profile
    return result
