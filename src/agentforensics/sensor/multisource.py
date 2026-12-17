"""Small shared source lifecycle; no inference, SSH transport or forensic policy."""

import ctypes
import json
from pathlib import Path

from agentforensics.sensor.capture import capture_tool
from agentforensics.sensor.etw import WprRecorder, windows_clock
from agentforensics.sensor.traceevent import verify_reader, decode_etl

SENSORS=('frida','etw','frida+etw')


def volume_mapping(root):
    """Record the project drive's QueryDosDevice metadata without opening a device."""
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.QueryDosDeviceW.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_ulong]
    api.QueryDosDeviceW.restype=ctypes.c_ulong
    result=ctypes.create_unicode_buffer(32768)
    if not api.QueryDosDeviceW(root.drive,result,len(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    return {root.drive:result.value}


def capture_sources(root, sensors, *, capture_dir='capture', reader=None, reader_manifest=None,
                    capture_function=None, **options):
    """Prepare selected sources before launch and retain each source's actual status.

    Caller owns the fresh root. Required-source failure is fatal to verified
    delivery, even if execution already completed. No execution retry occurs.
    """
    if sensors not in SENSORS or capture_dir not in ('capture','run'):
        raise ValueError('Invalid trusted capture configuration')
    capture_function=capture_function or capture_tool
    health={s:{'enabled':s in sensors,'state':'pending' if s in sensors else 'disabled',
               'coverage':'partial' if s in sensors else 'not_enabled'} for s in ('frida','etw')}
    recorder=capture=None;errors=[]
    try:
        if 'etw' in sensors:
            if reader is None or reader_manifest is None:
                raise ValueError('Trusted offline reader required')
            verify_reader(Path(reader),Path(reader_manifest))
            with (root/'reader-deployment.json').open('xb') as f:f.write(Path(reader_manifest).read_bytes())
            recorder=WprRecorder(root/'etw');recorder.start()
            health['etw'].update(state='recording',sensor_id=recorder.instance)
        capture=capture_function(root/capture_dir,mode='hybrid' if 'frida' in sensors else 'conventional',
            policy='v2',observation_clock=windows_clock,**options)
    except Exception as exc:
        errors.append({'phase':'capture_or_preparation','type':type(exc).__name__,'message':str(exc)})
    finally:
        if recorder and recorder.running:
            try:recorder.stop()
            except Exception as exc:
                errors.append({'phase':'etw_stop','type':type(exc).__name__,'message':str(exc)})
                try:recorder.cancel()
                except Exception as cleanup:errors.append({'phase':'etw_cleanup','type':type(cleanup).__name__,'message':str(cleanup)})
    if recorder and (root/'etw/original.etl').exists():
        try:
            recorder.decode()
            decoded=decode_etl(root/'etw',Path(reader),Path(reader_manifest))
            health['etw'].update(decoder=decoded,state='decoded_partial' if decoded['usable'] else 'failed')
            if not decoded['usable']:errors.append({'phase':'etw_decode','message':'Required decoder unusable'})
        except Exception as exc:
            health['etw']['state']='failed'
            errors.append({'phase':'etw_decode','type':type(exc).__name__,'message':str(exc)})
    elif 'etw' in sensors:
        health['etw']['state']='failed'
    raw=[]
    if (root/capture_dir/'native.jsonl').exists():
        raw=[json.loads(line) for line in (root/capture_dir/'native.jsonl').read_text(encoding='utf-8').splitlines()]
    if 'frida' in sensors:
        valid=(any(r.get('kind')=='sensor_complete' for r in raw)
               and not any(r.get('kind') in ('sensor_error','cleanup_error') for r in raw))
        attempted=bool(raw)
        health['frida'].update(state='complete_selective' if valid else 'failed' if attempted else 'not_started',coverage='selective_CreateFileW',
            sensor_id=next((r.get('sensor_id') for r in raw if r.get('source')=='frida'),None))
        if not valid and attempted:errors.append({'phase':'frida','message':'Required Frida lifecycle incomplete'})
    result={'capture':capture,'sensor_health':health,'errors':errors,
        'execution_state':'completed' if capture else 'unknown' if any(r.get('kind')=='execution_begin' for r in raw) else 'not_started',
        'monitoring_complete':capture is not None and not errors}
    with (root/'sensor-health.json').open('x',encoding='utf-8') as f:json.dump(result,f,indent=2)
    return result
