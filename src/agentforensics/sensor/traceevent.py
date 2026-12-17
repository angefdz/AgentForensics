"""Run the pinned project-local offline reader; no runtime installation or capture."""

import hashlib
import json
from pathlib import Path
import subprocess


def sha256(path):
    """Hash evidence bytes without altering the source."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_reader(reader, manifest):
    """Check the exact local executable/assets before a tool can be released."""
    assets=json.loads(manifest.read_text(encoding='utf-8'))['files']
    required={'Reader.exe','Reader.exe.config','Microsoft.Diagnostics.Tracing.TraceEvent.dll',
              'Microsoft.Diagnostics.FastSerialization.dll','System.Runtime.CompilerServices.Unsafe.dll'}
    if len(assets)!=len(required) or {r['path'] for r in assets} != required or reader.name!='Reader.exe':
        raise ValueError('Exact offline reader deployment manifest required')
    for item in assets:
        if (reader.parent/item['path']).is_symlink() or sha256(reader.parent/item['path'])!=item['sha256']:
            raise RuntimeError('Reader deployment integrity failure')
    return assets


def decode_etl(directory, reader, manifest):
    """Verify trusted deployment assets and unchanged ETL before accepting output."""
    assets=verify_reader(reader,manifest)
    digest=sha256(directory/'original.etl')
    argv=[str(reader),str(directory/'original.etl'),digest,str(directory/'decoded')]
    with (directory/'traceevent.stdout.log').open('xb') as out, (directory/'traceevent.stderr.log').open('xb') as err:
        completed=subprocess.run(argv,stdout=out,stderr=err,timeout=60)
    record={'argv':argv,'exit_code':completed.returncode,'etl_sha256':digest,
            'reader_manifest':assets}
    (directory/'traceevent-command.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
    if sha256(directory/'original.etl')!=digest:
        raise RuntimeError('ETL changed while decoding')
    health=json.loads((directory/'decoded/health.json').read_text(encoding='utf-8'))
    if health['etl_sha256']!=digest or health['etl_sha256_after']!=digest:
        raise RuntimeError('Reader input integrity failure')
    return {**health,'process_exit':completed.returncode,
            'usable':completed.returncode==0 and health['state']=='decoded_unvalidated' and health['field_errors']==0}
