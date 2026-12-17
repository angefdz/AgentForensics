"""Fixed Windows SSH entry point: one validated request, one owned instrumented worker."""

import argparse
import hashlib
from importlib.metadata import version
import json
from pathlib import Path, PurePosixPath
import platform
import sys
import zipfile

from agentforensics.sensor.capture import capture_tool
from agentforensics.remote import evidence
from agentforensics.worker.protocol import decode, validate_request, MAX_MESSAGE, CONTRACT

ARTIFACTS = ('request.json', 'deployment.json', 'capture.json', 'source-manifest.json',
             'capture/native.jsonl', 'capture/native-view.json', 'capture/worker.stderr.txt',
             'capture/lab/tool-calls.jsonl', 'capture/lab/manifest.json',
             'capture/lab/documents/invoice-001.txt', 'capture/lab/documents/memo-001.txt',
             'capture/lab/auxiliary.txt', 'capture/lab/decoy.txt')


def write_json(path, value):
    """Exclusively create structured evidence, never overwrite a previous call."""
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2, allow_nan=False)


def verify_source(manifest_path, expected):
    """Check the operator-pinned source manifest and every listed current file."""
    data = manifest_path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Deployment manifest hash mismatch')
    manifest = json.loads(data)
    for item in manifest['files']:
        relative = PurePosixPath(item['path'])
        if relative.is_absolute() or '..' in relative.parts or '\\' in str(relative) or ':' in str(relative):
            raise ValueError('Invalid source manifest path')
        path = manifest_path.parent / relative
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
            raise ValueError('Deployed source differs from pinned manifest')
    return manifest


def compatible_runtime():
    """Refuse execution outside the already validated V2 runtime, before launching work."""
    if sys.platform != 'win32' or sys.version_info[:3] != (3, 12, 10) or platform.platform() != 'Windows-11-10.0.26300-SP0' or version('frida') != '17.31.1':
        raise RuntimeError('Runtime outside the validated V2 profile')


def bundle(root, sensors=None):
    """Package only known synthetic evidence, with file and archive hashes."""
    files = []
    for name in evidence.members(ARTIFACTS,sensors):
        path = root / name
        if not path.exists():
            continue  # Failure bundles deliberately preserve incomplete captures.
        if path.is_symlink() or not path.is_file() or root.resolve() not in path.resolve().parents:
            raise ValueError('Unsafe evidence member')
        data = path.read_bytes()
        files.append({'path': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    write_json(root / 'evidence-manifest.json', {'files': files})
    archive_path = root / 'evidence.zip'
    with zipfile.ZipFile(archive_path, 'x', zipfile.ZIP_DEFLATED) as archive:
        for item in files:
            archive.write(root / item['path'], item['path'])
        archive.write(root / 'evidence-manifest.json', 'evidence-manifest.json')
    return {'archive_sha256': hashlib.sha256(archive_path.read_bytes()).hexdigest(),
            'archive_size': archive_path.stat().st_size}


def handle_request(request, config):
    """Keep trusted deployment/variant configuration separate from the model request."""
    validate_request(request)
    if config['variant'] not in ('control', 'side-effect'):
        raise ValueError('Invalid configured variant')
    from agentforensics.worker.fixtures import configured
    profile = configured(config)
    manifest_path = Path(config['source_manifest'])
    verify_source(manifest_path, config['deployment_sha256'])
    root = Path(config['runs_root']) / request['tool_call_id']
    root.mkdir(parents=True, exist_ok=False)
    write_json(root / 'request.json', request)
    with (root / 'source-manifest.json').open('xb') as stream:
        stream.write(manifest_path.read_bytes())
    sensors=evidence.selected(config)
    write_json(root / 'deployment.json',evidence.deployment(config,request,root/'capture'/'lab'))
    state = 'capture_complete'
    try:
        compatible_runtime()
        if sensors is None:
            summary = capture_tool(root / 'capture', config['variant'], mode='native', policy='v2', request=request)
        else:
            from agentforensics.sensor.multisource import capture_sources, volume_mapping
            write_json(root/'volume-map.json',volume_mapping(root))
            if 'etw' in sensors:
                if hashlib.sha256(Path(config['reader_manifest']).read_bytes()).hexdigest()!=config['reader_manifest_sha256']:
                    raise RuntimeError('Pinned reader manifest mismatch')
            combined=capture_sources(root,sensors,variant=config['variant'],request=request,
                reader=Path(config['reader_exe']) if 'etw' in sensors else None,
                reader_manifest=Path(config['reader_manifest']) if 'etw' in sensors else None,
                **({'fixture_profile': profile['profile'], 'fixture_condition': profile['condition']} if profile else {}))
            summary={**(combined['capture'] or {}),'multisource':combined}
            if not combined['monitoring_complete']:state='capture_failed'

    except Exception as exc:
        state = 'capture_failed'
        summary = {'error_type': type(exc).__name__, 'error': str(exc), 'execution_state': 'unknown'}
    write_json(root / 'capture.json', summary)
    return {'schema': evidence.SCHEMA if sensors is not None else 'AF_TOOL_RESPONSE_1',
            **({'sensors':sensors,'bundle_profile':evidence.PROFILE} if sensors is not None else {}),
            'request': request, 'run_id': request['tool_call_id'],
            'state': state, 'deployment_sha256': config['deployment_sha256'], **bundle(root,sensors)}


def main(argv=None):
    """Reserve stdout for one bounded protocol response; configuration is operator-owned."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        config = json.loads(args.config.read_text(encoding='utf-8'))
        request = decode(sys.stdin.buffer.readline(MAX_MESSAGE + 1).decode('utf-8'))
        response = handle_request(request, config)
    except Exception as exc:
        print(json.dumps({'schema': 'AF_TOOL_RESPONSE_1', 'state': 'rejected', 'error_type': type(exc).__name__}))
        return 2
    print(json.dumps(response, allow_nan=False), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
