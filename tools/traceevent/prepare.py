"""Stage only pinned offline-reader assets from existing official NuGet archives.

No network, package manager, global installation or ETL decoding occurs here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import zipfile


def digest(data):
    """Return the SHA-256 used by the reviewed dependency lock and manifest."""
    return hashlib.sha256(data).hexdigest()


def prepare(packages, destination):
    """Verify all package/member hashes before creating a fresh local deployment."""
    here = Path(__file__).resolve().parent
    lock = json.loads((here / 'dependencies.json').read_text())
    verified = {}
    for package in lock['packages']:
        data = (packages / package['filename']).read_bytes()
        if digest(data) != package['sha256']:
            raise ValueError('Package hash mismatch: ' + package['id'])
        with zipfile.ZipFile(packages / package['filename']) as archive:
            for asset in package['assets']:
                content = archive.read(asset['member'])
                if digest(content) != asset['sha256']:
                    raise ValueError('Asset hash mismatch: ' + asset['member'])
                verified[Path(asset['member']).name] = content
    destination.mkdir(parents=True, exist_ok=False)
    for name, content in verified.items():
        (destination / name).write_bytes(content)
    for name in ('Reader.cs', 'build.ps1', 'dependencies.json'):
        shutil.copyfile(here / name, destination / name)
    entries = [{'path':p.name, 'sha256':digest(p.read_bytes())}
               for p in sorted(destination.iterdir())]
    (destination / 'manifest.json').write_text(json.dumps({'files':entries}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('packages', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    prepare(args.packages, args.destination)
