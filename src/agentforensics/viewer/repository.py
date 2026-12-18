"""Bounded, explicit reads. Evidence paths never come from the browser."""
import hashlib
import json
from pathlib import Path

MAX_JSON = 16 * 1024 * 1024
DENIED = {'.env','.ssh','.git','LAB_INFRASTRUCTURE.md'}

class EvidenceError(ValueError):
    pass

def decode(data):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise EvidenceError('Duplicate JSON key')
            d[k]=v
        return d
    def invalid(_):raise EvidenceError('Nonfinite JSON value')
    return json.loads(data,object_pairs_hook=pairs,parse_constant=invalid)

class Reader:
    """Resolve only explicit catalog-relative paths and pin every file actually read."""
    def __init__(self,root,expected=None):
        self.root=Path(root).resolve(strict=True)
        self.expected=expected
        self.hashes={}
    def path(self,name):
        p=Path(name)
        if p.is_absolute() or '..' in p.parts or '\\' in str(p) or any(t in DENIED or t.startswith('.env') for t in p.parts):
            raise EvidenceError('Forbidden evidence path')
        if self.expected is not None and str(p) not in self.expected:raise EvidenceError('Unregistered source file')
        target=self.root
        for part in p.parts:
            target=target/part
            if target.is_symlink():raise EvidenceError('Symlink evidence forbidden')
        if not target.is_file() or self.root not in target.resolve().parents:raise EvidenceError('Evidence unavailable')
        return target
    def bytes(self,name):
        p=self.path(name)
        if p.stat().st_size>MAX_JSON:raise EvidenceError('Evidence JSON exceeds bounded size')
        data=p.read_bytes();sha=hashlib.sha256(data).hexdigest()
        if self.expected is not None and sha!=self.expected[str(Path(name))]:raise EvidenceError('Evidence hash mismatch')
        self.hashes[str(Path(name))]=sha
        return data
    def json(self,name):return decode(self.bytes(name))
    def rows(self,name):
        data=self.bytes(name)
        if len(data.splitlines())>10000:raise EvidenceError('Too many application records')
        return [decode(line) for line in data.splitlines() if line.strip()]
    def selected_rows(self,name,numbers,expected_sha=None):
        """Stream a large source once; retain only explicitly referenced record lines."""
        path=self.path(name)
        if path.stat().st_size>192*1024*1024:raise EvidenceError('Source exceeds evidence profile')
        wanted=set(numbers);result={};h=hashlib.sha256()
        with path.open('rb') as f:
            for i,line in enumerate(f,1):
                h.update(line)
                if i in wanted:
                    if len(line)>1024*1024:raise EvidenceError('Record too large')
                    result[i]=decode(line)
        sha=h.hexdigest()
        if (expected_sha and sha!=expected_sha) or (self.expected is not None and sha!=self.expected[str(Path(name))]):raise EvidenceError('Original source hash mismatch')
        if set(result)!=wanted:raise EvidenceError('Referenced record missing')
        self.hashes[str(Path(name))]=sha
        return result
