"""One-way display projections; never assert transformed previews are raw bytes."""
import hashlib
import re

SECRET=re.compile(r'AIza[A-Za-z0-9_-]{20,}|\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,})|(?i:Bearer\s+[^\s"\x27]+)')
PRIVATE=re.compile(r'/Users/[^\s"\x27]+|[A-Za-z]:[\\/][^\s"\x27]+|(?:\\\\)?Device(?:\\\\)[^\s"\x27]+|\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b')
DENIED_KEYS={'authorization','api_key','apikey','password','token','x-goog-api-key','thoughtSignature','_gemini_parts','command','identity_file','target','reader_exe','source_manifest'}

def text(value):
    return PRIVATE.sub('[private path withheld]',SECRET.sub('[credential withheld]',str(value)))

def safe(value):
    if isinstance(value,dict):return {k:safe(v) for k,v in value.items() if k not in DENIED_KEYS}
    if isinstance(value,list):return [safe(v) for v in value]
    if isinstance(value,str):return text(value)
    if isinstance(value,int) and abs(value)>9007199254740991:return str(value)
    return value

def normalize(path):return re.sub(r'\\+','/',str(path)).casefold().rstrip('/')

def resource(value,lab=None,volume=None):
    if value is None:return 'Unknown resource'
    if value.startswith('lab/'):return value
    n=normalize(value)
    if n=='/./mountpointmanager':return 'device/MountPointManager'
    if lab:
        for dos,device in (volume or {}).items():
            prefix=normalize(device)
            if n.startswith(prefix+'/'):n=normalize(dos)+n[len(prefix):]
        prefix=normalize(lab)
        if n.startswith(prefix+'/'):return 'lab/'+n[len(prefix)+1:]
        if n==prefix:return 'lab/'
    return 'restricted-resource/'+hashlib.sha256(str(value).encode()).hexdigest()[:10]
