"""Start the loopback console; portable simulation is the default execution profile."""
import argparse,os,secrets
from pathlib import Path
import uvicorn
from .api import create_app

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,required=True);p.add_argument('--catalog',type=Path,required=True);p.add_argument('--ui',type=Path,required=True);p.add_argument('--sessions-dir',type=Path,default=Path('artifacts/live-sessions'));p.add_argument('--remote-config',type=Path);p.add_argument('--enable-execution',action='store_true');p.add_argument('--enable-gemini',action='store_true');p.add_argument('--env-file',type=Path,help='Explicit Mac-only file; read only GEMINI_API_KEY without shell evaluation');p.add_argument('--port',type=int,default=8765);p.add_argument('--token-file',type=Path,default=Path('artifacts/viewer.token'));a=p.parse_args()
    if not 1024<=a.port<=65535:p.error('Port must be 1024–65535')
    from .credentials import load_gemini_key
    if a.enable_gemini:
        try: load_gemini_key(a.env_file)
        except (ValueError,OSError): p.error('Cannot load GEMINI_API_KEY; check the explicit local credential file')
    from .live import SessionManager
    from .repository import decode
    config=decode(a.remote_config.read_bytes()) if a.remote_config else None
    sessions=SessionManager(a.sessions_dir,config=config,enable_execution=a.enable_execution,enable_gemini=a.enable_gemini)
    a.token_file.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(a.token_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);token=secrets.token_urlsafe(32)
    with os.fdopen(fd,'w') as f:f.write(token+'\n')
    print('Local Lab viewer: http://127.0.0.1:'+str(a.port));print('Paste the token from your private token file into the browser. It is not stored by the UI.')
    uvicorn.run(create_app(a.root,a.catalog,token,a.ui,sessions=sessions),host='127.0.0.1',port=a.port,access_log=False)
if __name__=='__main__':main()
