"""Loopback evidence service with optional explicitly gated active sessions."""
import hmac,re,asyncio,json
from pathlib import Path
from fastapi import FastAPI,Request,HTTPException
from fastapi.responses import JSONResponse,StreamingResponse
from pydantic import BaseModel,ConfigDict,Field
from typing import Literal
from fastapi.staticfiles import StaticFiles
from .adapters import adapt
from .repository import Reader,decode,EvidenceError

def create_app(root,catalog,token,ui=None,*,sessions=None):
    root=Path(root).resolve(strict=True);path=Path(catalog)
    if path.is_symlink() or path.stat().st_size>4*1024*1024:raise EvidenceError('Invalid private catalog')
    data=decode(path.read_bytes())
    if data['schema_version']!='AF_PRIVATE_CATALOG_1':raise EvidenceError('Unsupported catalog')
    specs={s['id']:s for s in data['cases']}
    if len(specs)!=len(data['cases']) or len(specs)>100:raise EvidenceError('Invalid catalog identities')
    if len(token)<32:raise EvidenceError('Strong viewer token required')
    app=FastAPI(title='AgentForensics evidence viewer',docs_url=None,redoc_url=None,openapi_url=None)
    @app.middleware('http')
    async def guard(request:Request,call_next):
        host=request.headers.get('host','');origin=request.headers.get('origin')
        if not re.fullmatch(r'(127\.0\.0\.1|localhost)(:\d+)?',host):return JSONResponse({'detail':'Loopback host required'},403)
        if origin and origin not in ('http://'+host,):return JSONResponse({'detail':'Cross-origin requests forbidden'},403)
        if request.url.path.startswith('/api/') and not hmac.compare_digest(request.headers.get('x-viewer-token',''),token):return JSONResponse({'detail':'Viewer token required'},401)
        if request.method not in ('GET','HEAD'):
            allowed = sessions is not None and request.method=='POST' and re.fullmatch(r'/api/live/sessions(?:/[a-f0-9-]{36}/(?:turns|save))?',request.url.path)
            if not allowed:return JSONResponse({'detail':'Operation forbidden'},405)
            length=request.headers.get('content-length','')
            if not length.isascii() or not length.isdigit():return JSONResponse({'detail':'Content-Length required'},411)
            if int(length)>32768:return JSONResponse({'detail':'Request too large'},413)
            body=await request.body()
            if len(body)>32768:return JSONResponse({'detail':'Request too large'},413)
            try:
                if body:decode(body)
            except ValueError:return JSONResponse({'detail':'Invalid JSON'},422)
        response=await call_next(request)
        response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
            'Content-Security-Policy':"default-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'self'; frame-ancestors 'none'"})
        return response
    @app.get('/api/catalog')
    def index():
        return {'schema_version':'AF_DASHBOARD_CATALOG_1','cases':[{k:s.get(k,['frida','etw'] if k=='sensors' else None) for k in ('id','title','experiment','condition','producer','sensors','pair_group')}|{'status':s.get('status','stored')} for s in specs.values()]}
    @app.get('/api/cases/{case_id}')
    def case(case_id:str):
        if case_id not in specs:raise HTTPException(404,'Unknown catalog case')
        s=specs[case_id]
        try:return adapt(Reader(root,s['source_hashes']),s).model_dump(mode='json')
        except (ValueError,KeyError,TypeError,IndexError,AttributeError,OSError) as exc:raise HTTPException(409,'Evidence unavailable, incompatible or integrity check failed') from exc
    if sessions is not None:
        class NewSession(BaseModel):
            model_config=ConfigDict(extra='forbid',strict=True)
            profile:Literal['simulation','gemini-simulation','scripted-windows','gemini-windows']|None=None
            model:Literal['scripted','gemini']|None=None
            environment:Literal['local','windows']|None=None
        class EmptyCommand(BaseModel):
            model_config=ConfigDict(extra='forbid',strict=True)
        class Instruction(BaseModel):
            model_config=ConfigDict(extra='forbid',strict=True)
            instruction:str=Field(min_length=1,max_length=8192)
        def live_error(exc):
            # Never serialize configuration, credentials or arbitrary exception messages.
            raise HTTPException(409,'Session unavailable, busy, disabled or integrity verification failed') from exc
        @app.get('/api/live/capabilities')
        def capabilities():return sessions.capabilities()
        @app.get('/api/live/sessions')
        def live_list():return {'sessions':sessions.list()}
        @app.post('/api/live/sessions',status_code=201)
        def new_session(body:NewSession):
            try:return sessions.create(body.profile,model=body.model,environment=body.environment).snapshot()
            except (ValueError,OSError) as exc:live_error(exc)
        @app.get('/api/live/sessions/{session_id}')
        def live_snapshot(session_id:str):
            try:return sessions.snapshot(session_id)
            except (ValueError,KeyError,OSError) as exc:live_error(exc)
        @app.post('/api/live/sessions/{session_id}/turns',status_code=202)
        def send_instruction(session_id:str,body:Instruction):
            try:return sessions.submit(session_id,body.instruction)
            except (ValueError,KeyError,OSError) as exc:live_error(exc)
        @app.post('/api/live/sessions/{session_id}/save')
        def save_session(session_id:str,body:EmptyCommand):
            try:
                session=sessions.get(session_id);session.close();return session.snapshot()
            except (ValueError,KeyError,OSError) as exc:live_error(exc)
        @app.get('/api/live/sessions/{session_id}/cases/{case_id}')
        def live_case(session_id:str,case_id:str):
            try:return sessions.case(session_id,case_id).model_dump(mode='json')
            except (ValueError,KeyError,OSError) as exc:live_error(exc)
        @app.get('/api/live/sessions/{session_id}/events')
        async def live_events(session_id:str,request:Request,after:int=0):
            header=request.headers.get('last-event-id')
            try:
                cursor=int(header) if header is not None else after
                session=sessions.get(session_id)
                if cursor<0 or cursor>len(session.events):raise ValueError('Invalid event cursor')
            except (ValueError,KeyError,OSError) as exc:live_error(exc)
            async def stream():
                nonlocal cursor
                while not await request.is_disconnected():
                    with session.lock:
                        rows=list(session.events[cursor:]);closed=session.closed
                    for row in rows:
                        cursor=row['sequence']
                        yield 'id: '+str(cursor)+'\nevent: observation\ndata: '+json.dumps(row,ensure_ascii=False)+'\n\n'
                    if closed:break
                    # This is connection liveness only, never tool/sensor progress.
                    yield ': connection alive; no sensor assertion\n\n'
                    await asyncio.sleep(.2)
            return StreamingResponse(stream(),media_type='text/event-stream',headers={'X-Accel-Buffering':'no'})
    if ui:
        directory=Path(ui).resolve(strict=True)
        if directory.name!='dist-lab' or not (directory/'index.html').is_file():raise EvidenceError('Dedicated dist-lab build required')
        app.mount('/',StaticFiles(directory=str(directory),html=True),name='viewer')
    return app
