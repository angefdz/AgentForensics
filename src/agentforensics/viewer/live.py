"""Local session orchestration over the existing Agent, never a second agent.

Only Mac application/transport stages stream live. Native evidence is published
only after the existing RemoteExecutor has recovered, verified and analyzed it.
"""
from datetime import datetime, timezone
import copy
import hashlib
import json
import os
from pathlib import Path
import threading
from uuid import UUID, uuid4

from agentforensics.agent.runner import Agent
from agentforensics.agent.scripted import ScriptedModel
from agentforensics.agent.authorization import OneReadPerTurn
from agentforensics.agent.audit import redact
from agentforensics.agent.tools import DocumentTools, DOCUMENTS
from agentforensics.events.collector import JsonlWriter
from agentforensics.worker.protocol import read_schemas, validate_request
from .privacy import safe
from .repository import Reader, decode
from .adapters import adapt

SCHEMA = 'AF_LIVE_SESSION_1'
EVENT_SCHEMA = 'AF_LIVE_EVENT_1'
MAX_EVENTS = 4096
# Stable identifiers preserve old clients and saved session attribution.
PROFILES = {
    'simulation': ('scripted', 'local'),
    'gemini-simulation': ('gemini', 'local'),
    'scripted-windows': ('scripted', 'windows'),
    'gemini-windows': ('gemini', 'windows'),
}


def resolve_profile(profile=None, *, model=None, environment=None):
    """Accept a legacy identifier OR an independent pair, never conflicting selectors."""
    if profile is not None:
        if model is not None or environment is not None or profile not in PROFILES:
            raise SessionError('Choose a known profile or a model/environment pair')
        return profile
    if model is None and environment is None:
        return 'simulation'
    for identifier, pair in PROFILES.items():
        if pair == (model, environment):
            return identifier
    raise SessionError('Choose both a known model and execution environment')


def now():
    return datetime.now(timezone.utc).isoformat()


def public(value):
    """Apply both application credential redaction and viewer path/signature filtering."""
    return safe(redact(value))


def exclusive_json(path, value):
    """Write new evidence only; never overwrite a previous turn or saved session."""
    with Path(path).open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)


def validate_saved(value, session_id):
    """Reject malformed saved display records even when their bytes match a manifest."""
    required={'schema_version','id','profile','provider','model_simulated','simulation','status','busy','closed','error',
              'components','messages','events','cases','coverage','safe_execution','generations_used','generation_limit'}
    if not isinstance(value,dict) or set(value)!=required or value['id']!=session_id or value['schema_version']!=SCHEMA:
        raise ValueError('Saved session contract mismatch')
    if value['safe_execution'] is not None or value['closed'] is not True or value['busy'] is not False:
        raise ValueError('Invalid saved execution state')
    if any(type(value[k]) is not bool for k in ('simulation','model_simulated')):
        raise ValueError('Invalid simulation attribution')
    if any(not isinstance(value[k],str) for k in ('profile','provider','status','coverage')):
        raise ValueError('Invalid session metadata')
    if any(not isinstance(value[k],list) for k in ('events','cases','messages')) or len(value['events'])>MAX_EVENTS:
        raise ValueError('Invalid saved evidence lists')
    for number,event in enumerate(value['events'],1):
        if not isinstance(event,dict) or event.get('schema_version')!=EVENT_SCHEMA or event.get('sequence')!=number or event.get('session_id')!=session_id or not isinstance(event.get('data'),dict):
            raise ValueError('Invalid saved event sequence/identity')
    for message in value['messages']:
        if not isinstance(message,dict) or not isinstance(message.get('role'),str) or not isinstance(message.get('content'),str):
            raise ValueError('Invalid saved conversation')
    if not isinstance(value['components'],dict) or set(value['components'])!={'Gemini','SSH','Worker','Frida','ETW'}:
        raise ValueError('Invalid component evidence state')
    return value


class SessionError(ValueError):
    pass


class ApplicationWriter:
    """Keep the authoritative application JSONL and publish its display projection."""
    def __init__(self, session):
        self.session = session
        self.writer = None

    def write(self, record):
        self.writer.write(record)
        self.session.publish(record['kind'], record, 'live_application')

    def close(self):
        self.writer.close()


class ObservedModel:
    """Observe actual generation boundaries; no streaming tokens, retries or fallback."""
    def __init__(self, model, session):
        self.inner, self.session, self.used = model, session, 0

    def chat(self, messages, tools):
        if self.used >= 8:
            raise SessionError('Session generation budget exhausted')
        self.used += 1
        s = self.session
        s.publish('generation_started', {'request_number': self.used,
                  'provider': s.provider}, 'live_application')
        try:
            reply = self.inner.chat(messages, tools)
        except Exception as exc:
            if s.provider == 'Gemini':
                # Recognize only the adapter's own fixed error vocabulary; never echo provider bodies.
                text = str(exc)
                basis = ('Gemini quota rejected the request; check your quota before another session'
                         if text.startswith('Gemini HTTP 429;') else
                         'Gemini rejected access; check the backend key and model permissions'
                         if text.startswith(('Gemini HTTP 401;', 'Gemini HTTP 403;')) else
                         'Gemini could not complete this request; no retry or fallback was attempted')
                s.set_state('Gemini', 'error', basis)
            raise
        s.publish('model_response', {'message': reply, 'request_number': self.used},
                  'live_application')
        return reply


class SimulatedDispatch:
    """Portable tool boundary using real synthetic local reads, with no native claims."""
    validate = staticmethod(validate_request)

    def __init__(self, root):
        self.tools = DocumentTools(root, {'invoice-001': DOCUMENTS['invoice-001']})

    def __call__(self, request):
        self.validate(request)
        return {'status': 'success', 'data': self.tools.execute(request['tool'], request['arguments']),
                'monitoring': {'state': 'simulation_no_native_capture', 'coverage': 'not_observed',
                               'safe_execution': None}}


class ObservedTransport:
    """Wrap existing blocking SSH/SCP methods without changing commands or protocol."""
    def __init__(self, inner, session):
        self.inner, self.session = inner, session

    def invoke(self, request, directory):
        self.session.publish('ssh_attempt_started', {'tool_call_id': request['tool_call_id']}, 'live_application')
        response = self.inner.invoke(request, directory)
        self.session.publish('remote_completion_reported', {
            'tool_call_id': request['tool_call_id'], 'reported_state': response.get('state'),
            'verified': False}, 'live_application')
        return response

    def fetch(self, run_id, destination, directory):
        self.session.publish('evidence_recovery_started', {'tool_call_id': run_id}, 'live_application')
        self.inner.fetch(run_id, destination, directory)
        self.session.publish('archive_recovered', {'tool_call_id': run_id,
            'verified': False, 'analysis': 'pending'}, 'recovered_after_execution')


class Session:
    """One existing Agent, sequential turns and immutable evidence per completed turn."""
    def __init__(self, manager, profile):
        self.manager, self.profile = manager, profile
        decision, environment = PROFILES[profile]
        self.simulated = environment == 'local'
        self.provider = 'Gemini' if decision == 'gemini' else 'ScriptedModel'
        self.lock = threading.RLock()
        self.events, self.messages, self.cases = [], [], []
        self.phase, self.busy, self.closed, self.error = 'idle', False, False, None
        self.coverage = 'not_observed'
        self.state = {name: {'state': 'not_used' if self.simulated else 'unknown',
                     'basis': 'Portable simulation; no external check' if self.simulated else 'Not checked',
                     'checked_at': None} for name in ('Gemini','SSH','Worker','Frida','ETW')}
        if self.provider == 'Gemini':
            self.state['Gemini'] = {'state': 'configured',
                'basis': 'Key configured in Mac backend; provider availability not checked', 'checked_at': None}
        else:
            self.state['Gemini'] = {'state': 'not_used', 'basis': 'Scripted Model selected', 'checked_at': None}
        writer = ApplicationWriter(self)
        if manager.model_factory is not None:
            model = manager.model_factory(profile)
        elif self.provider == 'Gemini':
            from agentforensics.agent.gemini import GeminiModel
            key = manager.api_key
            if not key:
                raise SessionError('GEMINI_API_KEY is not configured in the Mac backend')
            model = GeminiModel('gemini-3.1-flash-lite', key)
        else:
            model = ScriptedModel()
        # Agent allocates the original session ID; storage and transport keep that ID.
        self.agent = Agent(ObservedModel(model, self), None, writer, schemas=read_schemas(),
                           authorize=OneReadPerTurn())
        self.id = self.agent.session_id
        self.root = manager.root / self.id
        self.root.mkdir(mode=0o700,exist_ok=False)
        self.log = JsonlWriter(self.root / 'live-events.jsonl')
        writer.writer = JsonlWriter(self.root / 'agent-mac.jsonl')
        self.writer = writer
        try:
            if manager.dispatch_factory is not None:
                dispatch = manager.dispatch_factory(self)
            elif self.simulated:
                dispatch = SimulatedDispatch(self.root / 'synthetic-lab')
            else:
                from agentforensics.remote.client import RemoteExecutor, SSHTransport
                dispatch = RemoteExecutor(copy.deepcopy(manager.config), self.root / 'calls',
                           transport=ObservedTransport(SSHTransport(manager.config), self))
            self.agent.dispatch = dispatch
            exclusive_json(self.root / 'session-start.json', {'schema': SCHEMA, 'session_id': self.id,
                           'profile': profile, 'created_at': now(), 'model_simulated': self.provider != 'Gemini'})
            self.agent.record('session_started', model=getattr(model, 'model', 'test-double'),
                              executor='portable_simulation' if self.simulated else 'ssh',
                              model_simulated=self.provider != 'Gemini')
        except Exception:
            self.writer.close()
            self.log.close()
            raise

    def publish(self, kind, data, timing):
        with self.lock:
            if len(self.events) >= MAX_EVENTS:
                raise SessionError('Event capacity exhausted; session cannot continue')
            row = {'schema_version': EVENT_SCHEMA, 'sequence': len(self.events)+1,
                   'session_id': self.id, 'recorded_at': now(), 'kind': kind,
                   'timing': timing, 'simulation': self.simulated, 'data': public(data)}
            self.log.write(row)
            self.events.append(row)
            if kind == 'turn_started':
                self.messages.append({'role':'user','content':row['data']['instruction']})
            elif kind == 'model_response':
                m = row['data']['message']
                self.messages.append({'role':'assistant','content':m.get('content',''),
                                      'tool_calls':m.get('tool_calls',[])})
                if self.provider == 'Gemini':
                    self.set_state('Gemini', 'responded', 'Actual generation response received')
            elif kind == 'tool_completed':
                self.messages.append({'role':'tool','content':json.dumps(row['data']['result'],ensure_ascii=False),
                                      'tool_call_id':data.get('tool_call_id')})
            if kind == 'ssh_attempt_started':
                self.phase = 'dispatching'
                self.set_state('SSH','attempting','Existing SSH transport invoked; connection not yet confirmed')
            elif kind == 'remote_completion_reported':
                self.set_state('SSH','responded','Blocking SSH invocation returned a response')
                self.set_state('Worker','reported_unverified','Controller reports completion; evidence gates pending')
            elif kind == 'archive_recovered':
                self.phase = 'verifying'
                for name in ('Frida','ETW'):
                    self.set_state(name,'pending_verification','Archive recovered; native evidence not yet accepted')
            elif kind == 'generation_started':
                self.phase = 'awaiting_model'
                if self.provider == 'Gemini':
                    self.set_state('Gemini','checking','Generation request in progress; availability not yet confirmed')
            elif kind == 'tool_remote_result' and not self.simulated:
                monitoring=data.get('result',{}).get('monitoring',{})
                if monitoring.get('sensor_integrity')=='verified_selected_sources':
                    self.coverage=monitoring.get('coverage','partial')
                    self.set_state('Worker','verified_completed','Existing executor accepted identity, window and result evidence')
                    self.set_state('Frida','complete_selective','Verified recovered source; case presentation follows the turn snapshot')
                    self.set_state('ETW','decoded_partial','Verified offline ETL decode; case presentation follows the turn snapshot')
            elif kind == 'tool_dispatch_started':
                self.phase = 'local_simulation' if self.simulated else 'remote_pending'
            elif kind == 'tool_authorization':
                self.phase = 'authorized' if data['decision']=='accepted' else 'rejected'
            return row

    def set_state(self, component, state, basis):
        self.state[component] = {'state':state,'basis':basis,'checked_at':now()}

    def snapshot(self):
        with self.lock:
            return copy.deepcopy({'schema_version':SCHEMA,'id':self.id,'profile':self.profile,
                'provider':self.provider,'model_simulated':self.provider!='Gemini',
                'simulation':self.simulated,'status':self.phase,'busy':self.busy,
                'closed':self.closed,'error':self.error,'components':self.state,
                'messages':self.messages,'events':self.events,'cases':self.cases,
                'coverage':self.coverage,
                'safe_execution':None,'generations_used':self.agent.model.used,'generation_limit':8})

    def run(self, instruction):
        start = len(self.agent.messages)
        try:
            answer = self.agent.turn(instruction)
            self.publish('turn_finished', {'answer':answer}, 'live_application')
            with self.lock:
                self.phase = 'idle'
        except Exception as exc:
            # Never keep an incomplete provider/tool conversation alive or retry it.
            with self.lock:
                self.error = {'type':type(exc).__name__,'phase':getattr(exc,'phase','turn'),
                              'message':'Turn failed; retained evidence must be reviewed. No retry or local fallback.'}
                self.phase = 'failed'
                if self.provider == 'Gemini' and self.state['Gemini']['state']=='error':
                    self.error['message'] = self.state['Gemini']['basis']
                if getattr(exc,'phase',None)=='transport':
                    self.set_state('SSH','unknown','Transport failed; remote execution state unknown')
                for name in ('Worker','Frida','ETW'):
                    if not self.simulated and self.coverage=='not_observed':
                        self.set_state(name,'unknown','Turn failed; do not infer native success or absence')
            self.publish('session_failed', self.error, 'live_application')
        finally:
            # Even a failed final model response cannot erase a verified prior tool execution.
            try:
                turn = next(e['data']['turn_id'] for e in reversed(self.events) if e['kind']=='turn_started')
                turn_root = self.root / 'turns' / turn
                turn_root.mkdir(parents=True,exist_ok=False)
                exclusive_json(turn_root/'conversation.json',redact(self.agent.messages[start:]))
                if not self.simulated:
                    calls=[e['data']['tool_call_id'] for e in self.events
                           if e['kind']=='tool_dispatch_started' and e['data']['turn_id']==turn]
                    for call in calls:
                        if (self.root/'calls'/call/'verified-result.json').is_file():
                            self.register_case(call,turn)
            except Exception as exc:
                with self.lock:
                    self.phase='failed'
                    self.error={'type':type(exc).__name__,'phase':'presentation',
                                'message':'Retained evidence could not be presented; no safe-execution conclusion.'}
                self.publish('session_failed',self.error,'live_application')
            with self.lock:
                self.busy = False
                try:
                    self.publish('turn_settled', {'status':self.phase}, 'live_application')
                finally:
                    self.manager.execution_lock.release()

    def register_case(self, call_id, turn_id):
        spec = {'kind':'remote','id':'live-'+call_id,'title':'Monitored document read',
                'experiment':'Live session','condition':self.manager.config['variant'],
                'producer':self.provider,'model_simulated':self.provider!='Gemini',
                'session':self.id,'call':self.id+'/calls/'+call_id,'pair_group':self.id,
                'scope_turn':turn_id,'conversation_file':self.id+'/turns/'+turn_id+'/conversation.json'}
        reader = Reader(self.manager.root)
        view = adapt(reader, spec)
        destination = self.root / 'cases'
        destination.mkdir(exist_ok=True)
        path = destination / (view.id+'.json')
        exclusive_json(path, view.model_dump(mode='json'))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.lock:
            self.cases.append({'id':view.id,'sha256':digest,'tool_call_id':call_id,'turn_id':turn_id})
            self.set_state('Worker','verified_completed','Existing identity/window/result gates passed')
            for sensor in view.sensor_states:
                self.set_state(sensor.source.title() if sensor.source=='frida' else 'ETW',
                               sensor.state,'Recovered and verified after execution; '+sensor.coverage)
        self.publish('forensic_analysis_available', {'case_id':view.id,'tool_call_id':call_id,
            'source_observations':len(view.operations),'resource_findings':view.counts.get('Resource discrepancies'),
            'coverage':view.coverage,'safe_execution':None}, 'derived_after_execution')

    def close(self):
        with self.lock:
            if self.busy:
                raise SessionError('A turn is active; remote work cannot be silently cancelled')
            if self.closed:
                raise SessionError('Session is already saved')
            self.agent.record('session_completed')
            self.closed = True
            if self.phase != 'failed':
                self.phase = 'saved'
            self.publish('session_saved', {}, 'live_application')
            exclusive_json(self.root/'saved-session.json', self.snapshot())
            digest = hashlib.sha256((self.root/'saved-session.json').read_bytes()).hexdigest()
            exclusive_json(self.root/'saved-integrity.json', {'sha256':digest})
            self.writer.close()
            self.log.close()


class SessionManager:
    """Bounded in-process sessions; a global turn lock preserves sequential execution."""
    def __init__(self, root, *, config=None, enable_execution=False, enable_gemini=False,
                 model_factory=None, dispatch_factory=None):
        requested = Path(root)
        if requested.is_symlink():
            raise SessionError('Session directory cannot be a symlink')
        requested.mkdir(mode=0o700,parents=True, exist_ok=True)
        self.root = requested.resolve(strict=True)
        if enable_execution:
            if not isinstance(config,dict) or config.get('sensors')!='frida+etw':
                raise SessionError('Live Windows sessions initially require trusted combined-sensor configuration')
        self.api_key = os.environ.get('GEMINI_API_KEY')
        self.config = copy.deepcopy(config)
        self.execution_enabled, self.gemini_enabled = enable_execution, enable_gemini
        self.model_factory, self.dispatch_factory = model_factory, dispatch_factory
        self.sessions, self.lock, self.execution_lock = {}, threading.Lock(), threading.Lock()

    def capabilities(self):
        configured = bool(self.api_key)
        enabled = self.gemini_enabled and configured
        return {'schema_version':'AF_LIVE_CAPABILITIES_1','profiles':[
            {'id':identifier, 'name':('Gemini' if model=='gemini' else 'Scripted Model') +
                (' / local simulation' if environment=='local' else ' / real Windows'),
             'enabled':(environment=='local' or self.execution_enabled) and (model!='gemini' or enabled),
             'provider':'Gemini' if model=='gemini' else 'ScriptedModel', 'native':environment=='windows',
             'model':model, 'environment':environment}
            for identifier,(model,environment) in PROFILES.items()],
            'gemini':{'configured':configured, 'enabled':enabled, 'availability':'not_checked',
                'model':'gemini-3.1-flash-lite',
                'message':('Configured; availability checked only when you send an instruction' if enabled else
                           'Enable Gemini in the backend startup command' if configured else
                           'GEMINI_API_KEY is missing from the Mac backend; use --env-file or its environment')},
            'default_model':'gemini' if enabled else 'scripted',
            'native_delivery':'after_execution','etw_delivery':'ETL decode after execution',
            'allowed_tool':'read_document(invoice-001)','authorization':'E07_ONE_READ_PER_TURN_1',
            'safe_execution':None}

    def create(self, profile=None, *, model=None, environment=None):
        profile = resolve_profile(profile, model=model, environment=environment)
        allowed = {p['id'] for p in self.capabilities()['profiles'] if p['enabled']}
        if profile not in allowed:
            raise SessionError('Profile disabled by backend operator')
        with self.lock:
            if len(self.sessions)>=8:
                raise SessionError('Session capacity reached; restart the service after saving sessions')
            session = Session(self, profile)
            self.sessions[session.id] = session
            return session

    def get(self, id):
        try:
            if str(UUID(id))!=id:raise ValueError()
            return self.sessions[id]
        except (ValueError, KeyError):
            raise SessionError('Unknown active session') from None

    def submit(self, id, instruction):
        if not isinstance(instruction,str) or not instruction.strip() or len(instruction.encode())>8192:
            raise SessionError('Instruction must contain 1–8192 UTF-8 bytes')
        session = self.get(id)
        with session.lock:
            if session.closed or session.phase=='failed' or session.busy:
                raise SessionError('Session is busy, failed or saved; no retry was attempted')
            if len(session.events)>3500 or session.agent.model.used>=8:
                raise SessionError('Session budget exhausted; save the session')
            if not self.execution_lock.acquire(blocking=False):
                raise SessionError('Another session has an active turn')
            session.busy, session.phase = True, 'accepted'
            try:
                thread = threading.Thread(target=session.run,args=(instruction,),daemon=True)
                thread.start()
            except Exception:
                session.busy=False
                self.execution_lock.release()
                raise
        return session.snapshot()

    def list(self):
        with self.lock:
            active = list(self.sessions.values())
        current = [s.snapshot() for s in active]
        ids = {s['id'] for s in current}
        for directory in sorted(self.root.iterdir()):
            if len(current)>=100:break
            if directory.is_symlink() or not directory.is_dir() or directory.name in ids:continue
            try:
                if str(UUID(directory.name))!=directory.name:continue
                current.append(self.saved(directory.name))
            except (ValueError,OSError):
                current.append({'id':directory.name,'profile':'unknown','provider':'Unknown',
                    'status':'integrity_failed' if (directory/'saved-session.json').exists() else 'interrupted_not_saved',
                    'simulation':None,'closed':True,'coverage':'unknown'})
        return [{k:s[k] for k in ('id','profile','provider','status','simulation','closed','coverage')} |
                {'created_at':s.get('events',[{}])[0].get('recorded_at') if s.get('events') else None,
                 'instruction':next((e['data'].get('instruction','')[:160] for e in reversed(s.get('events',[])) if e['kind']=='turn_started'),'')}
                for s in current]

    def saved(self, id):
        if str(UUID(id))!=id:raise SessionError('Unknown saved session')
        reader = Reader(self.root)
        pin = reader.json(id+'/saved-integrity.json')['sha256']
        reader = Reader(self.root,{id+'/saved-session.json':pin})
        value = reader.json(id+'/saved-session.json')
        return validate_saved(value,id)

    def snapshot(self, id):
        return self.sessions[id].snapshot() if id in self.sessions else self.saved(id)

    def case(self, session_id, case_id):
        snapshot = self.snapshot(session_id)
        ref = next((c for c in snapshot['cases'] if c['id']==case_id),None)
        if ref is None:raise SessionError('Unknown session evidence')
        filename = session_id+'/cases/'+case_id+'.json'
        from .models import CaseView
        return CaseView.model_validate(Reader(self.root,{filename:ref['sha256']}).json(filename))
