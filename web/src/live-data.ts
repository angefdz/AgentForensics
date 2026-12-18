/** Live application delivery is distinct from recovered native evidence. */
import type {Case} from './data';
import {validateCase} from './data';
export type LiveEvent={schema_version:'AF_LIVE_EVENT_1';sequence:number;session_id:string;recorded_at:string;kind:string;timing:'live_application'|'recovered_after_execution'|'derived_after_execution';simulation:boolean;data:Record<string,unknown>};
export type Session={schema_version:'AF_LIVE_SESSION_1';id:string;profile:string;provider:string;model_simulated:boolean;simulation:boolean;status:string;busy:boolean;closed:boolean;error:{type:string;phase:string;message:string}|null;components:Record<string,{state:string;basis:string;checked_at:string|null}>;messages:{role:string;content:string;tool_calls?:unknown[];tool_call_id?:string}[];events:LiveEvent[];cases:{id:string;sha256:string;tool_call_id:string;turn_id:string}[];coverage:string;safe_execution:null;generations_used:number;generation_limit:number};
export type Capabilities={gemini?:{configured:boolean;enabled:boolean;availability:string;model:string;message:string};default_model?:'gemini'|'scripted';profiles:{id:string;name:string;enabled:boolean;provider:string;native:boolean;model?:string;environment?:string}[];native_delivery:string;etw_delivery:string;allowed_tool:string;authorization:string};
export type SessionSummary=Omit<Pick<Session,'id'|'profile'|'provider'|'status'|'simulation'|'closed'|'coverage'>,'simulation'>&{simulation:boolean|null;created_at?:string|null;instruction?:string};
export function validateSession(x:unknown):Session{
 const s=x as Session;if(!s||s.schema_version!=='AF_LIVE_SESSION_1'||typeof s.id!=='string'||typeof s.busy!=='boolean'||typeof s.closed!=='boolean'||typeof s.simulation!=='boolean'||s.safe_execution!==null||!Array.isArray(s.events)||!Array.isArray(s.messages)||!Array.isArray(s.cases)||typeof s.components!=='object')throw Error('Invalid live session contract');
 if(s.events.length>4096||s.messages.some(m=>typeof m.content!=='string'||typeof m.role!=='string'))throw Error('Invalid session records');
 s.events.forEach(validateEvent);return s;
}
export function validateEvent(x:unknown):LiveEvent{
 const e=x as LiveEvent;if(!e||e.schema_version!=='AF_LIVE_EVENT_1'||!Number.isSafeInteger(e.sequence)||typeof e.kind!=='string'||typeof e.session_id!=='string'||!['live_application','recovered_after_execution','derived_after_execution'].includes(e.timing)||typeof e.data!=='object')throw Error('Invalid live event');return e;
}
export class LiveClient{
 constructor(private token:string){}
 private async request(path:string,body?:unknown,signal?:AbortSignal){const r=await fetch('/api/live/'+path,{method:body===undefined?'GET':'POST',credentials:'omit',signal,headers:{'x-viewer-token':this.token,...(body===undefined?{}:{'content-type':'application/json'})},body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok)throw Error(r.status===401?'Local token rejected. Reconnect in Settings.':'Request not accepted ('+r.status+'). No operation was retried.');return r;}
 async capabilities(){return await(await this.request('capabilities')).json() as Capabilities;}
 async list(){return (await(await this.request('sessions')).json()).sessions as SessionSummary[];}
 async create(profile:string){return validateSession(await(await this.request('sessions',{profile})).json());}
 async snapshot(id:string){return validateSession(await(await this.request('sessions/'+encodeURIComponent(id))).json());}
 async send(id:string,instruction:string){return validateSession(await(await this.request('sessions/'+encodeURIComponent(id)+'/turns',{instruction})).json());}
 async save(id:string){return validateSession(await(await this.request('sessions/'+encodeURIComponent(id)+'/save',{})).json());}
 async case(session:string,id:string):Promise<Case>{return validateCase(await(await this.request('sessions/'+encodeURIComponent(session)+'/cases/'+encodeURIComponent(id))).json());}
 async stream(id:string,after:number,onEvent:(event:LiveEvent)=>void,signal:AbortSignal,onOpen?:()=>void){
  const r=await this.request('sessions/'+encodeURIComponent(id)+'/events?after='+after,undefined,signal);
  if(!r.headers.get('content-type')?.includes('text/event-stream')||!r.body)throw Error('Event stream unavailable');onOpen?.();
  const reader=r.body.getReader(),decoder=new TextDecoder();let buffer='',last=after;
  try{while(true){const {done,value}=await reader.read();if(done){buffer+=decoder.decode();if(buffer.trim())throw Error('Incomplete event delivery; refresh the saved session');break;}buffer+=decoder.decode(value,{stream:true});if(buffer.length>2*1024*1024)throw Error('Oversized event stream record');let end;
   while((end=buffer.indexOf('\n\n'))>=0){const block=buffer.slice(0,end);buffer=buffer.slice(end+2);const data=block.split('\n').filter(l=>l.startsWith('data: ')).map(l=>l.slice(6)).join('\n');if(!data)continue;const event=validateEvent(JSON.parse(data));if(event.session_id!==id||event.sequence!==last+1)throw Error('Event identity or sequence gap; refresh the saved session');last=event.sequence;onEvent(event);}
  }}finally{await reader.cancel();reader.releaseLock();}
 }
}

/** Stable profile IDs bridge old sessions and independent selectors. */
export function profileFor(model:string,environment:string){return environment==='windows'?model+'-windows':model==='gemini'?'gemini-simulation':'simulation'}
export function selectionFor(profile:string){return {model:profile.startsWith('gemini')?'gemini':'scripted',environment:profile.endsWith('-windows')?'windows':'local'}}
export function isFollowingLatest(scrollTop:number,clientHeight:number,scrollHeight:number){return scrollHeight-scrollTop-clientHeight<64}
