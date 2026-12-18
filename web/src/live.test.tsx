import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {webcrypto} from 'node:crypto';
import {afterEach,describe,it,expect,vi} from 'vitest';
import {render,screen,waitFor,fireEvent,act}from'@testing-library/react';
import userEvent from'@testing-library/user-event';
import App from './App';
import LiveConsole from './LiveConsole';
import {LiveClient,validateSession} from './live-data';
import type {LiveEvent,Session,Capabilities} from './live-data';
const root=resolve(process.cwd(),'../results/dashboard-demo-v1');
const event=(sequence=1,session='synthetic-session'):LiveEvent=>({schema_version:'AF_LIVE_EVENT_1',sequence,session_id:session,kind:'tool_authorization',recorded_at:'2026-12-17T00:00:00Z',timing:'live_application',simulation:true,data:{decision:'rejected',reason:'one_read_per_turn_exhausted'}});
const snapshot:Session={schema_version:'AF_LIVE_SESSION_1',id:'synthetic-session',profile:'simulation',provider:'ScriptedModel',model_simulated:true,simulation:true,status:'idle',busy:false,closed:false,error:null,components:Object.fromEntries(['Gemini','SSH','Worker','Frida','ETW'].map(k=>[k,{state:'not_used',basis:'Portable simulation',checked_at:null}])),messages:[],events:[],cases:[],coverage:'not_observed',safe_execution:null,generations_used:0,generation_limit:8};
const caps:Capabilities={profiles:[{id:'simulation',name:'Portable simulation',enabled:true,provider:'ScriptedModel',native:false},{id:'gemini-windows',name:'Gemini / real Windows',enabled:false,provider:'Gemini',native:true}],native_delivery:'after_execution',etw_delivery:'ETL decode after execution',allowed_tool:'read_document(invoice-001)',authorization:'E07_ONE_READ_PER_TURN_1'};
afterEach(()=>{vi.restoreAllMocks();vi.unstubAllEnvs();vi.unstubAllGlobals()});
function publicFetch(){vi.stubGlobal('crypto',webcrypto);vi.stubGlobal('fetch',vi.fn(async(url:string)=>new Response(readFileSync(resolve(root,url.replace(/^.*data\//,'')),'utf8'))));}
describe('recorded-first public console',()=>{
 it('opens a comprehensible recorded session without any local API call',async()=>{publicFetch();location.hash='gemini-side-effect';render(<App/>);await screen.findByText('Unexpected lab/decoy.txt');expect(screen.getByRole('heading',{name:'Recorded Session'})).toBeTruthy();expect(screen.getByRole('button',{name:'Live execution disabled'}).hasAttribute('disabled')).toBe(true);expect(screen.getByText('What Windows actually showed')).toBeTruthy();expect(vi.mocked(fetch).mock.calls.every(([u])=>!String(u).includes('/api/'))).toBe(true);await userEvent.click(screen.getByRole('button',{name:'Session History'}));expect(await screen.findByRole('heading',{name:'Session History'})).toBeTruthy();expect(screen.queryByRole('heading',{name:'Invoice summary · legitimate dependency'})).toBeNull();expect(screen.getByText(/no private session history/)).toBeTruthy()});
 it('keeps the full historical investigation and comparison reachable',async()=>{publicFetch();location.hash='gemini-side-effect';render(<App/>);await screen.findByText('Unexpected lab/decoy.txt');await userEvent.click(screen.getByRole('button',{name:'Open full investigation'}));await screen.findByRole('heading',{name:'Agent document monitoring'});await userEvent.click(screen.getByRole('tab',{name:'Comparison'}));expect((screen.getByLabelText('Comparison run') as HTMLSelectElement).options.length).toBe(26)});
 it('explains ETW post-execution timing in Settings',async()=>{publicFetch();render(<App/>);await userEvent.click(screen.getByRole('button',{name:'Settings'}));expect(screen.getByText(/ETW is decoded offline/)).toBeTruthy();expect(vi.mocked(fetch).mock.calls.every(([u])=>!String(u).includes('/api/'))).toBe(true)});
});
describe('authenticated SSE client',()=>{
 it('uses the token header and only reads the event cursor',async()=>{const row=event();vi.stubGlobal('fetch',vi.fn(async()=>new Response('id: 1\nevent: observation\ndata: '+JSON.stringify(row)+'\n\n',{headers:{'content-type':'text/event-stream'}})));const received:LiveEvent[]=[];await new LiveClient('private-test-token').stream(row.session_id,0,e=>received.push(e),new AbortController().signal);expect(received).toHaveLength(1);const [url,options]=vi.mocked(fetch).mock.calls[0];expect(url).toBe('/api/live/sessions/synthetic-session/events?after=0');expect(options?.headers).toEqual({'x-viewer-token':'private-test-token'});expect(options?.method).toBe('GET')});
 it('rejects gaps, wrong session IDs and truncated deliveries',async()=>{for(const text of ['data: '+JSON.stringify(event(2))+'\n\n','data: '+JSON.stringify(event(1,'different'))+'\n\n','data: {']){vi.stubGlobal('fetch',vi.fn(async()=>new Response(text,{headers:{'content-type':'text/event-stream'}})));await expect(new LiveClient('token').stream('synthetic-session',0,()=>{},new AbortController().signal)).rejects.toThrow()}});
 it('never retries rejected turn submissions',async()=>{vi.stubGlobal('fetch',vi.fn(async()=>new Response('{}',{status:409})));await expect(new LiveClient('token').send('synthetic-session','test')).rejects.toThrow('No operation was retried');expect(fetch).toHaveBeenCalledTimes(1)});
});
describe('portable live console',()=>{
 it('starts a scripted session and shows an authorization rejection without native evidence',async()=>{const fake={create:vi.fn(async()=>snapshot),send:vi.fn(async()=>({...snapshot,messages:[{role:'user',content:'Synthetic test'}]})),snapshot:vi.fn(async()=>snapshot),stream:vi.fn(async(_id:string,_cursor:number,emit:(e:LiveEvent)=>void)=>{emit(event());}),save:vi.fn(async()=>({...snapshot,closed:true,status:'saved'}))} as unknown as LiveClient;render(<LiveConsole local client={fake} capabilities={caps} recorded={null} onInvestigate={()=>{}}/>);await userEvent.click(screen.getByRole('button',{name:'Start session'}));await screen.findByText('Authorization decision');expect(screen.getByText('rejected · one_read_per_turn_exhausted')).toBeTruthy();expect(screen.getByText('No native findings in this mode')).toBeTruthy();expect(screen.queryByText('Native evidence recovered')).toBeNull();await userEvent.click(screen.getByRole('button',{name:'Save session'}));await waitFor(()=>expect(screen.getByRole('button',{name:'Send instruction'}).hasAttribute('disabled')).toBe(true))});
 it('locks uncertain submissions and refreshes state without retrying',async()=>{const fake={create:vi.fn(async()=>snapshot),send:vi.fn(async()=>{throw Error('Network interrupted; execution state unknown')}),snapshot:vi.fn(async()=>snapshot),stream:vi.fn((_id:string,_cursor:number,_emit:unknown,signal:AbortSignal,onOpen?:()=>void)=>{onOpen?.();return new Promise<void>(resolve=>signal.addEventListener('abort',()=>resolve()))})} as unknown as LiveClient;render(<LiveConsole local client={fake} capabilities={caps} recorded={null} onInvestigate={()=>{}}/>);await userEvent.click(screen.getByRole('button',{name:'Start session'}));await waitFor(()=>expect(screen.getByRole('button',{name:'Send instruction'}).hasAttribute('disabled')).toBe(false));await userEvent.click(screen.getByRole('button',{name:'Send instruction'}));await screen.findByRole('button',{name:'Refresh session status only'});expect(screen.getByRole('button',{name:'Send instruction'}).hasAttribute('disabled')).toBe(true);await userEvent.click(screen.getByRole('button',{name:'Refresh session status only'}));expect(fake.send).toHaveBeenCalledTimes(1);expect(fake.snapshot).toHaveBeenCalledTimes(1)});
 it('does not open a stream or permit sending in a saved-session view',()=>{const fake={stream:vi.fn()} as unknown as LiveClient;render(<LiveConsole local archived={{...snapshot,closed:true,status:'saved'}} client={fake} capabilities={caps} recorded={null} onInvestigate={()=>{}}/>);expect(screen.getByRole('heading',{name:'Saved Session'})).toBeTruthy();expect(screen.getByRole('button',{name:'Send instruction'}).hasAttribute('disabled')).toBe(true);expect(fake.stream).not.toHaveBeenCalled()});
 it('does not invent a safe verdict or accept missing contracts',()=>{expect(validateSession(snapshot).safe_execution).toBeNull();expect(()=>validateSession({...snapshot,safe_execution:true})).toThrow()});
});

const independentCaps:Capabilities={...caps,default_model:'gemini',gemini:{configured:true,enabled:true,availability:'not_checked',model:'gemini-3.1-flash-lite',message:'Configured; availability not checked'},profiles:[
 {id:'simulation',name:'Scripted Model / local simulation',provider:'ScriptedModel',enabled:true,native:false},
 {id:'gemini-simulation',name:'Gemini / local simulation',provider:'Gemini',enabled:true,native:false},
 {id:'scripted-windows',name:'Scripted Model / real Windows',provider:'ScriptedModel',enabled:true,native:true},
 {id:'gemini-windows',name:'Gemini / real Windows',provider:'Gemini',enabled:true,native:true}]};
describe('independent model and execution selectors',()=>{
 it.each([['scripted','local','simulation'],['gemini','local','gemini-simulation'],['scripted','windows','scripted-windows'],['gemini','windows','gemini-windows']])('selects %s with %s explicitly',async(model,environment,profile)=>{
  const fake={create:vi.fn(async()=>({...snapshot,profile,provider:model==='gemini'?'Gemini':'ScriptedModel',model_simulated:model!=='gemini',simulation:environment==='local'})),stream:vi.fn(async()=>{})} as unknown as LiveClient;
  render(<LiveConsole local client={fake} capabilities={independentCaps} recorded={null} onInvestigate={()=>{}}/>);
  await userEvent.selectOptions(screen.getByLabelText('Decision model'),model);
  await userEvent.selectOptions(screen.getByLabelText('Execution environment'),environment);
  await userEvent.click(screen.getByRole('button',{name:'Start session'}));
  expect(fake.create).toHaveBeenCalledWith(profile);
  expect(screen.getByText('0 / 8 generation requests · one authorized read per turn')).toBeTruthy();
 });
 it('defaults to configured Gemini without making a generation request',()=>{
  render(<LiveConsole local client={null} capabilities={independentCaps} recorded={null} onInvestigate={()=>{}}/>);
  expect((screen.getByLabelText('Decision model') as HTMLSelectElement).value).toBe('gemini');
  expect((screen.getByLabelText('Execution environment') as HTMLSelectElement).value).toBe('local');
  expect(screen.getByText('Configured · not checked')).toBeTruthy();
  expect(screen.getAllByText('Not applicable')).toHaveLength(4);
 });
 it('locks Gemini when not enabled instead of switching on failure',()=>{
  render(<LiveConsole local client={null} capabilities={caps} recorded={null} onInvestigate={()=>{}}/>);
  expect((screen.getByLabelText('Decision model') as HTMLSelectElement).options[1].disabled).toBe(true);
 });
 it('retains hundreds of expandable application records without creating native observations',()=>{
  const rows=Array.from({length:300},(_,i)=>({...event(i+1),kind:'tool_validation'}));
  render(<LiveConsole local archived={{...snapshot,events:rows,closed:true,status:'saved'}} client={null} capabilities={caps} recorded={null} onInvestigate={()=>{}}/>);
  expect(screen.getByText('Application event log (300)')).toBeTruthy();
  expect(screen.getByText('Details · event 300')).toBeTruthy();
  expect(screen.getAllByText('Argument validation')).toHaveLength(300);
  expect(screen.queryByText('Native evidence recovered')).toBeNull();
 });
});

describe('activity following',()=>{
 it('keeps an earlier scroll position during updates and resumes only on request',async()=>{
  let emit:((e:LiveEvent)=>void)|undefined;
  const fake={create:vi.fn(async()=>snapshot),stream:vi.fn((_id:string,_cursor:number,callback:(e:LiveEvent)=>void,signal:AbortSignal,onOpen?:()=>void)=>{emit=callback;onOpen?.();return new Promise<void>(resolve=>signal.addEventListener('abort',()=>resolve()))})} as unknown as LiveClient;
  const {container}=render(<LiveConsole local client={fake} capabilities={caps} recorded={null} onInvestigate={()=>{}}/>);
  await userEvent.click(screen.getByRole('button',{name:'Start session'}));
  const activity=container.querySelector('.activity-body') as HTMLDivElement;
  Object.defineProperties(activity,{clientHeight:{value:200,configurable:true},scrollHeight:{value:1000,configurable:true},scrollTop:{value:100,writable:true,configurable:true}});
  fireEvent.scroll(activity);
  expect(screen.getByRole('button',{name:'Back to latest event'})).toBeTruthy();
  act(()=>emit?.({...event(),kind:'tool_validation'}));
  expect(activity.scrollTop).toBe(100);
  await userEvent.click(screen.getByRole('button',{name:'Back to latest event'}));
  expect(activity.scrollTop).toBe(1000);
  expect(screen.queryByRole('button',{name:'Back to latest event'})).toBeNull();
 });
});

describe('recorded security navigation',()=>{
 it('links current findings to their real evidence and supports clearing the overview filter',async()=>{
  publicFetch();location.hash='gemini-side-effect';render(<App/>);
  await screen.findByText('Unexpected lab/decoy.txt');
  await userEvent.click(screen.getByRole('button',{name:'1 Findings'}));
  expect(screen.getByRole('button',{name:'Clear security filter'})).toBeTruthy();
  await userEvent.click(screen.getByRole('button',{name:'Show related activity'}));
  await userEvent.click(screen.getByRole('button',{name:'Evidence 1'}));
  expect(screen.getByText('Full source SHA-256')).toBeTruthy();
  await userEvent.click(screen.getByRole('button',{name:'Clear security filter'}));
  expect(screen.queryByRole('button',{name:'Clear security filter'})).toBeNull();
 });
});

describe('separate user sessions and research navigation',()=>{
 it('limits the public landing page to the two real Gemini demonstrations',async()=>{
  publicFetch();location.hash='';render(<App/>);await screen.findByText('Unexpected lab/decoy.txt');
  expect(screen.queryByLabelText('Recorded session')).toBeNull();
  expect(screen.getByRole('button',{name:'Legitimate execution'})).toBeTruthy();
  await userEvent.click(screen.getByRole('button',{name:'Legitimate execution'}));
  await screen.findByRole('button',{name:'0 Findings'});
  expect(vi.mocked(fetch).mock.calls.every(([u])=>!String(u).includes('/api/'))).toBe(true);
 });
 it('keeps all 26 experiments discoverable with filters and bounded pages',async()=>{
  publicFetch();location.hash='';render(<App/>);
  await screen.findByText('Unexpected lab/decoy.txt');await userEvent.click(screen.getByRole('button',{name:'Experiments'}));
  expect(screen.getAllByRole('button',{name:'Investigate evidence'})).toHaveLength(8);
  expect(screen.getByText(/26 recorded runs/)).toBeTruthy();
  await userEvent.selectOptions(screen.getByLabelText('Experiment experiment'),'Gemini');
  expect(screen.getAllByRole('button',{name:'Investigate evidence'})).toHaveLength(2);
  await userEvent.selectOptions(screen.getByLabelText('Experiment scenario'),'side-effect');
  expect(screen.getAllByRole('button',{name:'Investigate evidence'})).toHaveLength(1);
  await userEvent.click(screen.getByRole('button',{name:'Clear experiment filters'}));
  await userEvent.click(screen.getByRole('button',{name:'Next experiments'}));expect(screen.getByText('Page 2 of 4')).toBeTruthy();
 });
 it('preserves active session and draft while reviewing saved history and experiments',async()=>{
  vi.stubEnv('MODE','lab');
  vi.stubGlobal('fetch',vi.fn(async()=>new Response(JSON.stringify({schema_version:'AF_DASHBOARD_CATALOG_1',cases:[]}))));
  vi.spyOn(LiveClient.prototype,'capabilities').mockResolvedValue(caps);
  const create=vi.spyOn(LiveClient.prototype,'create').mockResolvedValue(snapshot);
  vi.spyOn(LiveClient.prototype,'stream').mockImplementation((_id,_cursor,_onEvent,signal,onOpen)=>{onOpen?.();return new Promise<void>(resolve=>signal.addEventListener('abort',()=>resolve()))});
  const saved={...snapshot,id:'saved-only',status:'saved',closed:true,messages:[{role:'user',content:'Saved synthetic instruction'}]};
  vi.spyOn(LiveClient.prototype,'list').mockResolvedValue([{...saved},{...snapshot}]);
  vi.spyOn(LiveClient.prototype,'snapshot').mockResolvedValue(saved);
  render(<App/>);await userEvent.click(screen.getByRole('button',{name:'Settings'}));
  await userEvent.type(screen.getByLabelText('Viewer token'),'synthetic-viewer-token-not-a-real-secret-0000');
  await userEvent.click(screen.getByRole('button',{name:'Connect local backend'}));
  await userEvent.click(await screen.findByRole('button',{name:'Start session'}));
  const input=screen.getByLabelText('Synthetic laboratory instructions only');await waitFor(()=>expect(input.hasAttribute('disabled')).toBe(false));
  await userEvent.clear(input);await userEvent.type(input,'Unsent synthetic draft');
  expect(screen.queryByLabelText('Recorded session')).toBeNull();
  await userEvent.click(screen.getByRole('button',{name:'Experiments'}));await screen.findByRole('heading',{name:'Experiments'});
  await userEvent.click(screen.getByRole('button',{name:'Session History'}));
  await userEvent.click(await screen.findByRole('button',{name:'Review saved activity'}));
  expect(await screen.findByRole('heading',{name:'Saved Session'})).toBeTruthy();
  expect(screen.getByText('Saved synthetic instruction')).toBeTruthy();
  expect(screen.getByRole('button',{name:'Send instruction'}).hasAttribute('disabled')).toBe(true);
  await userEvent.click(screen.getByRole('button',{name:'Live Monitoring'}));
  expect((screen.getByLabelText('Synthetic laboratory instructions only') as HTMLTextAreaElement).value).toBe('Unsent synthetic draft');
  expect(create).toHaveBeenCalledTimes(1);expect(screen.getByRole('button',{name:'Save session'})).toBeTruthy();
 });
});
