/** Shared display contract. All evidence text remains untrusted plain text. */
export type Evidence={id:string;label:string;file:string;pointer:string;source_sha256:string;preview:unknown;redacted:boolean;note:string};
export type Operation={id:string;source:'frida'|'etw';operation:string;resource:string;pid:number|null;tid:number|null;requested:string|null;transferred:string|null;offset:string|null;result:string;association:string;evidence_ids:string[];related_ids:string[]};
export type TimelineEvent={id:string;lane:string;label:string;detail:string;phase:string;clock:string;time:string|null;call_id:string|null;evidence_ids:string[];operation_id:string|null};
export type Process={id:string;pid:number;parent_pid:number|null;start:string|null;end:string|null;role:string;support:string;evidence_ids:string[]};
export type Finding={id:string;title:string;category:string;policy:string;detail:string;association:string;evidence_ids:string[];operation_ids:string[]};
export type ToolCall={id:string;name:string;provider_call_id:string|null;arguments:unknown;authorization:string;reason:string|null;execution:string;result:unknown;evidence_ids:string[]};
export type Case={schema_version:'AF_DASHBOARD_VIEW_1';id:string;title:string;experiment:string;condition:string;producer:string;model_simulated:boolean|null;native_origin:string;sensors:string[];status:string;integrity:string;coverage:string;summary:string;counts:Record<string,number|null>;conversation:{role:string;content:string;call_id:string|null;evidence_ids:string[]}[];calls:ToolCall[];timeline:TimelineEvent[];operations:Operation[];processes:Process[];findings:Finding[];sensor_states:{source:string;state:string;coverage:string;records:number|null;unknown:number|null;losses:number|null}[];evidence:Evidence[];limitations:string[];availability:Record<string,boolean>;pair_group:string;trace:Record<string,string>;source_manifest:Record<string,string>;safe_execution:null};
export type CatalogItem=Pick<Case,'id'|'title'|'experiment'|'condition'|'producer'|'sensors'|'status'|'pair_group'>&{file?:string;sha256?:string};
export type Catalog={schema_version:'AF_DASHBOARD_CATALOG_1';cases:CatalogItem[]};
export interface Provider{catalog(signal?:AbortSignal):Promise<Catalog>;case(item:CatalogItem,signal?:AbortSignal):Promise<Case>}
function record(x:unknown):x is Record<string,unknown>{return !!x&&typeof x==='object'&&!Array.isArray(x)}
function strings(x:unknown):x is string[]{return Array.isArray(x)&&x.every(v=>typeof v==='string')}
export function validateCase(x:unknown):Case{
 if(!record(x)||x.schema_version!=='AF_DASHBOARD_VIEW_1'||x.safe_execution!==null)throw Error('Unsupported evidence contract');
 const c=x as unknown as Case;
 for(const k of ['id','title','experiment','condition','producer','native_origin','status','integrity','coverage','summary','pair_group'] as const)if(typeof c[k]!=='string')throw Error('Invalid case field');
 for(const k of ['sensors','limitations'] as const)if(!strings(c[k]))throw Error('Invalid case list');
 for(const k of ['counts','availability','source_manifest','trace'] as const)if(!record(c[k]))throw Error('Invalid case map');
 if(Object.values(c.counts).some(v=>v!==null&&(!Number.isSafeInteger(v)||v<0)))throw Error('Invalid recorded count');
 for(const key of ['operations','evidence','calls','conversation','processes','findings','timeline','sensor_states'] as const)if(!Array.isArray(c[key])||c[key].some(v=>!record(v)))throw Error('Incomplete evidence contract');
 if(c.operations.length>10000||c.evidence.length>20000)throw Error('Evidence exceeds display limits');
 const ids=new Set(c.evidence.map(e=>e.id));
 if(ids.size!==c.evidence.length)throw Error('Duplicate evidence identity');
 for(const e of c.evidence)if(![e.id,e.label,e.file,e.pointer,e.note].every(v=>typeof v==='string')||!/^[a-f0-9]{64}$/.test(e.source_sha256)||e.redacted!==true)throw Error('Invalid evidence excerpt');
 for(const row of [...c.operations,...c.calls,...c.conversation,...c.processes,...c.findings,...c.timeline])if(!strings(row.evidence_ids)||row.evidence_ids.some(id=>!ids.has(id)))throw Error('Broken evidence reference');
 for(const op of c.operations){if(!['frida','etw'].includes(op.source)||![op.id,op.operation,op.resource,op.result,op.association].every(v=>typeof v==='string')||!strings(op.related_ids))throw Error('Invalid operation');for(const v of [op.pid,op.tid])if(v!==null&&!Number.isSafeInteger(v))throw Error('Invalid native identity');for(const v of [op.requested,op.transferred,op.offset])if(v!==null&&(typeof v!=='string'||!/^\d+$/.test(v)))throw Error('Invalid native quantity');}
 for(const row of c.timeline)if(![row.id,row.lane,row.label,row.detail,row.phase,row.clock].every(v=>typeof v==='string'))throw Error('Invalid timeline');
 for(const row of c.conversation)if(typeof row.role!=='string'||typeof row.content!=='string')throw Error('Invalid message');
 for(const row of c.calls)if(![row.id,row.name,row.authorization,row.execution].every(v=>typeof v==='string')||!record(row.arguments))throw Error('Invalid tool proposal');
 for(const row of c.processes)if(!Number.isSafeInteger(row.pid)||![row.id,row.role,row.support].every(v=>typeof v==='string'))throw Error('Invalid process');
 for(const row of c.findings)if(![row.id,row.title,row.category,row.policy,row.detail,row.association].every(v=>typeof v==='string')||!strings(row.operation_ids)||row.operation_ids.some(id=>!c.operations.some(o=>o.id===id)))throw Error('Invalid finding');
 for(const row of c.sensor_states)if(![row.source,row.state,row.coverage].every(v=>typeof v==='string'))throw Error('Invalid sensor state');
 return c;
}
function validateCatalog(x:unknown):Catalog{
 if(!record(x)||x.schema_version!=='AF_DASHBOARD_CATALOG_1'||!Array.isArray(x.cases)||x.cases.length>100)throw Error('Invalid catalog');
 const c=x as unknown as Catalog;
 for(const i of c.cases)if(!record(i)||![i.id,i.title,i.experiment,i.condition,i.producer,i.status,i.pair_group].every(v=>typeof v==='string')||!strings(i.sensors))throw Error('Invalid catalog entry');
 if(new Set(c.cases.map(i=>i.id)).size!==c.cases.length)throw Error('Duplicate catalog identity');return c;
}
async function read(url:string,signal?:AbortSignal,token?:string){const r=await fetch(url,{signal,credentials:'omit',headers:token?{'x-viewer-token':token}:{}});if(!r.ok)throw Error(r.status===401?'Viewer token rejected. Reconnect with the current local token.':'Evidence unavailable or integrity verification failed ('+r.status+').');const text=await r.text();if(text.length>8*1024*1024)throw Error('Evidence response too large');return text;}
export class PublicProvider implements Provider{
 constructor(private base=import.meta.env.BASE_URL+'data/'){}
 async catalog(signal?:AbortSignal){return validateCatalog(JSON.parse(await read(this.base+'catalog.json',signal)));}
 async case(item:CatalogItem,signal?:AbortSignal){if(!item.file||!/^cases\/[a-z0-9-]+\.json$/.test(item.file)||!/^[a-f0-9]{64}$/.test(item.sha256??''))throw Error('Invalid catalog reference');const raw=await read(this.base+item.file,signal);const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(raw));if(Array.from(new Uint8Array(digest),n=>n.toString(16).padStart(2,'0')).join('')!==item.sha256)throw Error('Public extract integrity mismatch');const c=validateCase(JSON.parse(raw));if(c.id!==item.id)throw Error('Case identity mismatch');c.integrity='Public extract SHA-256 verified; source checks recorded';return c;}
}
export class LabProvider implements Provider{
 constructor(private token:string){}
 async catalog(signal?:AbortSignal){return validateCatalog(JSON.parse(await read('/api/catalog',signal,this.token)));}
 async case(item:CatalogItem,signal?:AbortSignal){const c=validateCase(JSON.parse(await read('/api/cases/'+encodeURIComponent(item.id),signal,this.token)));if(c.id!==item.id)throw Error('Case identity mismatch');return c;}
}
export type Filters={search:string;source:string;operation:string;pid:string;result:string};
export const emptyFilters:Filters={search:'',source:'',operation:'',pid:'',result:''};
export function filterOperations(ops:Operation[],f:Filters){return ops.filter(o=>(!f.source||o.source===f.source)&&(!f.operation||o.operation===f.operation)&&(!f.pid||String(o.pid)===f.pid)&&(!f.result||o.result===f.result)&&(`${o.id} ${o.resource} ${o.association} ${o.tid}`.toLowerCase().includes(f.search.toLowerCase())));}
