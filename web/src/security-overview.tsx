/** Display-only metrics. Never merge native observations into application counts. */
import type {Case} from './data';
import type {LiveEvent} from './live-data';
export type SecurityFilter='events'|'authorized'|'blocked'|'findings'|null;
export function uniqueEvents(events:LiveEvent[]){
 const seen=new Set<string>();return events.filter(e=>{const key=e.session_id+':'+String(e.data.event_id??e.sequence);if(seen.has(key))return false;seen.add(key);return true});
}
export function authorizationEvents(events:LiveEvent[],decision:string){
 const seen=new Set<string>();return uniqueEvents(events).filter(e=>{if(e.kind!=='tool_authorization'||e.data.decision!==decision||typeof e.data.tool_call_id!=='string')return false;const key=e.session_id+':'+String(e.data.turn_id)+':'+e.data.tool_call_id;if(seen.has(key))return false;seen.add(key);return true});
}
export function findingsFor(cases:Case[]){const seen=new Set<string>();return cases.flatMap(c=>c.findings.filter(f=>f.category!=='historical').filter(f=>{const key=c.id+':'+f.id;if(seen.has(key))return false;seen.add(key);return true}).map(f=>({case:c,finding:f})));}
export function securityMetrics(events:LiveEvent[],cases:Case[],recorded=false){
 const rows=uniqueEvents(events);const calls=new Map(cases.flatMap(c=>c.calls.map(call=>[c.id+':'+call.id,call] as const)));
 const authorizationKnown=calls.size>0&&[...calls.values()].every(c=>['accepted','rejected'].includes(c.authorization));
 return {events:recorded?cases.length?new Set(cases.flatMap(c=>c.timeline.filter(t=>t.lane==='Application').map(t=>c.id+':'+t.id))).size:null:rows.length,
 authorized:recorded?authorizationKnown?[...calls.values()].filter(c=>c.authorization==='accepted').length:null:authorizationEvents(rows,'accepted').length,
 blocked:recorded?authorizationKnown?[...calls.values()].filter(c=>c.authorization==='rejected').length:null:authorizationEvents(rows,'rejected').length,
 findings:findingsFor(cases).length};
}
const paths={events:'M4 5h16M4 12h16M4 19h16',authorized:'m5 12 4 4L19 6',blocked:'M6 6l12 12M18 6 6 18',findings:'M12 3 2 21h20L12 3Zm0 6v5m0 3v1'};
export function SecurityOverview({metrics,filter,onFilter,status,recorded}:{metrics:ReturnType<typeof securityMetrics>;filter:SecurityFilter;onFilter:(f:SecurityFilter)=>void;status:string;recorded:boolean}){
 const descriptions={events:'Application records',authorized:'Accepted tool requests',blocked:'Policy rejections',findings:'Derived findings'};
 return <section className="security-overview" aria-label="Session Security Overview"><div className="security-overview-heading"><strong>Session Security Overview</strong><span className="security-analysis" role="status">{status}</span>{filter&&<button className="text-button" onClick={()=>onFilter(null)}>Clear security filter</button>}</div><div className="security-metrics">{(['events','authorized','blocked','findings'] as const).map(key=>{
 const unavailable=metrics[key]===null;const pending=key==='findings'&&metrics.findings===0&&/pending|not available|loading|incomplete/i.test(status);
 const label=key[0].toUpperCase()+key.slice(1);
 return <button key={key} className={'security-metric '+key} aria-label={(unavailable?'Not available':pending?'Pending':metrics[key])+' '+label} aria-pressed={filter===key} onClick={()=>onFilter(filter===key?null:key)}>
 <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[key]}/></svg><strong>{unavailable||pending?'—':metrics[key]}</strong><span className="metric-label">{label}</span><small>{unavailable?'Information not available':pending?'Analysis pending':recorded&&key==='events'?'Records in this extract':descriptions[key]}</small></button>})}</div></section>
}
