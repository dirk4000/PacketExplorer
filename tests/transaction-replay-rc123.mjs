import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
let next=1;
function dns(ts,flow,key,response=false,file=0){const id=next++;return {file,flow,dir:response?1:0,frame:id,frames:[id],ts,fields:{dns:true,'dns.id':key,'dns.flags.response':response,'dns.qry.name':'a.example','dns.qry.type':1}}}
const sort=a=>a.slice().sort((x,y)=>x.file-y.file||x.ts-y.ts||x.frame-y.frame||(x.offset??0)-(y.offset??0));
const cache=new PsTransactionReplay();
let list=[dns(1,'udp:1',1),dns(1.1,'udp:2',2),dns(1.2,'udp:1',1),dns(1.3,'udp:3',1,true),dns(1.1,'udp:1',1,false,1)];
let ends=new Map([[0,1.3],[1,1.1]]);
function parity(c=cache,rules=[],timeout=1000){const msg=sort(list),actual=c.match(msg,rules,ends,timeout),expected=transactionMatch(msg,rules,ends,timeout);assert.deepEqual(actual,expected);return actual}
let rows=parity();assert.equal(cache.stats().matchedEvents,5);assert.equal(rows.filter(x=>x.ambiguous).length,2);assert(rows.some(x=>x.status==='Orphan'));
ends.set(0,5);rows=parity();assert.equal(cache.stats().matchedEvents,0);assert.equal(cache.stats().reusedEvents,5);assert(rows.some(x=>x.status==='Timeout'));
list.push(dns(5.1,'udp:1',1,true),dns(5.2,'udp:1',1,true));ends.set(0,5.2);rows=parity();assert.equal(cache.stats().matchedEvents,2);assert.equal(cache.stats().appendedFlows,1);assert.equal(rows.filter(x=>x.status==='Late').length,2);
list.push(dns(1.15,'udp:2',2,true));rows=parity();assert.equal(cache.stats().matchedEvents,1);assert.equal(cache.stats().appendedFlows,1);
list.push(dns(.5,'udp:1',3));parity();assert.equal(cache.stats().rebuiltFlows,1);assert.equal(cache.stats().matchedEvents,5);
// A corrected/removed earlier PDU replays only the affected flow.
list=list.filter(m=>m.frame!==1);parity();assert.equal(cache.stats().rebuiltFlows,1);
list=list.map(m=>m.flow==='udp:2'?{...m,fields:{...m.fields,'dns.qry.name':'changed'}}:m);parity();assert.equal(cache.stats().rebuiltFlows,1);
const old=cache.stats().reusedEvents;list=list.map(m=>({...m,fields:{...m.fields,display:'new'},frames:[...m.frames,9999]}));rows=parity();assert.equal(cache.stats().matchedEvents,0);assert(rows.every(r=>(r.request??r.response).fields.display==='new'));
rows[0].status='Mutated';parity();
parity(cache,[],200);assert.equal(cache.stats().reusedEvents,0);
// Cross-flow multicast prepass is fresh: reply, duplicate responder, then conflicting unicast request.
const md=(ts,flow,type,src,dst)=>{const frame=next++;return {file:0,flow,dir:type===0x4d72?0:1,frame,frames:[frame],ts,fields:{udp:true,'trdp.md':true,'trdp.msgtype':type,'trdp.md.session_id':'abcdef','ip.src':src,'ip.dst':dst,'trdp.md.reply_timeout_us':100000}}};
list=[dns(1,'udp:dns',12),md(1,'udp:mc',0x4d72,'10.0.0.1','239.1.1.1')];ends=new Map([[0,2]]);
parity();assert.equal(cache.stats().multicastRows,1);
list.push(md(1.1,'udp:reply1',0x4d70,'10.0.0.2','10.0.0.1'),md(1.2,'udp:reply2',0x4d70,'10.0.0.3','10.0.0.1'));rows=parity();assert.equal(rows.filter(r=>r.multicast).length,2);assert.equal(cache.stats().reusedEvents,1);
list.push(md(1.25,'udp:reply1',0x4d70,'10.0.0.2','10.0.0.1'));assert(parity().some(r=>r.multicast&&r.ambiguous));
list.push(md(1.3,'udp:unicast',0x4d72,'10.0.0.1','10.0.0.2'));assert(!parity().some(r=>r.multicast));
const custom=[{id:'custom',req:f=>f.dns&&!f['dns.flags.response'],res:f=>f.dns&&f['dns.flags.response'],keys:['dns.id'],timeoutMs:100}];parity(cache,custom);assert.equal(cache.stats().mode,'custom-full');assert.equal(cache.stats().cachedFlows,0);
const small=new PsTransactionReplay(200,1);parity(small);assert.equal(small.stats().cachedFlows,0);assert.equal(small.stats().estimatedBytes,0);
const limited=new PsTransactionReplay(8192,1);parity(limited);assert(limited.stats().cachedFlows<=1);assert(limited.stats().estimatedBytes<=8192);
// Deterministic mixed append / rewrite / delete with timestamp ties and multiple captures.
let seed=173;const rnd=n=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed%n};list=[];ends=new Map([[0,100],[1,100]]);
for(let step=0;step<150;step++){
 if(list.length&&rnd(5)===0)list.splice(rnd(list.length),1);
 for(let j=0;j<4;j++)list.push(dns(rnd(30)/10,'udp:'+rnd(13),rnd(5),!!rnd(2),rnd(2)));
 if(list.length&&rnd(3)===0){const i=rnd(list.length);list[i]={...list[i],ts:rnd(40)/10}}
 parity(cache,[],step%7===0?200:1000);
}
list=[];ends=new Map([[0,100]]);for(let i=0;i<1000;i++){list.push(dns(1,'udp:'+i,i),dns(2,'udp:'+i,i,true))}
const t=performance.now();parity();const cold=performance.now()-t;
let start=performance.now();parity();const warm=performance.now()-start;assert.equal(cache.stats().matchedEvents,0);assert.equal(cache.stats().reusedEvents,2000);
list.push(dns(3,'udp:999',55));parity();assert.equal(cache.stats().matchedEvents,1);assert.equal(cache.stats().reusedEvents,2000);
console.log('PASS RC123 incremental native transactions',JSON.stringify({coldMs:cold,warmMs:warm,...cache.stats()}));
