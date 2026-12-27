import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {performance} from 'node:perf_hooks';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const app=html.split('<script type="module">')[1].split('</script>')[0],start=app.indexOf('async function evalBitmap('),end=app.indexOf('function makeDecodeWorker(',start);
assert(start>=0&&end>start);const source=app.slice(start,end);
const harness=new Function('packetStores','packets','performance','source',`
 let filterGeneration=0,bitmapEpoch=0,cancel=false,clock=performance,bitmapCache=new Map(),unifiedRows=[],captures=[];
 const tick=async()=>{if(cancel)filterGeneration++};
 const bitmapPut=(k,v)=>bitmapCache.set(k,v);
 ${source}
 return {run:async(plan,{warm=false,abort=false}={})=>{cancel=abort;const gen=filterGeneration,metrics={hits:0,misses:0,operations:0};const t=clock.now();const bits=await evalBitmap(plan,packets.length,gen,metrics,bitmapEpoch,new Map(),!warm);return {bits,metrics,ms:clock.now()-t}},cache:bitmapCache}
`);
function dataset(n){
 const packetStores=newPacketStores(),packets=[],s=packetStores.fields;
 const len=s.ensure('frame.len',0),port=s.ensure('tcp.srcport',0),trdp=s.ensure('trdp.comid',0),ts=s.ensure('frame.time_epoch',0);
 for(let i=0;i<n;i++){
  len.set(i,i%19===0?null:i%1500);if(i%7!==0)port.set(i,i%65536);
  if(i%3===0)trdp.set(i,i%2?1001:1002);
  if(i%11!==0)ts.set(i,i%17===0?NaN:1700000000+i/1000);
  packets.push({id:i+1,f:s.ref(i)});
 }
 return {packetStores,packets,s}
}
const without=(p)=>p.op==='leaf'?{...p,numericColumn:undefined}:{...p,a:without(p.a),b:p.b?without(p.b):null};
const registry=compileRegistry(defaultConfig());
const compile=q=>registry.compileView(q);
const d=dataset(70003),h=harness(d.packetStores,d.packets,performance,source);
for(const q of ['frame.len == 0','frame.len != 65','frame.len === 120','frame.len !== 1499','frame.len >= 1000','frame.len < 50','frame.len > 0','frame.len <= 42','tcp.srcport == 0','trdp.comid == 1001','frame.time_epoch > 1700000020','frame.time_epoch != 1700000010','any frame.len >= 20','all frame.len != 99','(frame.len >= 501 && tcp.srcport < 40000) || !trdp.comid == 1001']){
 const f=compile(q),fast=await h.run(f.plan),slow=await h.run(without(f.plan));
 assert.deepEqual(fast.bits,slow.bits,q);assert(fast.metrics.columnLeaves>0,q);
 assert.equal([...bitmapIds(fast.bits)].length,d.packets.filter(p=>f(p.f)).length,q)
}
// Alternate canonical columns must disable the fast path even for a missing physical value.
d.s.ensure('reassembled.trdp.comid',1).set(1,1001);
const a=compile('trdp.comid == 1001'),fallback=await h.run(a.plan);
assert.equal(fallback.metrics.columnLeaves,undefined);assert.deepEqual(fallback.bits,(await h.run(without(a.plan))).bits);
assert([...bitmapIds(fallback.bits)].includes(1));
// The general predicate owns sparse exception, transformed, named/field comparisons and raw semantics.
const col=d.s.columns.get('frame.len');col.set(5,[1,2000]);
const q=compile('frame.len > 1500');assert.equal((await h.run(q.plan)).metrics.columnLeaves,undefined);assert.deepEqual((await h.run(q.plan)).bits,(await h.run(without(q.plan))).bits);
col.set(5,5);const v=compile('frame.len == 5');assert((await h.run(v.plan)).metrics.columnLeaves>0);
const pair=d.s.ensure('tcp.port',[12,34],'pair');pair.set(0,[12,34]);const pairPlan=compile('tcp.port == 12').plan;assert.equal((await h.run(pairPlan)).metrics.columnLeaves,undefined);assert.deepEqual((await h.run(pairPlan)).bits,(await h.run(without(pairPlan))).bits);
for(const s of ['frame.len == frame.cap_len','frame.len & 2 == 2','len(frame) > 10','frame.len in {1,2}','frame.len == "42"','ip.src == 10.1.1.1','tcp'])assert.equal(compile(s).plan.numericColumn,undefined,s);
// Warm cache is bit-identical; no extra typed scan when a cached leaf is used.
const cold=await h.run(v.plan,{warm:true}),warm=await h.run(v.plan,{warm:true});assert(cold.metrics.columnLeaves>0);assert.equal(warm.metrics.hits,1);assert.equal(warm.metrics.columnLeaves,undefined);assert.deepEqual(cold.bits,warm.bits);
// Cancellation after yielding must not publish the half-built mask.
let time=0;const cancelled=harness(d.packetStores,d.packets,{now:()=>time+=30},source);
await assert.rejects(cancelled.run(v.plan,{warm:true,abort:true}),/BITMAP_CANCEL/);assert.equal(cancelled.cache.size,0);
// Plain-object adapters and nonphysical order: never enter the positional path.
assert.equal(bitmapNumericSource(v.plan,d.s,[{f:{}},...d.packets.slice(1)],d.packets.length),null);
console.log('PASS production numeric bitmap leaves: exact mask/normal predicate, missing/null/NaN, chunk and tail boundaries, aliases/exception fallback, cache and cancellation');
// The interaction meter must neither claim paint nor publish a stale frame observation.
const trackFilterInteraction=new Function(html.slice(html.indexOf('function trackFilterInteraction('),html.indexOf('class LiveLatencyStats'))+';return trackFilterInteraction')();
const meter={},callbacks=[];let t=30,foreground=true,current=true;
const opts={now:()=>t,visible:()=>foreground,schedule:cb=>callbacks.push(cb),current:()=>current};
const observed=trackFilterInteraction(meter,10,12,20,opts);
assert.deepEqual([observed.queueMs,observed.applyMs,observed.gridReturnMs],[2,8,10]);
assert.equal(observed.frameState,'pending');callbacks.shift()();assert.equal(observed.frameOpportunityMs,null);
t=46;callbacks.shift()();assert.equal(observed.frameOpportunityMs,36);assert.equal(observed.frameState,'observed');
const stale=trackFilterInteraction(meter,10,12,20,opts);current=false;callbacks.shift()();assert.equal(stale.frameState,'superseded');assert.equal(stale.frameOpportunityMs,null);
current=true;const hidden=trackFilterInteraction(meter,10,12,20,opts);hidden.frameState='hidden';callbacks.shift()();assert.equal(hidden.frameOpportunityMs,null);
const prior=trackFilterInteraction(meter,10,12,20,opts);foreground=false;const latest=trackFilterInteraction(meter,20,22,25,opts);callbacks.shift()();assert.equal(prior.frameOpportunityMs,null);assert.equal(latest.frameState,'unavailable');assert.equal(callbacks.length,0);
console.log('PASS production interaction timing: queue, grid return, double-frame opportunity, hidden and superseded sample handling');
if(process.argv.includes('--benchmark')){
 const report={environment:{node:process.version,platform:process.platform,arch:process.arch},scope:'production evalBitmap cold numeric leaves in Node, synthetic typed columns; excludes import, browser, grid, displayed fields and paint',runs:[]};
 const fmt=x=>Number(x.toFixed(3)),median=a=>a.slice().sort((x,y)=>x-y)[Math.floor(a.length/2)];
 for(const n of [100000,380000,1000000]){
  const data=dataset(n),engine=harness(data.packetStores,data.packets,performance,source);
  const plan=compile('frame.len >= 800 && tcp.srcport < 30000').plan,baseline=without(plan),times={general:[],column:[]};
  const expect=await engine.run(baseline),check=await engine.run(plan);assert.deepEqual(expect.bits,check.bits);
  for(let i=0;i<7;i++)for(const [name,p] of i%2?[['column',plan],['general',baseline]]:[['general',baseline],['column',plan]]){
   const r=await engine.run(p);assert.deepEqual(r.bits,expect.bits);times[name].push(r.ms)
  }
  report.runs.push({packets:n,matches:[...bitmapIds(expect.bits)].length,medianGeneralMs:fmt(median(times.general)),medianColumnMs:fmt(median(times.column)),generalMs:times.general.map(fmt),columnMs:times.column.map(fmt)});
 }
 console.log(JSON.stringify(report,null,2))
}
