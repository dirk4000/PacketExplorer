import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const core=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8').match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const ctx=vm.createContext({TextDecoder,TextEncoder,Uint8Array,DataView,ArrayBuffer,console,assert});
await vm.runInContext(core+`\n(async()=>{
const settings={...AN_DEFAULT,minSamples:4};
async function compare(store,ps,trdp,tx){const a=[],b=[];const x=await anAnalyze(ps,trdp,tx,settings,e=>a.push(e));const y=await anAnalyze(ps,trdp,tx,settings,e=>b.push(e),undefined,undefined,anInputPlan(store));assert.deepEqual(y,x);assert.deepEqual(b,a);return a}
const tx=[{status:'Timeout',request:{frame:1,file:0,flow:'udp:0',dir:0,fields:{}},protocol:'DNS',timeoutMs:1000}];
let store=new ColumnStore(),ps=Array.from({length:20},(_,i)=>({id:i+1,file:0,link:1,ts:1+i*.01,f:store.row(i,{udp:true})}));
assert.equal((await compare(store,ps,[],[])).length,0);assert.equal((await compare(store,ps,[],tx)).length,1);
// Empty/reset columns must not activate scans, but later appended evidence must.
store.ensure('tcp.analysis.rtt_ms',0).reset();assert.equal(anInputPlan(store).rtt,false);
for(let i=0;i<10;i++){for(const [k,v] of Object.entries({'reassembly.tcp.stream':0,'tcp.analysis.direction':0,'tcp.analysis.rtt_ms':i===9?100:10}))store.set(ps[i].f,k,v)}
store.set(ps[9].f,'tcp.analysis.fast_retransmission',true);store.set(ps[9].f,'ip.reassembly.conflict',true);
let r=await compare(store,ps,[],tx);assert(r.some(e=>e.reason==='High ACK RTT'));assert(r.some(e=>e.reason==='Conflicting IP fragment overlap'));assert(r.some(e=>e.reason==='Fast retransmission candidate'));
for(let i=0;i<10;i++){const p=ps[i];for(const [k,v] of Object.entries({'trdp.analysis.stream':1,'trdp.msgtype':0x5064,'trdp.analysis.cycle_ms':i===8?40:10,'trdp.analysis.delta_ms':i===8?40:i===9?1:10}))store.set(p.f,k,v)}
const trdp=[{file:0,id:1,type:0x5064,iface:1,ids:Array.from({length:10},(_,i)=>i+1)}];
r=await compare(store,ps,trdp,tx);assert(r.some(e=>e.reason==='Burst after long receive interval'));assert(r.some(e=>e.reason==='Observed tail silence'));assert(r.some(e=>e.reason==='Cycle time outlier'));
for(const c of store.columns.values())c.reset();assert.equal((await compare(store,ps,[],[])).length,0);store.set(ps[19].f,'trdp.analysis.gap_unresolved',3);assert.equal((await compare(store,ps,[],[])).length,1);
console.log('PASS empty/reset columns, appended diagnostics, TCP RTT, TRDP cycle/burst/tail, transaction timeout; exact optimized/unoptimized results');
})()`,ctx);
