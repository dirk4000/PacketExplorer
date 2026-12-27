import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
let reads=0;
const wire=Uint8Array.from({length:65536},(_,i)=>i&255);
const reader={file:new Blob([wire]),async packet(off,len){reads++;return wire.slice(off,off+len).buffer}};
const capt={reader,source:reader.file,liveMeta:{}},files=[capt];
const packet=(id,seq,off,len,flags=24,reverse=false)=>({id,file:0,off,payload:0,payloadEnd:len,src:reverse?'10.0.0.2':'10.0.0.1',sp:reverse?4840:40000,dp:reverse?40000:4840,dst:reverse?'10.0.0.1':'10.0.0.2',f:{'tcp.seq':seq,'tcp.flags':flags}});
const flow=(packets)=>({kind:'tcp',a:'10.0.0.1:40000',packets});
const cache=new PsTcpReplayCache();
const orig=flow([packet(1,99,0,0,2),packet(2,100,0,8),packet(3,116,16,8),packet(4,500,24,8,24,true)]);
let s=await psReadTcpReplay(orig,files,0,cache);assert.equal(s.gaps,8);assert.equal(reads,2);
const oracle=await streamParts(orig,files,0,true);assert.deepEqual(s,oracle);
s.parts[0].data[0]=255;reads=0;
s=await psReadTcpReplay(flow(orig.packets.slice()),files,0,cache);assert.deepEqual(s,oracle);assert.equal(reads,0);
assert.equal(cache.stats().hits,1);
await psReadTcpReplay(orig,files,1,cache);
const recovered=flow([...orig.packets,packet(5,108,8,8)]);
// Append-only snapshot changes source identity but unchanged reverse direction stays reusable.
capt.source=reader.file=new Blob([wire,new Uint8Array(32)]);
reads=0;assert.deepEqual(await psReadTcpReplay(recovered,files,1,cache),await streamParts(orig,files,1,true));assert.equal(reads,1);
reads=0;
const got=await psReadTcpReplay(recovered,files,0,cache);assert.equal(reads,3);assert.equal(got.gaps,0);assert.deepEqual(got,await streamParts(recovered,files,0,true));
// Same count and end frame ID but changed interior sequence must miss.
const changed=flow(recovered.packets.map(p=>p.id===2?{...p,f:{...p.f,'tcp.seq':101}}:p));
reads=0;assert.deepEqual(await psReadTcpReplay(changed,files,0,cache),await streamParts(changed,files,0,true));assert.equal(reads,6);
// Conflict from new overlapping bytes is never masked by an old cached stream.
const conflict=flow([...recovered.packets,packet(6,104,128,8)]);
assert.equal((await psReadTcpReplay(conflict,files,0,cache)).conflict,true);
assert.deepEqual(await psReadTcpReplay(conflict,files,0,cache),await streamParts(conflict,files,0,true));
const ip=flow([{...packet(7,100,0,8),fragmentGroup:{},readPayload:async()=>wire.slice(0,8)}]);
const before=cache.stats().bypasses;await psReadTcpReplay(ip,files,0,cache);assert.equal(cache.stats().bypasses,before+1);
const cap2={...capt,reader:{...reader}},different=[cap2];reads=0;
await psReadTcpReplay(orig,different,0,cache);assert.equal(reads,2);
const small=new PsTcpReplayCache(900,1,128,20);
await psReadTcpReplay(orig,files,0,small);await psReadTcpReplay(orig,files,1,small);assert(small.stats().evictions>=1);assert(small.stats().entries<=1);assert(small.stats().estimatedBytes<=900);
let release,entered;
const gate=new Promise(r=>release=r),started=new Promise(r=>entered=r);
const slow=[{reader:{async packet(off,len){entered();await gate;return wire.slice(off,off+len).buffer}}}];
const pending=psReadTcpReplay(flow([packet(8,100,0,8)]),slow,0,cache);await started;cache.clear();release();await pending;assert.equal(cache.stats().entries,0);
// 1000 independent directions: repeated unchanged pass and one changed direction.
const flows=Array.from({length:1000},(_,i)=>flow([packet(100+i*2,100,0,32),packet(101+i*2,132,32,32)]));
const bench=new PsTcpReplayCache();
async function pass(replay,list){reads=0;const t=performance.now();for(const f of list)await(replay?psReadTcpReplay(f,files,0,bench):streamParts(f,files,0,true));return {ms:performance.now()-t,reads}}
const cold=await pass(true,flows),full=await pass(false,flows),warm=await pass(true,flows);
assert.equal(cold.reads,2000);assert.equal(full.reads,2000);assert.equal(warm.reads,0);
const next=flows.slice();next[999]=flow([...next[999].packets,packet(9999,164,64,16)]);
const append=await pass(true,next);assert.equal(append.reads,3);
assert.deepEqual(await psReadTcpReplay(next[999],files,0,bench),await streamParts(next[999],files,0,true));
console.log(JSON.stringify({cold,full,warm,append,cache:bench.stats()}));
// Execute the real production worker source in a VM-backed worker adapter.
const start=module.indexOf('function psTcpBackground(){'),end=module.indexOf('function updateLuaPduStatus()',start);
const src=module.slice(start,end),core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const real=fs.readFileSync(new URL('./fixtures/rc105/opcua-sdus.pcap',import.meta.url));
const buf=real.buffer.slice(real.byteOffset,real.byteOffset+real.byteLength);
const rows=[...parseCapture(buf)].map((m,i)=>({...m,...decode(buf,m),id:i+1,file:0}));const index=transportIndex(true);for(const p of rows)index.add(p);
const realFile=new Blob([buf]),realCapt=[{source:realFile,reader:new CaptureReader(realFile),liveMeta:{}}];
const workerAdapter=(code,n)=>{
 let context;let resolve;
 context=vm.createContext({Blob,File,TextEncoder,TextDecoder,performance,console,ArrayBuffer,Uint8Array,DataView,Map,Set,postMessage:value=>resolve(value)});
 vm.runInContext(code,context);
 return {run:async data=>new Promise((res,rej)=>{resolve=v=>v.error?rej(Error(v.error)):res(v);context.onmessage({data})}),close(){}}
};
const setup=new Function('core','index','realCapt','workerAdapter','return (function(){const liveLoading=true,psBackgroundCount=()=>2,analysisOn=()=>true,hasTcpFlow=()=>true,customFraming=()=>null,decodeAsRules=[],unifiedTransport=index,captures=realCapt,UNIFIED_BYTES=33554432,psBackgroundPool=workerAdapter,$=()=>({textContent:core});'+src+'return psTcpBackground})()');
const make=setup(core,index,realCapt,workerAdapter);
psTcpReplayCache.clear();
const actual=[...index.flows.values()].find(s=>s.kind==='tcp');assert(actual);
const a=make(),job=a.take(actual);const first=await a.read(actual,0,job);a.close();
assert.equal(a.stats.jobs,1);assert(first.result?.out.length>0);assert(Array.isArray(first.stream.parts));
const b=make(),second=await b.read(actual,0,b.take(actual));b.close();assert.equal(b.stats.replayHits,1);assert.equal(b.stats.jobs,0);
const p=actual.packets.find(p=>streamDirection(actual,p)===0);
const shape=r=>({offset:r.offset,length:r.length,ids:Array.from(r.ids),sourceSpans:r.sourceSpans,data:Array.from(r.data),fields:r.fields,info:r.info});
const coldPdus=first.result.out.map(shape);
assert(second.result?.out.length>0);assert.equal(psTcpReplayCache.stats().nativeHits,1);
const hot=reassembledPDUs(await streamParts(actual,realCapt,0,true),pduProtocol(p.sp,p.dp),p.sp,p.dp),hotPdus=hot.out.map(shape);
assert.equal(JSON.stringify(second.result),JSON.stringify(first.result));
assert.equal(JSON.stringify(first.result.notes),JSON.stringify(hot.notes));
assert.equal(JSON.stringify(coldPdus),JSON.stringify(hotPdus));
console.log('PASS RC118 cache invalidation, bounds, cold/warm wire parity and real worker/main decode parity');
