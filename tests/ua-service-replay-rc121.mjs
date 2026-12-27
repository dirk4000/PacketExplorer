import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
async function fixture(name){
 const raw=fs.readFileSync(new URL('./fixtures/'+name,import.meta.url)),buf=raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.byteLength);
 const rows=[...parseCapture(buf)].map((m,i)=>({...m,...decode(buf,m),id:i+1,file:0})),idx=transportIndex(true);for(const p of rows)idx.add(p);
 const out=[];for(const f of idx.flows.values())if(f.kind==='tcp')for(let dir=0;dir<2;dir++){
  const p=f.packets.find(p=>streamDirection(f,p)===dir);if(!p)continue;
  const wire=uaReassembledPDUs(await streamParts(f,[{buf}],dir,true),p.sp,p.dp).out;if(wire.length)out.push(wire)
 }
 return out
}
const [wire]=await fixture('rc105/opcua-sdus.pcap'),cache=new PsUaServiceReplayCache(),decoder=(body,service)=>cache.decode(body,service);
const full=uaPlainMessages(wire),cold=uaPlainMessages(wire,4*1024*1024,true,undefined,false,decoder);
assert.deepEqual(cold,full);assert.equal(cold.out.length,4);assert.equal(cache.stats().decodes,4);
const warm=uaPlainMessages(wire,4*1024*1024,true,undefined,false,decoder);
assert.deepEqual(warm,full);assert.equal(cache.stats().hits,4);assert.equal(cache.stats().decodes,4);
warm.out[0].fields['opcua.node_id'][0]='mutated';warm.out[0].decoded.parameters.nodes_to_write[0].node_id='mutated';warm.out[0].data[0]^=255;
assert.deepEqual(uaPlainMessages(wire,4*1024*1024,true,undefined,false,decoder),full);
// Request, channel and physical provenance remain per message, never part of cached service fields.
const modified=wire.map((r,i)=>{const a=r.data.slice(),d=new DataView(a.buffer,a.byteOffset,a.byteLength);d.setUint32(8,9,true);d.setUint32(20,100+i,true);return {...r,data:a,ids:r.ids.map(x=>x+1000),sourceSpans:r.sourceSpans?.map(q=>({...q,id:q.id+1000}))}});
const variant=uaPlainMessages(modified,4*1024*1024,true,undefined,false,decoder);
assert.deepEqual(variant,uaPlainMessages(modified));assert.equal(variant.out[0].request,100);assert(variant.out[0].ids.every(x=>x>=1000));
// Secured or unobserved policy must gate decoding BEFORE cache lookup.
const hits=cache.stats().hits;
assert.equal(uaPlainMessages(wire,4*1024*1024,true,{policy:'urn:secured',channels:new Map()},false,decoder).out.length,0);
assert.equal(uaPlainMessages(wire,4*1024*1024,false,{policy:null,channels:new Map()},false,decoder).out.length,0);
assert.equal(cache.stats().hits,hits);
const body=full.out[0].data,changed=body.slice();changed[changed.length-1]^=1;
assert.deepEqual(cache.decode(changed),uaDecodeService(changed));
const invalid=body.slice(0,body.length-1),entries=cache.stats().entries;
assert.deepEqual(cache.decode(invalid),uaDecodeService(invalid));assert.equal(cache.stats().entries,entries);
const collision=new PsUaServiceReplayCache();collision.key=()=> 'forced';
assert.deepEqual(collision.decode(body),uaDecodeService(body));assert.deepEqual(collision.decode(changed),uaDecodeService(changed));assert.deepEqual(collision.decode(body),uaDecodeService(body));assert.equal(collision.stats().collisions,2);assert.equal(collision.stats().hits,0);
const small=new PsUaServiceReplayCache(8*1024*1024,1);for(const msg of full.out)small.decode(msg.data);
assert.equal(small.stats().entries,1);assert.equal(small.stats().evictions,3);
const bounded=new PsUaServiceReplayCache(100,10);bounded.decode(body);assert.equal(bounded.stats().entries,0);assert.equal(bounded.stats().estimatedBytes,0);
const oversize=new PsUaServiceReplayCache(8*1024*1024,10,10);assert.deepEqual(oversize.decode(body),uaDecodeService(body));assert.equal(oversize.stats().bypasses,1);
// Sensitive session-related service types are never admitted.
const act=Uint8Array.of(1,0,211,1); // service 467 (ActivateSessionRequest)
const uncached=new PsUaServiceReplayCache();uncached.decode(act);assert.equal(uncached.stats().bypasses,1);assert.equal(uncached.stats().entries,0);
// Independent actual fixture, including array-valued fields.
for(const w of await fixture('opcua-batch.pcap')){
 const direct=uaPlainMessages(w),a=uaPlainMessages(w,4*1024*1024,true,undefined,false,decoder),b=uaPlainMessages(w,4*1024*1024,true,undefined,false,decoder);
 assert.deepEqual(a,direct);assert.deepEqual(b,direct)
}
cache.clear();assert.equal(cache.stats().entries,0);assert.equal(cache.stats().hits,0);
// Repeat actual WriteRequest body across full rebuilds; exact decode calls are the gate.
const bench=new PsUaServiceReplayCache(),n=3000;
bench.decode(body);for(let i=0;i<500;i++){uaDecodeService(body);bench.decode(body)}
const samples=[];
for(let j=0;j<5;j++){const t=performance.now();for(let i=0;i<n;i++)uaDecodeService(body);const fullMs=performance.now()-t;const q=performance.now();for(let i=0;i<n;i++)bench.decode(body);samples.push({fullMs,warmMs:performance.now()-q})}
assert.equal(bench.stats().decodes,1);assert.equal(bench.stats().hits,15500);
console.log(JSON.stringify({n,samples,cache:bench.stats()}));
console.log('PASS RC121 native UA service exact-byte cache, mutation isolation, policy gate, changed values, malformed bodies, collisions, bounds and real PCAP parity');
