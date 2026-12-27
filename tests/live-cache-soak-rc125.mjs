import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const count=256,capacity=64,passes=50,limit=8*1024*1024;
const raw=Uint8Array.from({length:count*8},(_,i)=>i&255),source=new Blob([raw]);let reads=0;
const reader={file:source,async packet(off,len){reads++;return raw.slice(off,off+len).buffer}},capture={reader,source,liveMeta:{}},files=[capture];
const flows=Array.from({length:count},(_,i)=>({kind:'tcp',a:'10.0.0.1:40000',packets:[{id:i+1,file:0,off:i*8,payload:0,payloadEnd:8,src:'10.0.0.1',dst:'10.0.0.2',sp:40000,dp:4840,f:{'tcp.seq':100,'tcp.flags':24}}]}));
const tc=new PsTcpReplayCache(limit,capacity),baseline=new PsTcpReplayCache(limit,capacity);
async function tcpPass(cache,list=flows,protect=true,complete=true){if(protect)psReplayScanBegin(cache);try{for(const f of list){const r=await psReadTcpReplay(f,files,0,cache);const p=f.packets[0];assert.deepEqual(r.parts[0].data,raw.slice(p.off,p.off+8));assert(cache.stats().estimatedBytes<=limit);assert(cache.entries.size<=capacity)}}finally{if(protect)psReplayScanEnd(cache,complete)}}
await tcpPass(baseline,flows,false);await tcpPass(baseline,flows,false);assert.equal(baseline.stats().hits,0,'classic LRU thrashes');
await tcpPass(tc);reads=0;await tcpPass(tc);assert.equal(reads,count-capacity);assert.equal(tc.stats().hits,capacity);
const tcStart=tc.stats();for(let i=0;i<passes;i++)await tcpPass(tc);
assert.equal(tc.stats().hits-tcStart.hits,passes*capacity);assert.equal(tc.stats().evictions,0);
const before=tc.entries.size;await tcpPass(tc,flows.slice(0,1),true,false);assert.equal(tc.entries.size,before,'aborted pass must not purge cache');
await tcpPass(tc,flows.slice(capacity));assert.equal(tc.entries.size,0,'retire disappeared flows only after successful full pass');await tcpPass(tc,flows.slice(capacity));assert.equal(tc.entries.size,capacity);
const oldKey=flows[capacity].packets[0];const changed={...flows[capacity],packets:[{...oldKey,off:oldKey.off+8}]};const hits=tc.stats().hits;await tcpPass(tc,[changed]);assert.equal(tc.stats().hits,hits,'changed descriptor must miss');
// Native wire/PDU replay also uses scan protection.
const native=new PsTcpReplayCache(limit,capacity);for(let n=0;n<3;n++){psReplayScanBegin(native);for(const f of flows)await psReadTcpNativeReplay(f,files,0,'OPC UA',40000,4840,'[]',native);psReplayScanEnd(native,true)}assert.equal(native.stats().nativeHits,capacity*2);
// IP datagrams: actual decoder bytes, bounded replay across repeated scans.
const pcap=fs.readFileSync(new URL('./fixtures/basic-network.pcap',import.meta.url));const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),m=[...parseCapture(buf)][0],a=new Uint8Array(buf,m.off,m.cap).slice(),meta={...m,off:0},q={a,m:meta,fragmentDataOffset:0};
const ip=new PsIPReplayCache(limit,capacity),groups=Array.from({length:count},()=>({status:'Complete'})),ipCapture={buf};
for(let n=0;n<=passes;n++){psReplayScanBegin(ip);for(const g of groups){const hit=ip.get(g,ipCapture);if(hit)assert.deepEqual(hit.a,a);else ip.set(g,ipCapture,q);assert(ip.bytes<=limit)}psReplayScanEnd(ip,true)}
assert.equal(ip.stats().hits,passes*capacity);assert.equal(ip.stats().evictions,0);
// Actual OPC UA WriteRequest body, mutate numeric Variant bytes to generate distinct valid inputs.
const uaRaw=fs.readFileSync(new URL('./fixtures/rc105/opcua-sdus.pcap',import.meta.url)),uaBuf=uaRaw.buffer.slice(uaRaw.byteOffset,uaRaw.byteOffset+uaRaw.byteLength),uaIndex=transportIndex(true);
for(const [i,p] of [...parseCapture(uaBuf)].entries())uaIndex.add({...p,...decode(uaBuf,p),id:i+1,file:0});
const uaFlow=[...uaIndex.flows.values()].find(f=>f.kind==='tcp'),p=uaFlow.packets[0],wire=uaReassembledPDUs(await streamParts(uaFlow,[{buf:uaBuf}],0,true),p.sp,p.dp).out,body=uaPlainMessages(wire).out[0].data;
const bodies=Array.from({length:count},(_,i)=>{const b=body.slice();b[b.length-1]=i;return b});
const ua=new PsUaServiceReplayCache(limit,capacity);const decoded=bodies.map(b=>uaDecodeService(b));assert(decoded.every(x=>x.fields['opcua.decode_status']==='Complete'));
for(let n=0;n<=passes;n++){psReplayScanBegin(ua);for(let i=0;i<count;i++){assert.deepEqual(ua.decode(bodies[i]),decoded[i]);assert(ua.bytes<=limit)}psReplayScanEnd(ua,true)}
assert.equal(ua.stats().hits,passes*capacity);assert.equal(ua.stats().evictions,0);
// Explicit stateless plugin: actual decoder output and distinct frame metadata.
const project=psJsProject([{name:'soak.js',code:"register({id:'s',transport:'tcp',ports:[9],framing:{type:'fixed',size:1},stateless:true,fields:['v'],decode(v,e,m){e(0,v.getUint8(0));e(0,m.frame)}})"}]),route=project.active.get('s'),js=project.replay;js.maxEntries=capacity;
for(let n=0;n<=passes;n++){psReplayScanBegin(js);for(let i=0;i<count;i++){const out={};route.run(new DataView(Uint8Array.of(i).buffer),{id:i,sp:8,dp:9,reconstructed:true},'pdu',(k,v)=>out[k]=v,false,false,true);assert.deepEqual(out['js.s.v'],[i,i]);assert(js.bytes<=limit)}psReplayScanEnd(js,true)}
assert.equal(js.stats().hits,passes*capacity);assert.equal(js.stats().evictions,0);
for(const c of [tc,ip,ua,js,native]){assert(c.stats().estimatedBytes<=limit);assert(c.stats().entries<=capacity);assert(c.stats().scanSkipped>0);c.clear();assert.equal(c.stats().estimatedBytes,0);assert.equal(c.stats().entries,0);assert.equal(c.scanToken,null)}
console.log('PASS RC125 repeated oversized replay across four cache classes, exact output, capacity, retirement, aborted pass, invalidation and reset',JSON.stringify({passes,count,capacity,baselineHits:0,warmHitsPerPass:capacity,skippedMatchingReads:passes*capacity}));
// Sustained receive/import cycles: growing immutable source, records split across
// arbitrary WebSocket messages, committed receive blocks freed, exact export.
const block=65536,batches=1000,recordsPerBatch=32,packetBytes=80,stride=16+packetBytes,totalRecords=batches*recordsPerBatch;
const expected=new Uint8Array(24+stride*totalRecords),dv=new DataView(expected.buffer);
dv.setUint32(0,0xa1b2c3d4,true);dv.setUint16(4,2,true);dv.setUint16(6,4,true);dv.setUint32(16,65535,true);dv.setUint32(20,1,true);
for(let i=0;i<totalRecords;i++){const o=24+i*stride;dv.setUint32(o,1700000000+Math.floor(i/1000),true);dv.setUint32(o+4,i%1000*1000,true);dv.setUint32(o+8,packetBytes,true);dv.setUint32(o+12,packetBytes,true);expected.fill(i&255,o+16,o+stride)}
const receive=new CaptureStreamBuffer(expected.length+block,block,totalRecords+1);let cursor={offset:0,records:0},file=null,peak=0;
for(let i=0;i<batches;i++){
 const start=i?24+i*recordsPerBatch*stride:0,end=24+(i+1)*recordsPerBatch*stride;
 const split=start+Math.floor((end-start)/3);receive.append(expected.subarray(start,split));receive.append(expected.subarray(split,end));
 const next=receive.nextBatch(cursor);assert.equal(next.records,(i+1)*recordsPerBatch);
 file=new File([...(file?[file]:[]),...receive.rangeParts(cursor.offset,next.offset)],'soak.pcap');receive.releaseCommitted(file,next.offset);cursor=next;
 const st=receive.stats();peak=Math.max(peak,st.allocatedReceiveBytes);assert(st.allocatedReceiveBytes<=block*2);assert.equal(st.uncommittedBytes,0);assert.equal(st.checkpoints,0);
}
assert.equal(cursor.records,totalRecords);assert.deepEqual(new Uint8Array(await file.arrayBuffer()),expected);assert.deepEqual(new Uint8Array(await new Blob(receive.rangeParts(0,receive.complete)).arrayBuffer()),expected);
console.log('PASS RC125 1,000 live commit cycles, byte-exact archive, bounded raw receive blocks',JSON.stringify({batches,totalRecords,bytes:expected.length,peakPostCommitReceiveBytes:peak,releasedBytes:receive.stats().releasedBytes}));
