import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const snapshot=x=>JSON.stringify(x,(_,v)=>typeof v==='bigint'?String(v):v);
let checked=0,pdus=0;const kinds=new Set();
for(const name of ['rc105/opcua-sdus.pcap','opcua-services.pcap','s7comm.pcap','tls65.pcap','preview-app.pcap','industrial.pcap','basic-network.pcap']){
 const raw=fs.readFileSync(new URL('./fixtures/'+name,import.meta.url)),buf=raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.byteLength);
 const rows=[...parseCapture(buf)].map((m,i)=>({...m,...decode(buf,m),id:i+1,file:0}));
 const index=transportIndex(true);for(const p of rows)index.add(p);
 const source=new Blob([buf]),files=[{source,reader:new CaptureReader(source),liveMeta:{}}],cache=new PsTcpReplayCache();
 for(const s of index.flows.values())if(s.kind==='tcp')for(let dir=0;dir<2;dir++){
  const p=s.packets.find(q=>streamDirection(s,q)===dir);if(!p)continue;
  const kind=pduProtocol(p.sp,p.dp),tag=psTcpNativeTag(kind,p.sp,p.dp);if(!tag)continue;
  const oracle=reassembledPDUs(await streamParts(s,files,dir,true),kind,p.sp,p.dp);
  if(!oracle.out.length)continue;
  const cold=await psReadTcpNativeReplay(s,files,dir,kind,p.sp,p.dp,'[]',cache);
  const hits=cache.stats().nativeHits;
  const hot=await psReadTcpNativeReplay(s,files,dir,kind,p.sp,p.dp,'[]',cache);
  assert.equal(cache.stats().nativeHits,hits+1);assert.equal(snapshot(cold.result),snapshot(oracle));assert.equal(snapshot(hot.result),snapshot(oracle));
  const row=hot.result.out[0];row.data[0]^=255;row.fields.modified=true;row.ids.push(-123);hot.result.notes.push('mutated');
  const again=await psReadTcpNativeReplay(s,files,dir,kind,p.sp,p.dp,'[]',cache);
  assert.equal(snapshot(again.result),snapshot(oracle));
  const d=cache.describe(s,files,dir);assert.equal(cache.getWork(d,psTcpNativeTag(kind,p.sp,p.dp,'changed rules')).result,null);
  const changed={...s,packets:s.packets.map(q=>q===p?{...q,f:{...q.f,'tcp.seq':q.f['tcp.seq']+1}}:q)};
  assert.equal(cache.getWork(cache.describe(changed,files,dir),tag),null);
  const tiny=new PsTcpReplayCache(512,1);const rawStream=await streamParts(s,files,dir,true);
  tiny.set(tiny.describe(s,files,dir),rawStream,tag,oracle);assert.equal(tiny.stats().nativeEntries,0);assert(tiny.stats().estimatedBytes<=512);
  assert(cache.stats().nativeBytes<=cache.stats().estimatedBytes);assert(cache.stats().estimatedBytes<=8*1024*1024);
  checked++;pdus+=oracle.out.length;kinds.add(kind);
 }
}
// Two additional allowlisted protocols: minimal valid native PDUs split across two frames.
for(const [kind,dp,array] of [['MQTT',1883,[0xc0,0]],['SOME/IP',30500,[0x12,0x34,0,1,0,0,0,8,0,1,0,1,1,1,0,0]]]){
 const source=new Blob([Uint8Array.from(array)]),files=[{source,reader:new CaptureReader(source)}],cache=new PsTcpReplayCache();
 const pkt=(id,off,n)=>({id,file:0,off,payload:0,payloadEnd:n,src:'10.0.0.1',sp:40000,dp,f:{'tcp.seq':100+off,'tcp.flags':24}});
 const s={kind:'tcp',a:'10.0.0.1:40000',packets:[pkt(1,0,1),pkt(2,1,array.length-1)]};
 const cold=await psReadTcpNativeReplay(s,files,0,kind,40000,dp,'[]',cache);
 const hot=await psReadTcpNativeReplay(s,files,0,kind,40000,dp,'[]',cache);
 assert.equal(cold.result.out.length,1);assert.equal(snapshot(cold.result),snapshot(hot.result));assert.equal(cache.stats().nativeHits,1);
 assert.deepEqual(Array.from(hot.result.out[0].data),array);checked++;pdus++;kinds.add(kind);
}
for(const v of ['HTTP','HTTP2','QUIC','CUSTOM',null,{}, {type:'js'}])assert.equal(psTcpNativeTag(v,1,2),null);
assert.notEqual(psTcpNativeTag('DNS',1,53),psTcpNativeTag('DNS',2,53));
const bytes=new Uint8Array(100000),small=psTcpNativeCopy({out:[{data:bytes.subarray(5,15)}],notes:[]},1024);
assert(small);assert.equal(small.result.out[0].data.buffer.byteLength,10);
assert.equal(psTcpNativeCopy({out:[{data:bytes}],notes:[]},1024),null);
assert(checked>=3);assert(kinds.has('OPC UA'));assert(kinds.has('TLS'));assert(kinds.has('S7COMM'));
console.log('PASS RC122 native TCP PDU replay',JSON.stringify({checked,pdus,kinds:[...kinds]}));
