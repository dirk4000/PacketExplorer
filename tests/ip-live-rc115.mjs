/** Real decoded IPv4 fragments, incremental production index vs full replay.
 * node tests/ip-live-rc115.mjs 10000 for a larger deterministic benchmark.
 */
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const count=Number(process.argv[2]??1024);
assert.ok(Number.isInteger(count)&&count>0&&count<=30000);
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const line=prefix=>{const x=module.split('\n').find(x=>x.startsWith(prefix));assert.ok(x,prefix);return x};
const frames=[],times=[],body=Buffer.from(Array.from({length:24},(_,i)=>i));
const udp=Buffer.alloc(32);udp.writeUInt16BE(40000,0);udp.writeUInt16BE(32080,2);udp.writeUInt16BE(32,4);body.copy(udp,8);
function checksum(a){let n=0;for(let i=0;i<a.length;i+=2)n+=a.readUInt16BE(i);while(n>>16)n=(n&65535)+(n>>16);return (~n)&65535}
function frag(id,off,data,more,t=1700000000+frames.length/1000){
 const h=Buffer.alloc(20);h[0]=0x45;h.writeUInt16BE(h.length+data.length,2);h.writeUInt16BE(id,4);h.writeUInt16BE(off/8|(more?0x2000:0),6);h[8]=64;h[9]=17;Buffer.from([10,0,0,1,10,0,0,2]).copy(h,12);h.writeUInt16BE(checksum(h),10);
 frames.push(Buffer.concat([Buffer.from('0200000000020200000000010800','hex'),h,data]));times.push(t);
}
for(let i=1;i<=count;i++){frag(i,0,udp.subarray(0,16),true);frag(i,16,udp.subarray(16),false)}
frag(60000,0,udp.subarray(0,16),true);const initial=frames.length;
frag(60000,16,udp.subarray(16),false);const late=frames.length;
frag(1,0,udp.subarray(0,16),true);frag(1,16,udp.subarray(16),false);const reuse=frames.length;
frag(60001,0,udp.subarray(0,16),true,1700000100);const incomplete=frames.length;
frag(60001,16,udp.subarray(16),false,1700000161);const expired=frames.length;
frag(60001,0,udp.subarray(0,16),true,1700000162);const afterTimeout=frames.length;
frag(60002,0,udp.subarray(0,16),true);const overlapStart=frames.length;
const corrupt=Buffer.from(udp.subarray(8,24));corrupt[0]^=255;
frag(60002,8,corrupt,true);frag(60002,24,udp.subarray(24),false);const conflict=frames.length;
frag(60003,0,udp,false);const last=frames.length;
const raw=Buffer.concat(frames),buf=raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.byteLength),all=[],packetStores=newPacketStores();
let at=0;for(let i=0;i<frames.length;i++){const m={id:i+1,file:0,off:at,cap:frames[i].length,len:frames[i].length,link:1,ts:times[i]};all.push(packRow(packetStores,m,decode(buf,m),i+1,0));at+=m.cap}
let reads=0,bytesRead=0;const captures=[{reader:{async packet(off,len){reads++;bytesRead+=len;return buf.slice(off,off+len)}}}],packets=[];
await new Function('assert','all','packets','packetStores','captures','stats','phases','count',`return (async()=>{
 const ipGroups=[],perfStats={},analysisOn=k=>k==='ip',status=()=>{},tick=async()=>{},invalidatePostings=()=>{};let fragmentGroups=[],virtualDirty=false;
 ${line('function resetIPAnalysis(')}
 ${line('async function indexIPReassembly(')}
 const shape=gs=>gs.map(g=>({first:g.first,key:g.key,status:g.status,ids:g.parts.map(x=>x.id),completed:g.completed,bytes:g.bytes,overlap:g.overlap,missing:g.missing,conflict:g.conflict,decoded:g.decoded}));
 let prev=0;const measurements=[];
 for(const n of phases){const retained=ipGroups[0];const added=all.slice(prev,n);packets.push(...added);stats.reset();let t=performance.now();await indexIPReassembly(prev,prev>0);const incr={ms:performance.now()-t,...stats.read(),...perfStats.ipReassembly};const actual=shape(ipGroups);
  stats.reset();t=performance.now();const oracle=await analyzeIPFragments(packets,captures);const full={ms:performance.now()-t,...stats.read()};
  assert.deepEqual(actual,shape(oracle),'full replay parity at '+n);
  if(prev===phases[0]){assert.equal(incr.analyzedFragments,2);assert.equal(incr.resumedGroups,1);assert.equal(incr.reusedGroups,count);assert.equal(incr.reads,3);assert.ok(full.reads>=count*3);assert.equal(ipGroups[0],retained);}
  if(n===phases.at(-1)){assert.equal(incr.analyzedFragments,0);assert.equal(incr.reads,0);}
  measurements.push({n,incremental:incr,full});prev=n;
 }
 // Overlapping continuation cursor must safely fall back to complete replay.
 const projection=()=>packets.map(p=>JSON.stringify(Object.fromEntries(Object.entries(fieldSnapshot(p.f)).filter(([k])=>k.startsWith('ip.reassembl')||k.startsWith('reassembled.')).sort(([a],[b])=>a.localeCompare(b)))));
 const beforeProjection=projection();await indexIPReassembly(phases[0]-1,true);
 assert.deepEqual(shape(ipGroups),shape(await analyzeIPFragments(packets,captures)));assert.deepEqual(projection(),beforeProjection);
 assert.equal(ipGroups.filter(g=>g.ipid===60001&&g.status==='Incomplete').length,1);assert.equal(ipGroups.filter(g=>g.ipid===60001&&g.status==='Complete').length,1);
 assert.equal(ipGroups.filter(g=>g.ipid===1&&g.status==='Complete').length,2);
 assert.equal(ipGroups.find(g=>g.ipid===60002).status,'Conflicting overlap');
 // Cache owns only wire bytes: callers cannot mutate the next result, and a
 // different capture identity invalidates the entry. Tiny limits force eviction.
 const gs=ipGroups.filter(g=>g.status==='Complete'),cache=new PsIPReplayCache(700,2);
 stats.reset();const q=await psReadReconstructedIP(gs[0],captures,cache),expectedBytes=q.a.slice();
 assert.equal(stats.read().reads,3);q.a[0]=0;q.decoded.f['udp.dstport']=1;
 stats.reset();const hit=await psReadReconstructedIP(gs[0],captures,cache);assert.equal(stats.read().reads,0);assert.deepEqual(hit.a,expectedBytes);assert.equal(hit.decoded.f['udp.dstport'],32080);
 await psReadReconstructedIP(gs[1],captures,cache);await psReadReconstructedIP(gs[2],captures,cache);
 assert(cache.stats().entries<=2&&cache.stats().estimatedBytes<=700&&cache.stats().evictions>=1);
 stats.reset();await psReadReconstructedIP(gs[0],captures,cache);assert.equal(stats.read().reads,3);
 stats.reset();await psReadReconstructedIP(gs[0],[{reader:captures[0].reader}],cache);assert.equal(stats.read().reads,3);
 cache.clear();assert.deepEqual(cache.stats(),{entries:0,estimatedBytes:0,limitBytes:700,maxEntries:2,hits:0,misses:0,evictions:0,scanSkipped:0,scanRetired:0});
 let release,entered;const gate=new Promise(r=>release=r),started=new Promise(r=>entered=r),underlying=captures[0].reader;
 const slow=[{reader:{async packet(off,len){entered();await gate;return underlying.packet(off,len)}}}];
 const pending=psReadReconstructedIP(gs[0],slow,cache);await started;cache.clear();release();await pending;assert.equal(cache.stats().entries,0,'cleared cache must not be repopulated by older in-flight reads');

 // Repeated reads of a realistic bounded working set; report raw I/O counts and wall time.
 const working=gs.slice(0,Math.min(gs.length,4096)),warm=new PsIPReplayCache();
 stats.reset();let t=performance.now();for(const g of working)await psReadReconstructedIP(g,captures,warm);const cold={ms:performance.now()-t,...stats.read()};
 stats.reset();t=performance.now();for(const g of working)await psReadReconstructedIP(g,captures,warm);const again={ms:performance.now()-t,...stats.read()};
 assert.equal(again.reads,0);assert.equal(warm.hits,working.length);
 console.log('IP_WIRE_CACHE '+JSON.stringify({groups:working.length,cold,warm:again,cache:warm.stats()}));
 console.log('PASS affected fragment group replay, full replay parity, ID reuse, timeout, conflict, no-fragment append, overlapping-cursor fallback, bounded immutable byte cache');
 console.log('LATE_FRAGMENT_BENCH '+JSON.stringify(measurements[1]));
 console.log('APPEND_WITHOUT_FRAGMENT '+JSON.stringify(measurements.at(-1)));
})()`)(assert,all,packets,packetStores,captures,{reset(){reads=bytesRead=0},read(){return {reads,bytesRead}}},[initial,late,reuse,incomplete,expired,afterTimeout,overlapStart,conflict,last],count);
// Replay all real RC111 IPv4/IPv6 corner cases one physical frame at a time.
const cap=fs.readFileSync(new URL('fixtures/reassembly-rc111.pcap',import.meta.url)),capBuf=cap.buffer.slice(cap.byteOffset,cap.byteOffset+cap.byteLength),store=newPacketStores(),physical=[];
for(const m of parseCapture(capBuf)){const id=physical.length+1;physical.push(packRow(store,{...m,id,file:0},decode(capBuf,m),id,0))}
const files=[{buf:capBuf}];let groups=[];
const shape=gs=>gs.map(g=>[g.first,g.key,g.status,g.parts.map(x=>x.id),g.bytes,g.overlap,g.missing,g.completed,g.decoded]);
for(let i=0;i<physical.length;i++){const plan=psIPContinuationPlan(groups,[physical[i]]);groups=groups.filter(g=>!plan.resumed.has(g));groups.push(...await analyzeIPFragments(plan.input,files));groups.sort((a,b)=>a.first-b.first);assert.deepEqual(shape(groups),shape(await analyzeIPFragments(physical.slice(0,i+1),files)),'IPv4/IPv6 parity at frame '+(i+1))}
console.log('PASS every-prefix incremental/full parity for real IPv4/IPv6 overlap, invalid, missing and atomic-fragment cases');
// Pure ACKs must not cause packet reads; SYN still determines sequence origin.
const data=Uint8Array.from({length:16},(_,i)=>i),ackCount=count*10;
let tcpReads=0;const reader={async packet(off,len){tcpReads++;return data.slice(off,off+len).buffer}};
const packet=(id,seq,flags,len=0)=>({id,file:0,off:0,payload:0,payloadEnd:len,src:'10.0.0.1',sp:40000,f:{'tcp.seq':seq,'tcp.flags':flags}});
const ps=[packet(1,99,2),...Array.from({length:ackCount},(_,i)=>packet(i+2,100,16)),packet(ackCount+2,100,24,16)];
const t=performance.now(),stream=await streamParts({kind:'tcp',a:'10.0.0.1:40000',packets:ps},[{reader}],0,true);
assert.equal(stream.gaps,0);assert.equal(stream.bytes,16);assert.equal(stream.conflict,false);assert.deepEqual(stream.parts[0].data,data);assert.equal(tcpReads,1);
console.log('PASS zero-payload TCP segments do not read capture bytes; '+JSON.stringify({ackCount,reads:tcpReads,ms:performance.now()-t}));
