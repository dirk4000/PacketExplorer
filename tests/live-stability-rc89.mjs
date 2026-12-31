import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import crypto from 'node:crypto';
const html=readProductHtml(),get=id=>html.match(new RegExp('<script id="'+id+'"[^>]*>([\\s\\S]*?)<\\/script>'))[1];
for(const id of ['core','luaIR'])vm.runInThisContext(get(id));
const src=fs.readFileSync(new URL('fixtures/preview-http.pcap',import.meta.url));
const sha=a=>crypto.createHash('sha256').update(a).digest('hex');
const hdr=src.subarray(0,24),frames=[];
for(let p=24;p<src.length;){const n=src.readUInt32LE(p+8);frames.push(src.subarray(p,p+16+n));p+=16+n}
const make=(count)=>Buffer.concat([hdr,...Array.from({length:count},(_,i)=>frames[i%frames.length])]);
const stressCount=Number(process.argv[2]??125000);assert(Number.isSafeInteger(stressCount)&&stressCount>=125000&&stressCount<=1000000);const raw=make(stressCount),buffer=new CaptureStreamBuffer(raw.length+1024,262144,stressCount+1);
let cursor={offset:0,records:0},file=null,batches=0,peakArrays=0,parsed=0,readBytes=0,recordMax=0,byteMax=0,resume={offset:0};
const reader=new CaptureReader(new File([],'empty.pcap'),262144,2);
const commit=async()=>{
 const batch=buffer.nextBatch(cursor);if(!batch)return;
 const count=batch.records-cursor.records,n=batch.offset-cursor.offset;
 assert(count<=8192);assert(n<=8*1024*1024);
 const next=new File([...(file?[file]:[]),...buffer.rangeParts(cursor.offset,batch.offset)],'stress.pcap');
 reader.replaceFile(next);let found=0;for await(const ms of fileMetadata(reader,resume))found+=ms.length;
 assert.equal(found,count);assert.equal(resume.offset,batch.offset);
 parsed+=found;file=next;cursor=batch;buffer.releaseCommitted(next,batch.offset);batches++;
 recordMax=Math.max(recordMax,count);byteMax=Math.max(byteMax,n);peakArrays=Math.max(peakArrays,buffer.stats().allocatedReceiveBytes);
};
const t=performance.now();
// Net receive split independently of packet boundaries. Periodic backlog drains.
for(let off=0,m=0;off<raw.length;m++){
 const n=Math.min(raw.length-off,1+(m*7919)%65535);buffer.append(raw.subarray(off,off+n));off+=n;
 if(buffer.records-cursor.records>=23000)while(buffer.records-cursor.records>=8192)await commit();
}
while(cursor.offset<buffer.complete)await commit();
readBytes=reader.stats().readBytes;
assert.equal(parsed,stressCount);assert.equal(buffer.complete,raw.length);assert.equal(buffer.stats().committedBytes,raw.length);assert.equal(buffer.stats().checkpoints,0);
assert.equal(sha(new Uint8Array(await buffer.file('stress').arrayBuffer())),sha(raw));
assert.equal(sha(new Uint8Array(await file.arrayBuffer())),sha(raw));
assert(buffer.releasedBytes>0);assert(buffer.stats().allocatedReceiveBytes<=2*buffer.block);
console.log('PASS '+stressCount+'-record exact PCAP stress, bounded drains, fileMetadata resume, SHA-256, released buffer blocks',JSON.stringify({bytes:raw.length,batches,recordMax,byteMax,peakArrays,finalArrays:buffer.stats().allocatedReceiveBytes,readerBytes:readBytes,ms:Math.round(performance.now()-t)}));
// PCAPNG sections in both byte orders with packet boundaries and metadata-only blocks.
const word=(n,le)=>{const a=Buffer.alloc(4);le?a.writeUInt32LE(n):a.writeUInt32BE(n);return a};
const block=(type,body,le)=>{const pad=Buffer.alloc((4-body.length%4)%4),size=12+body.length+pad.length;return Buffer.concat([word(type,le),word(size,le),body,pad,word(size,le)])};
let entries=[],expected=0;
for(const le of [true,false]){
 const sh=Buffer.alloc(16,255);le?sh.writeUInt32LE(0x1a2b3c4d):sh.writeUInt32BE(0x1a2b3c4d);le?sh.writeUInt16LE(1,4):sh.writeUInt16BE(1,4);sh[6]=sh[7]=0;entries.push(block(0x0a0d0d0a,sh,le));const idb=Buffer.alloc(8);le?idb.writeUInt16LE(1):idb.writeUInt16BE(1);le?idb.writeUInt32LE(65535,4):idb.writeUInt32BE(65535,4);entries.push(block(1,idb,le));
 for(let i=0;i<10000;i++){const pkt=frames[i%frames.length].subarray(16),b=Buffer.concat([word(0,le),word(0,le),word(i,le),word(pkt.length,le),word(pkt.length,le),pkt]);entries.push(block(6,b,le));expected++}
 entries.push(block(0x00000bad,Buffer.alloc(240),le))
}
const ng=Buffer.concat(entries),nb=new CaptureStreamBuffer(ng.length+100,32768,expected+1);
for(let at=0;at<ng.length;at+=17003)nb.append(ng.subarray(at,at+17003));nb.append(Uint8Array.of(6,0));
let nc={offset:0,records:0},nf=null,nr={offset:0},ncount=0;const ngr=new CaptureReader(new File([],'ng'),65536,2);
while(nc.offset<nb.complete){const x=nb.nextBatch(nc);assert(x.records-nc.records<=8192);const f=new File([...(nf?[nf]:[]),...nb.rangeParts(nc.offset,x.offset)],'test.pcapng');ngr.replaceFile(f);let c=0;for await(const a of fileMetadata(ngr,nr))c+=a.length;assert.equal(c,x.records-nc.records);ncount+=c;nf=f;nc=x;nb.releaseCommitted(f,nc.offset)}
assert.equal(ncount,expected);assert.equal(nb.size-nb.complete,2);assert.equal(sha(new Uint8Array(await nb.file('test').arrayBuffer())),sha(ng));
const limited=new CaptureStreamBuffer(src.length+100,32,5);assert.throws(()=>limited.append(src),/Packet limit/);assert.equal(limited.records,5);assert.equal(sha(new Uint8Array(await limited.file('limit').arrayBuffer())),sha(Buffer.concat([hdr,...frames.slice(0,5)])));
const tooSmall=new CaptureStreamBuffer(24,32);assert.throws(()=>tooSmall.append(new Uint8Array(25)),/limit/);assert.equal(tooSmall.size,0);
console.log('PASS PCAPNG mixed-endian continuation, metadata-only tail, fragmented WebSocket messages, incomplete tail, record/byte limit prefix');
const prefix=Buffer.concat(entries.slice(0,4)); // SHB, IDB, 2 valid packets
const badBlocks=[block(6,Buffer.concat([word(3,true),word(0,true),word(0,true),word(0,true),word(0,true)]),true),block(6,Buffer.concat([word(0,true),word(0,true),word(0,true),word(12,true),word(12,true)]),true),block(3,word(100,true),true)];
for(const bad of badBlocks){const b=new CaptureStreamBuffer(prefix.length+bad.length+1,19);assert.throws(()=>b.append(Buffer.concat([prefix,bad])),/interface|truncated/);assert.equal(b.records,2);assert.equal(b.complete,prefix.length);assert.equal(sha(new Uint8Array(await b.file('valid-prefix').arrayBuffer())),sha(prefix))}
console.log('PASS malformed PCAPNG interface, captured length and simple packet rejected before commit; valid prefix retained');

// A pending old short tail read must never overwrite the new append snapshot in the reader cache.
let release,started;const gate=new Promise(r=>release=r),entered=new Promise(r=>started=r);
const oldBytes=new Uint8Array(20).fill(1),older={size:20,slice(off,end){return {async arrayBuffer(){started();await gate;return oldBytes.slice(off,end).buffer}}}};
const cr=new CaptureReader(older,32,2),pending=cr.window(16);await entered;
const newer=new Blob([oldBytes,new Uint8Array(40).fill(7)]);cr.replaceFile(newer);release();
assert.equal((await pending).byteLength,32);assert.deepEqual([...new Uint8Array(await cr.packet(19,5))],[1,7,7,7,7]);assert.equal(cr.cache.get(0).byteLength,32);await cr.data(39,5);cr.replaceFile(new Blob([newer,new Uint8Array(10).fill(8)]));assert.equal(cr.cached(59,5),null);assert.deepEqual([...new Uint8Array(await cr.packet(59,5))],[7,8,8,8,8]);
console.log('PASS actual reader append race, stale short tail invalidation, new bytes and LRU');
// Production controller, real CaptureStreamBuffer + immutable File bytes, simulated expensive analysis clock.
// The UI/controller adapter is deliberately not a full Chromium test.
const mod=html.slice(html.indexOf('let liveSocket=null,liveBuffer=null'),html.indexOf('function liveRender(){'));
const controller=mod.slice(0,mod.indexOf('function liveRange('))+mod.slice(mod.indexOf('async function livePump()'));
const run=new Function('hdr','frames','assert','sha',`return (async()=>{
 let now=1000,tid=0,timers=new Map(),busy=false,bundleBusy=false,displayFilterRunning=false,view=[],captures=[],packets=[],perfStats={},page=0,config={navigation:{enabled:false}},calls=[],filters=0,plots=0,closeReason='';
 const performance={now:()=>now},setTimeout=(fn,ms)=>{timers.set(++tid,{fn,at:now+ms});return tid},clearTimeout=id=>timers.delete(id),elements={livePause:{checked:false},liveFollow:{checked:false},ctDialog:{open:false}},$=id=>elements[id]??={},document={querySelector:()=>null},liveRender=()=>{},liveRefreshPlots=async()=>plots++,flushDisplayFilter=async()=>filters++,refreshLivePacketFilter=async()=>filters++,setBusy=b=>busy=b,liveClose=s=>{closeReason=s;liveSocket=null};
 const analysisOn=k=>k==='ip',indexIPReassembly=async(from,continuation)=>{calls.push({kind:'ip',from,continuation})};
 const loadCaptureFiles=async([file],opt)=>{const prev=opt.appendToCapture===null?0:captures[0].source.size;let n=0,a=new Uint8Array(await file.arrayBuffer());for(const _ of parseCapture(a.buffer))n++;const delta=n-(captures[0]?.count??0);captures[0]={source:file,liveMeta:{offset:file.size},count:n};packets.length=n;calls.push({kind:'append',delta,defer:opt.deferUnified,prev,end:file.size,analysisFrom:opt.analysisFrom});perfStats.load={unifiedMs:opt.deferUnified?0:1200};now+=opt.deferUnified?20:1200;return {added:delta,errors:[]}};
 const indexUnified=async()=>{calls.push({kind:'analysis',count:captures[0].count});now+=1200};
 ${controller}
 liveBuffer=new CaptureStreamBuffer(10000000,65536,100000);liveName='fixture';liveAutoMode=true;liveSocket={};liveAnalysis=new LiveAnalysisCadence('adaptive');
 const send=n=>liveBuffer.append(new Uint8Array(Buffer.concat(Array.from({length:n},(_,i)=>frames[i%frames.length]))));
 const advance=async()=>{const next=[...timers.entries()].sort((a,b)=>a[1].at-b[1].at)[0];if(!next)throw Error('Missing live timer');timers.delete(next[0]);now=Math.max(now,next[1].at);next[1].fn();while(liveLoading)await new Promise(r=>globalThis.setTimeout(r,0))};
 liveBuffer.append(hdr);send(2);liveSchedule(0);await advance();assert.equal(liveCursor.records,2);assert.equal(liveAnalysis.fullRuns,1);
 send(3);liveSchedule();await advance();assert.equal(liveCursor.records,5);assert(liveAnalysis.pending);assert.equal(calls.at(-1).defer,true);
 // Stop while analysis is deferred and no bytes remain. Timer is rescheduled immediately.
 liveSocket=null;liveSchedule(0);await advance();assert(!livePending());assert.equal(liveAnalysis.analyzed,5);assert.equal(calls.at(-1).kind,'analysis');assert.deepEqual(calls.at(-2),{kind:'ip',from:2,continuation:true});
 // Large offline drain: only final batch performs expensive unified pass, no duplicates.
 send(25000);liveSchedule(0);while(livePending())await advance();
 assert.equal(liveCursor.records,25005);assert.equal(liveAnalysis.analyzed,25005);assert.equal(captures[0].count,25005);assert.equal(closeReason,'');
 assert(calls.filter(c=>c.kind==='append').every(c=>c.delta<=8192));assert(calls.filter(c=>c.kind==='append').slice(2,-1).every(c=>c.defer));assert.equal(calls.at(-1).defer,false);assert.equal(calls.at(-1).analysisFrom,5);
 assert.equal(sha(new Uint8Array(await captures[0].source.arrayBuffer())),sha(new Uint8Array(await liveBuffer.file('fixture').arrayBuffer())));
 return {calls,analysis:liveAnalysis,filters,plots}
 })()`)(hdr,frames,assert,sha);
const stats=await run;console.log('PASS production live scheduler adapter: adaptive deferral, stop final analysis with no pending bytes, bounded drain, no duplicate imports',JSON.stringify({appendBatches:stats.calls.filter(c=>c.kind==='append').length,fullRuns:stats.analysis.fullRuns,deferredBatches:stats.analysis.deferredBatches,loaded:stats.analysis.appended}));
const every=new LiveAnalysisCadence('every');every.complete(1,5000,100);assert(every.shouldAnalyze(101,true));const adaptive=new LiveAnalysisCadence();adaptive.complete(1,10,100);assert(adaptive.shouldAnalyze(101,true));adaptive.complete(2,100000,1000);assert.equal(adaptive.wait(1000,true),15000);assert.equal(adaptive.wait(1000,false),0);
console.log('PASS cadence small-capture/every-batch compatibility and maximum adaptive wait');
// Production addCaptures + real IP reassembly on an actual capture split into live snapshots.
// Other application analysis and rendering are stubbed here; the browser smoke covers them.
const ipCap=fs.readFileSync(new URL('../examples/reassembly/ip-fragmented-udp.pcap',import.meta.url));
const app=html.split('<script type="module">')[1].split('</script>')[0],line=prefix=>{const x=app.split('\n').find(x=>x.startsWith(prefix));assert(x,prefix);return x};
await new Function('ipCap','assert',`return (async()=>{
 const packets=[],captures=[],packetStores=newPacketStores(),transport=transportIndex(),ipGroups=[],config={analysis:{}},fileSettings={cacheMiB:16,persist:false},decodeSettings={preview:false},importScopes=new WeakMap(),perfStats={};
 let busy=false,virtualDirty=false,baseTime=null,fragmentGroups=[],worker=null,luaIR=null,passes=0,filterPasses=0;
 const annotationQueue=Promise.resolve(),setBusy=b=>busy=b,status=()=>{},fmt=String,tick=async()=>{},showFiles=()=>{},syncFields=()=>{},indexXml=async()=>{},indexCustom=async()=>{},indexJs=async()=>{},restoreReference=()=>{},refreshLivePacketFilter=async()=>{filterPasses++;return true},refreshRegistry=()=>{},invalidatePostings=()=>{},analysisOn=k=>k==='ip',indexUnified=async()=>{passes++},mergeDecoded=()=>null;
 async function* parallelDecoded(c,iter){for await(const meta of iter)yield {meta}}
 ${line('async function* scopedMetadata(')}
 ${line('function resetIPAnalysis(')}
 ${line('async function indexIPReassembly(')}
 ${line('async function addCaptures(')}
 let offsets=[],at=24;while(at<ipCap.length){at+=16+ipCap.readUInt32LE(at+8);offsets.push(at)}
 const snapshot=n=>new File([ipCap.subarray(0,offsets[n-1])],'fragmented.pcap');
 let r=await addCaptures([snapshot(2)],{live:true});assert.deepEqual(r.errors,[]);assert.equal(r.added,2);assert.equal(ipGroups[0].status,'Incomplete');assert.equal(passes,1);
 r=await addCaptures([snapshot(3)],{live:true,appendToCapture:0,deferUnified:true,analysisFrom:2});assert.deepEqual(r.errors,[]);assert.equal(r.added,1);assert.equal(ipGroups[0].status,'Incomplete');assert(perfStats.load.unifiedDeferred);assert.equal(passes,1);
 r=await addCaptures([snapshot(4)],{live:true,appendToCapture:0,analysisFrom:2});assert.deepEqual(r.errors,[]);assert.equal(r.added,1);assert.equal(ipGroups[0].status,'Complete');assert.equal(ipGroups[0].completed,3);assert.equal(passes,2);assert.equal(filterPasses,3);assert.deepEqual(packets.map(p=>p.id),[1,2,3,4]);assert.deepEqual(packets.map(p=>p.f['frame.source_number']),[1,2,3,4]);assert.equal(captures.length,1);
 })()`)(ipCap,assert);
console.log('PASS production addCaptures, actual IP PCAP and deferred fragment completion across three appended snapshots');
