import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);

const dir=new URL('./fixtures/rc113/',import.meta.url),expected=JSON.parse(fs.readFileSync(new URL('expected.json',dir))),pcap=fs.readFileSync(new URL('late-reassembly.pcap',dir)),jsProject=psJsProject([]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('async function readReconstructed('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary('),line('function resetTransactions('),line('function txAppend('),line('function txMessages('),line('function txRuleCatalog('),line('async function indexTransactions('),line('async function* scopedMetadata('),line('function resetIPAnalysis('),line('async function indexIPReassembly('),line('async function addCaptures(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),txSettings={uaPlain:true,timeout:1000,rules:[]},txRows=[],txKeys=new Set(),registry=compileRegistry({filters:[],virtuals:[]},new Map()),config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},luaPorts={},luaFields=new Map(),luaIR=null,worker=null,customProject={byPort:new Map()};
let txError='',virtualDirty=false,busy=false,baseTime=null,fragmentGroups=[],liveLoading=true,selectedMessage=null;
const clearMessageSelection=()=>{selectedMessage=null};
const transport=transportIndex(),fileSettings={cacheMiB:16,persist:false},decodeSettings={preview:false},importScopes=new WeakMap(),annotationQueue=Promise.resolve(),setBusy=b=>busy=b,fmt=String,showFiles=()=>{},syncFields=()=>{},indexXml=async()=>{},indexCustom=async()=>{},restoreReference=()=>{},refreshLivePacketFilter=async()=>true,mergeDecoded=()=>null;
async function* parallelDecoded(c,iter){for await(const meta of iter)yield {meta}}
const analysisOn=k=>k==='application'||k==='ip'||k==='transactions',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;


const captures=[],packets=[],packetStores=newPacketStores(),ipGroups=[];
const clean=fs.readFileSync(new URL('./fixtures/rc105/opcua-sdus.pcap',import.meta.url));
await new Function('assert','jsProject','captures','packets','packetStores','ipGroups','clean','fragmented',`return (async()=>{${env}\n${source}\n
 const offsets=[];for(let p=24;p<clean.length;){p+=16+clean.readUInt32LE(p+8);offsets.push(p)}
 const snapshot=(n,name='live.pcap')=>new File([clean.subarray(0,offsets[n-1])],name);
 const append=async(n,opts={})=>{const before=packets.length,r=await addCaptures([snapshot(n)],{live:true,appendToCapture:captures.length?0:null,...opts});assert.deepEqual(r.errors,[]);assert.equal(r.added,n-before)};
 const shape=()=>JSON.stringify({flows:[...unifiedTransport.flows].map(([key,f])=>[key,f.a,f.b,f.syn,f.closed,[...f.fin],f.packets.map(p=>p.id)]),rows:unifiedRows.map(r=>[r.kind,r.protocol,r.frame,r.frames,r.fields,r.appData?Array.from(r.appData):null]),streams:packets.map(p=>[p.f['reassembly.tcp.stream'],p.f['reassembly.udp.stream']])});
 const txShape=rs=>rs.map(r=>[r.id,r.protocol,r.key,r.status,r.request?.frame,r.response?.frame,r.latency,!!r.ambiguous]);
 const txOracle=()=>{assert.equal(txError,'');const ends=new Map();for(const p of packets)if(Number.isFinite(p.ts))ends.set(p.file,Math.max(ends.get(p.file)??-Infinity,p.ts));assert.deepEqual(txShape(txRows),txShape(transactionMatch(txMessages([]),[],ends,1000,true)))};
 const oracle=async()=>{txOracle();const before=shape(),txBefore=txShape(txRows);liveLoading=false;await indexUnified();liveLoading=true;assert.equal(perfStats.analysis.transportWork.mode,'full');assert.equal(shape(),before);assert.deepEqual(txShape(txRows),txBefore)};
 await append(1);assert.equal(perfStats.analysis.transportWork.mode,'full');assert.equal(perfStats.analysis.transportWork.scannedFrames,1);
 await append(2,{deferUnified:true,analysisFrom:1});assert.equal(perfStats.load.unifiedDeferred,true);
 await append(3,{analysisFrom:1});assert.deepEqual(perfStats.analysis.transportWork,{mode:'append',reusedFrames:1,scannedFrames:2,addedTransport:2});
 assert(packets.every(p=>p.f['reassembly.tcp.stream']===0));await oracle();
 await append(4);assert.deepEqual(perfStats.analysis.transportWork,{mode:'append',reusedFrames:3,scannedFrames:1,addedTransport:1});await oracle();
 await indexUnified({appendOnly:true});txOracle();const txBefore=perfStats.analysis.transactionWork;assert(txBefore.scannedEvents>0);
 const uaBefore=psUaServiceReplayCache.stats();await indexUnified({appendOnly:true});txOracle();assert.equal(perfStats.analysis.transactionWork.matchedEvents,0);assert.equal(perfStats.analysis.transactionWork.reusedEvents,txBefore.scannedEvents);assert.deepEqual(perfStats.analysis.transportWork,{mode:'append',reusedFrames:4,scannedFrames:0,addedTransport:0});const uaAfter=perfStats.analysis.uaServiceReplayCache;assert.equal(uaAfter.decodes,uaBefore.decodes);assert.equal(uaAfter.hits-uaBefore.hits,4);await oracle();
 assert.equal(unifiedRows.filter(r=>r.kind==='OPC UA Message').length,4);
 const old=unifiedTransport.flows.get('tcp:0');const r=await addCaptures([snapshot(4,'separate.pcap')],{live:true});assert.deepEqual(r.errors,[]);assert.equal(perfStats.analysis.transportWork.mode,'append');assert.equal(unifiedTransport.flows.get('tcp:0'),old);assert(packets.slice(4).every(p=>p.f['reassembly.tcp.stream']===1));await oracle();
 const z=await addCaptures([new File([fragmented],'fragmented.pcap')],{live:true});assert.deepEqual(z.errors,[]);assert(ipGroups.length>0);assert.equal(perfStats.analysis.transportWork.mode,'full');assert.equal(unifiedTransport.appendSnapshot,null);await oracle();
 resetUnified();assert.equal(unifiedTransport.appendSnapshot,null);assert.equal(unifiedTransport.flows.size,0);assert(packets.every(p=>p.f['reassembly.tcp.stream']===undefined&&p.f['reassembly.udp.stream']===undefined));
 console.log('PASS RC120 production live append, deferred work, complete service parity, isolated captures, IP fallback and reset');
 })()`)(assert,jsProject,captures,packets,packetStores,ipGroups,clean,pcap);

// Mixed TCP/UDP stream identity and stream-field projection under many small appends.
const mixed=[],fields=newPacketStores(),idx=transportIndex(true),keys=new Set(),cols=new Map();
const packet=(i,proto='udp',over={})=>({id:i+1,file:0,interfaceKey:'0:0',src:'10.0.0.1',dst:'10.0.0.2',sp:40000,dp:4840,f:{[proto]:true,'tcp.seq':100,'tcp.flags':16},...over});
const n=100000;
for(let i=0;i<n;i++)mixed.push(packet(i,i%3===0?'tcp':'udp',{sp:40000+i%31}));
const t=performance.now();for(const p of mixed)psUnifiedAppendPacket(idx,p,fields,keys,cols);
const initialMs=performance.now()-t;psUnifiedAppendCommit(idx,mixed,fields,true,[]);
const before=mixed.length,extra=[];
for(let i=0;i<100;i++){
 const j=before+i,proto=i%2?'tcp':'udp';
 extra.push(packet(j,proto,{file:i%5===0?1:0,interfaceKey:i%7===0?'0:1':'0:0',sp:40000+i%31,
 f:{[proto]:true,'tcp.seq':i%4===0?200:100,'tcp.flags':i%4===0?2:i%3===0?4:16,'vlan.id':i%9===0?7:undefined}}))
}
mixed.push(...extra);assert.equal(psUnifiedAppendStart(idx,mixed,fields,true,[],true),before);
let start=performance.now();for(const p of extra)psUnifiedAppendPacket(idx,p,fields,keys,cols);const appendMs=performance.now()-start;
const full=transportIndex(true),fullFields=newPacketStores(),fullKeys=new Set(),fullCols=new Map();
start=performance.now();for(const p of mixed)psUnifiedAppendPacket(full,p,fullFields,fullKeys,fullCols);const fullMs=performance.now()-start;
const flowShape=x=>[...x.flows].map(([key,v])=>[key,v.file,v.a,v.b,v.syn,v.closed,[...v.fin],v.packets.map(p=>p.id)]);
assert.deepEqual(flowShape(idx),flowShape(full));
for(const key of PS_UNIFIED_STREAM_FIELDS)for(let i=0;i<mixed.length;i++)assert.equal(fields.fields.columns.get(key).get(i),fullFields.fields.columns.get(key).get(i));
assert.equal(psUnifiedAppendStart(idx,mixed,fields,true,[{}],true),null);
assert.equal(psUnifiedAppendStart(idx,mixed,fields,true,[],false),null);
assert.equal(psUnifiedAppendStart(idx,mixed.slice(),fields,true,[],true),null);
assert.equal(psUnifiedAppendStart(idx,mixed,newPacketStores(),true,[],true),null);
console.log(JSON.stringify({initialFrames:n,appended:extra.length,fullScanned:mixed.length,appendScanned:extra.length,initialMs,fullMs,appendMs}));
console.log('PASS RC120 mixed TCP/UDP, SYN incarnations, VLAN/file/interface identities and exact stream projection parity');
