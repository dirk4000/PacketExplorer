import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);

const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('async function readReconstructed('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 grab('function psTcpBackground(){','function updateLuaPduStatus()'),grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary('),line('function resetTransactions('),line('function txAppend('),line('function txMessages('),line('function txRuleCatalog('),line('async function indexTransactions('),line('async function* scopedMetadata('),line('function resetIPAnalysis('),line('async function indexIPReassembly('),line('async function addCaptures(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),txSettings={uaPlain:false,timeout:1000,rules:[]},txRows=[],txKeys=new Set(),registry=compileRegistry({filters:[],virtuals:[]},new Map()),config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},luaPorts={},luaFields=new Map(),luaIR=null,worker=null,customProject={byPort:new Map()};
let txError='',virtualDirty=false,busy=false,baseTime=null,fragmentGroups=[],liveLoading=true,selectedMessage=null;
const clearMessageSelection=()=>{selectedMessage=null};
const transport=transportIndex(),fileSettings={cacheMiB:16,persist:false},decodeSettings={preview:false},importScopes=new WeakMap(),annotationQueue=Promise.resolve(),setBusy=b=>busy=b,fmt=String,showFiles=()=>{},syncFields=()=>{},indexXml=async()=>{},indexCustom=async()=>{},restoreReference=()=>{},refreshLivePacketFilter=async()=>true,mergeDecoded=()=>null;
async function* parallelDecoded(c,iter){for await(const meta of iter)yield {meta}}
const analysisOn=k=>k==='application'||k==='ip'||k==='transactions',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},psBackgroundCount=()=>1,decodeAsRules=[];`;



const fixture=new URL('./fixtures/rc126/',import.meta.url),snapshots=['initial','duplicate','conflict'].map(name=>fs.readFileSync(new URL(name+'.pcap',fixture)));
const flows=64;
for(const capacity of [2048,16]){
 const jsProject=psJsProject([]),captures=[],packets=[],packetStores=newPacketStores(),ipGroups=[];
 psTcpReplayCache.clear();psTcpReplayCache.maxEntries=capacity;psUaServiceReplayCache.clear();psTransactionReplay.clear();psIPReplayCache.clear();
 await new Function('assert','jsProject','captures','packets','packetStores','ipGroups','snapshots','flows','capacity',`return (async()=>{${env}\n${source}
 const counts=[flows*5,flows*5+2,flows*5+3],target=Math.min(flows,capacity),results=[];
 const txShape=rs=>rs.map(r=>[r.id,r.protocol,r.key,r.status,r.request?.frame,r.response?.frame,r.latency,!!r.ambiguous]);
 for(let i=0;i<3;i++){
  const before=packets.length,r=await addCaptures([new File([snapshots[i]],'live.pcap')],{live:true,appendToCapture:i?0:null,analysisFrom:before});
  assert.deepEqual(r.errors,[]);assert.equal(r.added,counts[i]-before);assert.equal(packets.length,counts[i]);assert.equal(txError,'');
  const ua=unifiedRows.filter(r=>r.kind==='OPC UA Message');assert.equal(ua.length,(i===2?flows-1:flows)*4);assert(ua.every(r=>r.fields['opcua.message.unverified_plaintext']===true));
  const ends=new Map();for(const p of packets)if(Number.isFinite(p.ts))ends.set(p.file,Math.max(ends.get(p.file)??-Infinity,p.ts));
  assert.deepEqual(txShape(txRows),txShape(transactionMatch(txMessages([]),[],ends,1000,false)));assert.equal(txRows.length,flows);assert(txRows.every(r=>r.protocol==='DNS'));assert.equal(txRows.filter(r=>r.status==='Late').length,i?1:0);
  const a=perfStats.analysis,t=a.transactionWork,c=a.tcpReplayCache,u=a.uaServiceReplayCache;assert(c.estimatedBytes<=c.limitBytes);assert.equal(u.decodes,4);
  if(i===0){assert.equal(c.entries,target);assert.equal(c.nativeEntries,target);assert.equal(t.scannedEvents,flows);assert.equal(t.matchedEvents,flows);assert.equal(u.hits,flows*4-4);if(target<flows)assert(c.scanSkipped>=flows-target)}
  else{const prev=results.at(-1);assert(c.hits-prev.tcpReplayCache.hits>=target-1);assert(c.nativeHits-prev.tcpReplayCache.nativeHits>=target-1);assert.equal(t.reusedEvents,flows+(i===2?1:0));assert.equal(t.matchedEvents,i===1?1:0);assert.equal(a.transportWork.mode,'append');assert.equal(a.transportWork.scannedFrames,i===1?2:1);assert(u.hits-prev.uaServiceReplayCache.hits>=(i===2?flows-1:flows)*4)}
  results.push(a);
 }
 assert.equal(results.at(-1).tcpReplayCache.evictions,0);
 console.log('PASS RC126 real production live fixture, default UA policy, DNS late reply, cache capacity '+capacity, JSON.stringify(results.map(a=>({tcpHits:a.tcpReplayCache.hits,nativeHits:a.tcpReplayCache.nativeHits,uaDecodes:a.uaServiceReplayCache.decodes,transactions:a.transactionWork}))));
 })()`)(assert,jsProject,captures,packets,packetStores,ipGroups,snapshots,flows,capacity);
}
psTcpReplayCache.maxEntries=2048;psTcpReplayCache.clear();
