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
 line('async function unifiedBinary('),line('async function* scopedMetadata('),line('function resetIPAnalysis('),line('async function indexIPReassembly('),line('async function addCaptures(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),txSettings={uaPlain:true},config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},luaPorts={},luaFields=new Map(),luaIR=null,worker=null,customProject={byPort:new Map()};
let virtualDirty=false,busy=false,baseTime=null,fragmentGroups=[],liveLoading=true,selectedMessage=null;
const clearMessageSelection=()=>{selectedMessage=null};
const transport=transportIndex(),fileSettings={cacheMiB:16,persist:false},decodeSettings={preview:false},importScopes=new WeakMap(),annotationQueue=Promise.resolve(),setBusy=b=>busy=b,fmt=String,showFiles=()=>{},syncFields=()=>{},indexXml=async()=>{},indexCustom=async()=>{},restoreReference=()=>{},refreshLivePacketFilter=async()=>true,mergeDecoded=()=>null;
async function* parallelDecoded(c,iter){for await(const meta of iter)yield {meta}}
const analysisOn=k=>k==='application'||k==='ip',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;


const captures=[],packets=[],packetStores=newPacketStores(),ipGroups=[];
const pcapng=fs.readFileSync(new URL('isolated-interfaces.pcapng',dir));
await new Function('assert','jsProject','captures','packets','packetStores','ipGroups','pcap','expected','pcapng',`return (async()=>{${env}\n${source}\n
 const offsets=[];for(let p=24;p<pcap.length;){p+=16+pcap.readUInt32LE(p+8);offsets.push(p)}
 const snapshot=(n,name='live.pcap')=>new File([pcap.subarray(0,offsets[n-1])],name);
 const append=async(n,opts={})=>{const before=packets.length,r=await addCaptures([snapshot(n)],{live:true,appendToCapture:captures.length?0:null,...opts});assert.deepEqual(r.errors,[]);assert.equal(r.added, n-before);assert.deepEqual(packets.map(p=>p.id),Array.from({length:n},(_,i)=>i+1));assert.equal(captures.length,1);return r};
 const ua=()=>unifiedRows.filter(r=>r.kind==='OPC UA Message'),pdus=()=>unifiedRows.filter(r=>r.kind==='TCP PDU'),hex=async()=>Promise.all(pdus().map(async r=>Buffer.from(await unifiedBinary(r)).toString('hex')));
 const q=compileRegistry(defaultConfig(),new Map()).compileView('tcp.dstport == 4840 && opcua.node_id contains "ABC" && opcua.value contains "02"');
 const hits=()=>packets.filter(p=>psPacketScopedMatch(p,unifiedRows,q.plan)).map(p=>p.id);
 await append(4);assert.equal(ua().length,1);assert.deepEqual(await hex(),[expected.messages[0].pdu]);assert.deepEqual(hits(),[]);
 selectedMessage=ua()[0];const old=selectedMessage;
 await append(7,{deferUnified:true,analysisFrom:4});assert.equal(ua().length,1);assert.equal(selectedMessage,old);assert.equal(perfStats.load.unifiedDeferred,true);
 // Production deferred analysis paths: incomplete fragment, later independent TCP messages recover.
 await indexIPReassembly(4,true);await indexUnified();
 assert.equal(ipGroups.filter(g=>g.status==='Incomplete').length,1);
 assert.equal(ua().length,3);assert.deepEqual(await hex(),[expected.messages[0].pdu,expected.messages[2].pdu,expected.messages[3].pdu]);
 assert.notEqual(selectedMessage,old);assert.equal(selectedMessage,ua()[0]);assert.deepEqual(hits(),[]);
 // A late fragment completes the middle segment; completion-order IDs and selection must remain stable for earlier completed messages.
 selectedMessage=ua()[1];const oldSibling=selectedMessage;
 await append(8,{analysisFrom:7});
 assert.equal(ua().length,4);assert.deepEqual(await hex(),[0,2,3,1].map(i=>expected.messages[i].pdu));
 assert.deepEqual(ua().map(r=>Buffer.from(r.appData).toString('hex')),[0,2,3,1].map(i=>expected.messages[i].body));
 assert.equal(selectedMessage,ua()[1]);assert.equal(selectedMessage.id,oldSibling.id);assert.notEqual(selectedMessage,oldSibling);
 assert.deepEqual(hits(),[expected.lateFragmentFrame]);
 assert.equal(ipGroups.filter(g=>g.status==='Complete').length,2);
 await append(9,{analysisFrom:8});assert.equal(ipGroups.filter(g=>g.status==='Incomplete').length,1);
 await append(10,{analysisFrom:9});
 assert.equal(ua().length,4);assert.deepEqual(await hex(),[0,2,3,1].map(i=>expected.messages[i].pdu));assert.equal(selectedMessage,ua()[1]);
 assert(!pdus().some(r=>r.frames.includes(expected.duplicateFrame)));
 for(const p of packets){const ids=[].concat(p.f['reassembly.message']??[]);assert.equal(ids.length,new Set(ids).size);for(const id of ids)assert.ok(unifiedRows[id-1].frames.includes(p.id))}
 // Known contradictory TCP overlap invalidates already published PDUs, SDUs and their filter postings.
 const selectedBeforeConflict=selectedMessage;await append(11,{analysisFrom:10});
 assert.equal(ua().length,0);assert.equal(pdus().length,0);assert.deepEqual(hits(),[]);
 assert(unifiedNotes.some(n=>n.text.includes('Conflicting TCP overlap')));
 assert.equal(psRebindLiveMessage(selectedBeforeConflict,unifiedRows),null);assert.equal(selectedMessage,null);
 assert(packets.every(p=>p.f['tcp.reassembled.count']===undefined&&p.f['opcua.message_count']===undefined));
 for(const p of packets)for(const id of [].concat(p.f['reassembly.message']??[]))assert.equal(unifiedRows[id-1].kind,'IP Datagram');
 // A second capture with the same endpoints/VLAN must not share the poisoned stream.
 const r=await addCaptures([snapshot(8,'separate.pcap')],{live:true});assert.deepEqual(r.errors,[]);assert.equal(captures.length,2);
 assert.equal(ua().length,4);assert(ua().every(r=>r.frames.every(id=>id>11)));
 assert.deepEqual(await hex(),[0,2,3,1].map(i=>expected.messages[i].pdu));assert.deepEqual(hits(),[11+expected.lateFragmentFrame]);
 assert.deepEqual(packets.map(p=>p.f['frame.source_number']),[1,2,3,4,5,6,7,8,9,10,11,1,2,3,4,5,6,7,8]);
 console.log('PASS production addCaptures + IP/unified reindex: deferred, late fragment, gap recovery, stable selection across renumbering, duplicate, conflict invalidation, isolated capture');
 const ng=await addCaptures([new File([pcapng],'interfaces.pcapng')],{live:true});assert.deepEqual(ng.errors,[]);assert.equal(ng.added,19);
 const ifRows=ua().filter(r=>r.frames[0]>19);assert.equal(ifRows.length,8);
 assert(ifRows.every(r=>new Set(r.frames.map(id=>packets[id-1].interfaceKey)).size===1));
 assert.equal(new Set(ifRows.map(r=>r.stream.id)).size,2);
 const isolated=ipGroups.filter(g=>g.file===2&&g.ipid===333);
 assert.equal(isolated.length,2);assert(isolated.every(g=>g.status==='Incomplete'));
 console.log('PASS real PCAPNG with two interfaces: same VLAN, fragment ID, endpoint tuple; isolated streams and incomplete groups');

 })()`)(assert,jsProject,captures,packets,packetStores,ipGroups,pcap,expected,pcapng);
