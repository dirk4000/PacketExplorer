import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);

const dir=new URL('./fixtures/rc112/',import.meta.url);
const expected=JSON.parse(fs.readFileSync(new URL('expected.json',dir)));
const jsProject=psJsProject([]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('async function readReconstructed('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),txSettings={uaPlain:true},config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},luaPorts={},luaFields=new Map(),luaIR=null,worker=null,customProject={byPort:new Map()};
let virtualDirty=false;
const analysisOn=k=>k==='application'||k==='ip',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;

for(const ver of [4,6]){
 const e=expected[ver],pcap=fs.readFileSync(new URL('combined-ipv'+ver+'.pcap',dir));
 const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),captures=[{buf}],packets=[],packetStores=newPacketStores();
 for(const m of parseCapture(buf)){const id=packets.length+1,p=packRow(packetStores,{...m,id,file:0},decode(buf,m),id,0);packets.push(p)}
 assert.equal(packets.length,e.frames);assert.ok(packets.every(p=>p.f['vlan.id']===42));
 const ipGroups=await analyzeIPFragments(packets,captures);
 assert.equal(ipGroups.length,3);assert.equal(ipGroups.filter(g=>g.status==='Complete').length,2);
 assert.equal(ipGroups.find(g=>g.ipid===200).status,'Incomplete');
 const result=await new Function('jsProject','captures','packets','packetStores','ipGroups',`return (async()=>{${env}\n${source}\n
 await indexUnified();
 const pdus=unifiedRows.filter(r=>r.kind==='TCP PDU'),msgs=unifiedRows.filter(r=>r.kind==='OPC UA Message');
 const hex=await Promise.all(pdus.map(async r=>Buffer.from(await unifiedBinary(r)).toString('hex')));
 const flows=[...unifiedTransport.flows.values()].map(s=>({kind:s.kind,ids:s.packets.map(p=>p.id),vlan:s.packets.map(p=>p.f['vlan.id'])}));
 const again=JSON.stringify(unifiedRows.map(r=>[r.kind,r.frames,r.sourceSpans,r.uaSourceSpans]));
 await indexUnified();return {pdus,msgs,hex,flows,all:unifiedRows,notes:unifiedNotes,parity:again===JSON.stringify(unifiedRows.map(r=>[r.kind,r.frames,r.sourceSpans,r.uaSourceSpans]))}
 })()`)(jsProject,captures,packets,packetStores,ipGroups);
 assert.equal(result.flows.length,1,JSON.stringify(result.flows));assert.deepEqual(result.flows[0].vlan,[42,42,42,42]);
 assert.deepEqual(result.hex,e.messages.map(m=>m.pdu),JSON.stringify(result.notes));
 assert.deepEqual(result.msgs.map(r=>Buffer.from(r.appData).toString('hex')),e.messages.map(m=>m.body));
 assert.equal(result.parity,true);
 // Browser gate uses the same explicit wire oracle; IPv6 body lies in just one fragment.
 const expectedSpans=ver===4?[{id:7,off:0,len:4,payloadOff:20,packetOff:58},{id:5,off:4,len:87,payloadOff:0,packetOff:38}]:[{id:5,off:0,len:91,payloadOff:4,packetOff:70}];
 assert.deepEqual(result.msgs[1].uaSourceSpans,expectedSpans);

 for(const r of [...result.pdus.filter(r=>r.sourceSpans),...result.msgs]){
  const data=r.appData??Buffer.from(result.hex[result.pdus.indexOf(r)],'hex'),spans=r.uaSourceSpans??r.sourceSpans;
  assert.ok(spans.length);let at=0;
  for(const s of spans){assert.equal(s.off,at);assert(r.frames.includes(s.id));const p=packets[s.id-1];assert.equal(s.packetOff,p.payload+s.payloadOff);assert(s.packetOff+s.len<=p.payloadEnd);
   assert.deepEqual(Buffer.from(data.subarray(s.off,s.off+s.len)),Buffer.from(buf,p.off+s.packetOff,s.len));at+=s.len}
  assert.equal(at,data.length);
 }
 for(const r of result.msgs){
  for(const id of r.frames){const p=packets[id-1],raw=uaPhysicalSpans(r,p,buf),expected=r.uaSourceSpans.filter(s=>s.id===id).map(s=>({off:s.off,len:s.len,packetOff:s.packetOff}));assert.deepEqual(raw,expected)}
 }
 const query='opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03")';
 assert(!packets[result.msgs[1].frame-1].f.tcp,'positive message completes in a non-initial IP fragment');
 const fn=compileRegistry(defaultConfig(),new Map()).compileView('tcp.dstport == 4840 && '+query);
 assert.deepEqual(packets.filter(p=>psPacketScopedMatch(p,result.all,fn.plan)).map(p=>p.id),[result.msgs[1].frame]);
 assert.equal(psMessageField(result.msgs[1],packets[result.msgs[1].frame-1],'tcp.dstport'),4840);
 const rawFn=compileRegistry(defaultConfig(),new Map()).compileView('tcp.dstport == 4840 && opcua.node_id contains "ABC" && opcua.value.bytes contains 0x3032');
 assert.deepEqual(packets.filter(p=>psPacketScopedMatch(p,result.all,rawFn.plan)).map(p=>p.id),[result.msgs[1].frame]);

 assert.deepEqual(result.msgs.map(r=>uaSduScopes(r).map(s=>uaSduMatches(fn.plan,r,packets[r.frame-1],s))),[[false,false,false],[true,false],[false],[false]]);
 assert(!result.pdus.some(r=>r.frames.includes(e.missing)));
 console.log('PASS tagged IPv'+ver+': 2 fragmented segments + 2 normal segments -> 4 OPC UA PDUs/messages; exact physical byte origins and SDU correlation; incomplete datagram excluded; reindex parity');
}
