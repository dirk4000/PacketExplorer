import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const dir=new URL('../examples/reassembly/',import.meta.url);
const expected=JSON.parse(fs.readFileSync(new URL('expected.json',dir)));
const jsProject=psJsProject(['media-udp','media-tcp'].map(n=>({name:n+'.js',code:fs.readFileSync(new URL(n+'.js',dir),'utf8')})));
assert.equal(jsProject.issues.size,0,JSON.stringify([...jsProject.issues]));
assert.equal(jsProject.active.size,2);
assert.equal(jsProject.active.get('media_udp').workerSafe,false);
const captures=[],packets=[],packetStores=newPacketStores();
for(const name of ['media-udp','media-tcp']){
 const file=captures.length,pcap=fs.readFileSync(new URL(name+'.pcap',dir));
 const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength);
 captures.push({buf,name});
 for(let at=24;at<pcap.length;){
  const n=pcap.readUInt32LE(at+8),m={id:packets.length+1,file,off:at+16,cap:n,len:n,link:1,ts:1700000000+packets.length/1000};
  const p=packRow(packetStores,m,decode(buf,m),m.id,file);packets.push(p);at+=16+n;
 }
}
function fieldSetAll(o,f,i){for(const [k,v] of Object.entries(o))f.ensure(k,v).set(i,v);return f.ref(i)}
assert.equal(packets.length,19);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},luaPorts={},luaFields=new Map(),luaIR=null,worker=null,customProject={byPort:new Map()};
let virtualDirty=false;
const analysisOn=k=>k==='application',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;
const result=await new Function('jsProject','captures','packets','packetStores',`return (async()=>{${env}\n${source}\nawait indexJs();await indexUnified();const first=unifiedRows.map(r=>({...r,hex:null}));for(let i=0;i<first.length;i++)first[i].hex=Buffer.from(await unifiedBinary(unifiedRows[i])).toString('hex');await indexUnified();return {first,again:unifiedRows.map(r=>({kind:r.kind,frame:r.frame,frames:r.frames})),notes:unifiedNotes}})()`)(jsProject,captures,packets,packetStores);
for(const [typ,kind,offset] of [['udp','UDP Message',0],['tcp','TCP PDU',11]]){
 const rs=result.first.filter(r=>r.kind===kind).sort((a,b)=>a.frame-b.frame||a.id-b.id);
 assert.equal(rs.length,2,JSON.stringify(result.notes));
 for(let i=0;i<rs.length;i++){
  const r=rs[i],e=expected[typ][i],k='js.media_'+typ+'.',prefix=typ==='udp'?'reassembled.':'pdu.';
  assert.equal(r.frame,e.frame+offset);assert.deepEqual(r.frames,e.frames.map(x=>x+offset));assert.equal(r.hex,e.hex);
  assert.equal(r.fields[k+'bmp.width'],e.width);assert.deepEqual(r.fields[k+'snd.sample'],e.samples);
  assert.equal(r.fields[k+'status'],'decoded');
  const actual=packets[r.frame-1].f[prefix+k+'bmp.width'];assert.ok(Array.isArray(actual)?actual.includes(e.width):actual===e.width);
  const a=Uint8Array.from(Buffer.from(r.hex,'hex')),fields={};
  const items=jsProject.active.get('media_'+typ).run(new DataView(a.buffer),{},typ==='udp'?'message':'pdu',(k,v)=>fields[k]=v,true);
  assert.ok(items.some(x=>x.text==='BMP chunk'));assert.ok(items.some(x=>x.text==='SND chunk'));assert.deepEqual(fields,{...r.fields});
 }
}
assert.deepEqual(result.again,result.first.map(r=>({kind:r.kind,frame:r.frame,frames:r.frames})));
assert.equal(packets[7].f['udp.reassembly.status'],'incomplete');assert.equal(packets[8].f['udp.reassembly.status'],'incomplete');
assert.equal(packets[9].f['udp.reassembly.status'],'conflict');assert.equal(packets[10].f['udp.reassembly.status'],'conflict');
assert.equal(packets[4].f['reassembly.message'],undefined); // exact duplicate, not a contributor
assert.equal(packets[4].f['udp.reassembly.reassembled_in'],7);
assert.equal(packets[0].f['js.media_udp.status'],'awaiting_message');
assert.ok(result.notes.some(x=>x.text.includes('Incomplete message')));
const a=Uint8Array.from(Buffer.from(expected.udp[1].hex,'hex')),calls=[];
const parts=[{p:{id:1},offset:0,data:a.subarray(0,3)},{p:{id:2},offset:3,data:a.subarray(3,40)},{p:{id:3},offset:85,data:a.subarray(85)},{p:{id:4},offset:40,data:a.subarray(40,85)}];
const original=jsProject.active.get('media_udp').framing;
const r=await psAssembleUdpMessage(parts,x=>x.data,{sizeFn:v=>{const n=original.sizeFn(v);calls.push([v.byteLength,n]);return n}});
assert.equal(r.status,'complete');assert.deepEqual(calls,[[3,8],[40,78],[148,148]]);assert.equal(r.completed,4);
const registry=compileRegistry({filters:[],virtuals:[]},jsProject.catalog);
for(const [q,n] of [['udp.reassembly.status == "incomplete"',2],['udp.reassembly.status == "conflict"',2],['reassembled.js.media_udp.bmp.width == 2',1],['pdu.js.media_tcp.snd.sample == -1000',1]]) assert.equal(packets.filter(p=>registry.compile(q)(p.f)).length,n,q);
assert.equal((await psAssembleUdpMessage([{p:{id:1},offset:0,data:a},{p:{id:2},offset:a.length,data:Uint8Array.of(1)}],x=>x.data,original)).status,'trailing_bytes');
assert.equal((await psAssembleUdpMessage([{p:{id:1},offset:0,data:Uint8Array.of(0,0,0,0,0,0,0,0)}],x=>x.data,original)).status,'invalid_header');
assert.equal((await psAssembleUdpMessage([{p:{id:1},offset:0,data:a}],x=>x.data,original,20)).status,'size_limit');
console.log('PASS actual PCAP decoding, column store, indexJs/indexUnified, TCP/UDP reconstruction, completion/source frames, duplicate/loss/conflict, full binary export, nested detail, reindex parity');
console.log('UDP framing [given, requested]:',JSON.stringify(calls));
console.log(JSON.stringify(result.first.map(r=>({kind:r.kind,frame:r.frame,frames:r.frames,length:r.length})),null,2));
