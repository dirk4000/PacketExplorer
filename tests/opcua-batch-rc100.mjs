import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const jsProject=psJsProject([]),luaIR=null,luaFields=new Map(),luaPorts={},registry=compileRegistry({filters:[],virtuals:[]},new Map());
const pcap=fs.readFileSync(new URL('./fixtures/opcua-batch.pcap',import.meta.url)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),sourceFile=new Blob([buf]),captures=[{source:sourceFile,reader:new CaptureReader(sourceFile),name:'opcua-batch.pcap'}],packets=[],packetStores=newPacketStores();
for(const m of parseCapture(buf)){const id=packets.length+1,p={...m,...decode(buf,m),id,file:0};for(const [k,v] of Object.entries(p.f))packetStores.fields.ensure(k,v).set(id-1,v);p.f=packetStores.fields.ref(id-1);packets.push(p)}
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('function completeTrdpPd('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary('),
 line('function resetTransactions('),line('function txAppend('),line('function txMessages('),line('function txRuleCatalog('),line('async function indexTransactions('),line('function s7TxSummary('),
 line('function syncColumns('),grab('function renderPage(','async function applyFilter('),
 grab('function onPacketGridClick(','renderDetails();\n// Completion'),
 line('function detailValue('),line('function detailPreview('),line('function detailMatches('),grab('function renderDetails(','$(\'detailSearch\').addEventListener'),
 line('function showHex('),line('function mark('),line('let detailGroups='),
 grab('async function unifiedDetailItems(','async function showUnifiedTree('),grab('async function evalBitmap(','function makeDecodeWorker('),
 line('function psTreeFields('),line('function psVisibleTree('),grab('function psMergedPluginFields(','function psPacketJsDetails(')
].join('\n');
const env=`const txRows=[],txKeys=new Set(),txSettings={timeout:1000,uaPlain:false,rules:[]};let txError='';const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{},navigation:{enabled:false},messageRows:true},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},worker=null,customProject={byPort:new Map()};
let virtualDirty=false,view=packets,page=0,packetSortCache=null,activeFilter='',filterFn=null,selectedMessage=null,selected=null,detailRequest=0;
const bitmapCache=new Map(),bitmapPut=(k,v)=>bitmapCache.set(k,v);let bitmapEpoch=0,filterGeneration=0;
const elements={},$=id=>elements[id]??=({value:'',textContent:'',innerHTML:'',querySelectorAll(){return []}}),grid={name:'test',selectNone(){},refresh(){},records:[]},detailGrid={name:'packetDetails',get(id){return this.records.find(r=>r.recid===id)},selectNone(){},select(){},refresh(){},records:[],last:{}},document={},colorRules=[],fmt=x=>String(x),packetDisplayView=()=>view,currentEmpty=()=>{},escapeHtml=x=>String(x??''),hexDump=()=>Array.from($('hex').innerHTML.matchAll(/data-offset="\\d+">([0-9a-f]{2})<\\/span> /g),m=>m[1]).join(''),profile=()=>({base:'',columns:['@number','@protocol','@length','@info'].map(field=>({field,label:field}))}),profiledLuaDecode=m=>luaIR.decode(m);
const analysisOn=k=>k==='application'||k==='transactions',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;

const result=await new Function('assert','jsProject','captures','packets','packetStores','luaIR','luaFields','luaPorts','registry',`return (async()=>{${env}\n${source}\n
await indexUnified();syncColumns();renderPage();
for(const [q,expect] of [['frame.bytes[12:2] == 08:00',1],['frame.bytes contains 8:0',1],['frame.bytes matches "^([0-9a-f]{2}:){12}08:00:"',1],['frame.bytes contains fe:ed:fa:ce',0],['frame.bytes contains "Temperature"',1],['tcp.payload matches "^MSGF"',1]]){const plan=registry.compileView(q).plan;const bits=await evalBitmap(plan,packets.length,0,{hits:0,misses:0,operations:0});assert.equal(bits[0],expect,q)}
const pdus=unifiedRows.filter(r=>r.kind==='TCP PDU'&&r.protocol==='OPC UA');assert.equal(pdus.length,2);
for(const r of pdus){const data=await unifiedBinary(r);const d=await unifiedDetailItems(r,data);assert(d.some(x=>x.structuredGroup&&x.key==='opcua.parameters.nodes_to_write[0]'),JSON.stringify(d.map(x=>x.key)))}

const msgs=unifiedRows.filter(r=>r.kind==='OPC UA Message');
assert.equal(msgs.length,2);
assert.equal(packets[0].f['opcua.message_count'],2);
const expected=[[[42.5,43.25],[17.25,18.75]],[100.5,-9.75]],names=[['Temperature','Pressure'],['Speed','Torque']];
for(let n=0;n<2;n++){
 const r=msgs[n];await selectApplicationMessage(r.id);
 const g=detailGroups.find(g=>g.name.startsWith('Application'));
 const root='reassembled.opcua.parameters.nodes_to_write';
 const collection=g.fields.find(f=>f.rawKey===root);
 assert(collection?.hasChildren&&collection.structuredGroup);
 for(let i=0;i<2;i++){
  const path=root+'['+i+']',parent=g.fields.find(f=>f.rawKey===path);
  assert(parent?.hasChildren&&parent.key.includes(names[n][i]));
  const leaf=g.fields.find(f=>f.rawKey===path+'.data_value.value.value');
  assert.deepEqual(leaf.v,expected[n][i]);assert.equal(leaf.depth,parent.depth+1);
  const values=Array.isArray(expected[n][i])?expected[n][i]:[expected[n][i]],dv=new DataView($('hex').psBytes.buffer,$('hex').psBytes.byteOffset,$('hex').psBytes.byteLength);
  if(Array.isArray(expected[n][i])){assert(leaf.hasChildren&&leaf.arrayParent&&leaf.defaultCollapsed);for(let j=0;j<values.length;j++){const child=g.fields.find(f=>f.rawKey===leaf.rawKey+'['+j+']');assert.equal(child.depth,leaf.depth+1);assert.equal(dv.getFloat64(child.off,true),values[j])}}else assert.equal(dv.getFloat64(leaf.off,true),values[0]);
  assert(parent.off<=leaf.off&&parent.off+parent.len>=leaf.off+leaf.len);
  const selected=detailSelectionFields([g],[parent.rowId]);assert(selected.every(x=>x.rawKey.startsWith(path)));assert(selected.some(x=>JSON.stringify(x.v)===JSON.stringify(expected[n][i])));assert(!selected.some(x=>JSON.stringify(x.v)===JSON.stringify(expected[n][1-i])));
  const copy=detailCopyText([g],[parent.rowId]);assert(copy.includes(names[n][i])&&copy.includes(String([].concat(expected[n][i])[0]))&&!copy.includes(names[n][1-i]));
  const filtered=detailMatches([g],names[n][i],true);assert(filtered[0].visible.includes(parent));
 }
}
await selectPacket(1);
const groups=detailGroups.filter(g=>g.name.startsWith('OPC UA · WriteRequest'));
assert.equal(groups.length,2,JSON.stringify({groups:detailGroups.map(g=>g.name),hex:$('hex').textContent}));
const spans=[];
for(let n=0;n<2;n++){
 const g=groups[n],base='opcua.messages['+n+'].parameters.nodes_to_write';
 const collection=g.fields.find(f=>f.rawKey===base);assert(collection?.hasChildren);
 for(let i=0;i<2;i++){
  const parent=g.fields.find(f=>f.rawKey===base+'['+i+']'),leaf=g.fields.find(f=>f.rawKey===parent.rawKey+'.data_value.value.value');
  assert(parent?.hasChildren&&parent.off>=0);assert.deepEqual(leaf.v,expected[n][i]);
  const values=Array.isArray(expected[n][i])?expected[n][i]:[expected[n][i]],dv=new DataView($('hex').psBytes.buffer,$('hex').psBytes.byteOffset,$('hex').psBytes.byteLength);
  if(Array.isArray(expected[n][i])){assert(leaf.hasChildren&&leaf.arrayParent&&leaf.defaultCollapsed);for(let j=0;j<values.length;j++){const child=g.fields.find(f=>f.rawKey===leaf.rawKey+'['+j+']');assert.equal(child.depth,leaf.depth+1);assert.equal(dv.getFloat64(child.off,true),values[j])}}else assert.equal(dv.getFloat64(leaf.off,true),values[0]);
  spans.push([parent.off,parent.off+parent.len]);
 }
}
assert(spans.every((s,i)=>i===0||spans[i-1][1]<=s[0]),JSON.stringify(spans));
const parent=groups[0].fields.find(f=>f.rawKey==='opcua.messages[0].parameters.nodes_to_write[0]');const leaf=groups[0].fields.find(f=>f.rawKey===parent.rawKey+'.node_id');
$('detailRegex').psRegex=true;$('detailSearch').value='Temperature';renderDetails();
assert(detailGrid.records.some(r=>r.recid===leaf.rowId));toggleDetailRow(parent.rowId);
assert(!detailGrid.records.some(r=>r.recid===leaf.rowId));assert.equal($('detailSearch').value,'Temperature');
toggleDetailRow(parent.rowId);assert(detailGrid.records.some(r=>r.recid===leaf.rowId));
return true;
})()`)(assert,jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry);
assert(result);
console.log('PASS actual PCAP: two independent OPC UA WriteRequests in one TCP frame, two items each, both physical/reconstructed tree views, exact disjoint spans, copy and regex');
