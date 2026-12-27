import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const jsProject=psJsProject([]),luaIR=null,luaFields=new Map(),luaPorts={},registry=compileRegistry({filters:[],virtuals:[]},new Map());
const pcap=fs.readFileSync(new URL('./fixtures/opcua-midstream.pcap',import.meta.url)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),sourceFile=new Blob([buf]),captures=[{source:sourceFile,reader:new CaptureReader(sourceFile),name:'opcua-midstream.pcap'}],packets=[],packetStores=newPacketStores();
for(const m of parseCapture(buf)){const id=packets.length+1,p={...m,...decode(buf,m),id,file:0};for(const [k,v] of Object.entries(p.f))packetStores.fields.ensure(k,v).set(id-1,v);p.f=packetStores.fields.ref(id-1);packets.push(p)}
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary('),
 line('function resetTransactions('),line('function txAppend('),line('function txMessages('),line('function txRuleCatalog('),line('async function indexTransactions('),line('function s7TxSummary('),
 line('function syncColumns('),grab('function renderPage(','async function applyFilter('),
 grab('function onPacketGridClick(','function psPacketMessageFieldKeys('),
 line('function detailValue('),line('function detailPreview('),line('function detailMatches('),grab('function renderDetails(','$(\'detailSearch\').addEventListener'),
 line('function showHex('),line('function mark('),line('let detailGroups='),
 line('function psPacketMessageFieldKeys('),
 grab('async function unifiedDetailItems(','async function showUnifiedTree('),
 line('function psTreeFields('),line('function psVisibleTree('),grab('function psMergedPluginFields(','function psPacketJsDetails(')
].join('\n');
const env=`const txRows=[],txKeys=new Set(),txSettings={timeout:1000,uaPlain:false,rules:[]};let txError='';const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{},navigation:{enabled:false},messageRows:true},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},worker=null,customProject={byPort:new Map()};
let virtualDirty=false,view=packets,page=0,packetSortCache=null,activeFilter='',filterFn=null,selectedMessage=null,selected=null,detailRequest=0;
const elements={},$=id=>elements[id]??=({value:'',textContent:'',innerHTML:'',querySelectorAll(){return []}}),grid={name:'test',selectNone(){},refresh(){},records:[]},detailGrid={name:'packetDetails',selectNone(){},refresh(){},records:[],last:{}},document={},colorRules=[],fmt=x=>String(x),packetDisplayView=()=>view,currentEmpty=()=>{},escapeHtml=x=>String(x??''),hexDump=()=>Array.from($('hex').innerHTML.matchAll(/data-offset="\\d+">([0-9a-f]{2})<\\/span> /g),m=>m[1]).join(''),profile=()=>({base:'',columns:['@number','@protocol','@length','@info'].map(field=>({field,label:field}))}),profiledLuaDecode=m=>luaIR.decode(m);
const analysisOn=k=>k==='application'||k==='transactions',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;

const result=await new Function('assert','jsProject','captures','packets','packetStores','luaIR','luaFields','luaPorts','registry',`return (async()=>{${env}\n${source}\n
await indexUnified();syncColumns();renderPage();
const rows=unifiedRows.filter(r=>r.kind==='TCP PDU'&&r.protocol==='OPC UA'),msgs=unifiedRows.filter(r=>r.kind==='OPC UA Message');
const bytes=await Promise.all(rows.map(async r=>Buffer.from(await unifiedBinary(r)).toString('hex')));
const selectedUA=msgs.find(r=>r.fields['opcua.value']===42.5);await selectApplicationMessage(selectedUA.id);
const valueRow=detailGrid.records.find(r=>r.rawKey==='reassembled.opcua.parameters.nodes_to_write[0].data_value.value.value');
assert(valueRow);assert.equal(valueRow.len,8);assert.equal(new DataView($('hex').psBytes.buffer,$('hex').psBytes.byteOffset,$('hex').psBytes.byteLength).getFloat64(valueRow.off,true),42.5);
await selectApplicationMessage(rows[0].id);const chunkHeader=detailGrid.records.find(r=>r.rawKey==='pdu.opcua.message_size');assert(chunkHeader);assert.equal(chunkHeader.off,4);assert.equal(chunkHeader.len,4);

return {rows:rows.map(r=>({frame:r.frame,frames:r.frames,offset:r.offset,fields:r.fields})),msgs:msgs.map(r=>({frame:r.frame,fields:r.fields})),bytes,tx:txRows.map(r=>r.protocol),txError};
})()`)(assert,jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry);
assert.equal(result.txError,'');
assert.equal(result.rows.length,3,JSON.stringify(result.rows));assert.equal(result.msgs.length,3,JSON.stringify(result.msgs));
assert.deepEqual(result.rows[0].frames,[1,2]);
assert.equal(result.rows[0].fields['opcua.tcp.resynchronized'],true);
assert.equal(result.rows[0].fields['opcua.tcp.skipped_bytes'],13);
assert.deepEqual(result.rows.map(r=>r.frame),[2,3,4]);
assert.equal(result.rows.find(r=>r.frame===4).fields['opcua.tcp.gap_before'],23);
assert(result.bytes.every(x=>x.startsWith('4d534746')));
assert(result.msgs.every(x=>x.fields['opcua.message.unverified_plaintext']===true));
assert.equal(result.msgs.filter(x=>x.fields['opcua.value']===42.5).length,2);
assert(!result.tx.some(x=>x.startsWith('OPC UA')));
console.log('PASS actual application midstream OPC UA indexing, split header, recovered prefix, TCP gap, exact binary reread, structural plaintext flags and no unverified transactions');
