import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const jsProject=psJsProject([]),luaIR=null,luaFields=new Map(),luaPorts={},registry=compileRegistry({filters:[],virtuals:[]},new Map());
const pcap=fs.readFileSync(new URL('./fixtures/rc101/opcua-values.pcap',import.meta.url)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),sourceFile=new Blob([buf]),captures=[{source:sourceFile,reader:new CaptureReader(sourceFile),name:'opcua-values.pcap'}],packets=[],packetStores=newPacketStores();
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
const messages=unifiedRows.filter(r=>r.kind==='OPC UA Message');assert.equal(messages.length,2);
assert.deepEqual(messages[0].frames,[1,2,3]);assert.equal(messages[0].uaSourceSpans.length,3);
assert.equal(messages[0].uaSourceSpans.reduce((n,x)=>n+x.len,0),messages[0].appData.length);
const path='opcua.parameters.nodes_to_write[0].data_value.value.value';
const expected=Array.from({length:1000},(_,i)=>i<600?'aa':i===600?'04':i===601||i===602?'00':i===603?'02':'bb').join(':');
let collected=[];
for(const id of [1,2,3]){
 await selectPacket(id);
 const g=detailGroups.find(g=>g.name.startsWith('OPC UA · WriteRequest'));
 assert(g,JSON.stringify(detailGroups.map(g=>g.name)));
 const leaf=g.fields.find(f=>f.rawKey===path);assert(leaf?.byteValue&&leaf.v===expected,JSON.stringify(g.fields.map(f=>[f.rawKey,f.off,f.len])));
 const ranges=leaf.byteRanges;assert(ranges.length&&ranges.every(r=>r.off>=packets[id-1].payload&&r.off+r.len<=packets[id-1].cap));
 detailSelection=leaf.rowId;syncDetailSelection();
 assert.deepEqual($('hex').psMarkedRanges,ranges);
 for(const range of ranges)collected.push(...$('hex').psBytes.subarray(range.off,range.off+range.len));
 assert.equal(detailCopyText([g],[leaf.rowId]),expected);
 const record=detailGrid.records.find(r=>r.recid===leaf.rowId);assert.equal(record.value,expected);assert.equal(record.value,record.rawValue);const displayed=detailPreview(record.value,record.byteValue);assert(displayed.startsWith('aa:aa:aa')&&displayed.includes('…')&&displayed.includes('1000 bytes')&&displayed.length<180,displayed);
}
assert.equal(collected.length,1000);assert.equal(Array.from(collected,x=>hex2[x]).join(':'),expected);
await selectApplicationMessage(messages[0].id);
const g=detailGroups.find(g=>g.name.startsWith('Application')),leaf=g.fields.find(f=>f.rawKey==='reassembled.'+path);
assert.equal(leaf.v,expected);assert.equal(leaf.len,1000);assert.equal(Array.from($('hex').psBytes.subarray(leaf.off,leaf.off+leaf.len),x=>hex2[x]).join(':'),expected);
for(const [q,expect] of [['opcua.value contains 04:00:00',4],['opcua.value.bytes contains 04:00:00:02',4],['opcua.value.bytes matches "04:00:00:[0-9a-f]{2}"',4],['opcua.value.bytes contains 99:99:99:99',8],['opcua.value.bytes contains 04:00:00:00',0],['frame.bytes contains 04:00:00',12],['opcua.value.bytes contains aa:bb',0]]){const plan=registry.compileView(q).plan;const bits=await evalBitmap(plan,packets.length,0,{hits:0,misses:0,operations:0});assert.equal(bits[0],expect,q)}
const b=Uint8Array.from({length:1000},(_,i)=>i%256);setDetailGroups([{name:'OPC UA',fields:[...Array.from({length:80},(_,i)=>({key:'header.'+i,v:i,off:0,len:1})),{key:'value',v:Array.from(b),off:0,len:1000},...Array.from(b,(v,i)=>({key:'value['+i+']',v,off:i,len:1})),...Array.from({length:100},(_,i)=>({key:'tail.'+i,v:i,off:0,len:1}))]}]);
const parent=detailGrid.records.find(r=>r.rawKey==='value'),scroller=$('grid_packetDetails_records');scroller.scrollTop=75*23;scroller.scrollLeft=7;toggleDetailRow(parent.recid);assert.equal(scroller.scrollTop,75*23);assert.equal(scroller.scrollLeft,7);assert(detailGrid.records.some(r=>r.rawKey==='value[999]'));toggleDetailRow(parent.recid);assert.equal(scroller.scrollTop,75*23);assert(!detailGrid.records.some(r=>r.rawKey==='value[999]'));
return true;
})()`)(assert,jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry);
assert(result);
console.log('PASS 1000-byte OPC UA ByteString across 3 TCP frames and 2 chunks: exact physical selection, full reconstructed range, full clipboard, bounded preview, field-scoped byte match and frame false-positive exclusion');
