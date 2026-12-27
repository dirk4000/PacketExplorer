import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const jsProject=psJsProject([]),luaIR=null,luaFields=new Map(),luaPorts={},registry=compileRegistry({filters:[],virtuals:[]},new Map());
const pcap=fs.readFileSync(new URL('./fixtures/s7comm.pcap',import.meta.url)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),sourceFile=new Blob([buf]),captures=[{source:sourceFile,reader:new CaptureReader(sourceFile),name:'s7comm.pcap'}],packets=[],packetStores=newPacketStores();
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
// Regression: RC143 M10 was frame 8, followed by M4 on frame 9.
assert.deepEqual(unifiedRows.map(r=>r.frame),[1,2,3,4,7,8,9,9,10,11,12,12,13,14,15,16]);
assert.deepEqual(unifiedRows.map(r=>r.id),Array.from({length:16},(_,i)=>i+1));
assert.deepEqual(grid.records.filter(r=>typeof r.recid==='string'&&r.recid.startsWith('msg_')).map(r=>Number(r.recid.slice(4))),Array.from({length:16},(_,i)=>i+1));
assert.deepEqual(unifiedRows.filter(r=>r.frame===9).map(r=>r.fields['s7comm.pdu_ref']),[3,4]);
for(const p of packets){const expect=unifiedRows.filter(r=>r.frames.includes(p.id)).map(r=>r.id);assert.deepEqual([].concat(p.f['reassembly.message']??[]),expect,'source frame '+p.id)}
for(const m of unifiedRows.filter(r=>Array.isArray(r.fields['s7comm.return_code']))){
 await selectApplicationMessage(m.id);const fields=detailGroups.flatMap(g=>g.fields),alias=fields.filter(f=>f.rawKey===psMessagePrefix(m)+'s7comm.return_code');
 assert.equal(alias.length,0);assert.deepEqual(m.fields['s7comm.return_code'],[255,255]);assert.equal(fields.filter(f=>f.key==='Data Items').length,1);assert.equal(fields.filter(f=>f.key==='[0]'||f.key==='[1]').length,2);
 const codes=fields.filter(f=>(f.rawKey??'').includes('s7comm.data_items[')&&(f.rawKey??'').endsWith('].return_code'));assert.deepEqual(codes.map(f=>f.v),[255,255]);assert.equal(codes.length,2);assert.ok(codes.every(f=>f.off>=0&&f.len===1));assert.notEqual(codes[0].off,codes[1].off);
}

const r=unifiedRows.find(r=>r.kind==='S7 Message');
const rr=unifiedRows.find(r=>r.fields['s7comm.pdu_ref']===2&&r.fields['s7comm.role']==='request');
await selectApplicationMessage(r.id);
const details=detailGroups.flatMap(g=>g.fields),data=await unifiedBinary(r);
return {txError,tx:txRows.map(r=>({status:r.status,s7:s7TxSummary(r)})),reply:packets[6].f['s7comm.response_in'],responseTime:packets[7].f['s7comm.response_time'],count:unifiedRows.length,gridCount:grid.records.length,frames:r.frames,row:rr.frames,fields:r.fields,detail:details.find(f=>f.rawKey==='reassembled.s7comm.data_items[0].uint16'),hex:Buffer.from(data).toString('hex'),canonical:psCanonicalField(packets[r.frame-1].f,'s7comm.pdu_ref'),rowFilter:psMessageVisible(r,packets[r.frame-1],registry.compile('s7comm.data_items[0].uint16 == 4660'))};
})()`)(assert,jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry);
assert.equal(result.txError,'');assert.deepEqual(result.tx.map(r=>r.status),['Matched','Matched','Matched','Matched','Matched','Timeout','Orphan']);assert.equal(result.tx[4].s7.result,'Header error');assert.equal(result.tx[6].s7.result,'Item error');assert.equal(result.reply,8);assert.ok(Math.abs(result.responseTime-0.01)<0.00001);
assert.deepEqual(result.frames,[11,12]);assert.deepEqual(result.row,[5,6,7]);assert.equal(result.gridCount,packets.length+result.count);
assert.equal(result.detail.off,18);assert.equal(result.detail.len,2);assert.equal(result.detail.v,4660);assert.equal(result.canonical,4);assert.ok(result.rowFilter);assert.equal(result.hex.slice(36,40),'1234');
console.log('PASS actual app indexUnified, physical and virtual grid rows, COTP reconstruction, canonical field, selection and exact highlighted S7 value range');
