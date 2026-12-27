import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const jsProject=psJsProject([]),luaIR=null,luaFields=new Map(),luaPorts={},registry=compileRegistry({filters:[],virtuals:[]},new Map());
const pcap=fs.readFileSync(new URL('./fixtures/opcua-password-demo.pcap',import.meta.url)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),sourceFile=new Blob([buf]),captures=[{source:sourceFile,reader:new CaptureReader(sourceFile),name:'opcua-password-demo.pcap'}],packets=[],packetStores=newPacketStores();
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
const msgs=unifiedRows.filter(r=>r.kind==='OPC UA Message'&&r.fields['opcua.service_name']==='ActivateSessionRequest');
assert.equal(msgs.length,3,JSON.stringify(unifiedRows.map(r=>r.fields['opcua.service_name'])));
const [plain,split,encrypted]=msgs;
assert.equal(plain.fields['opcua.user_token.password_unencrypted'],1);
assert.equal(split.fields['opcua.user_token.password_unencrypted'],1);
assert.equal(encrypted.fields['opcua.user_token.password_unencrypted'],undefined);
const secret='Demo-Passwörd!',key='reassembled.'+UA_PASSWORD_PATH;
assert(!JSON.stringify(msgs.map(r=>[r.fields,r.uaDecoded])).includes(secret));
assert(!JSON.stringify(packets.map(p=>fieldSnapshot(p.f))).includes(secret));
await selectApplicationMessage(plain.id);assert(!detailGrid.records.some(r=>r.rawKey===key));
assert(detailGrid.records.some(r=>String(r.rawValue).includes('hidden in Settings')));
config.showOpcuaPasswords=true;
for(const r of [plain,split]){
 await selectApplicationMessage(r.id);const row=detailGrid.records.find(r=>r.rawKey===key);
 assert(row,JSON.stringify(detailGrid.records));assert.equal(row.rawValue,secret);
 assert.equal(new TextDecoder().decode($('hex').psBytes.subarray(row.off,row.off+row.len)),secret);
}
await selectApplicationMessage(encrypted.id);
assert(!detailGrid.records.some(r=>r.rawKey===key));
assert(detailGrid.records.some(r=>String(r.rawValue).startsWith('Encrypted token')));
config.showReassemblyDetails=false;
await selectApplicationMessage(plain.id);
assert(detailGrid.records.some(r=>r.rawKey===key));
assert(!detailGroups.some(g=>g.name.startsWith('Reassembled message M')));
config.showOpcuaPasswords=false;
await selectApplicationMessage(plain.id);assert(!detailGrid.records.some(r=>r.rawKey===key));
assert.equal(plain.fields['opcua.user_token.password_unencrypted'],1);
const groups=['Frame','Ethernet','PRP','IPv4','TCP','OPC UA','Payload','Reassembly references (original packet bytes)','OPC UA · ActivateSessionRequest','Expert / Packet Annotations','Lua · Custom','Virtual Fields'].map(name=>({name,fields:[]}));
assert.deepEqual(psOrderPacketLayers(groups,false).map(g=>g.name),['Frame','Ethernet','IPv4','TCP','OPC UA','OPC UA · ActivateSessionRequest','Lua · Custom','Payload','PRP','Expert / Packet Annotations','Virtual Fields']);
const configOld=defaultConfig();delete configOld.showOpcuaPasswords;delete configOld.showReassemblyDetails;migrateConfig(configOld);
assert.equal(configOld.showOpcuaPasswords,false);assert.equal(configOld.showReassemblyDetails,true);
assert.throws(()=>validateConfig({...configOld,showOpcuaPasswords:'true'}),/Invalid packet detail settings/);
const data=plain.appData,unknown=uaServiceDetailItems(data,'Unverified plaintext candidate (OPN policy not captured)',true);
assert(!unknown.some(x=>x.key===UA_PASSWORD_PATH));assert.equal(unknown.find(x=>x.key===UA_PASSWORD_PATH+'_candidate').value,secret);
assert(!uaServiceDetailItems(data,undefined,true).some(x=>x.value===secret));
const body=uaDecodeService(data,true),range=body.ranges.get(UA_PASSWORD_PATH);
const invalid=data.slice();invalid[range.off+4]=255;assert(!uaServiceDetailItems(invalid,'None (OPN policy)',true).some(x=>x.key===UA_PASSWORD_PATH));
for(let i=0;i<data.length;i++)assert(!uaServiceDetailItems(data.subarray(0,i),'None (OPN policy)',true).some(x=>x.key===UA_PASSWORD_PATH));
const original=packets[plain.frame-1],raw=await packetBuffer(captures[original.file],original);
const offset=uaOriginalBodyOffset(plain,{...raw.packet,id:original.id},raw.buf);assert(offset>=0);
const bytes=new Uint8Array(raw.buf,raw.packet.off+offset+range.off+4,range.len-4);assert.equal(new TextDecoder().decode(bytes),secret);
assert.equal(uaOriginalBodyOffset(split,{...raw.packet,id:original.id},raw.buf),-1);
return true;
})()`)(assert,jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry);
assert(result);
console.log('PASS production OPC UA password fixture: settings off/on, confirmed single/multi-chunk, encrypted, no indexing, exact range, unverified candidate, truncation, layer order, hidden reference metadata, config migration');
