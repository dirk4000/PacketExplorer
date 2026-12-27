import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const jsProject=psJsProject([]),luaIR=null,luaFields=new Map(),luaPorts={},registry=compileRegistry({filters:[],virtuals:[]},new Map());
const pcap=fs.readFileSync(new URL('./fixtures/tls65.pcap',import.meta.url)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),sourceFile=new Blob([buf]),captures=[{source:sourceFile,reader:new CaptureReader(sourceFile),name:'tls65.pcap'}],packets=[],packetStores=newPacketStores();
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
 line('async function unifiedBinary('),grab('async function indexTlsDecryption(','async function indexUnified('),
 line('function resetTransactions('),line('function txAppend('),line('function txMessages('),line('function txRuleCatalog('),line('async function indexTransactions('),line('function tlsTxSummary('),
 line('function syncColumns('),grab('function renderPage(','async function applyFilter('),
 grab('function onPacketGridClick(','function psPacketMessageFieldKeys('),
 line('function detailValue('),line('function detailPreview('),line('function detailMatches('),grab('function renderDetails(','$(\'detailSearch\').addEventListener'),
 line('function showHex('),line('function mark('),line('let detailGroups='),
 line('function psPacketMessageFieldKeys('),
 grab('async function unifiedDetailItems(','async function showUnifiedTree('),
 line('function psTreeFields('),line('function psVisibleTree('),grab('function psMergedPluginFields(','function psPacketJsDetails(')
].join('\n');
const env=`let tlsKeyLog=keys;const txRows=[],txKeys=new Set(),txSettings={timeout:1000,uaPlain:false,rules:[]};let txError='';const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{},navigation:{enabled:false},messageRows:true},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},worker=null,customProject={byPort:new Map()};
let virtualDirty=false,view=packets,page=0,packetSortCache=null,activeFilter='',filterFn=null,selectedMessage=null,selected=null,detailRequest=0;
const elements={},$=id=>elements[id]??=({value:'',textContent:'',innerHTML:'',querySelectorAll(){return []}}),grid={name:'test',selectNone(){},refresh(){},records:[]},detailGrid={name:'packetDetails',selectNone(){},refresh(){},records:[],last:{}},document={},colorRules=[],fmt=x=>String(x),packetDisplayView=()=>view,currentEmpty=()=>{},escapeHtml=x=>String(x??''),hexDump=()=>Array.from($('hex').innerHTML.matchAll(/data-offset="\\d+">([0-9a-f]{2})<\\/span> /g),m=>m[1]).join(''),profile=()=>({base:'',columns:['@number','@protocol','@length','@info'].map(field=>({field,label:field}))}),profiledLuaDecode=m=>luaIR.decode(m);
const analysisOn=k=>k==='application'||k==='transactions',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;


const keys=tlsKeyLogParse(fs.readFileSync(new URL('./fixtures/tls65-test.keys',import.meta.url),'utf8')).keys;
const result=await new Function('jsProject','captures','packets','packetStores','luaIR','luaFields','luaPorts','registry','keys',`return (async()=>{${env}\n${source}\n
await indexUnified();syncColumns();renderPage();
const r=unifiedRows.find(r=>r.kind==='TLS Handshake'&&r.fields['tls.handshake.type']===1);
await selectApplicationMessage(r.id);
const details=detailGroups.flatMap(g=>g.fields),data=await unifiedBinary(r),field=details.find(f=>f.rawKey==='reassembled.tls.handshake.extensions_server_name');
const clear=unifiedRows.filter(r=>r.kind==='TLS Plaintext'&&r.fields['tls.decrypted.content_type']===23);
const before={txError,tx:txRows.map(r=>({status:r.status,tls:tlsTxSummary(r)})),count:unifiedRows.length,gridCount:grid.records.length,field,highlight:new TextDecoder().decode(data.subarray(field.off,field.off+field.len)),clear:clear.map(m=>new TextDecoder().decode(m.appData)),filter:psMessageVisible(r,packets[r.frame-1],registry.compile('tls.handshake.extensions_server_name == "packetexplorer.test"')),certificates:unifiedRows.filter(r=>r.fields['tls.certificate.subject']).length};
tlsKeyLog.clear();await indexUnified();
return {...before,after:unifiedRows.filter(x=>x.fields['tls.decrypted']).length,afterCerts:unifiedRows.filter(r=>r.fields['tls.certificate.subject']).length};
})()`)(jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry,keys);
assert.equal(result.txError,'');assert.deepEqual(result.tx.map(r=>r.status),['Matched','Matched']);assert.equal(result.tx[0].tls.serverName,'packetexplorer.test');assert.equal(result.tx[0].tls.session.finishedDirections,2);assert.equal(result.tx[1].tls.selectedALPN,'http/1.1');assert.equal(result.tx[1].tls.session.finishedDirections,2);assert.ok(result.tx[1].tls.session.authenticatedRecords>0);assert.equal(result.gridCount,packets.length+result.count);assert.equal(result.highlight,'packetexplorer.test');assert.ok(result.filter);assert.ok(result.clear.some(x=>x.includes('HELLO')));assert.ok(result.clear.some(x=>x.includes('GET /demo')));assert.equal(result.certificates,2);assert.equal(result.after,0);assert.equal(result.afterCerts,1);
console.log('PASS actual app indexUnified/indexTransactions, TLS virtual rows, SNI byte highlighting, authenticated HTTP plaintext and key-clear reindex');
