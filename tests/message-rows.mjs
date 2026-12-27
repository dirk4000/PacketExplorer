import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const dir=new URL('../examples/reassembly/',import.meta.url);
const expected=JSON.parse(fs.readFileSync(new URL('expected.json',dir)));
const engine=process.argv[2]||'js';
const entries=ext=>['media-udp','media-tcp'].map(n=>({name:n+'.'+ext,code:fs.readFileSync(new URL(n+'.'+ext,dir),'utf8')}));
const generated=engine==='converted'?entries('lua').map(p=>{const r=psLuaToJs(p.code,p.name);assert.equal(r.complete,true,JSON.stringify(r.issues));return {name:p.name.replace(/\.lua$/,'.js'),code:r.code}}):[];
const jsProject=psJsProject(engine==='js'?entries('js'):generated);
const luaIR=engine==='lua'?psLuaCompile(entries('lua')):null;
assert.equal(jsProject.issues.size,0,JSON.stringify([...jsProject.issues]));
const catalog=luaIR?new Map(Object.entries(luaIR.fields)):jsProject.catalog;
const helperStart=html.indexOf('function psIsApplicationMessage('),helperEnd=html.indexOf('function streamDirection(',helperStart);
vm.runInThisContext(html.slice(helperStart,helperEnd));
const luaPorts=luaIR?.ports||{},luaFields=luaIR?new Map(Object.entries(luaIR.fields)):new Map();
const registry=compileRegistry({filters:[],virtuals:[]},catalog);
const captures=[],packets=[],packetStores=newPacketStores();
for(const name of ['media-udp','media-tcp']){
 const file=captures.length,pcap=fs.readFileSync(new URL(name+'.pcap',dir));
 const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength);
 const source=new Blob([buf]);captures.push({reader:new CaptureReader(source),source,name});
 for(let at=24;at<pcap.length;){
  const n=pcap.readUInt32LE(at+8),m={id:packets.length+1,file,off:at+16,cap:n,len:n,link:1,ts:1700000000+packets.length/1000};
  const p={...m,...decode(buf,m)};const f=packetStores.fields;p.f=fieldSetAll(p.f,f,m.id-1);packets.push(p);at+=16+n;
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
 line('async function unifiedBinary('),
 line('function syncColumns('),grab('function renderPage(','async function applyFilter('),
 grab('function onPacketGridClick(','function psPacketMessageFieldKeys('),
 line('function detailValue('),line('function detailPreview('),line('function detailMatches('),grab('function renderDetails(','$(\'detailSearch\').addEventListener'),
 line('function showHex('),line('function mark('),line('let detailGroups='),
 line('function psPacketMessageFieldKeys('),
 grab('async function unifiedDetailItems(','async function showUnifiedTree('),
 line('function psTreeFields('),line('function psVisibleTree('),grab('function psMergedPluginFields(','function psPacketJsDetails(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{},navigation:{enabled:false},messageRows:true},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},worker=null,customProject={byPort:new Map()};
let virtualDirty=false,view=packets,page=0,packetSortCache=null,activeFilter='',filterFn=null,selectedMessage=null,selected=null,detailRequest=0;
const elements={},$=id=>elements[id]??=({value:'',textContent:'',innerHTML:'',querySelectorAll(){return []}}),grid={name:'test',selectNone(){},refresh(){},records:[]},detailGrid={name:'packetDetails',selectNone(){},refresh(){},records:[],last:{}},document={},colorRules=[],fmt=x=>String(x),packetDisplayView=()=>view,currentEmpty=()=>{},escapeHtml=x=>String(x??''),hexDump=()=>Array.from($('hex').innerHTML.matchAll(/data-offset="\\d+">([0-9a-f]{2})<\\/span> /g),m=>m[1]).join(''),profile=()=>({base:'',columns:['@number','@protocol','@length','@info'].map(field=>({field,label:field}))}),profiledLuaDecode=m=>luaIR.decode(m);
const analysisOn=k=>k==='application',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;
const result=await new Function('jsProject','captures','packets','packetStores','luaIR','luaFields','luaPorts','registry',`return (async()=>{${env}\n${source}\nawait indexJs();await indexUnified();
syncColumns();renderPage();
const first=unifiedRows.map(r=>({...r,hex:null})),rows=grid.records.map(rec=>({id:rec.recid,columns:grid.columns.map(c=>c.render(rec))}));
const trees=[];
// An already indexed PDU must not run the TCP framing callback on every click or export.
for(let i=0;i<first.length;i++){
 const r=first[i],rec=grid.records.find(x=>x.recid===psMessageRecordId(r.id));
 const fr=unifiedRows[i].framing,oldProbe=fr?.probe;if(r.kind==='TCP PDU'&&oldProbe)fr.probe=()=>{throw Error('framing must not be repeated during selection')};
 r.hex=Buffer.from(await unifiedBinary(unifiedRows[i])).toString('hex');
 $('detailSearch').value='old physical packet filter';
 const click=onPacketGridClick({detail:{recid:rec.recid}});
 const initial=detailGrid.records.map(x=>({...x}));if(!initial.some(x=>x.rawKey?.endsWith('bmp.width')))throw Error('Missing indexed fields during click');
 await click;if(r.kind==='TCP PDU'&&oldProbe)fr.probe=oldProbe;
 trees.push({id:r.id,hex:hexDump(),records:detailGrid.records.map(x=>({...x})),count:$('detailCount').textContent,empty:$('detailEmpty').hidden,hidden:[...psPacketMessageFieldKeys(packets[r.frame-1])||[]]})
}
const r0=unifiedRows[0],r1=unifiedRows[1],read=unifiedBinary,decode=unifiedDetailItems;
unifiedBinary=async()=>{throw Error('simulated read failure')};
await onPacketGridClick({recid:psMessageRecordId(r0.id)});
const readFailure={rows:detailGrid.records.slice(),hex:$('hex').textContent};
unifiedBinary=read;unifiedDetailItems=async()=>{throw Error('simulated detail failure')};
await onPacketGridClick({recid:psMessageRecordId(r0.id)});
const detailFailure={rows:detailGrid.records.slice(),hex:hexDump()};
unifiedDetailItems=decode;
let resolveRead;
unifiedBinary=r=>r===r0?new Promise(resolve=>{resolveRead=resolve}):read(r);
const stale=onPacketGridClick({recid:psMessageRecordId(r0.id)});
await onPacketGridClick({recid:psMessageRecordId(r1.id)});
resolveRead(await read(r0));await stale;
const afterRace={id:selectedMessage.id,rows:detailGrid.records.slice(),hex:hexDump()};unifiedBinary=read;
config.messageRows=false;renderPage();const off=grid.records.length;config.messageRows=true;
const q='pdu.'+(luaIR?'':'js.')+'media_tcp.bmp.width == 2';activeFilter=q;filterFn=registry.compile(q);view=packets.filter(p=>filterFn(p.f));renderPage();const filtered=grid.records.map(rec=>rec.recid);
const bare=q.slice(4);activeFilter=bare;filterFn=registry.compile(bare);view=packets.filter(p=>filterFn(p.f));renderPage();const canonicalFiltered=grid.records.map(rec=>rec.recid);
const root='media_tcp';activeFilter=root;filterFn=registry.compile(root);view=packets.filter(p=>filterFn(p.f));renderPage();const protocolFiltered=grid.records.map(rec=>rec.recid);
await indexUnified();return {first,rows,trees,readFailure,detailFailure,afterRace,off,filtered,canonicalFiltered,protocolFiltered,again:unifiedRows.map(r=>({kind:r.kind,frame:r.frame,frames:r.frames})),notes:unifiedNotes}})()`)(jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry);
assert.equal(result.rows.length,23);assert.equal(result.off,19);
assert.deepEqual(result.rows.filter(x=>typeof x.id==='number').map(x=>x.id),packets.map(p=>p.id));
assert.deepEqual(result.rows.filter(x=>typeof x.id==='string').map(x=>x.columns[1]),['MEDIA','MEDIA','MEDIA','MEDIA']);
for(const r of result.first){
 const pos=result.rows.findIndex(x=>x.id===psMessageRecordId(r.id)),parent=result.rows.findIndex(x=>x.id===r.frame),k=(engine==='lua'?'':'js.')+'media_'+(r.kind==='UDP Message'?'udp':'tcp')+'.',tree=result.trees.find(t=>t.id===r.id);
 assert.ok(pos>parent && result.rows.slice(parent+1,pos+1).every(x=>typeof x.id==='string'));assert.equal(result.rows[parent].columns[1],r.kind==='UDP Message'?'UDP':'TCP');
 assert.equal(result.rows[pos].columns[0],'↳ M'+r.id);assert.equal(result.rows[pos].columns[2],String(r.length));assert.match(result.rows[pos].columns[3],/BMP .* SND .* samples @ 8000 Hz/);
 assert.equal(tree.hex,r.hex);assert.ok(tree.empty);assert.match(tree.count,/\d+ fields/);
 const f=tree.records;assert.ok(f.some(x=>x.kind==='layer'&&x.layer.includes('Application · MEDIA')));assert.ok(f.some(x=>x.kind==='subtree'&&x.key.includes('BMP chunk')));assert.ok(f.some(x=>x.kind==='subtree'&&x.key.includes('SND chunk')));
 const width=f.find(x=>x.rawKey?.endsWith(k+'bmp.width'));assert.equal(width.rawValue,r.fields[k+'bmp.width']);assert.equal(width.off,26);assert.equal(width.len,4);
 assert.ok(tree.hidden.includes((r.kind==='UDP Message'?'reassembled.':'pdu.')+k+'bmp.width'));
}
assert.deepEqual(result.canonicalFiltered,result.filtered);assert.equal(result.protocolFiltered.filter(x=>typeof x==='string').length,2);assert.equal(result.protocolFiltered.filter(x=>typeof x==='number').length,1);assert.equal(result.filtered.length,2,JSON.stringify(result.filtered));assert.equal(result.filtered[0],17);assert.equal(result.first.find(r=>r.id===psMessageId(result.filtered[1])).fields[(engine==='lua'?'':'js.')+'media_tcp.bmp.width'],2);
for(const [typ,kind,offset] of [['udp','UDP Message',0],['tcp','TCP PDU',11]]){
 const rs=result.first.filter(r=>r.kind===kind).sort((a,b)=>a.frame-b.frame||a.id-b.id);
 assert.equal(rs.length,2,JSON.stringify(result.notes));
 for(let i=0;i<rs.length;i++){
  const r=rs[i],e=expected[typ][i],k=(engine==='lua'?'':'js.')+'media_'+typ+'.',prefix=typ==='udp'?'reassembled.':'pdu.';
  assert.equal(r.frame,e.frame+offset);assert.deepEqual(r.frames,e.frames.map(x=>x+offset));assert.equal(r.hex,e.hex);
  assert.equal(r.fields[k+'bmp.width'],e.width);assert.deepEqual(r.fields[k+'snd.sample'],e.samples);
  const actual=packets[r.frame-1].f[prefix+k+'bmp.width'];assert.ok(Array.isArray(actual)?actual.includes(e.width):actual===e.width);
 }
}
for(const failure of [result.readFailure,result.detailFailure]){
 assert.ok(failure.rows.some(x=>x.rawKey?.endsWith('bmp.width')));assert.ok(failure.rows.some(x=>x.rawValue?.toString().includes('simulated')));
}
assert.match(result.readFailure.hex,/simulated read failure/);assert.equal(result.detailFailure.hex,result.first[0].hex);
assert.equal(result.afterRace.id,result.first[1].id);assert.equal(result.afterRace.hex,result.first[1].hex);assert.ok(result.afterRace.rows.some(x=>x.key?.includes('BMP chunk')));
assert.deepEqual(result.again,result.first.map(r=>({kind:r.kind,frame:r.frame,frames:r.frames})));
assert.equal(packets[7].f['udp.reassembly.status'],'incomplete');assert.equal(packets[8].f['udp.reassembly.status'],'incomplete');
assert.equal(packets[9].f['udp.reassembly.status'],'conflict');assert.equal(packets[10].f['udp.reassembly.status'],'conflict');
const a=Uint8Array.from(Buffer.from(expected.udp[1].hex,'hex')),calls=[];
const parts=[{p:{id:1},offset:0,data:a.subarray(0,3)},{p:{id:2},offset:3,data:a.subarray(3,40)},{p:{id:3},offset:85,data:a.subarray(85)},{p:{id:4},offset:40,data:a.subarray(40,85)}];
const original=engine==='lua'?luaIR.udpFragment(1,32150).framing:jsProject.active.get('media_udp').framing;
const r=await psAssembleUdpMessage(parts,x=>x.data,{sizeFn:v=>{const n=original.sizeFn(v);calls.push([v.byteLength,n]);return n}});
assert.equal(r.status,'complete');assert.deepEqual(calls,[[3,8],[40,78],[148,148]]);assert.equal(r.completed,4);
console.log('PASS',engine,'19 physical rows + 4 message rows, distinct MEDIA columns, click handler + actual Protocol Fields records/hex markup, failure fallback, stale selection protection, toggling, sibling filter, exact PCAP reassembly and reindex; framing',JSON.stringify(calls));
console.log(JSON.stringify(result.rows.filter(x=>typeof x.id==='string'),null,2));
