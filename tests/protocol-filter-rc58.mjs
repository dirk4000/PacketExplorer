import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x};
vm.runInThisContext(line('function rc22Suggestions('));
const luaCode=`local p=Proto('myproto','My Protocol')
local a=ProtoField.uint8('myproto.field1','Value')
local b=ProtoField.bool('myproto.ready','Ready')
local c=ProtoField.uint32('myproto.span','Spanning field')
p.fields={a,b,c}
function p.dissector(tvb,pinfo,tree)
 if tvb:len()<24 or tvb(0,1):uint()~=170 then return 0 end
 pinfo.cols.protocol='MYPROTO'
 local t=tree:add(p,tvb())
 if tvb(1,1):uint()==255 then return tvb:len() end
 t:add(a,tvb(1,1))
 t:add(b,tvb(2,1),tvb(2,1):uint()~=0)
 local chunk=t:add(tvb(6,4),'Spanning chunk')
 chunk:add(c,tvb(6,4))
 return tvb:len()
end
DissectorTable.get('udp.port'):add(32480,p)`;
const jsCode=`register({id:'myproto',transport:'udp',ports:[32480],columns:true,fields:['field1','ready','span'],decode(v,emit,meta,tree){if(v.byteLength<24||v.getUint8(0)!==170)return false;meta.setColumn('protocol','MYPROTO');const root=tree?.addSubtree('My Protocol',0,v.byteLength);if(v.getUint8(1)===255)return true;emit(0,v.getUint8(1),1,1,root);emit(1,v.getUint8(2)!==0,2,1,root);const chunk=(root||tree)?.addSubtree('Spanning chunk',6,4);emit(2,v.getUint32(6),6,4,chunk);return true;}})`;
function udp(value,ready,port=32480,magic=170){
 const a=new Uint8Array(32),v=new DataView(a.buffer);
 v.setUint16(0,40000);v.setUint16(2,port);v.setUint16(4,a.length);
 a[8]=magic;a[9]=value;a[10]=ready?1:0;a.set([0x11,0x22,0x33,0x44],14);return a
}
function ip(data,id,off=0,more=false){
 const a=new Uint8Array(20+data.length),v=new DataView(a.buffer);
 a[0]=0x45;v.setUint16(2,a.length);v.setUint16(4,id);v.setUint16(6,(more?0x2000:0)|off/8);
 a[8]=64;a[9]=17;a.set([10,1,1,1,10,1,1,2],12);a.set(data,20);
 let sum=0;for(let i=0;i<20;i+=2)sum+=v.getUint16(i);while(sum>>>16)sum=(sum&65535)+(sum>>>16);v.setUint16(10,(~sum)&65535);return a
}
// A real raw-IPv4 PCAP: plain UDP, an out-of-order two-fragment UDP datagram,
// rejected application data, an incomplete IP datagram, zero/true values, other
// port and an accepted protocol tree without any ProtoField output.
const split=udp(0,false),incomplete=udp(9,true);
const frames=[ip(udp(7,false),10),ip(split.subarray(16),11,16),ip(split.subarray(0,16),11,0,true),ip(udp(3,true,32480,0),12),ip(incomplete.subarray(0,16),13,0,true),ip(udp(0,true),14),ip(udp(88,false,32481),15),ip(udp(255,false),16)];
const pc=Buffer.alloc(24+frames.reduce((n,a)=>n+16+a.length,0));
pc.writeUInt32LE(0xa1b2c3d4,0);pc.writeUInt16LE(2,4);pc.writeUInt16LE(4,6);pc.writeUInt32LE(65535,16);pc.writeUInt32LE(101,20);
for(let at=24,i=0;i<frames.length;i++){const a=frames[i];pc.writeUInt32LE(1700000000,at);pc.writeUInt32LE(i*1000,at+4);pc.writeUInt32LE(a.length,at+8);pc.writeUInt32LE(a.length,at+12);Buffer.from(a).copy(pc,at+16);at+=16+a.length}
const example=new URL('../examples/reassembly/',import.meta.url);
assert.deepEqual(pc,fs.readFileSync(new URL('ip-fragmented-udp.pcap',example)));
assert.equal(luaCode+'\n',fs.readFileSync(new URL('ip-fragmented-udp.lua',example),'utf8'));
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('function completeTrdpPd('),line('async function readReconstructed('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function customFraming('),line('function unifiedNote('),
 line('function resetIPAnalysis('),line('async function indexIPReassembly('),
 grab('async function evalBitmap(','function makeDecodeWorker('),
 grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 grab('async function indexJs(from','function savePlugins('),
 line('function profiledLuaDecode('),line('async function irDecodeBatch('),line('async function indexLua('),
 grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary('),grab('async function unifiedDetailItems(','async function showUnifiedTree('),
 line('function syncColumns('),grab('function renderPage(','async function applyFilter('),
 line('function showHex('),line('function mark('),grab('let detailGroups=','$(\'detailSearch\').addEventListener'),
 grab('function onPacketGridClick(','renderDetails();\n// Completion')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{},messageRows:true,navigation:{enabled:false}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},worker=null,customProject={byPort:new Map()},dissectorProfile={enabled:false},luaCompileIssues=new Map();
let virtualDirty=false,fragmentGroups=[],filterGeneration=0,bitmapEpoch=0,selected=null,selectedMessage=null,detailRequest=0,view=packets,page=0,packetSortCache=null,activeFilter='',filterFn=null;
const bitmapCache=new Map(),bitmapPut=(k,v)=>bitmapCache.set(k,v);
const analysisOn=k=>k==='ip'&&enableIP,reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},showLuaDiagnostics=()=>{},fmt=x=>String(x),psTcpBackground=()=>({stats:{},close:()=>{}});`+String.raw`
const elements={},$=id=>elements[id]??=({value:'',textContent:'',innerHTML:'',hidden:false,querySelectorAll(){return []}}),
 grid={name:'test',selectNone(){},refresh(){},records:[]},document={},colorRules=[],packetDisplayView=()=>view,currentEmpty=()=>{},escapeHtml=x=>String(x??''),profile=()=>({base:'',columns:['@number','@protocol','@length','@info'].map(field=>({field,label:field}))});
class W2Grid{constructor(o){Object.assign(this,o);this.last={}}render(){}selectNone(){}select(){}refresh(){}get(id){return this.records.find(x=>x.recid===id)}}
let spans=[],hexHtml='';
Object.defineProperty($('hex'),'innerHTML',{get(){return hexHtml},set(value){hexHtml=value;spans=Array.from(value.matchAll(/data-offset="(\d+)">([0-9a-f]{2})<\/span> /g),m=>{const c=new Set();return {dataset:{offset:m[1]},byte:m[2],classList:{add:k=>c.add(k),remove:k=>c.delete(k),contains:k=>c.has(k)},scrollIntoView(){}}})}});
$('hex').querySelectorAll=sel=>sel==='.marked'?spans.filter(x=>x.classList.contains('marked')):spans;
const marked=()=>spans.filter(x=>x.classList.contains('marked')).map(x=>[Number(x.dataset.offset),x.byte]);
`;
for(const engine of ['lua','js','converted']){
 const luaIR=engine==='lua'?psLuaCompile([{name:'myproto.lua',code:luaCode}]):null;
 const migration=engine==='converted'?psLuaToJs(luaCode+'\n','ip-fragmented-udp.lua'):null;if(migration){assert.equal(migration.complete,true,JSON.stringify(migration.issues));assert.equal(migration.code,fs.readFileSync(new URL('ip-fragmented-udp.js',example),'utf8'))}
 const jsProject=psJsProject(engine!=='lua'?[{name:'myproto.js',code:migration?.code??jsCode}]:[]);
 assert.equal(jsProject.issues.size,0,JSON.stringify([...jsProject.issues]));
 const luaFields=new Map(Object.entries(luaIR?.fields||{}));
 for(const name of luaIR?.protocols||[])luaFields.set(name,'Protocol: '+name);
 const luaPorts=luaIR?.ports||{},catalog=new Map([...luaFields,...jsProject.catalog]);
 const registry=compileRegistry({filters:[{id:'p',expr:'myproto'}],virtuals:[]},catalog);
 const prefix=engine!=='lua'?'js.myproto':'myproto',key=prefix+'.field1';
 assert.equal(rc22Suggestions(registry.known,'myproto')[0][0],'myproto');
 assert.ok(registry.known.has(prefix));
 for(const native of ['udp','tcp','ip','dns','trdp','http','syslog','opcua'])assert.ok(registry.known.has(native),native);
 const captures=[],packets=[],packetStores=newPacketStores(),buf=pc.buffer.slice(pc.byteOffset,pc.byteOffset+pc.byteLength);
 captures.push({buf,name:'protocol-filter.pcap'});
 for(let at=24;at<pc.length;){const n=pc.readUInt32LE(at+8),m={id:packets.length+1,file:0,off:at+16,cap:n,len:n,link:101,ts:1700000000+packets.length/1000};const p={...m,...decode(buf,m)};p.f=packetStores.fields.row(m.id-1,p.f);packets.push(p);at+=16+n}
 const q=new Function('jsProject','captures','packets','packetStores','luaIR','luaFields','luaPorts','registry','key','prefix',`return (async()=>{let enableIP=true;${env}\n${source}
 await indexLua();await indexJs();await indexIPReassembly(0);await indexUnified();
 const matches=expr=>packets.filter(p=>registry.compileView(expr)(p.f)).map(p=>p.id);
 const report=()=>({root:matches('myproto'),named:matches('filter.id.p'),ns:matches(prefix),zero:matches(key+' == 0'),seven:matches(key+' == 7'),negative:matches('!myproto'),field:matches(key),qualified:matches('reassembled.'+key+' == 0'),scopeRoot:matches('reassembled.myproto'),falseValue:matches(prefix+'.ready == false'),tcp:matches('tcp'),cols:packets.map(p=>columnValue(p,key,registry,'test'))});
 syncColumns();renderPage();const rows=grid.records.map(rec=>({id:rec.recid,columns:grid.columns.map(c=>c.render(rec))}));
 const row=unifiedRows[0],mid=psMessageRecordId(row.id);await onPacketGridClick({detail:{recid:mid}});
 const virtualTree=detailGrid.records.map(x=>({...x})),virtualHex=spans.map(s=>s.byte).join('');
 const spanRow=virtualTree.find(x=>x.rawKey==='reassembled.'+prefix+'.span');if(!spanRow)throw Error('Missing positioned spanning field');detailGrid.onClick({detail:{recid:spanRow.recid}});const virtualMarked=marked();
 await onPacketGridClick({detail:{recid:1}});
 const physicalTree=detailGrid.records.map(x=>({...x})),normalSpan=physicalTree.find(x=>x.rawKey===prefix+'.span');if(!normalSpan)throw Error('Missing physical packet spanning field');detailGrid.onClick({detail:{recid:normalSpan.recid}});const physicalMarked=marked();
 const big=new Uint8Array(24000);big.set([17,34,51,68],20000);showHex(null,big);mark(20000,4);const windowMarked=marked();mark(2,1);const windowBack=marked();
 config.messageRows=false;renderPage();const withoutRows=grid.records.map(x=>x.recid);config.messageRows=true;
 activeFilter='myproto && '+key+' == 0';filterFn=registry.compileView(activeFilter);view=packets.filter(p=>filterFn(p.f));renderPage();const filteredRows=grid.records.map(x=>x.recid);
 const first=report(),bitmap=Array.from(bitmapIds(await evalBitmap(registry.compileView('myproto && '+key+' == 0').plan,packets.length,0,{hits:0,misses:0,operations:0})),i=>packets[i].id),groups=ipGroups.map(g=>({status:g.status,completed:g.completed,parts:g.parts.map(x=>x.id)})),messages=unifiedRows.map(r=>({kind:r.kind,frame:r.frame,fields:r.fields}));
 await indexUnified();const second=report();
 enableIP=false;resetIPAnalysis();await indexUnified();const disabled=report();
 return {first,bitmap,groups,messages,second,disabled,rows,virtualTree,virtualHex,virtualMarked,physicalTree,physicalMarked,windowMarked,windowBack,withoutRows,filteredRows}
 })()`)(jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,registry,key,prefix);
 const result=await q;
 assert.deepEqual(result.groups,[{status:'Complete',completed:3,parts:[2,3]},{status:'Incomplete',completed:undefined,parts:[5]}]);
 assert.equal(result.messages.length,1);assert.equal(result.messages[0].fields[key],0);
 const virtual=result.rows.find(x=>typeof x.id==='string');assert.equal(result.rows.length,9);assert.equal(virtual.columns[1],'MYPROTO');assert.equal(virtual.columns[2],'24');assert.equal(result.rows.indexOf(virtual),3);assert.equal(result.rows[2].id,3);
 assert.equal(result.virtualHex.length,48);assert.equal(result.virtualHex.slice(12,20),'11223344');
 const vspan=result.virtualTree.filter(x=>x.rawKey==='reassembled.'+prefix+'.span');assert.equal(vspan.length,1);assert.equal(vspan[0].off,6);assert.equal(vspan[0].len,4);assert.ok(result.virtualTree.some(x=>x.kind==='subtree'&&x.key.includes('Spanning chunk')));
 assert.deepEqual(result.virtualMarked,[[6,'11'],[7,'22'],[8,'33'],[9,'44']]);
 const pspan=result.physicalTree.filter(x=>x.rawKey===prefix+'.span');assert.equal(pspan.length,1);assert.equal(pspan[0].off,34);assert.equal(pspan[0].len,4);assert.ok(result.physicalTree.some(x=>x.kind==='subtree'&&x.key.includes('Spanning chunk')));
 assert.deepEqual(result.physicalMarked,[[34,'11'],[35,'22'],[36,'33'],[37,'44']]);assert.deepEqual(result.windowMarked,[[20000,'11'],[20001,'22'],[20002,'33'],[20003,'44']]);assert.deepEqual(result.windowBack,[[2,'00']]);
 assert.equal(result.withoutRows.length,8);assert.deepEqual(result.filteredRows,[3,virtual.id,6]);
 assert.deepEqual(result.first.root,[1,3,6,8]);assert.deepEqual(result.first.ns,result.first.root);assert.deepEqual(result.first.named,result.first.root);
 assert.deepEqual(result.bitmap,[3,6]);assert.deepEqual(result.first.zero,[3,6]);assert.deepEqual(result.first.seven,[1]);assert.deepEqual(result.first.negative,[2,4,5,7]);
 assert.deepEqual(result.first.field,[1,3,6]);assert.deepEqual(result.first.qualified,[3]);assert.deepEqual(result.first.scopeRoot,[3]);assert.deepEqual(result.first.falseValue,[1,3]);
 assert.deepEqual(result.first.cols,[7,undefined,0,undefined,undefined,0,undefined,undefined]);
 assert.deepEqual(result.first.tcp,[]);
 assert.deepEqual(result.first,result.second);
 assert.deepEqual(result.disabled.root,[1,6,8]);assert.deepEqual(result.disabled.zero,[6]);assert.deepEqual(result.disabled.qualified,[]);
 console.log('PASS '+engine+': real raw IPv4 PCAP with out-of-order IP reassembly, canonical and scoped fields, zero/false, protocol-only accepted result, rejected/incomplete/other port, autocomplete, named filters, columns, reindex and disabled reassembly; virtual row and cross-fragment byte highlighting, physical UDP tree without duplicated fields')
}
// Two virtual messages in a single TCP completion frame: alias resolution must
// not read the sibling's aggregated PDU field / protocol status.
const reg=compileRegistry({filters:[],virtuals:[]},new Map([['myproto.field1','Value'],['myproto','Protocol: myproto'],['js.other.status','Status'],['custom.demo.matched','Custom protocol detected']]));
const p={f:{tcp:true,'pdu.myproto':true,'pdu.myproto.field1':[0,9]}},a={id:1,kind:'TCP PDU',fields:{myproto:true,'myproto.field1':0}},b={id:2,kind:'TCP PDU',fields:{myproto:true,'myproto.field1':9}},q=reg.compileView('myproto.field1 == 0');
assert.equal(q(p.f),true);assert.equal(psMessageVisible(a,p,q),true);assert.equal(psMessageVisible(b,p,q),false);
assert.equal(psMessageColumnValue(a,p,'myproto.field1',reg,'test'),0);assert.equal(psMessageColumnValue(b,p,'myproto.field1',reg,'test'),9);
for(const [status,n] of [['decoded',true],['no_fields',true],['awaiting_message',false],['rejected',false],['error',false]]){
 assert.equal(reg.compileView('other')({'js.other.status':status}),n);assert.equal(reg.compileView('js.other')({'pdu.js.other.status':status}),n)
}
assert.equal(reg.compileView('demo')({'custom.demo.matched':true}),true);assert.equal(reg.compileView('demo')({'custom.demo.error':'bad'}),false);
assert.equal(reg.compileView('custom.demo')({'reassembled.custom.demo.matched':true}),true);
assert.equal(reg.known.has('myproto.field1'),true);
console.log('PASS same-frame TCP sibling isolation, native protocol autocomplete, JS/Designer acceptance and failure semantics')
