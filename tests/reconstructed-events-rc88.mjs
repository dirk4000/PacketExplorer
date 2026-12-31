import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml(),get=id=>html.match(new RegExp('<script id="'+id+'"[^>]*>([\\s\\S]*?)</script>'))[1];
for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(get(id));
const module=html.split('<script type="module">')[1].split('</script>')[0],lines=module.split('\n'),line=a=>{const x=lines.find(x=>x.startsWith(a));assert.ok(x,a);return x},grab=(a,b)=>{const start=module.indexOf(a),end=module.indexOf(b,start+1);assert.ok(start>=0&&end>start,a);return module.slice(start,end)};
const source=[
 line('const unifiedTransport='),line('let unifiedSkipped='),line('function unifiedSet('),line('function unifiedAppend('),line('function resetUnified('),
 line('function originalIds('),line('function completeTrdpPd('),line('async function readReconstructed('),line('async function extraDissection('),grab('function psReconstructedUdpApp(','function publishMessage('),line('function publishMessage('),line('function wasmoonFraming('),line('function customFraming('),line('function unifiedNote('),
 line('function resetIPAnalysis('),line('async function indexIPReassembly('),grab('async function indexJsUdpMessages(','async function indexSomeipTp('),
 line('function profiledLuaDecode('),line('async function profiledWasmoonBatch('),grab('async function indexUnified(','\nlet igmpGrid='),
 line('async function unifiedBinary('),grab('async function psLuaDetail(','function psPacketJsDetails('),grab('async function unifiedDetailItems(','async function showUnifiedTree('),
 grab('const rc85Severity=','function rc85ExpertFiltered(')
].join('\n');
const env=`const jsIndexed=new Set(),uaIndexedCatalog=new Map(),ipGroups=[],config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},xmlProject={telegrams:new Map()},customProject={byPort:new Map()},dissectorProfile={enabled:false};
let virtualDirty=false,fragmentGroups=[],enabled=true,liveLoading=true;const wasmoonReplay=worker?psWasmoonReplayConfigure(luaPorts,true):null;const elements={},$=id=>elements[id]??={};
const analysisOn=k=>enabled&&['application','ip'].includes(k),reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},fmt=String,psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}}),hex2=Array.from({length:256},(_,i)=>i.toString(16).padStart(2,'0'));`;
const dir=new URL('../examples/reassembly/',import.meta.url);
const fixture=(name)=>fs.readFileSync(new URL(name,dir),'utf8');
const readEntries=ext=>['media-tcp','media-udp','ip-fragmented-udp'].map(name=>{
 if(name.startsWith('media-'))name+='-events';
 let code=fixture(name+'.'+ext);
 if(name==='ip-fragmented-udp'){
  if(ext==='lua')code=code.replace('p.fields={a,b,c}','p.fields={a,b,c}\nlocal finding=ProtoExpert.new("myproto.review","Review",expert.group.PROTOCOL,expert.severity.NOTE)\np.experts={finding}').replace(' local chunk=',' t:add_proto_expert_info(finding,"IP payload reviewed")\n pinfo:add_packet_comment("IP payload complete")\n local chunk=');
  else code=code.replace('columns: true,','columns: true, comments: true, expert: true,').replace(/(let chunk = )/,'meta.addPacketComment("IP payload complete");\n        tree?.addExpertInfo("IP payload reviewed","PROTOCOL","NOTE");\n        $1');
 }
 return {name:name+'.'+ext,code}
});
const wasmJS=Buffer.from(get('wasmoonEmbeddedJS'),'base64'),wasmBytes=Buffer.from(get('wasmoonEmbeddedWASM'),'base64');assert(WebAssembly.validate(wasmBytes));
// Actual embedded runtime, isolated browser-shaped worker VM; no fake Lua decoder.
let seq=0,reply;const wctx=vm.createContext({console,location:{href:'https://test.invalid/'},URL,TextDecoder,TextEncoder,performance,setTimeout,clearTimeout,setInterval,clearInterval,atob,btoa,fetch:async()=>new Response(wasmBytes,{headers:{'Content-Type':'application/wasm'}}),importScripts:()=>vm.runInContext(wasmJS.toString(),wctx),postMessage:m=>{reply=structuredClone(m)}});wctx.self=wctx;vm.runInContext(get('luaWorker'),wctx);
const rpc=async(kind,payload)=>{reply=null;await wctx.onmessage({data:structuredClone({kind,id:++seq,...payload})});assert(reply);if(reply.error)throw Error(reply.error);return reply};
const luaEntries=readEntries('lua'),init=await rpc('init',{debugEntries:luaEntries.filter(e=>!e.name.startsWith('media-udp')),assets:{js:'https://test.invalid/runtime.js',wasm:'https://test.invalid/glue.wasm'}});
assert.deepEqual(init.tcpFraming,[{port:32151,protocol:'media_tcp'}]);
for(const engine of ['ir','js','wasmoon']){
 const luaIR=engine==='ir'?psLuaReplayConfigure(psLuaCompile(luaEntries),true):null,jsProject=psJsProject(engine==='js'?readEntries('js').map(e=>({...e,code:e.code.replace('register({','register({stateless:true,')})):[]);
 assert.equal(jsProject.issues.size,0,JSON.stringify([...jsProject.issues]));
 const luaFields=new Map(Object.entries(engine==='wasmoon'?init.fields:luaIR?.fields??{}));
 for(const name of (engine==='wasmoon'?Object.keys(init.protocols):luaIR?.protocols??[]))luaFields.set(name,name);
 const luaPorts=engine==='wasmoon'?init.ports:luaIR?.ports??{},wasmoonTcpRoutes=new Map(engine==='wasmoon'?init.tcpFraming.map(x=>[x.port,x.protocol]):[]),worker=engine==='wasmoon'?{}:null;
 const captures=[],packets=[],packetStores=newPacketStores();
 for(const name of ['media-udp','media-tcp','ip-fragmented-udp']){
  const cap=fs.readFileSync(new URL(name+'.pcap',dir)),buf=cap.buffer.slice(cap.byteOffset,cap.byteOffset+cap.byteLength),file=captures.length,link=cap.readUInt32LE(20);captures.push({buf,name,id:file});
  for(let off=24;off<cap.length;){const n=cap.readUInt32LE(off+8),m={id:packets.length+1,file,off:off+16,cap:n,len:n,link,ts:1700000000+packets.length/1000};const p=packRow(packetStores,m,decode(buf,m),m.id,file);packets.push(p);off+=16+n}
 }
 const result=await new Function('jsProject','captures','packets','packetStores','luaIR','luaFields','luaPorts','wasmoonTcpRoutes','worker','rpc',`return (async()=>{${env}\n${source}
 // Preserve physical annotations on a completion frame across repeated reconstruction.
 packetCommentText(packets[16].f,'manual');psSetPluginComment(packets[16].f,'lua','physical');
 psSetLuaExpert(packets[16].f,[{protocol:'physical',key:'physical.warn',group:'PROTOCOL',severity:'WARN',message:'Physical warning'}]);
 await indexIPReassembly(0);await indexUnified();
 const snapshot=()=>unifiedRows.filter(r=>r.pluginEvents).map(r=>({id:r.id,kind:r.kind,frame:r.frame,frames:r.frames,events:r.pluginEvents,fields:r.fields}));
 const first=snapshot(),cacheFirst=jsProject.replay.stats(),luaFirst=luaIR?.replay?.stats()??wasmoonReplay?.stats(),f=packets[16].f,comments=f['frame.plugin_comment.reassembled'],raw=psReconstructedExpertRead(f);
 const groups=new Map();for(const e of raw)rc85ExpertAccumulate(groups,rc85PluginGroup(e,packets[16],'media-tcp'),packets[16]);
 const grouped=[...groups.values()],csv=rc85ExpertCsv(grouped,true),registry=compileRegistry({filters:[],virtuals:[]},new Map());
 const filtered=packets.filter(p=>registry.compileView(grouped[0].expr)(p.f)).map(p=>p.id),commentFiltered=packets.filter(p=>registry.compileView('frame.plugin_comment.reassembled contains "Decoded media message, 2"')(p.f)).map(p=>p.id);
 const epb=new Uint8Array(await new Blob([...pcapngParts([packets[16]],captures,(c,off,cap)=>new Uint8Array(c.buf,off,cap))].flat()).arrayBuffer());
 const detail=await unifiedDetailItems(unifiedRows.find(r=>r.kind==='TCP PDU'),await unifiedBinary(unifiedRows.find(r=>r.kind==='TCP PDU')));
 await indexUnified();const second=snapshot(),cacheSecond=jsProject.replay.stats(),luaSecond=luaIR?.replay?.stats()??wasmoonReplay?.stats(),sameComment=f['frame.plugin_comment.reassembled']===comments;
 enabled=false;await indexUnified();return {first,second,cacheFirst,cacheSecond,luaFirst,luaSecond,comments,raw,grouped,csv,sameComment,detail,filtered,commentFiltered,exported:new TextDecoder().decode(epb).includes(comments),disabled:{comment:f.comment,expert:f['expert.plugin.engine'],raw:psReconstructedExpertRead(f),reassembled:f['expert.reassembly.key']}};
 })()`)(jsProject,captures,packets,packetStores,luaIR,luaFields,luaPorts,wasmoonTcpRoutes,worker,rpc);
 if(engine==='js'){assert(result.cacheFirst.entries===3,JSON.stringify(result.cacheFirst));assert.equal(result.cacheSecond.decodes,result.cacheFirst.decodes);assert(result.cacheSecond.hits-result.cacheFirst.hits===3,JSON.stringify(result.cacheSecond));console.log('PASS RC124 production reconstructed UDP/IP replay (native TCP desegment excluded)',JSON.stringify(result.cacheSecond))}
 if(engine==='wasmoon'){assert.equal(result.luaFirst.entries,1,JSON.stringify(result.luaFirst));assert.equal(result.luaSecond.decodes,result.luaFirst.decodes);assert.equal(result.luaSecond.hits-result.luaFirst.hits,1);console.log('PASS RC128 actual Wasmoon reconstructed IP result replay',JSON.stringify(result.luaSecond))}
 if(engine==='ir'){assert.equal(result.luaFirst.entries,3,JSON.stringify(result.luaFirst));assert.equal(result.luaSecond.decodes,result.luaFirst.decodes);assert.equal(result.luaSecond.hits-result.luaFirst.hits,3);console.log('PASS RC128 actual Lua IR reconstructed UDP/IP replay, native TCP desegment excluded',JSON.stringify(result.luaSecond))}
 const tcp=result.first.filter(r=>r.kind==='TCP PDU');assert.equal(tcp.length,2,JSON.stringify(result.first));
 assert.deepEqual(tcp.map(r=>r.frames),[[15,16,17],[17]]);
 assert(tcp.every(r=>r.events.comments[0].text==='Decoded media message, 2'&&r.events.experts[0].message==='Media message reviewed'));
 assert(tcp.every(r=>!Object.keys(r.fields).some(k=>k.startsWith('expert.plugin.raw')||k.startsWith('frame.plugin_comment'))));
 assert.equal(result.raw.length,2);assert.equal(result.grouped.length,1);assert.equal(result.grouped[0].count,2);assert.deepEqual(result.grouped[0].frames,[17]);assert.deepEqual(result.grouped[0].occurrences.map(o=>o.messageId),tcp.map(r=>r.id));
 assert.deepEqual(result.filtered,[17]);assert(result.commentFiltered.includes(17)&&!result.commentFiltered.includes(16));assert(result.exported);
 assert(result.csv.includes('"Message"'));assert(result.comments.includes('Message #'+tcp[0].id)&&result.comments.includes('Message #'+tcp[1].id));
 assert(result.detail.some(d=>d.expert?.severity==='NOTE'));
 assert.deepEqual(result.first,result.second);assert(result.sameComment);assert.deepEqual(result.disabled,{comment:'manual\n[Lua] physical',expert:['Lua'],raw:[],reassembled:undefined});
 assert.equal(result.first.filter(r=>r.kind==='UDP Message').length,engine==='wasmoon'?0:2);
 assert.equal(result.first.filter(r=>r.kind==='IP Datagram').length,1,JSON.stringify(result.first));
 console.log('PASS '+engine+': actual '+(engine==='wasmoon'?'TCP/IP':'TCP/UDP/IP')+' PCAP, message-owned expert/comment, two messages on one frame, exact detail, CSV, stable reindex and reset');
}
// Guard: speculative requests, invalid/rejected messages and ordinary unconfirmed stages do not emit generated metadata.
const ir=psLuaCompile([luaEntries[0]]),bytes=Buffer.from(JSON.parse(fixture('expected.json')).tcp[0].hex,'hex'),meta={id:6,proto:'tcp',sp:40000,dp:32151,stage:'pdu',bytes:new Uint8Array(bytes)};
assert.equal(ir.decode({...meta,reconstructed:true,probe:true}).experts,undefined);
assert.equal(ir.decode({...meta,reconstructed:true,bytes:meta.bytes.subarray(0,7)}).experts,undefined);
assert.equal(ir.decode(meta).values['frame.plugin_comment.lua'],undefined);
const p=psJsProject([readEntries('js')[0]]),route=p.active.get('media_tcp'),view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),out={};
route.run(view,{id:6,reconstructed:true},'pdu',(k,v)=>out[k]=v,false,true);assert.deepEqual(out,{});
const r=await rpc('batch',{packets:[{...meta,bytes:undefined,hex:bytes.toString('hex'),reconstructed:true,probe:true}]});assert.deepEqual(r.result[0].values,{});assert.equal(r.result[0].experts,undefined);
console.log('PASS probes and incomplete request do not publish events');
const f={},physical={f};packetCommentText(f,'manual');psSetPluginComment(f,'lua','physical');
const mk=(id,message)=>({id,kind:'TCP PDU',fields:{'frame.plugin_comment.lua':message,'expert.plugin.raw.lua':JSON.stringify([{protocol:'test',key:'test.review',group:'PROTOCOL',severity:'NOTE',message}])}});
const r1=mk(1,'first'),r2=mk(2,'second'),r3={id:3,kind:'TCP PDU',fields:{}};psPublishReconstructedEvents(r1,f);psPublishReconstructedEvents(r2,f);
const registry=compileRegistry({filters:[],virtuals:[]},new Map());
assert(registry.compileView('comment contains "first"')(f));assert(registry.compileView('comment contains "first"')(psMessageFieldView(r1,physical)));assert(!registry.compileView('comment contains "first"')(psMessageFieldView(r2,physical)));assert(!registry.compileView('expert.plugin')(psMessageFieldView(r3,physical)));assert.deepEqual(psMessageField(r2,physical,'expert.reassembly.message'),[2]);
for(let i=4;i<140;i++)psPublishReconstructedEvents(mk(i,'event '+i),f);
assert.equal(psReconstructedExpertRead(f).length,128);const limited=mk(140,'last');psPublishReconstructedEvents(limited,f);assert(limited.pluginEvents.expertProjectionLimited);assert.equal(limited.pluginEvents.experts[0].message,'last');psClearReconstructedEvents(f);assert.equal(f.comment,'manual\n[Lua] physical');assert.equal(f['expert.plugin'],undefined);
console.log('PASS per-message sibling filtering, frame projection cap, message preservation and clean reset');
// Exercise actual Expert table controller with a DOM adapter, including stale snapshot guard.
const ui=new Function('r1','r2','f',`
 const unifiedRows=[r1,r2];r1.frame=r2.frame=6;let unifiedEpoch=4,busy=false,rc22ExpertGroup=null,rc22ExpertSelection=null,rc22ExpertPage=0;
 const els=new Map(),$=id=>{if(!els.has(id))els.set(id,{value:id==='expertSeverity'?'all':'',children:[],replaceChildren(...a){this.children=a},append(...a){this.children.push(...a)},close(){this.open=false},showModal(){this.open=true}});return els.get(id)},node=(tag,attrs,...children)=>({tag,...attrs,children}),button=(title,click)=>({title,click}),fmt=String;
 let jumped=null,opened=null,selected=null;const jumpTimeline=id=>jumped=id,unifiedRender=()=>{},unifiedGrid={select:id=>selected=id,scrollIntoView(){}},unifiedSelect=id=>opened=id,analysisFilter=()=>{};
 ${grab('const rc85Severity=','async function rc22ExpertApply(')}
 const p={id:6,file:0,f},g=new Map(),event=r1.pluginEvents.experts[0],base=rc85PluginGroup({...event,messageId:1},p,'capture');rc85ExpertAccumulate(g,{...base,epoch:4},p);rc85ExpertAccumulate(g,{...base,messageId:2,epoch:4},p);const rc22ExpertRows=[...g.values()];
 // Make second occurrence intentionally share the same finding; row 2 otherwise contains different text.
 r2.pluginEvents.experts=[event];rc22ExpertRender();const buttons=row=>row.children.at(-1).children;
 buttons($('expertTable').children[1]).find(b=>b.title==='Messages').click();
 const list=$('expertTable').children;const count=list.length-1;buttons(list[2]).find(b=>b.title==='Open message').click();const correct=opened===2&&selected===2&&$('unifiedDialog').open;
 unifiedEpoch++;opened=null;buttons(list[2]).find(b=>b.title==='Open message').click();const stale=opened===null&&$('expertAction').textContent.includes('refresh');
 buttons(list[2]).find(b=>b.title==='Go to frame').click();return {count,correct,stale,jumped};
`)(r1,r2,f);
assert.deepEqual(ui,{count:2,correct:true,stale:true,jumped:6});console.log('PASS production Expert table controller: message list, exact open, stale snapshot guard, filter-preserving frame jump adapter');
// RC144: a reverse-direction message completes earlier than the first indexed
// direction; numbering and all frame/event references must be remapped together.
{
 const packets=[{f:{}},{f:{}},{f:{}}],a={id:1,frame:3,frames:[1,3],fields:{'frame.plugin_comment.js':'first indexed, literal Message #1','expert.plugin.raw.js':JSON.stringify([{protocol:'test',key:'late',message:'late',group:'PROTOCOL',severity:'NOTE'}])}},b={id:2,frame:2,frames:[2],fields:{'frame.plugin_comment.lua':'earlier completion','expert.plugin.raw.lua':JSON.stringify([{protocol:'test',key:'early',message:'early',group:'PROTOCOL',severity:'NOTE'}])}};
 const rows=[a,b];for(const r of rows){r.kind='TCP PDU';for(const id of r.frames)packets[id-1].f['reassembly.message']=r.id;psPublishReconstructedEvents(r,packets[r.frame-1].f)}
 psOrderUnifiedMessages(rows,packets);assert.deepEqual(rows,[b,a]);assert.deepEqual(rows.map(r=>r.id),[1,2]);assert.deepEqual(packets.map(p=>p.f['reassembly.message']),[2,1,2]);
 assert.match(packets[2].f['frame.plugin_comment.reassembled'],/^Message #2 .*literal Message #1$/);assert.match(packets[1].f['frame.plugin_comment.reassembled'],/^Message #1 /);
 assert.deepEqual(packets.slice(1).map(p=>psReconstructedExpertRead(p.f)[0].messageId),[1,2]);assert.deepEqual(packets.slice(1).map(p=>p.f['expert.reassembly.message']),[[1],[2]]);
 const stable=JSON.stringify(packets);psOrderUnifiedMessages(rows,packets);assert.equal(JSON.stringify(packets),stable);
 console.log('PASS RC144 completion-order IDs and source frame, expert and comment projections');
}
