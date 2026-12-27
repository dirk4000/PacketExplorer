import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
globalThis.__rc124Calls=0;
const code=`register({id:'replaytest',stateless:true,transport:'tcp',ports:[32124],framing:{type:'fixed',size:4},fields:['value','frame','time','source','dest','ports','stage'],columns:true,comments:true,expert:true,sdus:true,
decode(v,e,m,t){globalThis.__rc124Calls++;if(!v.byteLength)return false;const n=v.getUint8(0);if(n===255)throw Error('test failure');const r=t.addSDU('Message',0,v.byteLength);r.add(0,n,0,1);r.add(0,v.getUint8(1),1,1);e(1,m.frame??0);e(2,m.timestamp??0);e(3,m.src??'');e(4,m.dst??'');e(5,m.srcPort??0);e(5,m.dstPort??0);e(6,m.stage);m.addPacketComment('Value '+n);m.addExpertInfo('Test finding','PROTOCOL','NOTE');m.setColumn('info','Value '+n)}})`;
const profile=psDissectorProfile(),log=psPluginPrintLog(),entries=[{name:'replay.js',code}];
let project=psJsProject(entries,profile,'JavaScript / Main',log),route=project.active.get('replaytest');
assert.equal(project.issues.size,0);assert(route.statelessReplay);
const m={id:1,sp:40000,dp:32124,src:'10.0.0.1',dst:'10.0.0.2',ts:42,reconstructed:true};
const raw=Uint8Array.of(10,20,30,40),run=(p=m,b=raw,stage='pdu',detail=false,probe=false,replay=true,r=route)=>{const fields={};r.run(new DataView(b.buffer,b.byteOffset,b.byteLength),p,stage,(k,v)=>fields[k]=v,detail,probe,replay);return fields};
const first=run(),warm=run();assert.deepEqual(first,warm);assert.equal(globalThis.__rc124Calls,1);assert.equal(project.replay.stats().hits,1);
assert.deepEqual(first['js.replaytest.value'],[10,20]);assert(first[PS_SDU_JS]);assert(first['expert.plugin.raw.js']);assert.equal(first['frame.plugin_comment.js'],'Value 10');assert.equal(first['js._columns.info'],'Value 10');
first['js.replaytest.value'][0]=99;warm['js.replaytest.value'][1]=99;assert.deepEqual(run()['js.replaytest.value'],[10,20]);
for(const [k,v] of Object.entries({id:2,sp:40001,dp:32125,src:'10.0.0.9',dst:'10.0.0.9',ts:43})){const before=globalThis.__rc124Calls;run({...m,[k]:v});assert.equal(globalThis.__rc124Calls,before+1,k)}
assert.equal(run(m,Uint8Array.of(11,20,30,40))['js.replaytest.value'][0],11);
assert.equal(run(m,raw,'message')['js.replaytest.stage'],'message');
assert.equal(run(m,raw,'datagram')['js.replaytest.stage'],'datagram');
let before=globalThis.__rc124Calls;
for(let i=0;i<2;i++){run(m,raw,'packet');run(m,raw,'pdu',true);run(m,raw,'pdu',false,true);run(m,raw,'pdu',false,false,false);run({...m,reconstructed:false})}
assert.equal(globalThis.__rc124Calls,before+10);
profile.enabled=true;before=globalThis.__rc124Calls;run();run();assert.equal(globalThis.__rc124Calls,before+2);profile.enabled=false;
log.enabled=true;before=globalThis.__rc124Calls;run();run();assert.equal(globalThis.__rc124Calls,before+2);log.enabled=false;
before=globalThis.__rc124Calls;for(let i=0;i<2;i++){assert.equal(run(m,new Uint8Array())['js.replaytest.status'],'rejected');assert.equal(run(m,Uint8Array.of(255,0,0,0))['js.replaytest.status'],'error')}assert.equal(globalThis.__rc124Calls,before+4);
const collision=psJsProject(entries);collision.replay.hash=()=>1;route=collision.active.get('replaytest');assert.equal(run()['js.replaytest.value'][0],10);assert.equal(run(m,Uint8Array.of(99,20,30,40))['js.replaytest.value'][0],99);assert.equal(run()['js.replaytest.value'][0],10);assert.equal(collision.replay.stats().hits,0);
// Fresh project means a different plugin revision, even for an identical route and payload.
const changed=psJsProject([{name:'replay.js',code:code.replace('const n=v.getUint8(0)','const n=v.getUint8(0)+1')}]);route=changed.active.get('replaytest');assert.equal(run()['js.replaytest.value'][0],11);assert.equal(changed.replay.stats().hits,0);
const ordinary=psJsProject([{name:'ordinary.js',code:code.replace('stateless:true,','')}]);route=ordinary.active.get('replaytest');before=globalThis.__rc124Calls;run();run();assert.equal(globalThis.__rc124Calls,before+2);assert.equal(ordinary.replay.stats().entries,0);
const native=psJsProject([{name:'native.js',code:code.replace('framing:{type:\'fixed\',size:4}','desegment:true')}]);assert.equal(native.issues.size,0);assert.equal(native.active.get('replaytest').statelessReplay,false);
const bad=psJsProject([{name:'bad.js',code:code.replace('stateless:true','stateless:"yes"')}]);assert.match(bad.issues.get('bad.js'),/stateless must be boolean/);
// Admission and LRU bounds, exact backing slice and decoder input mutation.
const small=new PsJsReplayCache(2048,1,16,128),meta={...m},v=new DataView(raw.buffer),decodeStub=(view,p,stage,put)=>{put('js.t.status','decoded')};
const call=(cache,view=v,p=meta,fn=decodeStub)=>cache.run('t',view,p,'pdu',()=>{},fn);
call(small);assert.equal(small.stats().entries,0); // status alone exceeds the tiny output weight limit
const bound=new PsJsReplayCache(2048,1,16,512);call(bound);call(bound,v,{...meta,id:3});assert.equal(bound.stats().entries,1);assert.equal(bound.stats().evictions,1);assert(bound.stats().estimatedBytes<=2048);
call(bound,new DataView(new ArrayBuffer(17)));assert.equal(bound.stats().bypasses,1);
const fresh=new PsJsReplayCache();call(fresh,new DataView(Uint8Array.of(1,2).buffer),meta,(view,p,stage,put)=>{view.setUint8(0,7);put('js.t.status','decoded')});assert.equal(fresh.stats().entries,0);
const backing=Uint8Array.of(99,10,20,30,40,99);const sliced=new PsJsReplayCache();call(sliced,new DataView(backing.buffer,1,4));call(sliced,new DataView(raw.buffer));assert.equal(sliced.stats().hits,1);
changed.replay.clear();assert.equal(changed.replay.stats().entries,0);assert.equal(changed.replay.stats().estimatedBytes,0);
delete globalThis.__rc124Calls;
console.log('PASS RC124 explicit stateless replay, exact metadata/bytes, collisions, output isolation, events/SDUs/columns, version/reset, instrumentation bypass, errors, bounds and input mutation');

// Execute production indexUnified/extraDissection on split TCP PDUs, not an isolated mock.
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
let virtualDirty=false,liveLoading=true;
const analysisOn=k=>k==='application',reindexJsWorkers=async()=>false,customDecode=()=>[],invalidatePostings=()=>{},refreshRegistry=()=>{},invalidatePluginDebug=()=>{},tick=async()=>{},status=()=>{},updateLuaPduStatus=()=>{},indexTrdpPdPdus=async()=>{},indexHeaderChecksums=async()=>{},resetAnomalies=()=>{},resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},psTcpBackground=()=>({stats:{},take:()=>new Map(),next:()=>{},read:async(s,dir)=>({stream:await streamParts(s,captures,dir,true)}),close:()=>{}});`;

const tcpDir=new URL('../examples/js/',import.meta.url),tcpProject=psJsProject(['length-framed','custom-framing'].map(n=>({name:n+'.js',code:fs.readFileSync(new URL(n+'.js',tcpDir),'utf8').replace('register({','register({stateless:true,')})));
assert.equal(tcpProject.issues.size,0);
const pcap=fs.readFileSync(new URL('dissectors.pcap',tcpDir)),buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),captures=[{buf,id:0,name:'dissectors.pcap'}],packets=[],packetStores=newPacketStores();
for(const m of parseCapture(buf)){const id=packets.length+1;packets.push(packRow(packetStores,{...m,file:0,id},decode(buf,m),id,0))}
const integration=await new Function('jsProject','captures','packets','packetStores',`return (async()=>{${env}\n${source}
 await indexJs();await indexUnified();const snap=()=>JSON.stringify(unifiedRows.filter(r=>r.kind==='TCP PDU').map(r=>[r.frame,r.frames,r.fields,r.info]));const first=snap(),a=jsProject.replay.stats();
 await indexUnified();const second=snap(),b=jsProject.replay.stats();liveLoading=false;await indexUnified();const staticResult=snap(),reset=jsProject.replay.stats();jsProject.replay.maxEntries=2;liveLoading=true;await indexUnified();const smallCold=jsProject.replay.stats();await indexUnified();return {first,second,static:staticResult,a,b,reset,smallCold,smallWarm:jsProject.replay.stats(),smallParity:snap()===first}
})()`)(tcpProject,captures,packets,packetStores);
assert.equal(integration.a.entries,4);assert.equal(integration.b.hits,4);assert.equal(integration.b.decodes,4);assert.equal(integration.first,integration.second);assert.equal(integration.first,integration.static);assert.equal(integration.reset.entries,0);
console.log('PASS RC124 production split TCP PCAP, four replay hits, full-field and static parity',JSON.stringify(integration.b));

assert(integration.smallParity);assert.equal(integration.smallCold.entries,2);assert.equal(integration.smallWarm.hits,2);assert.equal(integration.smallWarm.decodes,6);assert.equal(integration.smallWarm.scanSkipped,4);console.log('PASS RC125 production unified pass over capacity',JSON.stringify(integration.smallWarm));
