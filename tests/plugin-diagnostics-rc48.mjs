import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
// Reproduce both phases of the exact reported JS TDZ error, intentionally, in independent plugins.
const brokenInit={kind:'js',name:'init-failure.js',enabled:true,code:'// first line\nconst before = groups;\nconst groups = [];'};
const brokenRuntime={kind:'js',name:'runtime-failure.js',enabled:true,code:[
  'register({id:"runtime",transport:"udp",ports:[9999],workerSafe:true,fields:["value"],decode(v,emit){',
  '  emit(0,42);',
  '  if(v.byteLength>0){',
  '    const before = groups;',
  '    const groups = [];',
  '  }',
  '}});'].join('\n')};
const jsProject=psJsProject([brokenInit,brokenRuntime]);
assert.match(jsProject.issues.get(brokenInit.name),/ReferenceError: Cannot access 'groups' before initialization \[JS registration · init-failure\.js:2:\d+\]/);
assert.equal(jsProject.active.size,1);
const r=jsProject.active.get('runtime'),fields={};r.run(new DataView(Uint8Array.of(1).buffer),{id:1},'packet',(k,v)=>fields[k]=v);
assert.equal(fields['js.runtime.status'],'error');assert.equal(fields['js.runtime.value'],undefined);assert.match(fields['js.runtime.error'],/packet decode · runtime-failure\.js:4:\d+/);
const detail={};r.run(new DataView(Uint8Array.of(1).buffer),{id:2},'packet',(k,v)=>detail[k]=v,true);assert.match(detail['js.runtime.error'],/selected detail · runtime-failure\.js:4:\d+/);
const pdu={};r.run(new DataView(Uint8Array.of(1).buffer),{id:3},'pdu',(k,v)=>pdu[k]=v);assert.match(pdu['js.runtime.error'],/TCP PDU decode · runtime-failure\.js:4:\d+/);
const healthy={};r.run(new DataView(new ArrayBuffer(0)),{id:4},'packet',(k,v)=>healthy[k]=v);assert.equal(healthy['js.runtime.status'],'decoded');assert.equal(healthy['js.runtime.value'],42);assert.equal(healthy['js.runtime.error'],undefined);
// Actual capture -> worker decoder -> column batches -> original diagnostics report builder.
const pcap=fs.readFileSync(new URL('../examples/integration/syslog-text.pcap',import.meta.url));const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),meta=[];
for(let pos=24;pos<pcap.length;){const n=pcap.readUInt32LE(pos+8);meta.push({off:pos+16,cap:n,len:n,link:1,ts:1700000050+meta.length,frame:meta.length+1});pos+=16+n;}
const worker=psJsWorkerDecoder(psJsWorkerPlan(jsProject,[brokenInit,brokenRuntime]),buf),{result}=decodeColumnBatch(buf,meta,worker.decode),stores=newPacketStores();appendColumnBlocks(stores.fields,importColumns(result.fields),0,meta.length);
const packets=meta.map((m,i)=>({...m,id:m.frame,sp:pcap.readUInt16BE(m.off+34),dp:pcap.readUInt16BE(m.off+36),f:stores.fields.ref(i)}));
assert.equal(worker.count,8);assert.match(packets[0].f['js.runtime.error'],/runtime-failure\.js:4:\d+/);
const data={luaEngine:{value:'ir'},luaStatus:{textContent:'JS active'},filter:{value:''}};
const context=vm.createContext({$:id=>data[id],luaIR:null,worker:null,decodeAsRules:[],luaPorts:{},luaFields:new Map(),luaCompileIssues:new Map(),luaActiveFiles:new Set(),wasmoonActiveFiles:new Set(),wasmoonDependencies:[],jsProject,plugins:[brokenInit,brokenRuntime],packets,view:packets,fieldHas});
for(const [start,end] of [['function registeredDecoderRoutes(){','function renderDecoderRegistry(){'],['function buildPluginDebug(){','function refreshPluginDebug(){']])vm.runInContext(html.slice(html.indexOf(start),html.indexOf(end)),context);
const report=vm.runInContext('buildPluginDebug()',context),[init,run]=report.plugins;
assert.equal(report.app,html.match(/<title>PacketExplorer v([^ ]+)/)[1]);assert.equal(init.state,'Compile error');assert.match(init.compileError,/init-failure\.js:2:/);assert.equal(run.state,'Active JS');assert.equal(run.matching,8);assert.equal(run.errors,7);assert.equal(run.decoded,1);assert.equal(run.firstErrors[0].frame,1);assert.match(run.firstErrors[0].error,/runtime-failure\.js:4:/);
assert.equal(report.routes[0].sampleFrame,1);assert.match(report.routes[0].firstReason,/runtime-failure\.js:4:/);
// RC80 diagnostic report distinguishes loaded and unused modules in aggregate Wasmoon runtime.
Object.assign(context,{worker:{},wasmoonActiveFiles:new Set(['main.lua','lib/init.lua']),wasmoonDependencies:[{name:'main.lua',requires:['lib']}],plugins:[{kind:'lua',name:'main.lua',enabled:true},{kind:'lua',name:'lib/init.lua',enabled:true,module:true},{kind:'lua',name:'unused.lua',enabled:true,module:true}]});
const wasmReport=vm.runInContext('buildPluginDebug()',context);
assert.equal(wasmReport.plugins[0].state,'Active (aggregate counters)');assert.equal(wasmReport.plugins[1].state,'Active (aggregate counters)');assert.equal(wasmReport.plugins[2].state,'Module not loaded');assert.deepEqual([...wasmReport.plugins[0].requires],['lib']);
Object.assign(context,{worker:null,plugins:[brokenInit,brokenRuntime]});

// Valid Lua local shadowing: prove this name isn't inherently invalid and generation respects its lexical scope.
const lua=`local p=Proto('groupcheck','Group check')
local f=ProtoField.string('groupcheck.value','Value')
p.fields={f}
function p.dissector(buf,pinfo,tree)
  local groups = buf():raw()
  local groups = groups:gsub('a','X')
  tree:add(f,groups)
end
DissectorTable.get('udp.port'):add(9999,p)`;
const migrated=psLuaToJs(lua,'groups.lua');assert.equal(migrated.complete,true,JSON.stringify(migrated.issues));const good=psJsProject([{name:'groups.js',code:migrated.code}]);assert.equal(good.issues.size,0);const v={};good.active.get('groupcheck').run(new DataView(Uint8Array.of(97,98,97).buffer),{id:1},'packet',(k,x)=>v[k]=x);assert.equal(v['js.groupcheck.value'],'XbX');assert.equal(v['js.groupcheck.status'],'decoded');
console.log('PASS intentional TDZ: registration / packet / detail / PDU, exact source lines; 8 real PCAP worker frames, exported diagnostics counters, healthy recovery, valid Lua groups shadowing');
console.log(JSON.stringify({registration:init.compileError,packet:run.firstErrors[0],matched:run.matching,decoded:run.decoded,errors:run.errors},null,2));
// Exercise the real startup-sensitive reset chain in source order, not a reimplementation.
// A cold start has no capture frames, but indexUnified calls resetUnified before its empty-capture return.
// The previous startup placement ran this while the anomaly/correlation state was still in its TDZ.
const moduleText=html.split('<script type="module">')[1].split('</script>')[0];
const moduleLines=moduleText.split('\n');
const selectLine=prefix=>{const line=moduleLines.find(l=>l.startsWith(prefix));assert.ok(line,prefix);return line;};
const indexStart=moduleText.indexOf('async function indexUnified('),indexEnd=moduleText.indexOf('\nlet igmpGrid=',indexStart);assert.ok(indexEnd>indexStart);
const startup=selectLine('if(plugins.some(p=>p.enabled))');
const anState=selectLine('let anSettings='),coState=selectLine('let coSettings=');
assert.ok(moduleText.indexOf(startup)>moduleText.indexOf(anState));assert.ok(moduleText.indexOf(startup)>moduleText.indexOf(coState));
assert.ok(moduleText.indexOf(startup)>moduleText.indexOf('let liveSocket='));
assert.ok(moduleText.indexOf(startup)>moduleText.indexOf('let syncModels='));
const resetCode=['function resetUnified(','function resetAnomalies(){','function resetCorrelation(){','async function indexTrdpPdPdus(){'].map(selectLine).join('\n')+'\n'+moduleText.slice(indexStart,indexEnd);
const env=`const uaIndexedCatalog=new Map(),packetStores={fields:{columns:new Map()}},unifiedKeys=new Set(),unifiedRows=[],unifiedNotes=[],unifiedTransport=new Map(),packets=[],AN_DEFAULT={},CO_DEFAULT={},AN_FIELDS={},CO_FIELDS={},config={analysis:{}},ANALYSIS_OPTIONS={},perfStats={},plugins=[{enabled:true}],errors=[];
let unifiedSkipped=0,unifiedEpoch=0,ipGroups=[];const analysisOn=()=>true;const resetTRDPAnalysis=()=>{},resetTCPPerf=()=>{},resetTransactions=()=>{},updateLuaPduStatus=()=>{};const $=()=>({});const status=message=>errors.push(message);const setBusy=()=>{};const reloadPlugins=()=>indexUnified();`;
const call=async body=>new Function('psPluginErrorText',`return (async()=>{${env}\n${resetCode}\n${body}\nreturn {errors,coRun};})()`) (psPluginErrorText);
const brokenOrder=await call(startup+'\n'+anState+'\n'+coState);assert.match(brokenOrder.errors[0],/Cannot access 'coGroups' before initialization/);
const fixedOrder=await call(anState+'\n'+coState+'\n'+startup);assert.deepEqual(fixedOrder.errors,[]);assert.equal(fixedOrder.coRun,1);
console.log('PASS cold-start regression: original order reproduces coGroups TDZ; fixed order completes actual empty-capture indexUnified/reset chain');
// Optional historical release comparison. Use the actual original startup block and resets.
if(process.argv[2]){
 const oldHtml=fs.readFileSync(process.argv[2],'utf8'),mod=oldHtml.split('<script type="module">')[1].split('</script>')[0],lines=mod.split('\n'),prefix='if(plugins.some(p=>p.enabled))';
 const oldStart=lines.find(l=>l.includes(prefix));const oldStartup=oldStart.slice(oldStart.indexOf(prefix));const oldAn=lines.find(l=>l.startsWith('let anSettings=')),oldCo=lines.find(l=>l.startsWith('let coSettings='));
 assert.ok(mod.indexOf(oldStartup)<mod.indexOf(oldCo));const oldReset=['function resetUnified(','function resetAnomalies(){','function resetCorrelation(){','async function indexTrdpPdPdus(){'].map(x=>lines.find(l=>l.startsWith(x))).join('\n')+'\n'+mod.slice(mod.indexOf('async function indexUnified('),mod.indexOf('\nlet igmpGrid='));
 const result=await new Function(`return (async()=>{${env}\n${oldReset}\n${oldStartup}\n${oldAn}\n${oldCo}\nreturn errors;})()`)();assert.match(result[0],/Cannot access 'coGroups' before initialization/);console.log('PASS actual RC47 startup source reproduces:',result[0]);
}
