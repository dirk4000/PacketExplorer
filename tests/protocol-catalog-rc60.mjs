import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const module=html.split('<script type="module">')[1].split('</script>')[0];
const takeLine = (anchor) => productLine(module, anchor);
const take = (start, end) => grabProductText(module, start, end);
const source=fs.readFileSync(new URL('../examples/integration/chunked-telemetry.lua',import.meta.url),'utf8');
const expected=JSON.parse(fs.readFileSync(new URL('../examples/integration/expected.json',import.meta.url)));
const mixed=source.replaceAll('ctelemetry','cTelemetry');
const entries=[{name:'chunked-telemetry.lua',code:source,kind:'lua',enabled:true}];
// Reproduce the actual RC58/59 persisted catalog, including names with no dot.
// Run the production activation and Settings save/export/import handlers.
const activation=takeLine('async function activateCompiled(active)');
const compileSet=take('function compilePluginSet(active){','function decoderTable(');
const boot=take('let config=defaultConfig(),storageWarning=', 'setDecodeAs(config.decodeAs');
const wsCode=takeLine('function wsValidate(w,cs){');
const save=takeLine("$('saveSettings').onclick=");
const exportSettings=takeLine("$('exportSettings').onclick=");
const importSettings=[
  takeLine("$('importSettings').onclick="),
  takeLine("$('settingsInput').onchange=")
].join("\n");
function profileWithFilters(c,proto,field=proto+'.txid'){
 c.filters.push({id:'protocolOnly',expr:proto,description:'Application protocol'});
 c.profiles[0].query='filter.id.protocolOnly';
 c.profiles[0].columns.push({field:proto,label:'App',width:90});
 c.profiles[0].columns.push({field,label:'Transaction',width:100});
 c.profiles[0].rules.push({name:'App',expr:proto+' && '+field+' == 1001',enabled:true,color:'#abc123',textColor:'#111111'});
}
for(const [proto,code] of [['ctelemetry',source],['cTelemetry',mixed]]){
 const initial=defaultConfig(),els=new Map(),storage=new Map();let saveJSON,downloaded,closed=false,reindexed=0;
 const $=id=>{if(!els.has(id))els.set(id,{textContent:'',value:id==='luaBudget'?'32768':'',disabled:false,close(){closed=true}});return els.get(id)};
 const luafields=new Map(),context={
  config:initial,draft:copyConfig(initial),runtimeTrust:{js:'ask',wasmoon:'ask'},draftRuntimeTrust:{js:'ask',wasmoon:'ask'},luaFields:luafields,luaPorts:{},luaIR:null,luaCompileIssues:new Map(),luaActiveFiles:new Set(),packets:[],selected:null,
  pluginPrintLog:null,busy:false,setBusy(v){context.busy=v},terminateLua(){context.luaIR=null},clearLuaData(){luafields.clear()},
  $: $,BASE_FIELDS,TRDP_LUA_COMPAT,psLuaCompile,psLuaParse,psLuaProtocolName,psPluginErrorText(e){return String(e.message||e)},
  refreshRegistry(){context.registry=compileRegistry(context.config,luafields)},persist(){saveJSON=JSON.stringify(context.config);storage.set(configKey,saveJSON);return true},
  indexLua:async()=>{reindexed++},indexUnified:async()=>{},applyFilter:async()=>true,showLuaDiagnostics(){},status(s){context.lastStatus=s},
  validateConfig,flushSettingsGrid(){},copyConfig,migrateConfig,analysisActive,ANALYSIS_OPTIONS,settingsTab:'plugins',liveSocket:null,liveLoading:false,livePending:()=>false,captures:[],virtualDirty:false,
  setDecodeAs(){},refreshSelectors(){},syncColumns(){},profile:()=>context.config.profiles[0],download(name,content,type){assert.equal(name,'packetexplorer-settings.json');downloaded=JSON.parse(content)},renderSettings(){},
 };
 vm.runInNewContext(takeLine('function validateLuaFieldName(')+'\n'+compileSet+'\n'+activation+'\n'+save+'\n'+exportSettings+'\n'+importSettings,context);
 await context.activateCompiled([{...entries[0],code}]);
 assert.ok(context.luaIR,'Lua activation failed: '+$('luaStatus').textContent);assert.equal(context.busy,false);assert.equal(reindexed,1);
 assert.equal(context.config.knownLua[proto],'Protocol: '+proto);
 assert.equal(luafields.get(proto),'Protocol: '+proto);assert.equal(context.luaIR.protocols[0],proto);
 assert.ok(context.registry.known.has(proto));
 assert.doesNotThrow(()=>validateConfig(JSON.parse(saveJSON)),'actual activation output must be persistable');
 // Original shipped TCP message data, not just a synthetic Boolean marker.
 const d=context.luaIR.decode({id:6,proto:'tcp',sp:40000,dp:32142,stage:'pdu',bytes:new Uint8Array(Buffer.from(expected[0].pdu_hex,'hex')),detail:true,protocolPresence:true});
 assert.equal(d.values[proto],true);assert.equal(d.values[proto+'.txid'],1001);
 const fields=Object.fromEntries(Object.entries(d.values).map(([k,v])=>['pdu.'+k,v]));
 assert.equal(context.registry.compileView(proto)(fields),true);
 assert.equal(context.registry.compileView(proto+'.txid == 1001')(fields),true);
 assert.equal(context.registry.compileView('pdu.'+proto)(fields),true);
 assert.equal(context.registry.compileView(proto)({tcp:true}),false);
 profileWithFilters(context.draft,proto);
 // Opened Settings before activation: draft catalog is intentionally stale.
 assert.equal(context.draft.knownLua[proto],undefined);
 $('exportSettings').onclick();
 assert.equal($('settingsError').textContent,'');assert.equal(downloaded.knownLua[proto],'Protocol: '+proto);
 validateConfig(downloaded);assert.equal(downloaded.profiles[0].query,'filter.id.protocolOnly');
 await $('saveSettings').onclick();assert.equal($('settingsError').textContent,'');assert.equal(closed,true);
 assert.equal(context.config.knownLua[proto],'Protocol: '+proto);
 assert.equal(context.config.profiles[0].query,'filter.id.protocolOnly');
 // Same startup code, new page with no live compiler/catalog: must not fall
 // back to the default profile or silently discard user settings.
 const cold=vm.runInNewContext(boot+'\n({config,storageWarning})',{defaultConfig,localStorage:{getItem:k=>storage.get(k)},configKey,migrateConfig,validateConfig});
 assert.equal(cold.storageWarning,'');assert.deepEqual(JSON.parse(JSON.stringify(cold.config)),JSON.parse(saveJSON));
 const reg=validateConfig(cold.config);assert.ok(reg.known.has(proto));assert.equal(reg.compileView('filter.id.protocolOnly')(fields),true);
 // JSON import as Settings and as a workspace manifest use the same validator.
 const w={version:1,captures:[],config:copyConfig(downloaded),filter:proto,fileFilter:'',reference:null,selected:null,models:[],root:null,rules:[{name:'Application',expr:proto}],navigation:null};
 const ws=vm.runInNewContext(wsCode+'\nwsValidate',{migrateConfig,validateConfig,compileRegistry});
 assert.equal(ws(w,[]).config.knownLua[proto],'Protocol: '+proto);
 context.draft=defaultConfig();
 await $('settingsInput').onchange({target:{files:[{text:async()=>JSON.stringify(downloaded)}],value:'x'}});
 assert.match($('settingsError').textContent,/Import validated/);assert.equal(context.draft.knownLua[proto],'Protocol: '+proto);
 console.log('PASS '+proto+': real compiled activation, PDU values, Settings save/export/import, cold start and workspace restore validation');
}
// Actual registered Proto with no declared fields: must survive cold reload and
// remain discoverable for presence filters, regardless of other fields.
const treeOnly=psLuaCompile([{name:'presence.lua',code:`local p=Proto('RootOnly','Root-only') function p.dissector(tvb,pinfo,tree) if tvb:len()<2 then return 0 end tree:add(p,tvb()) return tvb:len() end DissectorTable.get('udp.port'):add(32480,p)`}]);
const c=defaultConfig();c.knownLua.RootOnly='Protocol: RootOnly';c.profiles[0].query='RootOnly';
assert.equal(Object.keys(treeOnly.fields).length,0);
const treeReg=validateConfig(JSON.parse(JSON.stringify(c)));
const m={id:1,proto:'udp',sp:40000,dp:32480,bytes:Uint8Array.of(1,2),protocolPresence:true};
assert.equal(treeReg.compileView('RootOnly')(treeOnly.decode(m).values),true);
assert.equal(treeReg.compileView('RootOnly')(treeOnly.decode({...m,bytes:Uint8Array.of(1)}).values),false);
// Keep ordinary fields namespaced. Reserved protocol names cannot bypass validation.
for(const [name,value] of [['NoNamespace','Ordinary field'],['NoNamespace','Protocol: other'],['tcp','Protocol: tcp'],['filter','Protocol: filter'],['reassembled','Protocol: reassembled'],['virtual','Protocol: virtual'],['js','Protocol: js'],['my-proto','Protocol: my-proto'],['99bad','Protocol: 99bad'],['constructor','Protocol: constructor'],['__proto__','Protocol: __proto__'],['NoNamespace',false],['NoNamespace',null]]){
 const x=defaultConfig();Object.defineProperty(x.knownLua,name,{value,enumerable:true});assert.throws(()=>validateConfig(x),/Invalid Lua field/,name);
}
// Legacy-compatible persisted markers, old namespaced field config, JS/Designer,
// and native TRDP compatibility retain the preexisting behavior.
const legacy=defaultConfig();Object.assign(legacy.knownLua,{'legacy':'Protocol: legacy','legacy.field':'Value','trdp.comid':'Legacy TRDP','js.other.status':'Decode status','custom.foo.matched':'Matched'});
const r=validateConfig(legacy);for(const field of ['legacy','legacy.field','trdp.comid','other','foo'])assert.ok(r.known.has(field),field);
assert.equal(r.compileView('legacy')({legacy:true}),true);
console.log('PASS tree-only accepted/rejected protocol with no fields; legacy catalog and namespaced fields; strict reserved/invalid bare field validation');
