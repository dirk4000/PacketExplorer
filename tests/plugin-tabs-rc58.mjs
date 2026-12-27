import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const panel=html.slice(html.indexOf('<section id="settingsPluginPanel"'),html.indexOf('<section id="settingsStoragePanel"'));
const ids=[...panel.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);assert.equal(ids.length,new Set(ids).size);
const sections=Object.fromEntries(['General','Status','Debug'].map(name=>[name,panel.match(new RegExp('<section class="pluginSubpanel" id="pluginPanel'+name+'"[^>]*>([\\s\\S]*?)</section>'))[1]]));
for(const [name,controls] of Object.entries({General:['pluginSearch','pluginList','loadLua','loadJs','loadXml','loadLuaModules','bundleImportSettings','bundleExportSettings','luaEngine','luaBudget','luaReload','wasmoonLocal','luaCode','luaPortEditor','stopLua'],Status:['pluginRegistration','pluginRoutes','luaDiagnostics','dissectorPerf','dissectorProfileEnabled','dissectorProfileExport'],Debug:['luaDebuggerOpen','pluginPrintEnabled','pluginPrintClear','pluginPrintSelected','pluginPrintText','luaInspect','pluginDebug','pluginDebugScan','pluginDebugExport','pluginDebugText','pluginRouteStats']})){
 for(const id of controls){assert.ok(sections[name].includes('id="'+id+'"'),name+': '+id);assert.equal(ids.filter(x=>x===id).length,1)}
}
const elems=new Map(),outer={scrollTop:99};let focused=null,registry=0,profile=0,print=0;
function $(id){if(!elems.has(id))elems.set(id,{id,hidden:false,open:false,tabIndex:0,attributes:{},setAttribute(k,v){this.attributes[k]=v},focus(){focused=id},closest(){return outer}});return elems.get(id)}
$('dissectorPerf').open=true;
const context={$: $,busy:false,renderDecoderRegistry(){registry++},renderDissectorProfile(){profile++},renderPluginPrintLog(){print++}};
const start=html.indexOf("const pluginSettingsTabs=['general','status','debug'];"),end=html.indexOf('function renderSettings(){',start);
assert.ok(start>0&&end>start);
vm.runInNewContext("let pluginSettingsTab='general';\n"+html.slice(start,end),context);
function visible(name){assert.equal($('pluginPanel'+name).hidden,false);assert.equal($('pluginTab'+name).attributes['aria-selected'],'true');assert.equal($('pluginTab'+name).tabIndex,0);for(const n of ['General','Status','Debug'].filter(x=>x!==name)){assert.equal($('pluginPanel'+n).hidden,true);assert.equal($('pluginTab'+n).attributes['aria-selected'],'false');assert.equal($('pluginTab'+n).tabIndex,-1)}}
$('pluginTabGeneral').onclick();visible('General');assert.equal(outer.scrollTop,0);
$('pluginTabStatus').onclick();visible('Status');assert.equal(registry,1);assert.equal(profile,1);
$('pluginTabDebug').onclick();visible('Debug');assert.equal(print,1);
function key(name,key,expected){let handled=false;$('pluginTab'+name).onkeydown({key,preventDefault(){handled=true}});assert.equal(handled,true);visible(expected);assert.equal(focused,'pluginTab'+expected)}
key('Debug','ArrowRight','General');key('General','ArrowLeft','Debug');key('Debug','Home','General');key('General','End','Debug');
context.busy=true;$('pluginTabStatus').onclick();visible('Status');assert.equal(registry,1);
assert.ok(html.includes("pluginSettingsTab='general';$('settingsSearch')"),'dialog reopen defaults to General');
console.log('PASS plugin settings: three independent tabs, no duplicated control IDs, expected control placement, click/focus/keyboard, scroll reset, busy-safe status, default General');
