import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml(),mod=html.split('<script type="module">')[1].split('</script>')[0];
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const line = (prefix) => productLine(mod, prefix);
const ui=new Map(),$=id=>{if(!ui.has(id))ui.set(id,{value:'',textContent:'',files:[],click(){this.clicked=true}});return ui.get(id)};
let reloads=0,changes=0,saves=0,resets=0,allowed=true;
const cx=vm.createContext({$,runtimeTrust:{js:"ask",wasmoon:"ask"},BASE_FIELDS,TRDP_LUA_COMPAT,busy:false,liveSocket:null,liveLoading:false,livePending:()=>false,PS_OFFLINE_BUILD:false,status(s){cx.lastStatus=s},confirm:()=>allowed,localStorage:{setItem(){saves++}},reloadPlugins:async()=>{reloads++},changePlugins:async()=>{changes++},resetWasmoonTest(){resets++},wasmoonFiles:null,wasmoonSource:'bundled'});
vm.runInContext(['function psRuntimeAllowed(', 'function psRuntimeConsent(', 'function pluginChangeAllowed(', 'let committedLuaEngine=', 'function validateLuaFieldName(', 'function validatePluginLimits(', "$('luaEngine').onchange=", "$('luaBudget').onchange=", "$('wasmoonLocal').onclick=", "$('wasmoonInput').onchange=", "$('wasmoonCDN').onclick=", "$('wasmoonBundled').onclick=", "$('activateLua').onclick=()=>", 'async function importBundle()'].map(line).join('\n'),cx);
for(const k of ['frame.len','js.foo.value','filter.x','virtual.x','trdp.data.x','trdp.xml.x'])assert.throws(()=>cx.validateLuaFieldName(k),/Reserved field/);
for(const k of ['trdp.comid','trdp.sequence','trdp.dataset_length','demo.bytes'])assert.doesNotThrow(()=>cx.validateLuaFieldName(k));
assert.equal((mod.match(/validateLuaFieldName\(k\)(?=[;}])/g)||[]).length,2,'both activation paths share validation');
const entry={id:'1',name:'ok.lua',code:'return {}',kind:'lua'};
assert.doesNotThrow(()=>cx.validatePluginLimits([entry]));
assert.throws(()=>cx.validatePluginLimits(Array(257).fill(entry)),/256/);
assert.throws(()=>cx.validatePluginLimits([{...entry,code:'x'.repeat(2097153)}]),/oversized/);
assert.throws(()=>cx.validatePluginLimits(Array(5).fill({...entry,code:'x'.repeat(2097152)})),/8 Mi/);
// The production restoration block validates before installing any persisted entries.
const restore=line('try{const p=JSON.parse(localStorage.getItem(pluginKey)');
for(const data of [[entry],Array(257).fill(entry),[{...entry,code:'x'.repeat(2097153)}]]){
 const c=vm.createContext({localStorage:{getItem:()=>JSON.stringify(data)},pluginKey:'plugins',plugins:[],pluginWarning:'',psRuntimeAllowed:()=>true,validatePluginLimits:cx.validatePluginLimits});
 vm.runInContext(restore,c);assert.equal(c.plugins.length,data.length===1&&data[0].code.length<2097153?1:0);if(!c.plugins.length)assert(c.pluginWarning);
}
$('luaEngine').value='wasm';await $('luaEngine').onchange();assert.equal(reloads,1);
allowed=false;await $('activateLua').onclick();assert.equal(changes,0);
allowed=true;await $('activateLua').onclick();assert.equal(changes,1);
for(const state of ['socket','loading','backlog','busy']){
 cx.liveSocket=state==='socket'?{}:null;cx.liveLoading=state==='loading';cx.livePending=()=>state==='backlog';cx.busy=state==='busy';
 $('luaEngine').value='ir';await $('luaEngine').onchange();assert.equal($('luaEngine').value,'wasm');
 $('luaBudget').value='262144';await $('luaBudget').onchange();assert.equal($('luaBudget').value,'32768');
 await $('wasmoonCDN').onclick();await $('wasmoonBundled').onclick();$('wasmoonLocal').onclick();await $('wasmoonInput').onchange();await $('activateLua').onclick();
 // No bundle side effects should be reached even with a pending bundle.
 cx.bundlePending={};cx.bundleBusy=false;await cx.importBundle();assert.equal(cx.bundleBusy,false);
 assert.equal(reloads,1);assert.equal(changes,1);assert.equal(saves,0);assert.equal(resets,0);assert.equal(cx.wasmoonSource,'bundled');assert(!$('wasmoonInput').clicked);
}
cx.liveSocket=null;cx.liveLoading=false;cx.livePending=()=>false;cx.busy=false;
$('luaEngine').value='ir';await $('luaEngine').onchange();assert.equal(reloads,2);
$('luaBudget').value='4096';await $('luaBudget').onchange();assert.equal(reloads,3);assert.equal(saves,1);
console.log('PASS production namespace validation, persisted source limits, trust consent and engine/budget/asset/bundle mutation guards during live capture, backlog and busy state');
