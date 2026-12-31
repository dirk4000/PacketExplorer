import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml(),core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const ctx=vm.createContext({console,TextDecoder,TextEncoder,performance,assert,setTimeout,clearTimeout});
vm.runInContext(core,ctx);
const app = grabProductText(html, "async function applyFilter(", "async function refreshLivePacketFilter(");
vm.runInContext(`
const config=defaultConfig(),profile=()=>config.profiles[0],fields=[{key:'js.x.id'},{key:'js.x.v'}],keys=new Map(fields.map(f=>[f.key,'test'])),registry=compileRegistry(config,keys);
const jsProject={active:new Map([['x',{sdus:true,fields}]])};
const input={value:'js.x.id == 1 && js.x.v == 1',className:''},$=id=>id==='filter'?input:{value:''};
const packets=[],unifiedRows=[],perfStats={},bitmapCache=new Map(),colorRules=[];let bitmapEpoch=0,bitmapBytes=0;
function bitmapPut(k,b){bitmapCache.set(k,b);bitmapBytes+=b.byteLength}
const make=(v)=>psEncodeSdus([{sdu:true,depth:0,text:'A',off:0,len:2},{depth:1,key:'js.x.id',value:1},{depth:1,key:'js.x.v',value:v},{sdu:true,depth:0,text:'B',off:2,len:2},{depth:1,key:'js.x.id',value:2},{depth:1,key:'js.x.v',value:1}]);
const good=make(1),bad=make(99);for(let i=0;i<10000;i++){packets.push({id:i+1,file:0,f:{'js.x.id':[1,2],'js.x.v':[i%2?1:99,1],[PS_SDU_JS]:i%2?good:bad,udp:true}})}
let view=[],activeFilter='',filterFn=null,filterGeneration=0,frameContext=null,page=0,selected=null,selectedMessage=null;const rebuildVirtuals=()=>{},rebuildDisplayed=()=>{},renderPage=()=>{},persist=()=>{},fmt=String,status=()=>{},storageWarning='',tick=()=>Promise.resolve();
`+app,ctx);
await vm.runInContext(`(async()=>{await applyFilter();assert.equal(view.length,5000);assert.equal(perfStats.filter.mode,'SDU scope');await applyFilter();assert.equal(view.length,5000);assert.equal(perfStats.filter.mode,'SDU bitmap (warm)');assert.equal(perfStats.filter.bitmap.hits,1);assert.equal(bitmapBytes,1252);
// Simulate model invalidation after changed decoded data.
packets[0].f[PS_SDU_JS]=good;bitmapCache.clear();bitmapBytes=0;bitmapEpoch++;await applyFilter();assert.equal(view.length,5001);assert.equal(perfStats.filter.mode,'SDU scope');
input.value='udp && js.x.id == 1 && js.x.v == 1';await applyFilter();await applyFilter();assert.equal(perfStats.filter.mode,'SDU scope');assert.equal(view.length,5001);
console.log('PASS RC108 production scoped bitmap: warm exact query, epoch invalidation, mixed query bypass and match parity')})()`,ctx)
