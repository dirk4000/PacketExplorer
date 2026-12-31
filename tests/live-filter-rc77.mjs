import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml();
const core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const ctx=vm.createContext({console,TextDecoder,TextEncoder,performance,assert,setTimeout,clearTimeout});
vm.runInContext(core,ctx);
const app=html.slice(html.indexOf('async function applyFilter('),html.indexOf('async function addCaptures('));
const env=`
const config=defaultConfig(),profile=()=>config.profiles[0],registry=compileRegistry(config,new Map());
const input={value:'tcp',className:'',selectionStart:2,selectionEnd:2},elements={filter:input,fileFilter:{value:''},frameContextBadge:{}},$=id=>elements[id];
const packets=[{id:1,file:0,f:{tcp:true,'tcp.srcport':80}},{id:2,file:0,f:{udp:true,'udp.srcport':123}}],packetFields=p=>p.f,perfStats={},bitmapCache=new Map(),bitmapBytes=0,colorRules=[];
let view=[],activeFilter='',filterFn=null,filterGeneration=0,frameContext=null,page=0,selected=null,selectedMessage=null,busy=false,liveLoading=false,errors=[],saved=0;
const rebuildVirtuals=()=>{},rebuildDisplayed=()=>{},candidates=()=>null,renderPage=()=>{},persist=()=>saved++,fmt=String,status=s=>{if(s.startsWith('Filter error'))errors.push(s)},storageWarning='',tick=()=>Promise.resolve();
`;
vm.runInContext(env+app,ctx);
await vm.runInContext(`(async()=>{
 await applyFilter();assert.equal(profile().query,'tcp');assert.deepEqual(view.map(x=>x.id),[1]);
 // Partial draft survives every refresh, with cursor and validation status unchanged.
 input.value='udp.srcport == ';input.className='';input.selectionStart=input.selectionEnd=15;
 packets.push({id:3,file:0,f:{tcp:true,'tcp.srcport':443}},{id:4,file:0,f:{udp:true,'udp.srcport':321}});
 for(let i=0;i<5;i++)assert.equal(await refreshLivePacketFilter(),true);
 assert.equal(input.value,'udp.srcport == ');assert.equal(input.selectionStart,15);assert.equal(input.selectionEnd,15);assert.equal(input.className,'');assert.equal(profile().query,'tcp');assert.deepEqual(view.map(x=>x.id),[1,3]);assert.equal(errors.length,0);
 // A syntactically valid but unapplied draft must not change the live view.
 input.value='udp';await refreshLivePacketFilter();assert.equal(input.value,'udp');assert.deepEqual(view.map(x=>x.id),[1,3]);assert.equal(profile().query,'tcp');
 // Apply during indexing: snapshot at click/Enter, last submitted query wins; later typing remains draft.
 busy=true;liveLoading=true;requestDisplayFilter();input.value='udp.srcport == 321';requestDisplayFilter();input.value='udp.srcport == ';
 await refreshLivePacketFilter();assert.equal(queuedDisplayFilter,'udp.srcport == 321');assert.equal(profile().query,'tcp');
 busy=false;await flushDisplayFilter();assert.equal(profile().query,'udp.srcport == 321');assert.deepEqual(view.map(x=>x.id),[4]);assert.equal(input.value,'udp.srcport == ');
 liveLoading=false;
 // Rejected explicit filter is never cleared; subsequent chunks still use the last valid filter.
 requestDisplayFilter();while(displayFilterRunning)await Promise.resolve();assert.equal(input.className,'invalid');assert.equal(input.value,'udp.srcport == ');assert.equal(profile().query,'udp.srcport == 321');
 await refreshLivePacketFilter();assert.equal(input.className,'invalid');assert.deepEqual(view.map(x=>x.id),[4]);
 // Reset during live append is also queued rather than discarded.
 busy=true;liveLoading=true;input.value='';requestDisplayFilter();busy=false;await flushDisplayFilter();assert.equal(profile().query,'');assert.deepEqual(view.map(x=>x.id),[1,2,3,4]);assert.equal(input.value,'');
 // Invalid persisted query fallback must not overwrite/commit the draft.
 profile().query='tcp.srcport ==';input.value='frame.len >';input.className='';await refreshLivePacketFilter();assert.equal(input.value,'frame.len >');assert.equal(profile().query,'tcp.srcport ==');assert.equal(view.length,4);
 console.log('PASS production live filter: invalid/valid drafts, unchanged caret, committed query, queued Enter/Apply/Reset, explicit error, fallback');
})()`,ctx);
assert.match(html,/if\(live\)\{await refreshLivePacketFilter\(!preserveView,true,[^}]+\)\}else if/);
assert.match(html,/liveChunkNo\+\+;await flushDisplayFilter\(\)/);
assert.match(html,/displayFilterRunning\|\|document\.querySelector/);
assert.match(html,/\$\((['"])apply\1\)\.onclick=\(\)=>\{hideSuggest\(\);requestDisplayFilter\(\);?\}/);
