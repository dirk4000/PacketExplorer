// Actual Wasmoon 1.16.0 UMD and real WebAssembly bytes. Browser-shaped Node VM
// adapter for importScripts, Blob URLs and message delivery, not a Lua mock.
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import crypto from 'node:crypto';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const get=id=>html.match(new RegExp('<script id="'+id+'"[^>]*>([\\s\\S]*?)<\\/script>'))[1];
const js=Buffer.from(get('wasmoonEmbeddedJS'),'base64'),wasm=Buffer.from(get('wasmoonEmbeddedWASM'),'base64');
assert.equal(crypto.createHash('sha256').update(js).digest('hex'),'dc2dcf019449008bb224370052473dc760db28b3ba14fc604e1ca3e8646af35d');
assert.equal(crypto.createHash('sha256').update(wasm).digest('hex'),'95f3f19ddb740125883bc41d5ec670cd0828e7b58c8bdad385323cbff497b55c');
assert(WebAssembly.validate(wasm));
let mode='ok',workers=0,terminated=0,nextURL=0;const blobs=new Map(),elements=new Map();
for(const id of ['luaWorker','wasmoonEmbeddedJS','wasmoonEmbeddedWASM'])elements.set(id,{textContent:get(id)});
elements.set('wasmoonTestStatus',{textContent:'',dataset:{}});
const $=id=>elements.get(id);
class BlobAdapter{constructor(parts,options){this.parts=parts;this.type=options.type} bytes(){return Buffer.concat(this.parts.map(x=>typeof x==='string'?Buffer.from(x):Buffer.from(x))) }}
class URLAdapter extends URL{static createObjectURL(blob){const url='blob:null/asset'+(++nextURL);blobs.set(url,blob);return url}static revokeObjectURL(url){blobs.delete(url)}}
class WorkerAdapter{
 constructor(u){workers++;const ctx=vm.createContext({console, location:{href:u},URL:URLAdapter,TextDecoder,TextEncoder,performance,setTimeout,clearTimeout,setInterval,clearInterval,atob,btoa,
   fetch:async url=>{if(mode==='badwasm')return new Response('bad wasm',{headers:{'Content-Type':'application/wasm'}});return new Response(blobs.get(url).bytes(),{headers:{'Content-Type':blobs.get(url).type}})},
   importScripts:url=>{if(mode==='blocked')throw Error('Network/CSP blocked');vm.runInContext(blobs.get(url).bytes().toString(),ctx)},postMessage:m=>queueMicrotask(()=>this.onmessage?.({data:structuredClone(m)}))});
  ctx.self=ctx;this.ctx=ctx;vm.runInContext(blobs.get(u).bytes().toString(),ctx);
 }
 postMessage(m){Promise.resolve(this.ctx.onmessage({data:structuredClone(m)})).catch(e=>this.onerror?.({message:e.message}))}
 terminate(){terminated++}
}
const start=html.indexOf("let wasmoonFiles=null,wasmoonSource='bundled';"),end=html.indexOf("$('activateLua').onclick=async",start);
const context=vm.createContext({$,Worker:WorkerAdapter,Blob:BlobAdapter,URL:URLAdapter,WebAssembly,atob,setTimeout,clearTimeout,console});
vm.runInContext(html.slice(start,end),context);
assert.equal(await context.runWasmoonSelfTest(),true,$('wasmoonTestStatus').textContent);assert.equal($('wasmoonTestStatus').dataset.state,'pass');assert.equal(blobs.size,0);assert.equal(workers,terminated);
mode='blocked';assert.equal(await context.runWasmoonSelfTest(),false);assert.match($('wasmoonTestStatus').textContent,/JavaScript load.*blocked/i);assert.equal(blobs.size,0);assert.equal(workers,terminated);
mode='ok';assert.equal(await context.runWasmoonSelfTest(),true);
assert.throws(()=>context.verifyWasmoonProbe({},{}),/unexpected/);
// RC138: the local file path uses exactly the same probe as the bundled one.
// Exercise authentic local assets and deliberately fake assets in the production controller.
Object.assign(context,{localJS:js,localWASM:wasm,fakeJS:Buffer.from("self.wasmoon={LuaFactory:class{async createEngine(){return {global:{set(){},get(){return ()=>({})}},async doString(){}}}}};")});
vm.runInContext("wasmoonSource='local';wasmoonFiles={js:localJS,wasm:localWASM}",context);
assert.equal(await context.runWasmoonSelfTest(),true,$('wasmoonTestStatus').textContent);assert.match($('wasmoonTestStatus').textContent,/PASS.*local/);
vm.runInContext("wasmoonFiles={js:fakeJS,wasm:localWASM}",context);
assert.equal(await context.runWasmoonSelfTest(),false);assert.match($('wasmoonTestStatus').textContent,/FAIL.*local/);assert.equal(blobs.size,0);assert.equal(workers,terminated);
vm.runInContext("wasmoonFiles={js:localJS,wasm:localWASM}",context);
assert.equal(await context.runWasmoonSelfTest(),true);assert.equal(blobs.size,0);assert.equal(workers,terminated);
vm.runInContext("wasmoonSource='bundled';wasmoonFiles=null",context);
console.log('PASS RC138 real local assets, rejected fake runtime, successful retry and cleanup');
// actual worker + actual telemetry.pcap UDP payloads, with capture-order checks
const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
const call=(kind,id,args)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id,...args})});
const init=await call('init',1,{code:fs.readFileSync(new URL('../examples/plugins/telemetry.lua',import.meta.url),'utf8'),assets:{js:jurl,wasm:burl}});assert(init.ports.udp.includes(32000));assert(init.ports.tcp.includes(32000));
const pcap=fs.readFileSync(new URL('../examples/plugins/telemetry.pcap',import.meta.url));let packets=[];
for(let off=24;off<pcap.length;){const n=pcap.readUInt32LE(off+8),p=pcap.subarray(off+16,off+16+n),hlen=(p[14]&15)*4,ud=14+hlen;assert.equal(p[23],17);const len=p.readUInt16BE(ud+4);packets.push({id:packets.length+1,proto:'udp',sp:p.readUInt16BE(ud),dp:p.readUInt16BE(ud+2),hex:p.subarray(ud+8,ud+len).toString('hex'),detail:true});off+=16+n}
const batch=await call('batch',2,{packets});assert.deepEqual(batch.result.map(r=>r.values['psdemo.seq']??null),[100,101,102,103,104,105,106,null,108,109]);assert.equal(batch.result[0].values['psdemo.value'],10);assert.equal(batch.result[7].values['psdemo.short'],'Expected at least 8 bytes');assert(batch.result[0].details.some(x=>x.key==='psdemo.seq'&&x.off===2&&x.len===2));const sduInit=await call('init',3,{code:fs.readFileSync(new URL('../examples/plugins/sdu-demo.lua',import.meta.url),'utf8'),assets:{js:jurl,wasm:burl}});assert(sduInit.ports.udp.includes(32108));const sduBatch=await call('batch',4,{packets:[{id:1,proto:'udp',sp:22222,dp:32108,hex:'0701630201',detail:true}]});assert(!sduBatch.result[0].error,sduBatch.result[0].error);
const scopeContext=vm.createContext({TextDecoder,TextEncoder,Uint8Array,DataView,ArrayBuffer,console,items:sduBatch.result[0].details});vm.runInContext(get('core'),scopeContext);const sduScopes=vm.runInContext('psTreeSduScopes(items)',scopeContext);assert.equal(sduScopes.length,2,JSON.stringify(sduBatch.result[0].details));assert.equal(sduScopes[0].fields['sdulua.id'],1);assert.equal(sduScopes[0].fields['sdulua.value'],99);assert.equal(sduScopes[1].fields['sdulua.value'],1);assert.equal(sduScopes[1].fields['sdulua.parent'],7);console.log('PASS RC107 actual Wasmoon nested SDU tree');
w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u);
console.log('PASS real Wasmoon/Lua 5.4 WASM, embedded assets SHA-256, runtime self-test, blocked JavaScript diagnosis, retry, real telemetry PCAP (10 frames), byte offsets and malformed short packet, worker cleanup');
// Exercise the actual dropdown/reload controller, while isolating unrelated XML,
// JS, capture UI state and the actual browser DOM. Probe still uses real Wasmoon.
for(const id of ['luaDiagnostics','luaEngine','luaStatus','luaInspect','luaCode','luaBudget'])elements.set(id,{textContent:'',value:'',dataset:{}});
$('luaEngine').value='wasm';let stops=0,active=0,compiled=0,renders=0,receivedProject=null;
Object.assign(context,{psRuntimeConsent:()=>true,psRuntimeAllowed:()=>true,PS_OFFLINE_BUILD:false,busy:false,plugins:[],selected:null,luaIR:null,xmlProject:null,config:{knownLua:{}},jsProject:{active:new Map(),issues:new Map()},luaCompileIssues:new Map(),luaActiveFiles:new Set(),
 invalidatePluginDebug(){},setBusy(v){context.busy=v},compileXmlProjects(){return {catalog:new Map(),telegrams:new Map()}},indexXml:async()=>{},activateJs:async()=>{},refreshRegistry(){},persist(){},stopRuntime:async()=>{stops++},activateRuntime:async entries=>{active++;receivedProject=entries},activateCompiled:async()=>{compiled++},renderPlugins(){renders++},liveSocket:null,liveLoading:false,livePending:()=>false,status(){},showLuaDiagnostics(t){$('luaDiagnostics').textContent=t},confirm:()=>true});
const reloadStart=html.indexOf('function usesWasmoonUnsupportedFraming('),reloadEnd=html.indexOf('function validatePluginLimits',reloadStart),changeStart=html.indexOf("$('luaEngine').onchange=async"),changeEnd=html.indexOf("\n",changeStart);
vm.runInContext(html.slice(reloadStart,reloadEnd)+'\n'+html.slice(changeStart,changeEnd),context);
await $('luaEngine').onchange();assert.equal($('wasmoonTestStatus').dataset.state,'pass');assert.equal(stops,1);assert.equal(active,0);assert.equal(context.busy,false);
context.plugins=[{kind:'lua',enabled:true,module:false,name:'main.lua',code:'-- sample'},{kind:'lua',enabled:true,module:true,name:'alarming/operational.lua',code:'return {}'},{kind:'lua',enabled:false,module:true,name:'unused.lua',code:'return {}'}];$('luaCode').value='editor draft';await $('luaEngine').onchange();assert.equal(active,1);assert.equal(receivedProject.length,2);assert.equal(receivedProject[1].name,'alarming/operational.lua');assert.equal(receivedProject[1].module,true);assert.equal($('luaCode').value,'editor draft');
mode='blocked';await $('luaEngine').onchange();assert.equal($('wasmoonTestStatus').dataset.state,'fail');assert.equal(stops,2);assert.equal(active,1);assert.match($('luaDiagnostics').textContent,/JavaScript load/);assert.equal(context.busy,false);
$('luaEngine').value='ir';await $('luaEngine').onchange();assert.equal(compiled,1);assert.equal(context.busy,false);assert.equal(blobs.size,0);assert.equal(workers,terminated);
console.log('PASS actual Lua engine dropdown/reload: no-plugin probe, plugin activation gating, error cleanup and explicit return to IR (DOM/controller adapter)');
// RC96 regression: select a real TCP desegmenting plugin through the actual reload
// controller, then run that exact selected project against the bundled runtime.
const nativeTcp=`local p=Proto('rc96tcp','TCP')
local v=ProtoField.uint8('rc96tcp.value','Value');p.fields={v}
function p.dissector(b,i,t)
 if b:len()<2 then i.desegment_len=2-b:len(); return end
 t:add(v,b(1,1))
end
DissectorTable.get('tcp.port'):add(32006,p)`;
context.plugins=[{name:'native-tcp.lua',kind:'lua',code:nativeTcp,module:false,enabled:true}];
mode='ok';const before=active,oldStops=stops; 
$('luaEngine').value='wasm';await $('luaEngine').onchange();
assert.equal(active,before+1);assert.equal(stops,oldStops);assert.equal(receivedProject[0].code,nativeTcp);
const tcpURL=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),tcpWorker=new WorkerAdapter(tcpURL);
const tcpJS=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),tcpWasm=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
const tcpRpc=(kind,id,args)=>new Promise((resolve,reject)=>{tcpWorker.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);tcpWorker.onerror=e=>reject(Error(e.message));tcpWorker.postMessage({kind,id,...args})});
try{
 const init=await tcpRpc('init',1,{projectEntries:receivedProject,assets:{js:tcpJS,wasm:tcpWasm}});
 assert.deepEqual(init.tcpFraming,[{port:32006,protocol:'rc96tcp'}]);
 const full=await tcpRpc('batch',2,{packets:[{id:1,proto:'tcp',sp:1,dp:32006,hex:'012a',stage:'pdu',detail:true}]});
 assert.equal(full.result[0].values['rc96tcp.value'],42);assert(full.result[0].details.some(x=>x.key==='rc96tcp.value'&&x.off===1&&x.len===1));
}finally{tcpWorker.terminate();for(const u of [tcpURL,tcpJS,tcpWasm])URLAdapter.revokeObjectURL(u)}
context.plugins.push({name:'framing.lua',kind:'lua',code:'p.packetscope_fragment = f',module:true,enabled:true});
await context.reloadPlugins();assert.equal(active,before+1);assert.equal(stops,oldStops+1);assert.match($('luaDiagnostics').textContent,/custom PacketExplorer framing/);
context.liveSocket={};$('luaEngine').value='ir';await $('luaEngine').onchange();assert.equal($('luaEngine').value,'wasm');assert.equal(compiled,1);await context.reloadPlugins();assert.equal(stops,oldStops+1);
context.liveSocket=null;context.plugins=[];$('luaEngine').value='ir';await $('luaEngine').onchange();assert.equal($('luaEngine').value,'ir');assert.equal(blobs.size,0);assert.equal(workers,terminated);
console.log('PASS RC96 native TCP activation through actual engine controller and real selected Wasmoon project, custom framing rejection, live-engine switch guard and cleanup');

// Real Lua debug.sethook trace in an independent worker (RC71).
mode='ok';
const u2=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w2=new WorkerAdapter(u2);
const j2=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),b2=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
const rpc2=(kind,id,args)=>new Promise((resolve,reject)=>{w2.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w2.onerror=e=>reject(Error(e.message));w2.postMessage({kind,id,...args})});
const code=`local p=Proto('wasmdebug','Debug')
local f=ProtoField.uint16('wasmdebug.value','Value')
local adjustment=3
local function helper(n)
 local q=n+adjustment
 return q
end
function p.dissector(buf,pinfo,tree)
 local n=buf(0,2):uint()
 local val=helper(n)
 tree:add(f,buf(0,2),val)
end
DissectorTable.get('udp.port'):add(32001,p)`;
await rpc2('init',1,{debugEntries:[{name:'debug.lua',code}],assets:{js:j2,wasm:b2}});
const tr=await rpc2('batch',2,{packets:[{id:1,proto:'udp',sp:1,dp:32001,hex:'1234',detail:true}],trace:true});
assert.equal(tr.result[0].error,undefined,JSON.stringify(tr.result));
assert.equal(tr.result[0].values['wasmdebug.value'],4663);
assert(tr.tracePoints.length>3,JSON.stringify(tr));assert(tr.tracePoints.every(p=>p.file==='debug.lua'&&p.line>=1&&p.line<=13));
assert(tr.tracePoints.some(p=>p.stack.length===2&&p.vars.some(v=>v.name==='n'&&v.value==='4660')&&p.vars.some(v=>v.name==='adjustment'&&v.value==='3')));
assert(tr.tracePoints.some(p=>p.vars.some(v=>v.name==='buf'&&v.memory?.buffer===0&&v.memory.len===2)));
console.log('PASS real Wasmoon debug.sethook, exact plugin source lines, locals, upvalues, call stack, decode result');
w2.terminate();for(const u of [u2,j2,b2])URLAdapter.revokeObjectURL(u);
for(const id of ['core','jsDissectorCore'])elements.set(id,{textContent:get(id)});
context.hex2=Array.from({length:256},(_,i)=>i.toString(16).padStart(2,'0'));
const replayStart=html.indexOf('async function pluginDebugReplay('),replayEnd=html.indexOf('async function luaDebuggerOpen(',replayStart);
vm.runInContext(html.slice(replayStart,replayEnd),context);
const selected={id:1,proto:'udp',sp:1,dp:32001,bytes:Uint8Array.of(0x12,0x34),stage:'packet'};
const actual=await context.pluginDebugReplay('wasm',[{name:'debug.lua',code}],selected);assert.equal(actual.result.values['wasmdebug.value'],4663);assert(actual.points.length>3);assert.equal(actual.buffers[0].length,2);
const jsSource=fs.readFileSync(new URL('../examples/js/power-debug.js',import.meta.url),'utf8');
const actualJS=await context.pluginDebugReplay('js',[{name:'power-debug.js',code:jsSource}],{...selected,dp:32000,bytes:Uint8Array.of(1,1,0,100,0,0,32,65)});
assert.equal(actualJS.points.length,2);assert.equal(actualJS.result.values['js.powerdebug.sequence'],100);assert.equal(blobs.size,0);assert.equal(workers,terminated);
console.log('PASS production isolated replay controller, actual Wasmoon and JavaScript worker adapters, returned memory and cleanup');
const longLua=`local p=Proto('wasmlong','Limit')
local f=ProtoField.uint16('wasmlong.value','Value')
function p.dissector(buf,pinfo,tree)
 local n=0
 for i=1,1500 do
  n=n+1
 end
 tree:add(f,buf(0,2),n)
end
DissectorTable.get('udp.port'):add(32001,p)`;
const limited=await context.pluginDebugReplay('wasm',[{name:'limit.lua',code:longLua}],selected);
assert.equal(limited.truncated,true);assert.equal(limited.points.length,1024);assert.equal(limited.result.values['wasmlong.value'],1500);
console.log('PASS real Wasmoon trace cap preserves normal decode result');
const legacyBytes=fs.readFileSync(new URL('../examples/plugins/legacy-bytes.lua',import.meta.url),'utf8');
const rawBytesReplay=await context.pluginDebugReplay('wasm',[{name:'legacy-bytes.lua',code:legacyBytes}],{...selected,dp:32457,bytes:Uint8Array.of(0,0xab,0xff)});
assert.equal(rawBytesReplay.result.values['legacybytes.payload'],'abff');
assert.equal(rawBytesReplay.result.values['legacybytes.raw'],'00abff');
assert.equal(rawBytesReplay.result.values['legacybytes.explicit'],'abff');
const bwurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),bw=new WorkerAdapter(bwurl);
const bjurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),bburl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
const bcall=(kind,id,args)=>new Promise((resolve,reject)=>{bw.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);bw.onerror=e=>reject(Error(e.message));bw.postMessage({kind,id,...args})});
await bcall('init',1,{code:legacyBytes,assets:{js:bjurl,wasm:bburl}});
const bbatch=await bcall('batch',2,{packets:[{id:1,proto:'udp',sp:40000,dp:32457,hex:'00abff',detail:true}]});
for(const [field,off,len] of [['payload',1,2],['raw',0,3],['explicit',1,2]]){
 const row=bbatch.result[0].details?.find(x=>x.key==='legacybytes.'+field);assert(row,field);assert.equal(row.off,off);assert.equal(row.len,len);
}
bw.terminate();for(const u of [bwurl,bjurl,bburl])URLAdapter.revokeObjectURL(u);
console.log('PASS real Wasmoon legacy ProtoField.bytes, ProtoField.new(ftypes.BYTES), display bases, ByteArray and byte ranges');
// RC79 native-field extraction and additional ProtoField constructors on real Wasmoon.
{
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 const rpc=(kind,id,args)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id,...args})});
 const source=fs.readFileSync(new URL('../examples/plugins/field-extract.lua',import.meta.url),'utf8')+`
local more=Proto("moretypes","Types")
local f=ProtoField.ipv6("moretypes.address","IPv6")
local c=ProtoField.char("moretypes.char","Char")
local r=ProtoField.new("Frame","moretypes.frame",ftypes.FRAMENUM,frametype.ACK,base.NONE)
local g=ProtoField.guid("moretypes.guid","GUID")
more.fields={f,c,r,g}
function more.dissector(tvb,pinfo,tree)
 tree:add(f,tvb(0,16))
 tree:add(c,tvb(16,1))
 tree:add(r,tvb(17,4))
 tree:add_le(g,tvb(21,16))
end
DissectorTable.get("udp.port"):add(32001,more)
`;
 const init=await rpc('init',1,{code:source,assets:{js:jurl,wasm:burl}});assert.deepEqual(init.extractors,['udp.dstport','ip.src','ip.addr','tcp.dstport']);
 const meta={id:12,proto:'udp',sp:1500,dp:32000,hex:'1234',stage:'packet',detail:true},nativeFields={'udp.dstport':32000,'ip.src':'192.168.0.1','ip.addr':['192.168.0.1','192.168.0.2']};
 const b=await rpc('batch',2,{packets:[{...meta,nativeFields},meta,{...meta,nativeFields,stage:'datagram'},{...meta,dp:32001,hex:'20010db8000000000000000000000001410000002a00112233445566778899aabbccddeeff'}]});
 for(const item of b.result)assert.equal(item.error,undefined,JSON.stringify(item));
 assert.equal(b.result[0].values['fielddemo.port'],32000);
 assert.equal(b.result[0].values['fielddemo.endpoints'],'192.168.0.1 -> 192.168.0.2');
 assert.equal(b.result[0].values['fielddemo.no_tcp'],true);
 assert(b.result[0].details.filter(x=>x.key).every(x=>x.off===-1&&x.len===0&&x.generated));
 assert.equal(b.result[1].values['fielddemo.port'],undefined);
 assert.equal(b.result[2].values['fielddemo.port'],undefined);
 assert.equal(b.result[3].values['moretypes.address'],'2001:db8::1');
 assert.equal(b.result[3].values['moretypes.char'],65);
 assert.equal(b.result[3].values['moretypes.frame'],42);assert.equal(b.result[3].values['moretypes.guid'],'33221100-5544-7766-8899-aabbccddeeff');
 w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u);
 console.log('PASS actual Wasmoon Field.new/FieldInfo, multi-return native header values, generated range behavior, packet context isolation, IPv6/CHAR and framenum');
}
// RC80 real Wasmoon project loader: nested folders, Lua package cache,
// dependency tracking, source-level replay, missing/duplicate/cyclic modules.
{
 const root=new URL('../examples/plugins/folder-wasmoon-demo/',import.meta.url);
 const entries=['main.lua','alarming/operational/init.lua','alarming/binary.lua'].map((name,i)=>({name,code:fs.readFileSync(new URL(name,root),'utf8'),module:i!==0}));
 const project=async(args,fn)=>{
  const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
  const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
  let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
  try{const init=await rpc('init',{...args,assets:{js:jurl,wasm:burl}});return await fn(init,rpc)}
  finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
 };
 const unused={name:'unused.lua',module:true,code:'error("Unused module must not execute")'};
 await project({projectEntries:[...entries,unused]},async(init,rpc)=>{
  assert.deepEqual(new Set(init.activeFiles),new Set(entries.map(e=>e.name)));assert.deepEqual(init.loadedModules,['alarming.binary','alarming.operational']);
  assert.deepEqual(init.dependencies,[{name:'main.lua',requires:['alarming.operational']},{name:'alarming/operational/init.lua',requires:['alarming.binary']}]);
  const b=await rpc('batch',{packets});assert.deepEqual(b.result.map(r=>r.values['psdemo.seq']??null),[100,101,102,103,104,105,106,null,108,109]);assert.equal(b.result[0].values.info,'Telemetry sequence 100');assert(b.result[0].details.some(x=>x.key==='psdemo.seq'&&x.off===2&&x.len===2));
 });
 // Slash module filename and dotted alias normalize equivalently. Source names remain original.
 const direct=[entries[0],{...entries[1],name:'alarming/operational.lua'},entries[2]];
 await project({debugEntries:direct},async(init,rpc)=>{
  const b=await rpc('batch',{packets:[packets[0]],trace:true});assert.equal(b.result[0].values['psdemo.seq'],100);
  assert(b.tracePoints.some(p=>p.file==='alarming/operational.lua'));assert(b.tracePoints.some(p=>p.file==='alarming/binary.lua'&&p.stack.some(f=>f.file==='main.lua')));
 });
 const initError=async(entries,re)=>assert.rejects(project({projectEntries:entries},()=>{}),re);
 await initError(entries.slice(0,2),/Missing Lua module alarming.binary/);
 await initError([...entries,{...entries[1],name:'alarming.operational.lua'}],/Duplicate Lua module alarming.operational/);
 await initError([entries[0],{...entries[1],code:'return require("alarming.binary")'},{...entries[2],code:'return require("alarming.operational")'}],/Cyclic require/);
 await initError([...entries,{name:'math.lua',module:true,code:'return {}'}],/Reserved or duplicate Lua module math/);
 await initError([...entries,{name:'../bad.lua',module:true,code:'return {}'}],/Invalid Lua project file/);
 await initError([entries[0],{...entries[1],code:'return false'},entries[2]],/must not export false/);
 const lateSource=entries[0].code.replace('local binary = require("alarming.operational")\nlocal same = require("alarming.operational")','').replace(' if binary ~= same then return 0 end -- require must return the same cached table',' local binary = require("alarming.operational")');
 await project({projectEntries:[{...entries[0],code:lateSource},...entries.slice(1)]},async(init,rpc)=>{
  assert.deepEqual(init.loadedModules,[]);const b=await rpc('batch',{packets:[packets[0]]});assert.match(b.result[0].error,/must be loaded during plugin initialization/);
 });
 // Native Lua nil-return module is cached as true (not executed again).
 const cacheFile={name:'cache.lua',module:true,code:'assert(not _G.ps_cache_init); _G.ps_cache_init=true'};
 await project({projectEntries:[{...entries[0],code:'assert(require("cache")==true); assert(require("cache")==true)\n'+entries[0].code},...entries.slice(1),cacheFile]},async(init,rpc)=>assert(init.loadedModules.includes('cache')));
 console.log('PASS actual Wasmoon local project: folder/init.lua and slash module paths, nested dependency, cached object identity and nil export, unused module, 10-frame PCAP parity, module source/call stack, missing/duplicate/cyclic/reserved/path/false/late-load errors');
}
{
 const source=fs.readFileSync(new URL('../examples/plugins/time-fields.lua',import.meta.url),'utf8');
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  await rpc('init',{debugEntries:[{name:'time-fields.lua',code:source}],assets:{js:jurl,wasm:burl}});
  const bytes=Buffer.alloc(20);bytes.writeUInt32BE(1700000000);bytes.writeUInt32BE(123456789,4);bytes.writeUInt32LE(1700000000,8);bytes.writeUInt32LE(123456788,12);bytes.writeUInt32BE(42,16);
  const pkt={id:1,proto:'udp',sp:12345,dp:32090,hex:bytes.toString('hex'),detail:true};const r=await rpc('batch',{packets:[pkt],trace:true});
  assert.equal(r.result[0].error,undefined);assert.deepEqual(r.result[0].values,{timedemo:true,'timedemo.epoch':'1700000000.123456789','timedemo.delta':'-0.000000001','timedemo.le':'1700000000.123456788','timedemo.generated':'-0.000000001','timedemo.seconds':'42.000000000'});
  assert(r.tracePoints.some(p=>p.vars.some(v=>v.name==='diff'&&v.type==='NSTime'&&v.value==='-0.000000001')));
  assert(r.result[0].details.some(x=>x.key==='timedemo.epoch'&&x.off===0&&x.len===8));assert(r.result[0].details.some(x=>x.key==='timedemo.generated'&&x.off===-1&&x.generated));
  bytes.writeUInt32BE(1e9,4);const bad=await rpc('batch',{packets:[{...pkt,hex:bytes.toString('hex')}]});assert.match(bad.result[0].error,/nanoseconds out of range/);
  console.log('PASS actual Wasmoon NSTime exact epoch, negative nanosecond arithmetic, mutation, comparison, endian, generated field, and malformed timestamp');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
{
 const source=fs.readFileSync(new URL('../examples/plugins/address-fields.lua',import.meta.url),'utf8');
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  await rpc('init',{debugEntries:[{name:'address-fields.lua',code:source}],assets:{js:jurl,wasm:burl}});
  const pkt={id:1,proto:'udp',sp:12345,dp:32091,hex:'c0a8000120010db80000000000000000000000010200000000010100a8c0',src:'192.168.0.1',dst:'192.168.0.2',dlSrc:'02:00:00:00:00:01',dlDst:'02:00:00:00:00:02',nativeFields:{'ip.src':'192.168.0.1'},detail:true};const r=await rpc('batch',{packets:[pkt],trace:true});
  assert.equal(r.result[0].error,undefined);assert.deepEqual(r.result[0].values,{addressdemo:true,'addressdemo.ip':'192.168.0.1','addressdemo.ip6':'2001:db8::1','addressdemo.mac':'02:00:00:00:00:01','addressdemo.source':'192.168.0.1','addressdemo.link':'02:00:00:00:00:01','addressdemo.same':true});
  assert(r.tracePoints.some(p=>p.vars.some(v=>v.name==='ip6'&&v.type==='Address'&&v.value==='2001:db8::1')));
  assert(r.result[0].details.some(x=>x.key==='addressdemo.ip6'&&x.off===4&&x.len===16));
  const missing=await rpc('batch',{packets:[{...pkt,dlSrc:undefined}]});assert.equal(missing.result[0].values['addressdemo.same'],false);
  console.log('PASS actual Wasmoon Address constructors, pinfo network/data-link, native FieldInfo, byte order, exact byte ranges, Watch, missing link');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
{
 const source=fs.readFileSync(new URL('../examples/plugins/wide-integers.lua',import.meta.url),'utf8');
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  await rpc('init',{debugEntries:[{name:'wide-integers.lua',code:source}],assets:{js:jurl,wasm:burl}});
  const pkt={id:1,proto:'udp',sp:12345,dp:32092,hex:'00200000000000010000000000000080',detail:true};const r=await rpc('batch',{packets:[pkt],trace:true});
  assert.equal(r.result[0].error,undefined);assert.deepEqual(r.result[0].values,{wideint:true,'wideint.unsigned':'9007199254740993','wideint.signed':'-9223372036854775808','wideint.next':'9007199254740994','wideint.quotient':'6148914691236517205','wideint.remainder':'1','wideint.division':'-2','wideint.mask':'9007199254740992','wideint.high':'2097152','wideint.sign':'-8','wideint.check':true});
  assert(r.tracePoints.some(p=>p.vars.some(v=>v.name==='a'&&v.type==='UInt64'&&v.value==='9007199254740993')));
  assert(r.result[0].details.some(x=>x.key==='wideint.unsigned'&&x.off===0&&x.len===8&&x.value==='9007199254740993'));
  console.log('PASS actual Wasmoon UInt64/Int64 exact arithmetic, signed and unsigned wrap, shifts, powers, masked ProtoFields, binary codec and Watch');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
{
 const {arithmeticCode,vectors}=await import('./wide-vectors-rc83.mjs');const v=vectors();
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  await rpc('init',{code:arithmeticCode,assets:{js:jurl,wasm:burl}});
  const packets=v.map((x,i)=>({id:i+1,proto:'udp',sp:12345,dp:32093,hex:x.bytes.toString('hex')}));
  for(let off=0;off<packets.length;off+=64){const r=await rpc('batch',{packets:packets.slice(off,off+64)});for(let i=0;i<r.result.length;i++){assert.equal(r.result[i].error,undefined);assert.deepEqual(r.result[i].values,{widevec:true,...v[off+i].expected})}}
  const bad=await rpc('batch',{packets:[{...packets[0],hex:'00000000000000000000000000000000'}]});assert.match(bad.result[0].error,/division by zero/);
  console.log('PASS actual Wasmoon 290 deterministic signed/unsigned arithmetic vectors, division-by-zero');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
{
 const source=fs.readFileSync(new URL('../examples/plugins/packet-comments.lua',import.meta.url),'utf8');
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  await rpc('init',{code:source,assets:{js:jurl,wasm:burl}});
  const pkt={id:1,proto:'udp',sp:12345,dp:32000,hex:'0000006400000000',detail:true};
  let r=await rpc('batch',{packets:[pkt,{...pkt,id:2,hex:'0000'},{...pkt,id:3,stage:'pdu'}]});
  assert.equal(r.result[0].error,undefined);assert.equal(r.result[0].values['frame.plugin_comment.lua'],'Telemetry sequence 100');
  assert.equal(r.result[1].values['frame.plugin_comment.lua'],'Malformed telemetry');
  assert.deepEqual(r.result[1].details.find(d=>d.key==='commentdemo.short').expert,{group:'MALFORMED',severity:'WARN'});
  assert.deepEqual(r.result[1].experts,[{protocol:'commentdemo',key:'commentdemo.short',message:'Expected at least 8 bytes',group:'MALFORMED',severity:'WARN'}]);
  const noDetail=await rpc('batch',{packets:[{...pkt,hex:'0000',detail:false},{...pkt,hex:'0000',stage:'pdu'}]});assert.deepEqual(noDetail.result[0].experts,r.result[1].experts);assert.equal(noDetail.result[1].experts,undefined);
  assert.equal(r.result[2].values['frame.plugin_comment.lua'],undefined);
  await rpc('init',{code:source.replace("pinfo:add_packet_comment('Telemetry sequence '..buf(2,2):uint())","pinfo:add_packet_comment('discard'); return 0"),assets:{js:jurl,wasm:burl}});
  r=await rpc('batch',{packets:[pkt]});assert.equal(r.result[0].values['frame.plugin_comment.lua'],undefined);
  await rpc('init',{code:source.replace("pinfo:add_packet_comment('Malformed telemetry')\n  return","pinfo:add_packet_comment('Malformed telemetry')\n  return 0"),assets:{js:jurl,wasm:burl}});
  r=await rpc('batch',{packets:[{...pkt,hex:'0000'}]});assert.equal(r.result[0].experts,undefined);
  console.log('PASS actual Wasmoon packet comments, expert group/severity, stage guard and rejected packet rollback');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
{
 const source=fs.readFileSync(new URL('../examples/plugins/packet-fields.lua',import.meta.url),'utf8');
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  await rpc('init',{debugEntries:[{name:'packet-fields.lua',code:source}],assets:{js:jurl,wasm:burl}});
  const capture=fs.readFileSync(new URL('../examples/plugins/packet-fields.pcap',import.meta.url));let packets=[];
  for(let off=24;off<capture.length;){const n=capture.readUInt32LE(off+8),raw=capture.subarray(off+16,off+16+n);packets.push({id:packets.length+1,proto:'udp',sp:12345,dp:32094,hex:raw.subarray(42).toString('hex'),detail:true});off+=16+n}
  const batch=await rpc('batch',{packets,trace:true}),r=batch.result[0];assert.equal(r.error,undefined,r.error);
  assert.deepEqual(r.values,{packetfields:true,'packetfields.oid':'1.3.6.1.4.1.311','packetfields.raw':'2b060104018237','packetfields.relative':'128.3','packetfields.relative_raw':'810003','packetfields.eui':'00:11:22:33:44:55:66:77','packetfields.eui_le':'77:66:55:44:33:22:11:00','packetfields.data':'aabbcc','packetfields.data_le':'1234','packetfields.value':'aabbcc','packetfields.text':'OK','packetfields.textnext':30,'packetfields.hex':'deadbeef','packetfields.next':47});
  for(const [key,off,len] of [['oid',0,7],['relative',7,3],['eui',10,8],['eui_le',10,8],['data',18,5],['data_le',23,4],['text',27,3],['hex',36,11]]){const d=r.details.find(d=>d.key==='packetfields.'+key);assert.deepEqual([d.off,d.len],[off,len],key);assert.equal(d.value,r.values['packetfields.'+key])}
  assert.match(batch.result[1].error,/truncated payload/);assert.match(batch.result[2].error,/Malformed OID/);assert.equal(batch.result[3].error,undefined);assert.equal(batch.result[3].values['packetfields.hex'],undefined);
  const nodetail=await rpc('batch',{packets:[{...packets[0],detail:false}]});assert.deepEqual(nodetail.result[0].values,r.values);
  const childCode=`local p=Proto('sub','Sub') local f=ProtoField.uint_bytes('sub.data','Bytes') local n=ProtoField.uint16('sub.next','Next') local o=ProtoField.uint16('sub.offset','Offset')
function p.dissector(buf,pinfo,tree)
 local child=buf(18,5):tvb()
 local t,v,nextoff=tree:add_packet_field(f,child(0,2),ENC_BIG_ENDIAN)
 tree:add(n,nextoff);tree:add(o,child(2,1):offset())
end
DissectorTable.get('udp.port'):add(32094,p)`;
  await rpc('init',{code:childCode,assets:{js:jurl,wasm:burl}});const sub=await rpc('batch',{packets:[packets[0]]});
  assert.equal(sub.result[0].error,undefined);assert.equal(sub.result[0].values['sub.next'],5);assert.equal(sub.result[0].values['sub.offset'],2);assert.equal(sub.result[0].details.find(d=>d.key==='sub.data').off,18);
  await rpc('init',{code:childCode.replace('buf(18,5)','buf(18,4)'),assets:{js:jurl,wasm:burl}});const truncated=await rpc('batch',{packets:[packets[0]]});assert.match(truncated.result[0].error,/truncated payload/);
  console.log('PASS actual Wasmoon new packet field types, add_packet_field typed values and offsets, exact spans, malformed packet handling and physical PCAP');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
{
 const source=fs.readFileSync(new URL('../examples/reassembly/media-tcp.lua',import.meta.url),'utf8');
 const golden=JSON.parse(fs.readFileSync(new URL('../examples/reassembly/expected.json',import.meta.url))).tcp;
 const both=Buffer.concat(golden.map(x=>Buffer.from(x.hex,'hex')));
 const wurl=URLAdapter.createObjectURL(new BlobAdapter([get('luaWorker')],{type:'text/javascript'})),w=new WorkerAdapter(wurl);
 const jurl=URLAdapter.createObjectURL(new BlobAdapter([js],{type:'text/javascript'})),burl=URLAdapter.createObjectURL(new BlobAdapter([wasm],{type:'application/wasm'}));
 let id=0;const rpc=(kind,payload)=>new Promise((resolve,reject)=>{w.onmessage=e=>e.data.error?reject(Error(e.data.error)):resolve(e.data);w.onerror=e=>reject(Error(e.message));w.postMessage({kind,id:++id,...payload})});
 try{
  const init=await rpc('init',{debugEntries:[{name:'media-tcp.lua',code:source}],assets:{js:jurl,wasm:burl}});
  assert.deepEqual(init.tcpFraming,[{port:32151,protocol:'media_tcp'}]);
  const ctx=vm.createContext({Uint8Array,DataView,TextDecoder,TextEncoder,performance,console,rpc,worker:w,luaPorts:init.ports,wasmoonTcpRoutes:new Map(init.tcpFraming.map(x=>[x.port,x.protocol])),hex2:Array.from({length:256},(_,i)=>i.toString(16).padStart(2,'0'))});
  vm.runInContext(get('core'),ctx);vm.runInContext(get('luaIR'),ctx);
  const fn=html.slice(html.indexOf('function wasmoonFraming('),html.indexOf('\n',html.indexOf('function wasmoonFraming(')));
  vm.runInContext(fn,ctx);
  const adapter=ctx.wasmoonFraming(40000,32151);assert(adapter?.asyncProbe);
  const meta=id=>({id,proto:'tcp',sp:40000,dp:32151,src:'a',dst:'b',ts:42});
  const ir=ctx.psLuaCompile([{name:'media-tcp.lua',code:source}]).framing(40000,32151);
  for(const n of [1,3,7,40,147,148,149,200,288]){
   const view=new DataView(both.buffer,both.byteOffset,n),got=await adapter.probe(view,meta(1)),expected=ir.probe(view,meta(1));
   assert.equal(got.error,undefined,JSON.stringify(got));
   for(const k of ['len','offset','consumed'])assert.equal(got[k],expected[k],n+': '+k);
   assert.deepEqual(got.roots.map(x=>[x.off,x.len]),Array.from(expected.roots,x=>[x.off,x.len]));
  }
  const parts=[{id:4,data:both.subarray(0,3)},{id:5,data:both.subarray(3,40)},{id:6,data:both.subarray(40)}];
  const a=await ctx.reassembledPDUsAsync({parts},adapter,40000,32151,meta);
  assert.deepEqual(Array.from(a.out,r=>r.length),[148,140]);assert.deepEqual(structuredClone(Array.from(a.out,r=>r.ids)),[[4,5,6],[6]]);
  assert.deepEqual(Array.from(a.out,r=>Buffer.from(r.data).toString('hex')),golden.map(x=>x.hex));assert.equal(a.notes.length,0);
  const physical=await rpc('batch',{packets:[{...meta(6),hex:both.toString('hex')}]});assert.deepEqual(physical.result[0].values,{});
  for(let i=0;i<2;i++){
   const batch=await rpc('batch',{packets:[{...meta(6),stage:'pdu',detail:true,hex:golden[i].hex}]});
   const r=batch.result[0];assert.equal(r.error,undefined,r.error);
   assert.deepEqual(r.values['media_tcp.chunk.magic'],['BMP','SND','END']);
   assert(r.details.some(x=>x.key==='media_tcp.chunk.magic'&&x.off===0&&x.len===4));
  }
  const g=await ctx.reassembledPDUsAsync({parts:[parts[0],{gap:37},parts[2]]},adapter,40000,32151,meta);assert.equal(g.out.length,0);assert.match(g.notes.join(' '),/TCP gap/);
  // Actual PCAP through production transport decoder and stream reconstruction (retransmit/out-of-order).
  const cap=fs.readFileSync(new URL('../examples/reassembly/media-tcp.pcap',import.meta.url));
  const buf=cap.buffer.slice(cap.byteOffset,cap.byteOffset+cap.byteLength),transport=ctx.transportIndex();let fid=0;
  const frameMap=new Map();
  for(let off=24;off<cap.length;){const n=cap.readUInt32LE(off+8),m={id:++fid,file:0,off:off+16,cap:n,len:n,link:1,ts:1700000000+fid/1000};const p={...m,...ctx.decode(buf,m)};transport.add(p);frameMap.set(fid,p);off+=16+n}
  assert.equal(fid,8);const decoded=[];
  for(const flow of transport.flows.values())for(let d=0;d<2;d++){
   const ps=flow.packets.filter(p=>ctx.streamDirection(flow,p)===d);if(!ps.length)continue;
   const p=ps[0],rt=ctx.wasmoonFraming(p.sp,p.dp);if(!rt)continue;
   const stream=await ctx.streamParts(flow,[{buf}],d,true);if(stream.conflict)continue;
   const z=await ctx.reassembledPDUsAsync(stream,rt,p.sp,p.dp,id=>frameMap.get(id));
   decoded.push(...z.out);
  }
  assert.deepEqual(decoded.map(r=>Buffer.from(r.data).toString('hex')),golden.map(x=>x.hex));
  assert.deepEqual(decoded.map(r=>structuredClone(r.ids)),golden.map(x=>x.frames));
  const canonical=`local p=Proto('wasmlen','Length')
local f=ProtoField.uint8('wasmlen.value','Value');p.fields={f}
local function getlen(b,i,o) return b(o,2):uint()+2 end
local function decode(b,i,t)
 local node=t:add(p,b())
 for j=2,b:len()-1 do node:add(f,b(j,1)) end
end
function p.dissector(b,i,t) dissect_tcp_pdus(b,t,2,getlen,decode) end
DissectorTable.get('tcp.port'):add(32002,p)`;
  const c=await rpc('init',{code:canonical,assets:{js:jurl,wasm:burl}});assert.deepEqual(c.tcpFraming,[{port:32002,protocol:'wasmlen'}]);
  ctx.luaPorts=c.ports;ctx.wasmoonTcpRoutes=new Map([[32002,'wasmlen']]);
  const route=ctx.wasmoonFraming(40000,32002),m=id=>({...meta(id),dp:32002});
  const data=Buffer.from('000301020300020405000106','hex');
  const z=await ctx.reassembledPDUsAsync({parts:[{id:1,data:data.subarray(0,1)},{id:2,data:data.subarray(1,3)},{id:3,data:data.subarray(3,7)},{id:4,data:data.subarray(7)}]},route,40000,32002,m);
  assert.deepEqual(Array.from(z.out,r=>r.length),[5,4,3]);assert.deepEqual(structuredClone(Array.from(z.out,r=>r.ids)),[[1,2,3],[3,4],[4]]);
  const v=await rpc('batch',{packets:[{...m(3),stage:'pdu',detail:true,hex:'0003010203'}]});
  assert.equal(v.result[0].error,undefined,v.result[0].error);
  assert.deepEqual(v.result[0].values['wasmlen.value'],[1,2,3]);assert.deepEqual(v.result[0].details.filter(d=>d.key==='wasmlen.value').map(d=>d.off),[2,3,4]);
  console.log('PASS actual Wasmoon TCP probes vs Compiled IR, production RPC adapter, PDU partition/provenance, repeated fields, selected bytes, skipped raw fragments, gaps');
 }finally{w.terminate();for(const u of [wurl,jurl,burl])URLAdapter.revokeObjectURL(u)}
}
