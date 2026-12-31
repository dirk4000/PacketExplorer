import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const script=fs.readFileSync(new URL('../examples/debugger/memory-watch.lua',import.meta.url),'utf8');
const entries=[{name:'memory.lua',code:script}];
const backing=Uint8Array.from({length:1340},(_,i)=>i&255),bytes=backing.subarray(11,1312);
bytes.set([0x41,0x26,0x3c,0x3e,0x00,0xff],510);
const m={id:1,proto:'udp',sp:40000,dp:32081,stage:'packet',bytes,detail:true,protocolPresence:true};
const example=fs.readFileSync(new URL('../examples/debugger/memory-watch.pcap',import.meta.url)),raw=example.buffer.slice(example.byteOffset,example.byteOffset+example.byteLength);
const meta={id:1,file:0,off:40,cap:example.readUInt32LE(32),len:example.readUInt32LE(36),link:101,ts:1},packet=decode(raw,meta);
assert.equal(packet.dp,32081);assert.deepEqual(new Uint8Array(raw,meta.off+packet.payload,packet.payloadEnd-packet.payload),bytes);
const original=psLuaCompile(entries,{packetBudget:32768});
const trace=psLuaDebugRun(entries,m);
assert.deepEqual(trace.result,original.decode(m));
assert.equal(trace.buffers.length,2,'payload + independent ByteArray, not every range or step');
assert.deepEqual(trace.buffers[0],bytes);assert.equal(trace.buffers[0].byteOffset,0);assert.equal(trace.buffers[0].buffer.byteLength,bytes.length);
const p=(line,n=0)=>trace.points.filter(x=>x.line===line)[n],watch=(line,name,n=0)=>psLuaMemoryWatch(trace,p(line,n),'v:'+name);
assert.deepEqual(watch(5,'tvb').bytes,bytes);
assert.equal(watch(5,'r').error,'Variable is not in scope at this step.');
assert.deepEqual([watch(6,'r').buffer,watch(6,'r').off,watch(6,'r').len],[0,510,6]);
assert.deepEqual([watch(7,'ba').buffer,watch(7,'ba').off,watch(7,'ba').len],[0,510,6]);
const aux=watch(8,'aux'),sub=watch(9,'sub'),other=watch(10,'other');
assert.equal(aux.buffer,1);assert.deepEqual(aux.bytes,Uint8Array.of(0x41,0x26,0x3c,0x3e,0,255));
assert.deepEqual([sub.buffer,sub.off,sub.len],[1,1,4]);assert.deepEqual([other.buffer,other.off,other.len],[1,1,4]);
assert.equal(other.type,'Tvb');
for(let i=0;i<3;i++){assert.equal(watch(12,'moving',i).off,i?510+i-1:1)}
assert.deepEqual([watch(16,'r').buffer,watch(16,'r').off,watch(16,'r').len],[1,2,2]); // inner shadowed range
assert.deepEqual([watch(18,'r').buffer,watch(18,'r').off,watch(18,'r').len],[0,510,6]); // outer restored
assert.equal(psLuaMemoryWatch(trace,p(11),'v:i').error,'Variable is not in scope at this step.');
assert.equal(psLuaMemoryWatch(trace,p(12),'v:i').error,'Variable is not a buffer at this step.');
// Copies remain exact even if the caller releases/modifies the input memory.
const saved=Uint8Array.from(bytes);backing.fill(222);assert.deepEqual(trace.buffers[0],saved);
const flat=w=>w.rows.flatMap(r=>r.cells),r={off:510,len:6};
let w=psLuaMemoryWindow(trace.buffers[0],0,r,510);
assert.equal(w.start,0);assert.equal(w.end,512);assert.equal(w.rows.length,32);
assert.deepEqual(flat(w).filter(x=>x.marked).map(x=>x.off),[510,511]);
assert.deepEqual(flat(w).filter(x=>x.cursor).map(x=>x.off),[510]);
w=psLuaMemoryWindow(trace.buffers[0],512,r);
assert.deepEqual(flat(w).filter(x=>x.marked).map(x=>[x.off,x.hex,x.ascii]),[[512,'3c','<'],[513,'3e','>'],[514,'00','.'],[515,'ff','.']]);
assert.equal(psLuaMemoryWindow(trace.buffers[0],1300).start,1296);
assert.equal(psLuaMemoryWindow(trace.buffers[0],1300).end,1301);
assert.deepEqual(psLuaMemoryWindow(new Uint8Array(0),0),{start:0,end:0,rows:[]});
for(const [x,n] of [['0',0],['0x200',512],[' 1300 ',1300],['0XfF',255]])assert.equal(psLuaMemoryOffset(x,1301),n);
for(const x of ['','-1','1.2','Infinity','0x','1e2','1301','0x20000000000000'])assert.throws(()=>psLuaMemoryOffset(x,1301),/offset/i);
assert.throws(()=>psLuaMemoryOffset('0',0),/outside/);
const store=psLuaDebugMemoryStore(Uint8Array.of(1,2));const independent=Uint8Array.of(7,8,9),first=store.capture({tag:'bytearray',a:independent,o:1,n:1});
independent[1]=99;
assert.deepEqual(first,{buffer:1,off:1,len:1});assert.equal(store.buffers[1][1],8);
assert.deepEqual(store.capture({tag:'range',a:independent,o:0,n:3}),{buffer:1,off:0,len:3});
assert.deepEqual(store.capture({tag:'bytearray',a:new Uint8Array(PS_LUA_MEMORY_AUX_BYTES+1),o:0,n:1}),{buffer:-1,off:0,len:1});
assert.equal(store.buffers.length,2);
assert.equal(psLuaMemoryWatch({buffers:store.buffers},{vars:[{name:'huge',memory:{buffer:-1,off:0,len:1}}]},'v:huge').error.includes('limit reached'),true);
const zero=psLuaDebugMemoryStore(new Uint8Array(0));for(let i=0;i<PS_LUA_MEMORY_AUX_BUFFERS;i++)assert.equal(zero.capture({tag:'bytearray',a:Uint8Array.of(1),o:0,n:1}).buffer,i+1);
assert.equal(zero.capture({tag:'bytearray',a:Uint8Array.of(2),o:0,n:1}).buffer,-1);
// Test selected reconstructed data from the actual fixture, including bytes at
// offsets 6..9 crossing the two input IP fragments.
const cap=fs.readFileSync(new URL('../examples/reassembly/ip-fragmented-udp.pcap',import.meta.url));let x=24;const fr=[];while(x<cap.length){const n=cap.readUInt32LE(x+8);fr.push(cap.subarray(x+16,x+16+n));x+=16+n}
const payload=Uint8Array.from(Buffer.concat([fr[2].subarray(20),fr[1].subarray(20)]).subarray(8));
const ip=psLuaDebugRun([{name:'ip.lua',code:fs.readFileSync(new URL('../examples/reassembly/ip-fragmented-udp.lua',import.meta.url),'utf8')}],{...m,dp:32480,stage:'datagram',bytes:payload});
assert.deepEqual(ip.buffers[0],payload);
assert.deepEqual(flat(psLuaMemoryWindow(ip.buffers[0],6,{off:6,len:4})).filter(c=>c.marked).map(c=>c.hex),['11','22','33','44']);
assert.equal(ip.result.values['myproto.span'],0x11223344);
const data=JSON.parse(fs.readFileSync(new URL('../examples/reassembly/expected.json',import.meta.url)));
for(const proto of ['tcp','udp'])for(const r of data[proto]){
 const bytes=Uint8Array.from(Buffer.from(r.hex,'hex')),t=psLuaDebugRun([{name:'media-'+proto+'.lua',code:fs.readFileSync(new URL('../examples/reassembly/media-'+proto+'.lua',import.meta.url),'utf8')}],{...m,proto,dp:proto==='udp'?32150:32151,stage:proto==='udp'?'message':'pdu',bytes});
 assert.deepEqual(t.buffers[0],bytes);assert.equal(t.buffers.length,1);assert.equal(t.result.values['media_'+proto+'.bmp.width'],r.width)
}
console.log('PASS memory snapshots: exact selected payload, large paged buffer, range/ByteArray aliases, separate auxiliary memory, shadowing, loop offsets, copy/bounds/limits, actual IP datagram and 4 UDP/TCP messages');
// Exercise production controller without a browser. Real Browser DOM test is
// separately configured; the adapter preserves rendered spans and click hooks.
const mod=html.split('<script type="module">')[1].split('</script>')[0];
const stub=(tag='div',attrs={})=>({tag,...attrs,children:[],textContent:attrs.text??'',value:attrs.value??'',disabled:false,open:false,scrollTop:0,events:{},replaceChildren(...args){this.children=args;if(tag==='select')this.value=args[0]?.value??''},append(...args){this.children.push(...args)},setAttribute(k,v){this[k]=v},scrollIntoView(){},addEventListener(k,f){this.events[k]=f},showModal(){this.open=true},close(){this.open=false;this.events.close?.()}});
const elements=new Map(),$=id=>{if(!elements.has(id))elements.set(id,stub(['luaDebuggerFile','luaDebuggerMemorySelect'].includes(id)?'select':'div'));return elements.get(id)};
const browser={$: $,node:stub,Option:function(text,value){return {text,value}},decoderTable:(el,headers,rows,renderCell)=>{el.rows=rows;el.links=rows.map((r,i)=>renderCell?.(i,0));el.replaceChildren()},note:text=>stub('p',{text}),busy:false,selected:1,selectedMessage:null,packets:[{id:1,file:0,off:0,payload:28,payloadEnd:28+saved.length,f:{udp:true},sp:40000,dp:32081}],captures:[{}],unifiedRows:[],plugins:entries.map(x=>({...x,kind:'lua',enabled:true})),luaIR:original,worker:null,jsProject:{},psLuaDebugRun,psLuaDebugNext,psLuaMemoryWatch,psLuaMemoryOffset,psLuaMemoryWindow,PS_LUA_MEMORY_PAGE,psMessageBytes,ipFragmentMeta:()=>null,rawBytes:async()=>saved,escapeHtml:s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')};
vm.runInNewContext(
  grabProductText(mod, "async function psLuaDebuggerPayload(", "$('pluginPrintEnabled').onchange="),
  browser
);
await $('luaDebuggerOpen').onclick();
assert.equal($('luaDebuggerMemorySelect').value,'payload');assert.match($('luaDebuggerMemoryLabel').textContent,/Payload · 1301 bytes/);
assert.match($('luaDebuggerMemoryStatus').textContent,/Showing 0x0–0x1FF/);assert.ok($('luaDebuggerMemoryPrev').disabled);assert.ok(!$('luaDebuggerMemoryNext').disabled);
$('luaDebuggerMemoryNext').onclick();assert.match($('luaDebuggerMemoryStatus').textContent,/0x200–0x3FF/);assert.match($('luaDebuggerMemoryHex').innerHTML,/&lt;/);
$('luaDebuggerMemoryPrev').onclick();assert.match($('luaDebuggerMemoryStatus').textContent,/0x0–0x1FF/);
$('luaDebuggerMemoryOffset').value='0x514';$('luaDebuggerMemoryGo').onclick();assert.match($('luaDebuggerMemoryStatus').textContent,/0x514 = 0x/);assert.ok($('luaDebuggerMemoryNext').disabled);
assert.match($('luaDebuggerMemoryHex').innerHTML,/class="memoryByte cursor" data-memory-offset="1300"/);
$('luaDebuggerMemoryOffset').value='0x515';$('luaDebuggerMemoryGo').onclick();assert.match($('luaDebuggerMemoryStatus').textContent,/outside/);
// Return to step 2 and select variable by its actual table-link callback.
$('luaDebuggerInto').onclick();const vars=$('luaDebuggerVariables'),i=vars.rows.findIndex(r=>r[0]==='r');assert.ok(i>=0);vars.links[i].onclick();
assert.equal($('luaDebuggerMemorySelect').value,'v:r');assert.match($('luaDebuggerMemoryStatus').textContent,/r @ 0x1FE · 6 bytes/);
const marked=()=>[...new Set([...$('luaDebuggerMemoryHex').innerHTML.matchAll(/class="memoryByte range(?: cursor)?" data-memory-offset="(\d+)"/g)].map(m=>Number(m[1])))];
assert.deepEqual(marked(),[510,511,512,513,514,515]);
$('luaDebuggerMemoryHex').onclick({target:{closest:()=>({dataset:{memoryOffset:'512'}})}});
assert.match($('luaDebuggerMemoryStatus').textContent,/0x200 = 0x3C \(60\)/);
$('luaDebuggerBack').onclick();assert.match($('luaDebuggerMemoryStatus').textContent,/not in scope/);assert.equal($('luaDebuggerMemorySelect').value,'v:r');
$('luaDebuggerInto').onclick();assert.deepEqual(marked(),[510,511,512,513,514,515]);
$('luaDebuggerInto').onclick();$('luaDebuggerInto').onclick();
$('luaDebuggerMemorySelect').value='v:aux';$('luaDebuggerMemorySelect').onchange();assert.match($('luaDebuggerMemoryLabel').textContent,/Auxiliary buffer · 6 bytes/);assert.match($('luaDebuggerMemoryHex').innerHTML,/&amp;/);
$('luaDebuggerMemoryOffset').value='2';$('luaDebuggerMemoryOffset').onkeydown({key:'Enter',preventDefault(){}});assert.match($('luaDebuggerMemoryStatus').textContent,/0x2 = 0x3C/);
$('luaDebuggerClose').onclick();assert.ok($('luaDebuggerMemorySelect').disabled);assert.equal($('luaDebuggerMemoryLabel').textContent,'');
console.log('PASS memory dialog controller: default buffer, navigation, offset inputs and invalid bounds, clickable variables, 6-byte highlight, clicked byte, step back/scope, auxiliary watch and close');
