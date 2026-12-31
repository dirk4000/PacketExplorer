import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const source=fs.readFileSync(new URL('../examples/debugger/debug.lua',import.meta.url),'utf8');
const helper=fs.readFileSync(new URL('../examples/debugger/dbg.helper.lua',import.meta.url),'utf8');
const entries=[{name:'debug.lua',code:source},{name:'dbg.helper.lua',code:helper,module:true}];
const m={id:3,proto:'udp',sp:40000,dp:32080,stage:'packet',bytes:Uint8Array.of(0xaa,0x12,0x34,0xbb).subarray(1,4),detail:true,protocolPresence:true};
const original=psLuaCompile(entries,{packetBudget:32768});
const trace=psLuaDebugRun(entries,m);
assert.deepEqual(trace.result,original.decode(m));
assert.equal(trace.route.protocol,'dbgproto');assert.equal(trace.truncated,false);
const at=(file,line,n=0)=>trace.points.filter(p=>p.file===file&&p.line===line)[n];
const value=(p,name)=>p.vars.find(v=>v.name===name);
assert.equal(at('debug.lua',6).depth,1);
assert.deepEqual(value(at('debug.lua',6),'tvb'),{name:'tvb',scope:'Local / closure',type:'Tvb',value:'length=3 · offset=0 · 12 34 bb',memory:{buffer:0,off:0,len:3}});
assert.equal(value(at('debug.lua',6),'offset'),undefined);
assert.equal(value(at('debug.lua',8),'value').value,'4660');
assert.match(value(at('debug.lua',9),'flags').value,/zero = 0.*ready = false/);
assert.match(value(at('debug.lua',10),'buf').value,/length=2 · offset=1 · 34 bb/);
assert.equal(at('dbg.helper.lua',3).depth,2);
assert.equal(value(at('dbg.helper.lua',5),'doubled').value,'9320');
assert.equal(value(at('debug.lua',13),'value').value,'99');
assert.equal(value(at('debug.lua',15),'value').value,'4660');
assert.equal(value(at('debug.lua',16),'n').type,'nil');
for(let i=0;i<3;i++){assert.equal(value(at('debug.lua',17,i),'i').value,String(i));assert.equal(value(at('debug.lua',17,i),'offset').value,String(99+(i===2?1:0)))}
assert.equal(value(at('debug.lua',19),'offset').value,'102');
assert.equal(trace.result.values['dbgproto.value'],9320);
// Breakpoint navigation across nested helper invocations and repeated loop bodies.
const call=trace.points.indexOf(at('debug.lua',10)),enter=trace.points.indexOf(at('dbg.helper.lua',3)),after=trace.points.indexOf(at('debug.lua',11));
assert.equal(psLuaDebugNext(trace.points,call,'into',new Map()),enter);
assert.equal(psLuaDebugNext(trace.points,call,'over',new Map()),after);
assert.equal(psLuaDebugNext(trace.points,enter,'out',new Map()),after);
const bp=new Map([['dbg.helper.lua',new Set([5])],['debug.lua',new Set([17])]]);
const stop=psLuaDebugNext(trace.points,0,'continue',bp);
assert.equal(trace.points[stop].file,'dbg.helper.lua');assert.equal(trace.points[stop].line,5);
assert.equal(psLuaDebugNext(trace.points,call,'over',bp),stop);
let cursor=stop;for(let i=0;i<3;i++){cursor=psLuaDebugNext(trace.points,cursor,'continue',bp);assert.equal(trace.points[cursor].line,17);assert.equal(value(trace.points[cursor],'i').value,String(i))}
assert.equal(psLuaDebugNext(trace.points,cursor,'continue',bp),trace.points.length);
assert.equal(psLuaDebugNext(trace.points,trace.points.length,'back',bp),trace.points.length-1);
const cap=psLuaDebugRun(entries,m,{limit:3});assert.equal(cap.points.length,3);assert.equal(cap.truncated,true);assert.deepEqual(cap.result,trace.result);
const err=psLuaDebugRun(entries,{...m,bytes:Uint8Array.of(1)});assert.match(err.result.error,/Tvb bounds/);assert.equal(err.points.at(-1).line,7);
assert.throws(()=>psLuaDebugRun(entries,{...m,dp:9}),/No active compiled Lua route/);
assert.deepEqual(original.decode(m),trace.result); // no mutation of the original project
const rejected=psLuaDebugRun([{name:'reject.lua',code:source.replace('local offset=0','return 0').replace(/return 0\n[\s\S]*?\nend\nDissectorTable/,'return 0\nend\nDissectorTable')},entries[1]],m);
assert.deepEqual(rejected.result.values,{});assert.equal(rejected.points.length,1);
const nativeSource=fs.readFileSync(new URL('../examples/plugins/telemetry.lua',import.meta.url),'utf8');
const nr=[{name:'telemetry.lua',code:nativeSource}],nm={...m,dp:32000,bytes:new Uint8Array([1,1,0,42,0,0,32,65])};
assert.deepEqual(psLuaDebugRun(nr,nm).result,psLuaCompile(nr).decode(nm));
// Original example bytes from shipped raw-IP fixture, datagram decode, cross-fragment field.
const fixture=fs.readFileSync(new URL('../examples/reassembly/ip-fragmented-udp.pcap',import.meta.url));
let x=24;const fr=[];while(x<fixture.length){const n=fixture.readUInt32LE(x+8);fr.push(fixture.subarray(x+16,x+16+n));x+=16+n}
const bytes=Buffer.concat([fr[2].subarray(20),fr[1].subarray(20)]).subarray(8);
const ipSource=fs.readFileSync(new URL('../examples/reassembly/ip-fragmented-udp.lua',import.meta.url),'utf8');
const ipEntries=[{name:'ip-fragmented-udp.lua',code:ipSource}];
const im={...m,dp:32480,stage:'datagram',bytes:new Uint8Array(bytes)};
const ipTrace=psLuaDebugRun(ipEntries,im);assert.deepEqual(ipTrace.result,psLuaCompile(ipEntries).decode(im));
assert.equal(ipTrace.result.values['myproto.span'],0x11223344);assert.ok(ipTrace.points.length>5);
// Exact new debugger example capture with success, bounds error and zero.
const debugPcap=fs.readFileSync(new URL('../examples/debugger/debug.pcap',import.meta.url));
const raw=debugPcap.buffer.slice(debugPcap.byteOffset,debugPcap.byteOffset+debugPcap.byteLength);
let frame=0;for(let off=24;off<debugPcap.length;){const n=debugPcap.readUInt32LE(off+8),meta={id:++frame,file:0,off:off+16,cap:n,len:n,link:101,ts:1};const p=decode(raw,meta);assert.equal(p.dp,32080);
 const dm={...m,id:frame,sp:p.sp,dp:p.dp,bytes:new Uint8Array(raw,meta.off+p.payload,p.payloadEnd-p.payload)};
 const d=psLuaDebugRun(entries,dm);assert.deepEqual(d.result,original.decode(dm));
 if(frame===2)assert.match(d.result.error,/Tvb bounds/);else assert.equal(d.result.values['dbgproto.value'],frame===1?9320:0);
 off+=16+n;
}assert.equal(frame,3);
// Reassembled application-level UDP and native TCP PDU examples: debug the complete
// message with the same bytes and field/TreeItem results as the normal selected-detail decoder.
const expected=JSON.parse(fs.readFileSync(new URL('../examples/reassembly/expected.json',import.meta.url)));
for(const proto of ['udp','tcp']){
 const e=[{name:'media-'+proto+'.lua',code:fs.readFileSync(new URL('../examples/reassembly/media-'+proto+'.lua',import.meta.url),'utf8')}];
 const regular=psLuaCompile(e,{packetBudget:32768});
 for(const r of expected[proto]){const pm={...m,proto,dp:proto==='udp'?32150:32151,stage:proto==='udp'?'message':'pdu',bytes:new Uint8Array(Buffer.from(r.hex,'hex'))};
 const t=psLuaDebugRun(e,pm);assert.deepEqual(t.result,regular.decode(pm));assert.ok(t.points.length>20);assert.equal(t.result.values['media_'+proto+'.bmp.width'],r.width);assert.equal(t.truncated,false);
 assert.throws(()=>psLuaDebugRun(e,{...pm,stage:'packet'}),/reconstructed application message/)}
}
// Real UI payload selection helper; all stages use identical byte views to regular detail decode.
const begin=html.indexOf('async function psLuaDebuggerPayload('),end=html.indexOf('let luaDebuggerState=',begin);
const p={id:1,file:0,off:20,payload:28,payloadEnd:31,f:{udp:true},sp:40000,dp:32080,ts:123};
const t={sp:40000,dp:32480,src:'s',dst:'d',dir:1};
const datagram={kind:'IP Datagram',frame:1,transport:t,app:{offset:8,length:bytes.length,decoders:[{engine:'lua'}]}};
const message={kind:'UDP Message',frame:1,dir:1,framing:{luaId:'a'},stream:{packets:[t]}};
const pdu={...message,kind:'TCP PDU'};
let binary=new Uint8Array(Buffer.concat([Buffer.alloc(8),bytes]));
let rawCalls=0,framed=false;
const context={packets:[p],captures:[{}],luaIR:{framing:()=>framed,udpFragment:()=>framed},ipFragmentMeta:q=>q.fragment,unifiedBinary:async()=>binary,psMessageBytes,streamDirection:(_,q)=>q.dir,rawBytes:async(_,off,len)=>{rawCalls++;assert.equal(off,48);assert.equal(len,3);return m.bytes}};
vm.runInNewContext(html.slice(begin,end),context);
const choose=context.psLuaDebuggerPayload;
assert.equal((await choose(p,null)).stage,'packet');assert.equal(rawCalls,1);
assert.equal((await choose(null,datagram)).stage,'datagram');assert.deepEqual((await choose(null,datagram)).bytes,im.bytes);
binary=m.bytes;assert.equal((await choose(null,message)).stage,'message');assert.equal((await choose(null,pdu)).proto,'tcp');assert.equal((await choose(null,pdu)).stage,'pdu');
assert.equal(rawCalls,1);
await assert.rejects(choose({...p,fragment:true},null),/complete UDP\/TCP/);
framed=true;await assert.rejects(choose(p,null),/reconstructed application message/);
await assert.rejects(choose(null,{...message,framing:{jsId:'a'}}),/does not use a compiled Lua/);
assert.match(html,/id="pluginPanelDebug"[^>]*>[\s\S]*?id="luaDebuggerOpen"/);
assert.ok(!html.includes('if(debugTrace)debugTrace('));
console.log('PASS Lua debugger: exact compiled result, actual raw-IP fixture, source files, scopes/shadowing, call depth, TVB offsets, nil/zero/false, breakpoint+step controls, bounded snapshots, early reject and error, selected payload routing and no index mutation');
// Exercise the actual modal controller with minimal DOM adapters (browser test also
// uses real events and rendering in CI). No functions are replaced inside the controller.
function stub(tag='div',attrs={}){
 return {tag,...attrs,children:[],textContent:attrs.text??'',value:attrs.value??'',disabled:false,open:false,events:{},replaceChildren(...args){this.children=args;if(tag==='select')this.value=args[0]?.value??''},append(...args){this.children.push(...args)},setAttribute(k,v){this[k]=v},scrollIntoView(){this.scrolled=true},addEventListener(k,f){this.events[k]=f},showModal(){this.open=true},close(){this.open=false;this.events.close?.()}}
}
const elements=new Map(),$=id=>{if(!elements.has(id))elements.set(id,stub(['luaDebuggerFile','luaDebuggerMemorySelect'].includes(id)?'select':'div'));return elements.get(id)};
const browser={$: $,node:stub,Option:function(text,value){return {text,value}},decoderTable:(el,headers,rows)=>{el.rows=rows;el.replaceChildren()},note:text=>stub('p',{text}),busy:false,selected:1,selectedMessage:null,packets:[p],captures:[{}],unifiedRows:[],plugins:entries.map(x=>({...x,kind:'lua',enabled:true})),luaIR:original,worker:null,jsProject:{},psLuaDebugRun,psLuaDebugNext,psLuaMemoryWatch,psLuaMemoryWindow,psLuaMemoryOffset,PS_LUA_MEMORY_PAGE,escapeHtml:s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),psMessageBytes,ipFragmentMeta:q=>q.fragment,rawBytes:async()=>m.bytes};
vm.runInNewContext(
  grabProductText(html, "async function psLuaDebuggerPayload(", "$('pluginPrintEnabled').onchange="),
  browser
);
await $('luaDebuggerOpen').onclick();
assert.equal($('luaDebuggerDialog').open,true);
assert.match($('luaDebuggerStatus').textContent,/Frame 1 · packet · dbgproto · 3 bytes · Step 1/);
assert.ok($('luaDebuggerVariables').rows.some(r=>r[0]==='tvb'&&r[1]==='Tvb'));
assert.equal($('luaDebuggerFile').value,'debug.lua');
$('luaDebuggerLine').value='13';$('luaDebuggerToggle').onclick();
assert.match($('luaDebuggerBreakpoints').textContent,/1 breakpoints · 1 reached/);
$('luaDebuggerContinue').onclick();
assert.match($('luaDebuggerStatus').textContent,/debug.lua:13/);
assert.ok($('luaDebuggerVariables').rows.some(r=>r[0]==='value'&&r[3]==='99'));
$('luaDebuggerBack').onclick();assert.match($('luaDebuggerStatus').textContent,/debug.lua:12/);
$('luaDebuggerRestart').onclick();assert.match($('luaDebuggerStatus').textContent,/Step 1/);
$('luaDebuggerClear').onclick();assert.match($('luaDebuggerBreakpoints').textContent,/0 breakpoints/);
$('luaDebuggerContinue').onclick();assert.match($('luaDebuggerStatus').textContent,/End of recorded/);
assert.ok($('luaDebuggerInto').disabled);
$('luaDebuggerClose').onclick();assert.equal($('luaDebuggerDialog').open,false);assert.equal($('luaDebuggerSource').children.length,0);
browser.luaIR=null;await $('luaDebuggerOpen').onclick();assert.match($('luaDebuggerStatus').textContent,/active Compiled IR Lua plugin/);assert.ok($('luaDebuggerContinue').disabled);
$('luaDebuggerClose').onclick();
console.log('PASS actual debugger modal controller with DOM adapters: open, route, breakpoints, Continue, Step back, Restart, clear, end, close and disabled unsupported engine');
