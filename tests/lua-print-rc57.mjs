import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR','luaPort','jsDissectorCore']) vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const source=`local proto=Proto('debug57','Print example')
local f=ProtoField.uint16('debug57.offset','Offset')
proto.fields={f}
print('registered', proto.name)
local function report(n)
 print('helper',n)
 return n+1
end
function proto.dissector(tvb,pinfo,tree)
 print('frame',pinfo.number,'length',tvb:len(),true,false,nil)
 print()
 if tvb:len()<2 then print('short');return 0 end
 local offset=tvb(0,2):uint()
 print(string.format('offset=%04X',offset))
 offset=report(offset)
 print(tvb, tvb:bytes())
 tree:add(f,nil,offset)
 return tvb:len()
end
DissectorTable.get('udp.port'):add(32457,proto)`;
const log=psPluginPrintLog(), logJs=psPluginPrintLog();log.enabled=logJs.enabled=true;
const mig=psLuaToJs(source,'debug57.lua');assert.equal(mig.complete,true,JSON.stringify(mig.issues));assert.match(mig.code,/psPrint\("registered", "DEBUG57"\);/);assert.match(mig.code,/psPrint\(\);/);
const ir=psLuaCompile([{name:'debug57.lua',code:source}],{printLog:log});
const entry={name:'debug57.js',code:mig.code},js=psJsProject([entry],null,'JavaScript / Main',logJs);assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
assert.equal(log.lines[0].text,'registered\tDEBUG57');assert.equal(logJs.lines[0].text,log.lines[0].text);assert.equal(log.lines[0].stage,'initialization');
assert.equal(psJsWorkerPlan(js,[entry]).entries.length,0);
const route=psJsRoute(js,'udp',32457,40000);
for(const [id,bytes,expected] of [[12,Uint8Array.of(0xab,0xcd),0xabce],[13,Uint8Array.of(3),null]]){
 const m={id,proto:'udp',sp:32457,dp:40000,stage:'packet',bytes,detail:true};
 const before=log.lines.length,beforeJS=logJs.lines.length,fields={};
 const lua=ir.decode(m);assert.equal(lua.error,undefined);
 route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,true);
 assert.deepEqual(log.lines.slice(before).map(l=>l.text),logJs.lines.slice(beforeJS).map(l=>l.text));
 assert.deepEqual(log.lines.slice(before).map(l=>l.frame),Array(log.lines.length-before).fill(id));
 assert.equal(log.lines[before].stage,'selected packet');
 assert.match(log.lines[before].text,/frame\t\d+\tlength\t\d+\ttrue\tfalse\tnil/);
 if(expected===null){assert.equal(fields['js.debug57.status'],'rejected');assert.deepEqual({...lua.values},{})}
 else{assert.equal(fields['js.debug57.offset'],expected);assert.equal(lua.values['debug57.offset'],expected)}
}
assert.ok(log.text().includes('offset=ABCD'));assert.ok(log.text().includes('Tvb (2 bytes)\tByteArray (2 bytes)'));assert.ok(log.text().includes('short'));
log.enabled=logJs.enabled=false;
const count=log.lines.length,jcount=logJs.lines.length,bytes=Uint8Array.of(0,1),m={id:14,proto:'udp',sp:32457,dp:40000,stage:'packet',bytes};
assert.equal(ir.decode(m).values['debug57.offset'],2);
const vals={};route.run(new DataView(bytes.buffer),m,'packet',(k,v)=>vals[k]=v);assert.equal(vals['js.debug57.offset'],2);
assert.equal(log.lines.length,count);assert.equal(logJs.lines.length,jcount);
assert.equal(psJsWorkerPlan(js,[entry]).entries.length,1);
const ordinary=psJsProject([entry]);assert.equal(ordinary.issues.size,0);
const plan=psJsWorkerPlan(ordinary,[entry]),worker=psJsWorkerDecoder(plan,bytes.buffer);
assert.ok(worker);
const small=psPluginPrintLog(()=>{},2);small.enabled=true;small.append({frame:1},['a'.repeat(5000)]);small.append({frame:2},[null,false,123]);small.append({frame:3},['dropped']);assert.equal(small.lines.length,2);assert.equal(small.lines[0].text.length,2048);assert.equal(small.lines[1].text,'nil\tfalse\t123');assert.equal(small.dropped,1);small.clear();assert.equal(small.text(),'');
const noLog=psLuaCompile([{name:'debug57.lua',code:source}]);assert.equal(noLog.decode(m).values['debug57.offset'],2);
assert.ok(html.includes('id="pluginPrintEnabled"')&&html.includes('id="pluginPrintSelected"')&&html.includes('id="pluginPrintText"'));
console.log('PASS print initialization, packet, helpers, nil/boolean/format/empty, rejected data, frame context, opt-in, limits, worker plan and original decoded fields');
// Reproduce the actual Wasmoon bridge with an injected fake engine. One message per RPC, never console spam.
const workerCode=html.match(/<script id="luaWorker"[^>]*>([\s\S]*?)<\/script>/)[1];const hooks={},out=[];let loads=0;
const lua={global:{set(k,v){hooks[k]=v},get(){return (...args)=>{if(hooks.__ps_print_enabled())hooks.__ps_print('frame '+args[4]);else hooks.__ps_print_drop();if(args[3]==='bad')throw Error('failure');if(args[9]){hooks.__ps_tree_item('Offset',1,0,2,'debug57.offset',42,false,false);hooks.__ps_tree_item('Invalid',1,100,2,'debug57.offset',42,true,false)}return {'debug57.offset':42}}}},async doString(){if(++loads===2){hooks.__field('debug57.offset','Offset');hooks.__port('udp',32457);if(hooks.__ps_print_enabled())hooks.__ps_print('registered')}}};
const self={wasmoon:{LuaFactory:class{async createEngine(){return lua}}},postMessage(m){out.push(m)}};vm.runInNewContext(workerCode,{self,importScripts(){}});
await self.onmessage({data:{kind:'init',id:1,code:'demo',printEnabled:true}});assert.equal(out[0].prints[0].text,'registered');
await self.onmessage({data:{kind:'batch',id:2,printEnabled:true,packets:[{id:7,proto:'udp',sp:32457,dp:40000,hex:'aabb'},{id:8,proto:'udp',sp:32457,dp:40000,hex:'bad'}]}});
assert.equal(out[1].prints.length,2);assert.equal(out[1].prints[1].frame,8);assert.match(out[1].result[1].error,/failure/);
await self.onmessage({data:{kind:'batch',id:3,printEnabled:false,packets:[{id:9,proto:'udp',sp:32457,dp:40000,hex:'aabb'}]}});assert.equal(out[2].prints.length,0);assert.equal(out[2].printDropped,0);
await self.onmessage({data:{kind:'batch',id:4,printEnabled:false,packets:[{id:10,proto:'udp',sp:32457,dp:40000,hex:'aabb',stage:'datagram',detail:true},{id:11,proto:'udp',sp:32457,dp:40000,hex:'aabb'}]}});
assert.equal(out[3].result[0].details[0].off,0);assert.equal(out[3].result[0].details[0].len,2);assert.equal(out[3].result[0].details[0].key,'debug57.offset');assert.equal(out[3].result[0].details[1].off,-1);assert.equal(out[3].result[0].details[1].len,0);assert.equal(out[3].result[1].details,undefined);
console.log('PASS Wasmoon worker structured-detail bridge (fake engine): range validation and selected-only details');
console.log('PASS Wasmoon worker print bridge (fake engine): initialization, frame metadata, error and disabled state');
// Test the exact emitted example against a real PCAP using the normal packet decoder.
const dir=new URL('../examples/debug-print/',import.meta.url),demoSource=fs.readFileSync(new URL('debug-print.lua',dir),'utf8'),demoMig=psLuaToJs(demoSource,'debug-print.lua');
assert.equal(demoMig.complete,true);assert.equal(demoMig.code,fs.readFileSync(new URL('debug-print.js',dir),'utf8'));
const l1=psPluginPrintLog(),l2=psPluginPrintLog();l1.enabled=l2.enabled=true;
const demoIR=psLuaCompile([{name:'debug-print.lua',code:demoSource}],{printLog:l1}),demoJS=psJsProject([{name:'debug-print.js',code:demoMig.code}],null,'JavaScript / Main',l2);
assert.equal(demoJS.issues.size,0);
const cap=fs.readFileSync(new URL('debug-print.pcap',dir));let frame=0;for(let pos=24;pos<cap.length;){
 const size=cap.readUInt32LE(pos+8),raw=Uint8Array.from(cap.subarray(pos+16,pos+16+size));pos+=16+size;frame++;
 const pkt=decode(raw.buffer,{off:0,cap:size,len:size,link:1,ts:1700000000+frame/1000}),bytes=raw.subarray(pkt.payload,pkt.payloadEnd);
 const m={id:frame,proto:'udp',sp:pkt.sp,dp:pkt.dp,bytes,stage:'packet',detail:true},fields={};
 const irResult=demoIR.decode(m),tree=psJsRoute(demoJS,'udp',pkt.sp,pkt.dp).run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,true);
 assert.equal(irResult.error,undefined);
 if(bytes.length<2){assert.equal(fields['js.debug_print.status'],'rejected');assert.deepEqual({...irResult.values},{});assert.equal(tree,undefined)}
 else{assert.equal(fields['js.debug_print.offset'],irResult.values['debug_print.offset']);assert.ok(tree.some(t=>t.key==='js.debug_print.offset'&&t.value===irResult.values['debug_print.offset']))}
}
assert.equal(frame,4);
assert.deepEqual(l1.lines.map(x=>[x.frame,x.text]),l2.lines.map(x=>[x.frame,x.text]));
assert.ok(l1.text().includes('Not enough bytes'));
console.log('PASS real four-frame UDP example with exact Lua/JS print and Protocol Fields parity');
// Native TCP desegmentation: print output on explicitly enabled prefix probes must be observable.
const tcpSource=`local p=Proto('printpdu','Print PDU')
local f=ProtoField.uint16('printpdu.value','Value')
p.fields={f}
function p.dissector(tvb,pinfo,tree)
 print('prefix',tvb:len())
 if tvb:len()<2 then
  pinfo.desegment_offset=0
  pinfo.desegment_len=2-tvb:len()
  print('need',pinfo.desegment_len)
  return 0
 end
 tree:add(f,tvb(0,2))
 return 2
end
DissectorTable.get('tcp.port'):add(32458,p)`;
const tl=psPluginPrintLog(),tj=psPluginPrintLog();tl.enabled=tj.enabled=true;
const tIr=psLuaCompile([{name:'printpdu.lua',code:tcpSource}],{printLog:tl}),tMig=psLuaToJs(tcpSource,'printpdu.lua');assert.equal(tMig.complete,true,JSON.stringify(tMig.issues));
const tJs=psJsProject([{name:'printpdu.js',code:tMig.code}],null,'JavaScript / Main',tj);assert.equal(tJs.issues.size,0);
const prefix=Uint8Array.of(0xaa),packet={id:99,proto:'tcp',sp:40000,dp:32458,stage:'pdu',bytes:prefix,probe:true};
const a=tIr.decode(packet),b=psJsRoute(tJs,'tcp',40000,32458).framing.probe(new DataView(prefix.buffer),packet);
assert.deepEqual([a.len,a.offset,a.consumed],[b.len,b.offset,b.consumed]);
assert.deepEqual(tl.lines.map(x=>[x.stage,x.frame,x.text]),tj.lines.map(x=>[x.stage,x.frame,x.text]));
assert.deepEqual(tl.lines.map(x=>[x.stage,x.frame,x.text]),[['probe pdu',99,'prefix\t1'],['probe pdu',99,'need\t1']]);
console.log('PASS native TCP prefix probe print output and desegment semantics');
// Exercise the actual three diagnostics handlers with lightweight DOM stubs,
// including data flow for a re-decoded selected packet (not a browser UI test).
const ids=['pluginPrintEnabled','pluginPrintClear','pluginPrintSelected','pluginLogLevel','pluginLogSearch'];
const els=Object.fromEntries(ids.map(id=>[id,{checked:false}]));
const uiLog=psPluginPrintLog(),uiIR=psLuaCompile([{name:'debug-print.lua',code:demoSource}],{printLog:uiLog}),uiJS=psJsProject([{name:'debug-print.js',code:demoMig.code}],null,'JavaScript / Main',uiLog);
const uiBytes=Uint8Array.of(0xab,0xcd),uiPacket={id:1,file:0,off:0,payload:0,payloadEnd:2,sp:42000,dp:32457,src:'a',dst:'b',ts:0,f:{udp:true}};
const diagnostics = grabProductText(html, "$('pluginPrintEnabled').onchange=", "$('pluginDebug').addEventListener");
let rendered=0;
const ctx={$:id=>els[id],pluginPrintLog:uiLog,busy:false,selected:1,selectedMessage:null,packets:[uiPacket],captures:[{}],rawBytes:async()=>uiBytes,DataView,ipFragmentMeta:()=>null,luaIR:uiIR,jsProject:uiJS,psJsRoute,worker:null,renderPluginPrintLog:()=>rendered++,status:()=>{}};
vm.runInNewContext(diagnostics,ctx);
els.pluginPrintEnabled.checked=true;els.pluginPrintEnabled.onchange();assert.equal(uiLog.enabled,true);
await els.pluginPrintSelected.onclick();assert.ok(uiLog.text().includes('offset=0xABCD'));assert.ok(uiLog.text().includes('frame 1'));assert.equal(uiLog.lines.length,4);assert.ok(rendered>0);
els.pluginPrintClear.onclick();assert.equal(uiLog.lines.length,0);
els.pluginPrintEnabled.checked=false;els.pluginPrintEnabled.onchange();assert.equal(uiLog.enabled,false);
console.log('PASS actual diagnostics handlers with DOM stubs: enable, re-decode selected frame, clear, disable');
