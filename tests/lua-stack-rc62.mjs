import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const read=f=>fs.readFileSync(new URL('../'+f,import.meta.url),'utf8'),html=read('index.html');
for(const id of ['core','luaIR'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const packet={id:1,proto:'udp',sp:40000,dp:32080,stage:'packet',bytes:Uint8Array.of(0x12,0x34,0xbb),detail:true,protocolPresence:true};
const entries=['debug.lua','dbg.helper.lua'].map((name,i)=>({name,code:read('examples/debugger/'+name),module:!!i}));
const sample=psLuaDebugRun(entries,packet);
const p=sample.points.find(x=>x.file==='dbg.helper.lua'&&x.line===4);
assert.deepEqual(p.stack.map(f=>[f.name,f.file,f.line]),[['m.read','dbg.helper.lua',4],['p.dissector','debug.lua',10]]);
const val=(frame,name)=>frame.vars.find(v=>v.name===name)?.value;
assert.deepEqual(p.stack.map(f=>val(f,'offset')),['2','0']);
assert.equal(val(p.stack[1],'result'),undefined);
assert.equal(psLuaMemoryWatch(sample,p.stack[1],'v:buf').off,1);
assert.equal(sample.points.find(x=>x.file==='debug.lua'&&x.line===11).stack.length,1);
const nested=[{name:'nested.lua',code:`local proto=Proto("nest","Stack test")
local function recur(n)
 if n==0 then
  return n
 end
 local result=recur(n-1)
 return result
end
local forward=function(x)
 return recur(x)
end
function proto.dissector(tvb,pinfo,tree)
 local total=forward(3)
 return tvb:len()
end
DissectorTable.get("udp.port"):add(32080,proto)`}];
const trace=psLuaDebugRun(nested,packet);
assert.ok(!trace.result.error,trace.result.error);
assert.deepEqual(trace.result,psLuaCompile(nested).decode(packet));
const inner=trace.points.find(q=>q.line===4);
assert.deepEqual(inner.stack.map(x=>x.name),['recur','recur','recur','recur','forward','proto.dissector']);
assert.deepEqual(inner.stack.slice(0,4).map(x=>val(x,'n')),['0','1','2','3']);
assert.deepEqual(inner.stack.map(x=>x.line),[4,6,6,6,10,13]);
assert.equal(trace.points.at(-1).stack.length,1);
assert.ok(trace.points.every(x=>x.stack.length===x.depth));
assert.equal(psLuaDebugRun(nested,packet,{limit:5}).points.length,5);
assert.doesNotThrow(()=>JSON.stringify(trace));
console.log('PASS RC62 named callbacks, helper module, caller variable snapshots and memory, recursive calls, unwind, trace bound and identical decoder output');
