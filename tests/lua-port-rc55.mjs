import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const src=(body,helpers='')=>`local p=Proto('loops','Loop test')
local f=ProtoField.int32('loops.value','Value')
p.fields={f}
${helpers}
function p.dissector(tvb,pinfo,tree)
if tvb:len()<2 then return 0 end
local length=tvb:len()
local chunk_count=tvb(0,2):uint()
${body}
end
DissectorTable.get('udp.port'):add(32455,p)`;
const screenshot=`local offset=32
for i=0,chunk_count-1 do
  if offset+12>length then
    break
  end
  offset=offset+12
end
tree:add(f,nil,offset)`;
const cases=[
 ['screenshot',screenshot, '', gen=>{
  assert.match(gen,/let offset = 32;/);
  assert.match(gen,/for \(let i = 0; i <= chunk_count - 1; i\+\+\) \{\n            if \(offset \+ 12 > length\) \{/);
  assert.doesNotMatch(gen,/let lua_(?:offset|chunk_count|length|i)_|const l\d+ =|i_end|\/\/ offset/);
  assert.match(gen,/if \(!psPortValidLoop\(0, chunk_count - 1, 1\)\) return false;/);
 }],
 ['mutating bound',`local count=chunk_count
local offset=0
for i=0,count-1 do
  count=0
  offset=offset+1
end
tree:add(f,nil,offset)`, '', gen=>assert.match(gen,/const i_end = count - 1;[\s\S]*for \(let i = 0; i <= i_end; i\+\+\)/)],
 ['mutating start',`local start=chunk_count
local total=0
for i=start,8 do
 start=100
 total=total+i
end
tree:add(f,nil,total)`, '', gen=>assert.match(gen,/const i_start = start;/)],
 ['two separated loops',`local total=0
for i=1,4 do total=total+i end
for i=4,1,-1 do total=total+i end
tree:add(f,nil,total)`, '', gen=>{
  assert.equal((gen.match(/for \(let i =/g)||[]).length,2);
  assert.match(gen,/for \(let i = 4; i >= 1; i--\)/);
  assert.doesNotMatch(gen,/psPortValidLoop/);
 }],
 ['non-unit step',`local total=0
for i=2,10,2 do total=total+i end
for i=10,2,-2 do total=total+i end
tree:add(f,nil,total)`, '', gen=>{
  assert.match(gen,/i \+= 2/);assert.match(gen,/i -= 2/);
 }],
 ['loop shadow',`local i=chunk_count
local total=0
for i=0,i do total=total+i end
tree:add(f,nil,total+i)`, '', gen=>assert.match(gen,/for \(let lua_i_\d+ = 0; lua_i_\d+ <= i;/)],
 ['independent blocks',`local total=0
if chunk_count>0 then
 local item=12
 total=total+item
else
 local item=10
 total=total+item
end
if chunk_count<4 then
 local item=3
 total=total+item
end
tree:add(f,nil,total)`, '', gen=>{
  assert.equal((gen.match(/let item =/g)||[]).length,3);assert.doesNotMatch(gen,/lua_item_/);
 }],
 ['nested shadow',`local total=0
for i=0,chunk_count do
  for i=0,i do total=total+i end
  total=total+i
end
tree:add(f,nil,total)`, '', gen=>assert.match(gen,/for \(let lua_i_\d+/)],
 ['precedence',`local a=chunk_count
local b=3
local c=2
local result=(a+b)*c
local delta=a-(b-c)
local division=(a+b)/c
if not (a+b>c and a<c or a==0) then
  result=result+delta*2
end
tree:add(f,nil,result+division*2)`, '', gen=>{
  assert.match(gen,/let result = \(a \+ b\) \* c;/);
  assert.match(gen,/let delta = a - \(b - c\);/);
 }],
 ['helper changes bound',`local count=chunk_count
local function reset() count=0 end
local result=0
for i=0,count-1 do
 reset()
 result=result+1
end
tree:add(f,nil,result)`, '', gen=>assert.match(gen,/const i_end = count - 1;/)],
 ['name collisions',`local i_start=2
local i_end=chunk_count
local total=0
for i=i_start,i_end do
 i_end=1
 total=total+i
end
tree:add(f,nil,total)`, '', gen=>{
  assert.match(gen,/let i_end = chunk_count;/);assert.match(gen,/const lua_i_end_\d+ = i_end;/);
 }],
 ['unstable helper expression',`local total=0
for i=0,limit(chunk_count) do total=total+i end
tree:add(f,nil,total)`, 'local function limit(n) return n+1 end', gen=>assert.match(gen,/const i_end =/)],
 ['short/empty loops',`local total=0
for i=8,2 do total=total+100 end
for i=2,8,-1 do total=total+100 end
tree:add(f,nil,total)`, '',gen=>assert.doesNotMatch(gen,/psPortValidLoop/)]
];
let comparisons=0;
for(const [name,body,helpers,shape] of cases){
 const code=src(body,helpers), r=psLuaToJs(code,name+'.lua');assert.equal(r.complete,true,name+': '+JSON.stringify(r.issues));shape(r.code.split('// Original Lua source')[0]);
 const ir=psLuaCompile([{name:name+'.lua',code}]),js=psJsProject([{name:name+'.js',code:r.code}]);assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
 const route=psJsRoute(js,'udp',32455,41234);
 for(const count of [0,1,2,4,8,12])for(const len of [2,32,44,55,56,128])for(const offset of [0,5])for(const detail of [false,true]){
  const store=new Uint8Array(offset+len+2);new DataView(store.buffer).setUint16(offset,count);const bytes=store.subarray(offset,offset+len),m={id:1,proto:'udp',sp:32455,dp:41234,bytes,detail,stage:'packet'};
  const expected=ir.decode(m);assert.equal(expected.error,undefined,name+': '+expected.error);
  const fields={};const nodes=route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,detail);
  assert.equal(fields['js.loops.status'],'decoded',name+': '+JSON.stringify(fields));
  assert.equal(fields['js.loops.value'],expected.values['loops.value'],name+' '+count+' '+len);
  if(detail)assert.ok(nodes.some(n=>n.key==='js.loops.value'&&n.value===expected.values['loops.value']),name);
  comparisons++;
 }
}
console.log('PASS '+comparisons+' Lua/JS comparisons, screenshot loop shape, static/dynamic bounds, negative steps, block scopes and expression precedence');

// The checked-in screenshot example must be the actual converter output.
const demo=new URL('../examples/readable-loop/',import.meta.url);
const result=psLuaToJs(fs.readFileSync(new URL('readable-loop.lua',demo),'utf8'),'readable-loop.lua');
assert.equal(result.complete,true);
assert.equal(result.code,fs.readFileSync(new URL('readable-loop.js',demo),'utf8'));
const demoSource=fs.readFileSync(new URL('readable-loop.lua',demo),'utf8'), demoIR=psLuaCompile([{name:'readable-loop.lua',code:demoSource}]),demoJS=psJsProject([{name:'readable-loop.js',code:result.code}]),cap=fs.readFileSync(new URL('readable-loop.pcap',demo));
assert.equal(demoJS.issues.size,0);
const offsets=[32,44,44,56,56,128,32];let frame=0;
for(let pos=24;pos<cap.length;){
 const size=cap.readUInt32LE(pos+8),raw=Uint8Array.from(cap.subarray(pos+16,pos+16+size));pos+=16+size;
 const pkt=decode(raw.buffer,{off:0,cap:size,len:size,link:1,ts:1700000000+frame/1000}),bytes=raw.subarray(pkt.payload,pkt.payloadEnd);
 const m={id:frame+1,proto:'udp',sp:pkt.sp,dp:pkt.dp,bytes,detail:true,stage:'packet'},fields={};
 const ir=demoIR.decode(m),tree=psJsRoute(demoJS,'udp',pkt.sp,pkt.dp).run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,true);
 assert.equal(ir.values['readable_loop.offset'],offsets[frame]);assert.equal(fields['js.readable_loop.offset'],offsets[frame]);
 assert.ok(tree.some(n=>n.key==='js.readable_loop.offset'&&n.value===offsets[frame]));frame++;
}
assert.equal(frame,offsets.length);
console.log('PASS 7 UDP capture frames, exact checked-in migration and decoded field/tree values');
