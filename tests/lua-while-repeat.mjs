import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=body=>`local p=Proto('iter','Iterator test')
local f=ProtoField.int32('iter.sum','Sum')
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32002,p)`;
const m={id:1,proto:'udp',sp:50000,dp:32002,bytes:new Uint8Array([1,2,3,4])};
const cases=[
 ['local i=0; local s=0; while i<4 do i=i+1; s=s+i end; tree:add(f,s)',10],
 ['local s=0; while false do s=1 end; tree:add(f,s)',0],
 ['local s=0; repeat s=s+1 until true; tree:add(f,s)',1],
 ['local s=0; repeat s=s+1; local done=s==3 until done; tree:add(f,s)',3],
 ['local i=0; repeat local i=5; break until i==5; tree:add(f,i)',0],
 ['local i=0; while i<5 do local i=2; tree:add(f,i); break end',2],
 ['local s=0; while true do repeat s=s+1; break until false; if s==3 then break end end; tree:add(f,s)',3],
 ['local s=0; repeat while true do s=s+1; break end until s==3; tree:add(f,s)',3],
 ['while true do tree:add(f,7); return end; tree:add(f,99)',7],
 ['repeat tree:add(f,8); return until false; tree:add(f,99)',8],
 ['local s=0; while 0 do s=s+1; break end; tree:add(f,s)',1],
 ['local s=0; repeat s=s+1 until 0; tree:add(f,s)',1],
 ['local s=0; while nil do s=s+1 end; tree:add(f,s)',0],
 ['local s=0; repeat s=s+1 until s==2; while s<5 do s=s+1 end; tree:add(f,s)',5],
 ['local s=0; for i=1,3 do repeat s=s+i; break until false end; tree:add(f,s)',6],
 ['local s=0; repeat local x=s; s=s+1 until x==3; tree:add(f,s)',4],
 ['local s=0; repeat local function done() return s==2 end; s=s+1 until done(); tree:add(f,s)',2],
];
for(const options of [{},{optimize:false},{native:false}]){
 const compile=body=>psLuaCompile([{name:'iter.lua',code:plugin(body)}],options);
 for(const [body,want] of cases){const r=compile(body).decode(m);assert.equal(r.error,undefined,body);assert.equal(r.values['iter.sum'],want,body)}
 for(const body of ['while true do end','repeat until false','repeat until nil','while 0 do end','while true do repeat until true end'])assert.match(compile(body).decode(m).error,/instruction budget/,body);
 for(const body of ['while false do local x=1 end; tree:add(f,x)','repeat local x=1 until true; tree:add(f,x)','while x do local x=true end','repeat if true then local x=1 end until x','repeat local function f() break end until true'])assert.throws(()=>compile(body),/unsupported identifier: x|break outside loop/,body);
 assert.throws(()=>compile('while true end'),/expected do/);assert.throws(()=>compile('repeat break end'),/expected identifier/);
 for(const code of ['while true do end','repeat until false'])assert.throws(()=>psLuaCompile([{name:'load.lua',code}],options),/instruction budget/);
 const code=fs.readFileSync(new URL('../examples/plugins/field-while-repeat.lua',import.meta.url),'utf8');const p=psLuaCompile([{name:'example.lua',code}],options);assert.equal(Object.keys(p.fields).length,3);let r=p.decode({...m,dp:32003,bytes:new TextEncoder().encode('ABCD1234WXYZ')});assert.equal(r.error,undefined);assert.deepEqual({...r.values},{'loopfields.first':'ABCD','loopfields.second':'1234','loopfields.third':'WXYZ',protocol:'LOOPFIELDS'});
 const pcap=fs.readFileSync(new URL('../examples/plugins/field-while-repeat.pcap',import.meta.url));let pos=24,n=0;while(pos<pcap.length){const size=pcap.readUInt32LE(pos+8);r=p.decode({...m,dp:32003,bytes:new Uint8Array(pcap.subarray(pos+16+42,pos+16+size))});assert.equal(r.error,undefined);assert.equal(Object.keys(r.values).filter(k=>k.startsWith('loopfields.')).length,size>=54?3:0);n++;pos+=16+size}assert.equal(n,3);
}
console.log('PASS while/repeat: 17 semantics cases, 14 failure/limit cases, load-time fields and PCAP fixture in 3 compiler modes');
