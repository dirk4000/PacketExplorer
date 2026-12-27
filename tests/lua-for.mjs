import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=body=>`local p=Proto("loop","Loop test")
local f=ProtoField.int32("loop.sum","Sum")
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get("udp.port"):add(32001,p)`;
const compile=(body,options={})=>psLuaCompile([{name:'loop.lua',code:plugin(body)}],options);
const m={id:1,proto:'udp',sp:2,dp:32001,bytes:new Uint8Array([0,2,0,3,0,4])};
const cases=[['local s=0; for i=0,buf:len()-2,2 do s=s+buf(i,2):uint() end; tree:add(f,s)',9],['local s=0; for i=5,1,-2 do s=s+i end; tree:add(f,s)',9],['local s=0; for i=3,1 do s=s+1 end; tree:add(f,s)',0],['local i=99; local s=0; for i=1,3 do local x=i; s=s+x end; tree:add(f,s+i)',105],['local s=0; for i=1,3 do for j=1,3 do if j==2 then break end; s=s+i end end; tree:add(f,s)',6],['for i=1,10 do if i==3 then tree:add(f,i); return end end; tree:add(f,99)',3],['local s=0; local n=3; for i=1,n do n=0; s=s+i; i=99 end; tree:add(f,s)',6],['local s=0; for i=9007199254740991,9007199254740991 do s=s+1 end; tree:add(f,s)',1]];
for(const options of [{},{optimize:false},{native:false}])for(const [body,want] of cases){const r=compile(body,options).decode(m);assert.equal(r.error,undefined);assert.equal(r.values['loop.sum'],want)}
assert.match(compile('for i=1,1000000000 do end').decode(m).error,/instruction budget/);
assert.match(compile('for i=1,10,0 do end').decode(m).error,/must not be zero/);
assert.match(compile('for i=1,2.5 do end').decode(m).error,/exact integer/);
assert.match(compile('for i=0,10 do tree:add(f,buf(i,2):uint()) end').decode(m).error,/Tvb bounds/);
assert.throws(()=>compile('break'),/break outside loop/);
assert.throws(()=>compile('for i=1,2 do end; tree:add(f,i)'),/unsupported identifier: i/);
assert.throws(()=>compile('for i=1,2 do local function x() break end end'),/break outside loop/);
assert.throws(()=>compile('for i=1,2 do os.execute("x") end'),/unsupported identifier: os/);
console.log('PASS numeric for: dynamic payload bounds, signed steps, scope, nesting, break, return, evaluated-once bounds, overflow edge, budget and security checks; 3 compiler modes');
const sample=psLuaCompile([{name:'samples-loop.lua',code:fs.readFileSync(new URL('../examples/plugins/samples-loop.lua',import.meta.url),'utf8')}]);
const pcap=fs.readFileSync(new URL('../examples/plugins/samples-loop.pcap',import.meta.url));let pos=24;const records=[];while(pos<pcap.length){const size=pcap.readUInt32LE(pos+8);records.push(sample.decode({...m,bytes:new Uint8Array(pcap.subarray(pos+16+42,pos+16+size))}));pos+=16+size}assert.equal(records.length,4);assert.deepEqual(records.map(r=>r.values['samples.sum']),[60,10,0,undefined]);assert.deepEqual(records.map(r=>r.values['samples.mean']),[20,5,undefined,undefined]);assert.equal(records[3].values['samples.short'],'Missing samples');console.log('PASS samples-loop.lua + PCAP fixture (valid, negative values, empty, truncated)');
