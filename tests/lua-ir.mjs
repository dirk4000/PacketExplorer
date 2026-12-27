import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {performance} from 'node:perf_hooks';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const example=n=>fs.readFileSync(new URL('../examples/plugins/'+n,import.meta.url),'utf8'), entry=(name,code,module=false)=>({name,code,module});
const m={id:1,proto:'udp',sp:1,dp:32000,bytes:new Uint8Array([1,1,0,42,0,0,32,65])};
const a=psLuaCompile([entry('telemetry.lua',example('telemetry.lua'))]);const b=psLuaCompile([entry('telemetry-modular.lua',example('telemetry-modular.lua')),entry('lib.binary.lua',example('lib.binary.lua'),true)]);
const expected={'psdemo.kind':1,'psdemo.flags':1,'psdemo.ready':true,'psdemo.seq':42,'psdemo.value':10,protocol:'TELEMETRY',info:'Telemetry sequence 42'};
assert.deepEqual({...a.decode(m).values},expected);assert.deepEqual(b.decode(m),a.decode(m));assert.deepEqual(b.dependencies[0].requires,['lib.binary']);assert.equal(b.decode({...m,bytes:new Uint8Array([0])}).values['psdemo.short'],'Expected at least 8 bytes');assert.deepEqual(b.decode({...m,dp:8}).values,{});
assert.throws(()=>psLuaCompile([entry('entry.lua',example('telemetry-modular.lua'))]),/missing module lib.binary/);
assert.throws(()=>psLuaCompile([entry('entry.lua',example('telemetry.lua')),entry('a.lua','return require("b")',true),entry('b.lua','return require("a")',true)]),/Cyclic require/);
assert.throws(()=>psLuaCompile([entry('bad.lua','local x="a"; local y=require(x)')]),/literal module/);
assert.throws(()=>psLuaCompile([entry('bad.lua','local x=require("../evil")')]),/literal module/);
assert.throws(()=>psLuaCompile([entry('bad.lua','if false then os.execute("x") end')]),/Unknown or unsupported identifier: os/);
assert.throws(()=>psLuaCompile([entry('bad.lua','while true do end')]),/instruction budget/);
assert.throws(()=>psLuaCompile([entry('bad.lua','local require=math.floor')]),/redeclaration/);
assert.throws(()=>psLuaCompile([entry('bad.lua','local x=math.floor; math.floor=x')]),/Cannot assign member/);
const generic=body=>`local p=Proto("test","Test")\nlocal f=ProtoField.uint64("test.wide","Wide")\nlocal n=0\nfunction p.dissector(buf,pinfo,tree)\n${body}\nend\nDissectorTable.get("udp.port"):add(32000,p)`;
const wide=psLuaCompile([entry('wide.lua',generic('tree:add(f,buf(0,8))'))]);assert.equal(wide.decode({...m,bytes:new Uint8Array(8).fill(255)}).values['test.wide'],'18446744073709551615');assert.match(wide.decode({...m,bytes:new Uint8Array(1)}).error,/Tvb bounds/);
const persist=psLuaCompile([entry('persist.lua',generic('n=n+1'))]);assert.match(persist.decode(m).error,/persistent local/);
const rec=psLuaCompile([entry('rec.lua','local function rec() return rec() end\n'+generic('rec()'))]);assert.match(rec.decode(m).error,/call depth/);
const logic=psLuaCompile([entry('truth.lua',generic('if 0 and "" then tree:add(f,"lua truth") end'))]);assert.equal(logic.decode(m).values['test.wide'],'lua truth');
const builtin=psLuaCompile([entry('entry.lua','local m=require("math")\nlocal s=require("string")\n'+generic('tree:add(f,s.sub("abcd",-3,-2)..m.floor(2.9))'))]);assert.equal(builtin.decode(m).values['test.wide'],'bc2');
assert.throws(()=>psLuaCompile([entry('math.lua','return {}',true),entry('entry.lua',example('telemetry.lua'))]),/duplicate module/);
// Import caching and lexical isolation: module function identity is retained.
const cached=psLuaCompile([entry('entry.lua','local x=require("helper")\nlocal y=require("helper")\n'+generic('if x==y then tree:add(f,"cached") end')),entry('helper.lua','local x={}\nreturn x',true)]);assert.equal(cached.decode(m).values['test.wide'],'cached');
console.log('PASS IR: telemetry parity, module cache/graph, missing/cyclic/dynamic requires, bounds, wide values, recursion, static state and blocked globals');
for(let i=0;i<10000;i++)b.decode(m);for(const n of [10000,100000]){const start=performance.now();let sum=0;for(let i=0;i<n;i++)sum+=b.decode(m).values['psdemo.seq'];assert.equal(sum,42*n);console.log(JSON.stringify({n,ms:performance.now()-start,checksum:sum}))}
