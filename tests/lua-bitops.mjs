import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=body=>`local p=Proto('btest','Bit test')
local f=ProtoField.string('btest.value','Result')
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32007,p)`;
const m={id:1,proto:'udp',sp:50000,dp:32007,bytes:new Uint8Array([0x80,0,0,3])};
const cases=[['0xf0 & 0x3c','48'],['0xf0 | 0x3c','252'],['0xf0 ~ 0x3c','204'],['~0','-1'],['~(-1)','0'],['1 << 31','2147483648'],['1 << 40','1099511627776'],['1 << 63','-9223372036854775808'],['1 << 64','0'],['1 << -64','0'],['8 << -2','2'],['1 >> -40','1099511627776'],['(-1) >> 1','9223372036854775807'],['0xffffffffffffffff','-1'],['0x8000000000000000 >> 63','1'],['0x7fffffffffffffff + 1','-9223372036854775808'],['(1 << 60) + 1','1152921504606846977'],['(1 << 60) // 3','384307168202282325'],['-7 // 3','-3'],['7 // -3','-3'],['-7 % 3','2'],['7 % -3','-2'],['1 | 2 & 4','1'],['1 << 2 + 1','8'],['1 + 2 << 2','12'],['1 | 2 ~ 3 & 1','3'],['~1 & 7','6'],['(1 << 60) == 1152921504606846976','true'],['(1 << 60) ~= 1','true'],['(1 << 60) > 1','true'],['buf(0,4):uint() & 0x80000000','2147483648'],['(buf(0,4):uint() >> 31) & 1','1']];
for(const opts of [{},{optimize:false},{native:false}]){for(const [e,v] of cases){const r=psLuaCompile([{name:'b.lua',code:plugin('tree:add(f,tostring('+e+'))')}],opts).decode(m);assert.equal(r.error,undefined,e);assert.equal(r.values['btest.value'],v,e)}for(const e of ['1.5 & 1','true | 1','1 << 2.5','3 // 0']){const r=psLuaCompile([{name:'b.lua',code:plugin('tree:add(f,tostring('+e+'))')}],opts).decode(m);assert.ok(r.error,e)}}console.log('PASS '+cases.length+' native bit/integer cases, 4 errors, in 3 compiler modes');
