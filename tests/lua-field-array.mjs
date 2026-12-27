import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const code=fs.readFileSync(new URL('../examples/plugins/field-array.lua',import.meta.url),'utf8');
const m={id:1,proto:'udp',sp:50000,dp:32002,bytes:new TextEncoder().encode('ABCD1234WXYZ')};
for(const options of [{},{optimize:false},{native:false}]){
 const compile=s=>psLuaCompile([{name:'field-array.lua',code:s}],options);
 const p=compile(code);assert.deepEqual(Object.keys(p.fields),['fieldtest.text1','fieldtest.text2','fieldtest.text3']);
 const r=p.decode(m);assert.equal(r.error,undefined);assert.equal(r.values['fieldtest.text1'],'ABCD');assert.equal(r.values['fieldtest.text2'],'1234');assert.equal(r.values['fieldtest.text3'],'WXYZ');
 assert.equal(Object.keys(p.decode({...m,bytes:new Uint8Array(2)}).values).length,0);
 const local=compile(code.replace('local t = tree:add(p, buf())','local t = tree:add(p, buf()); local a = {}; for i = 1, count do a[i] = i * 2 end; if a[3] ~= 6 then return end'));assert.equal(local.decode(m).values['fieldtest.text3'],'WXYZ');
 const keys=compile(code.replace('fields[i] =','fields["key" .. i] =').replace('t:add(fields[i],','t:add(fields["key" .. i],'));assert.equal(keys.decode(m).values['fieldtest.text3'],'WXYZ');
 const frozen=compile(code.replace('t:add(fields[i],','fields[i] = nil; t:add(fields[i],'));assert.match(frozen.decode(m).error,/persistent tables/);
 assert.throws(()=>compile(code.replace('fields[i] =','fields[true] =')),/Only string or number table keys/);
 assert.throws(()=>compile(code.replace('local count = 3','local count = 257')),/Table size limit/);
 assert.throws(()=>compile(code.replace("ProtoField.string('fieldtest.text' .. i", "ProtoField.string('fieldtest.text'")),/Duplicate field/);
 assert.throws(()=>compile(code.replace('fields[i] =','fields[os] =')),/unsupported identifier: os/);
}
console.log('PASS dynamic ProtoField arrays, computed numeric/string keys, packet-local table assignment, persistent table guard, limits and validation in all 3 compiler modes');
