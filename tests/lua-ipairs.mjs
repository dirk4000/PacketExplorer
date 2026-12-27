import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=body=>`local p=Proto('iter','Iterator test')
local f=ProtoField.int32('iter.sum','Sum')
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32002,p)`;
const m={id:1,proto:'udp',sp:50000,dp:32002,bytes:new TextEncoder().encode('ABCD1234WXYZ')};
const cases=[
 ['local s=0; for i,v in ipairs({10,20,30}) do s=s+i*v end; tree:add(f,s)',140],
 ['local s=0; for i,v in ipairs({10,nil,30}) do s=s+v end; tree:add(f,s)',10],
 ['local s=0; for i,v in ipairs({false,2}) do s=s+i end; tree:add(f,s)',3],
 ['local s=0; for i,v in ipairs({[0]=10,[2]=20,[1]=5,x=9}) do s=s+v end; tree:add(f,s)',25],
 ['local s=0; for i in ipairs({10,20,30}) do s=s+i end; tree:add(f,s)',6],
 ['local s=0; for i,v in ipairs({}) do s=s+1 end; tree:add(f,s)',0],
 ['local s=0; local i=100; local v=50; for i,v in ipairs({1,2}) do s=s+i+v; i=99; v=99 end; tree:add(f,s+i+v)',156],
 ['local s=0; for i,v in ipairs({1,2}) do for j,w in ipairs({3,4}) do s=s+v*w; break end end; tree:add(f,s)',9],
 ['for i,v in ipairs({1,2}) do tree:add(f,v); return end; tree:add(f,99)',1],
 ['local s=0; local t={1,2}; for i,v in ipairs(t) do s=s+v; if i==1 then t[2]=5; t[3]=9 end end; tree:add(f,s)',15],
 ['local s=0; local t={1,2,3}; for i,v in ipairs(t) do s=s+v; t[2]=nil end; tree:add(f,s)',1],
 ['local t={1,2}; local s=0; for i,v in ipairs(t) do s=s+v; t={} end; tree:add(f,s)',3],
 ['local function a() return {4,5} end; local s=0; for i,v in ipairs(a()) do s=s+v end; tree:add(f,s)',9],
];
for(const options of [{},{optimize:false},{native:false}]){
 const compile=body=>psLuaCompile([{name:'iter.lua',code:plugin(body)}],options);
 for(const [body,want] of cases){const r=compile(body).decode(m);assert.equal(r.error,undefined,body);assert.equal(r.values['iter.sum'],want,body)}
 assert.match(compile('for i,v in ipairs(3) do end').decode(m).error,/ipairs expects a table/);
 assert.match(compile('local t={1}; for i,v in ipairs(t) do t[i+1]=1; t[i]=nil end').decode(m).error,/instruction budget/);
 assert.throws(()=>compile('for i,v in next({1}) do end'),/Unknown or unsupported identifier: next/);
 assert.throws(()=>compile('for i,i in ipairs({1}) do end'),/Invalid ipairs loop variables/);
 assert.throws(()=>compile('for i,v in ipairs({1}) do end; tree:add(f,v)'),/unsupported identifier: v/);
 assert.throws(()=>compile('local ipairs=1; for i,v in ipairs({1}) do end'),/Shadowed ipairs/);
 assert.throws(()=>compile('for i,v in ipairs({1}) do local function x() break end end'),/break outside loop/);
 const code=fs.readFileSync(new URL('../examples/plugins/field-ipairs.lua',import.meta.url),'utf8');
 const p=psLuaCompile([{name:'field-ipairs.lua',code}],options);assert.deepEqual(Object.keys(p.fields),['fieldtest.first','fieldtest.second','fieldtest.third']);const r=p.decode(m);assert.equal(r.error,undefined);assert.equal(r.values['fieldtest.first'],'ABCD');assert.equal(r.values['fieldtest.second'],'1234');assert.equal(r.values['fieldtest.third'],'WXYZ');
 const pcap=fs.readFileSync(new URL('../examples/plugins/field-ipairs.pcap',import.meta.url));let pos=24,n=0;while(pos<pcap.length){const size=pcap.readUInt32LE(pos+8);const rr=p.decode({...m,bytes:new Uint8Array(pcap.subarray(pos+16+42,pos+16+size))});assert.equal(rr.error,undefined);if(size>=54)assert.equal(Object.keys(rr.values).filter(k=>k.startsWith('fieldtest.')).length,3);else assert.equal(Object.keys(rr.values).filter(k=>k.startsWith('fieldtest.')).length,0);n++;pos+=16+size}assert.equal(n,3);
}
console.log('PASS ipairs: 13 semantics cases, 7 failure/limit checks, load-time fields and PCAP fixture in 3 compiler modes');
