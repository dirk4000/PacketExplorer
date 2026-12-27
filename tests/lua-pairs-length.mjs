import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=body=>`local p=Proto('iter','Iterator test')
local f=ProtoField.int32('iter.sum','Sum')
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32004,p)`;
const m={id:1,proto:'udp',sp:50000,dp:32004,bytes:new TextEncoder().encode('ABCD1234WXYZ')};
const cases=[
 ['local s=0; for k,v in pairs({10,20,x=30,[0]=40,[-1]=50}) do s=s+v end; tree:add(f,s)',150],
 ['local s=0; for k,v in pairs({[1]=7,["1"]=8}) do if k==1 then s=s+v*10 else s=s+v end end; tree:add(f,s)',78],
 ['local s=0; for k,v in pairs({a=false,b=0,c=nil}) do if v==false then s=s+1 else s=s+2 end end; tree:add(f,s)',3],
 ['local s=0; for k in pairs({a=1,b=2}) do s=s+#k end; tree:add(f,s)',2],
 ['local s=0; for k,v in pairs({}) do s=s+1 end; tree:add(f,s)',0],
 ['local s=0; for k,v in pairs({a=1,b=2}) do for j,w in pairs({3,4}) do s=s+v*w end end; tree:add(f,s)',21],
 ['local s=0; for k,v in pairs({a=1}) do s=s+v; break end; tree:add(f,s)',1],
 ['for k,v in pairs({a=8}) do tree:add(f,v); return end; tree:add(f,99)',8],
 ['local k=8; local v=9; for k,v in pairs({a=1}) do k=5; v=6 end; tree:add(f,k+v)',17],
 ['local t={1,2,3}; local s=0; for k,v in pairs(t) do s=s+v; t[k]=nil end; tree:add(f,s+#t)',6],
 ['local t={1,2}; local s=0; for k,v in pairs(t) do s=s+v; t={} end; tree:add(f,s)',3],
 ['local t={1,2}; local s=0; for k,v in pairs(t) do s=s+v; t[3]=9 end; tree:add(f,s)',3],
 ['local t={1,2}; local s=0; for k,v in pairs(t) do if k==1 then t[2]=5 end; s=s+v end; tree:add(f,s)',6],
 ['tree:add(f,#{})',0],['tree:add(f,#{false,0,""})',3],['tree:add(f,#{1,nil,3})',1],['tree:add(f,#{[0]=1,x=2,[3]=4})',0],
 ['local t={1,2,3}; t[2]=nil; tree:add(f,#t)',1],['local t={1,nil,3}; t[2]=2; tree:add(f,#t)',3],
 ['local t={}; for i=1,256 do t[i]=i end; tree:add(f,#t)',256],
 ['tree:add(f,#"abc"+#buf)',15],
 ['local t={1,2}; local s=0; for i=1,#t do s=s+t[i] end; tree:add(f,s)',3],
 ['local function get() return {a=4,b=5} end; local s=0; for k,v in pairs(get()) do s=s+v end; tree:add(f,s)',9]
];
for(const options of [{},{optimize:false},{native:false}]){
 const compile=body=>psLuaCompile([{name:'iter.lua',code:plugin(body)}],options);
 for(const [body,want] of cases){const r=compile(body).decode(m);assert.equal(r.error,undefined,body);assert.equal(r.values['iter.sum'],want,body)}
 for(const body of ['for k,v in pairs(3) do end','tree:add(f,#false)','tree:add(f,#nil)'])assert.match(compile(body).decode(m).error,/expects a table|Unsupported length operand/);
 for(const [body,re] of [['local pairs=1; for k,v in pairs({}) do end',/Shadowed pairs/],['for k,k in pairs({}) do end',/Invalid pairs loop variables/],['for k,v in pairs({}) do end; tree:add(f,v)',/unsupported identifier: v/],['for k,v in pairs({}) do local function x() break end end',/break outside loop/]])assert.throws(()=>compile(body),re);
 assert.match(compile('local t={}; for i=1,256 do t[i]=i end; while true do local n=#t end').decode(m).error,/instruction budget/);
 const code=fs.readFileSync(new URL('../examples/plugins/field-pairs.lua',import.meta.url),'utf8'),p=psLuaCompile([{name:'example.lua',code}],options);assert.equal(Object.keys(p.fields).length,4);let r=p.decode(m);assert.equal(r.error,undefined);assert.deepEqual({...r.values},{'pairfields.first':'ABCD','pairfields.second':'1234','pairfields.third':'WXYZ','pairfields.count':3,protocol:'PAIRFIELDS'});
 const pcap=fs.readFileSync(new URL('../examples/plugins/field-pairs.pcap',import.meta.url));let pos=24,n=0;while(pos<pcap.length){const size=pcap.readUInt32LE(pos+8);assert.equal(pcap.readUInt16BE(pos+16+36),32004);r=p.decode({...m,bytes:new Uint8Array(pcap.subarray(pos+16+42,pos+16+size))});assert.equal(r.error,undefined);assert.equal(Object.keys(r.values).filter(k=>k.startsWith('pairfields.')).length,size>=54?4:0);n++;pos+=16+size}assert.equal(n,3);
}
console.log('PASS pairs/length: 23 semantics, 8 failure/limit cases, load-time fields and PCAP fixture in 3 compiler modes');
