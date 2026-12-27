import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=(body,init='')=>`${init}
local p=Proto('iter','Table test')
local f=ProtoField.string('iter.value','Result')
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32005,p)`;
const m={id:1,proto:'udp',sp:50000,dp:32005,bytes:new TextEncoder().encode('ABCD1234WXYZ')};
const cases=[
 ['local t={}; table.insert(t,1); table.insert(t,2); tree:add(f,table.concat(t,","))','1,2'],
 ['local t={1,3}; table.insert(t,2,2); tree:add(f,table.concat(t))','123'],
 ['local t={2,3}; table.insert(t,1,1); tree:add(f,table.concat(t))','123'],
 ['local t={1}; table.insert(t,2,2); tree:add(f,table.concat(t))','12'],
 ['local t={1,2,3}; local v=table.remove(t); tree:add(f,tostring(v)..":"..table.concat(t))','3:12'],
 ['local t={1,2,3}; local v=table.remove(t,1); tree:add(f,tostring(v)..":"..table.concat(t))','1:23'],
 ['local t={1,2,3}; local v=table.remove(t,2); tree:add(f,tostring(v)..":"..table.concat(t))','2:13'],
 ['local t={}; tree:add(f,tostring(table.remove(t)))','nil'],
 ['local t={1}; tree:add(f,tostring(table.remove(t,2)))','nil'],
 ['local t={false,1}; local v=table.remove(t,1); tree:add(f,tostring(v)..table.concat(t))','false1'],
 ['local t={1,2,3}; table.insert(t,2,nil); tree:add(f,tostring(#t)..":"..tostring(t[3])..tostring(t[4]))','1:23'],
 ['tree:add(f,table.concat({"a",2,"c"},"-"))','a-2-c'],
 ['tree:add(f,table.concat({"a","b","c"},"-",2,3))','b-c'],
 ['tree:add(f,table.concat({"a"},"-",2,1))',''],
 ['tree:add(f,table.concat({[0]="a",[1]="b"},"",0,1))','ab'],
 ['tree:add(f,table.concat({[2]="a",[3]="b"},"",2,3))','ab'],
 ['local t={10,2,3,-1}; table.sort(t); tree:add(f,table.concat(t,","))','-1,2,3,10'],
 ['local t={"z","a","A"}; table.sort(t); tree:add(f,table.concat(t))','Aaz'],
 ['local t={2,1,2,1}; table.sort(t); tree:add(f,table.concat(t))','1122'],
 ['local t={1,3,2}; table.sort(t,function(a,b) return a>b end); tree:add(f,table.concat(t))','321'],
 ['local function cmp(a,b) return a>b end; local t={1,3,2}; table.sort(t,cmp); tree:add(f,table.concat(t))','321'],
 ['local t={}; table.sort(t); tree:add(f,table.concat(t))',''],
 ['local t={1}; table.sort(t); tree:add(f,table.concat(t))','1'],
 ['local t={a=8,3,1,2}; table.sort(t); tree:add(f,table.concat(t)..tostring(t.a))','1238'],
 ['local t={}; for i=256,1,-1 do t[257-i]=i end; table.sort(t); tree:add(f,tostring(t[1])..":"..tostring(t[256]))','1:256'],
 ['tree:add(f,table.concat(t))','123','local t={3,1}; table.insert(t,2); table.sort(t)'],
 ['tree:add(f,lib.concat({1,2}))','12','local lib=require("table")'],
 ['local t={}; table.insert(t,1); local a=t; table.insert(a,2); tree:add(f,table.concat(t))','12'],
 ['local t={}; for i=1,256 do t[i]=i end; table.insert(t,2,nil); tree:add(f,tostring(t[3])..":"..tostring(t[257]))','2:256']
];
const failures=[
 ['table.insert({},0,1)',/out of bounds/],['table.insert({},3,1)',/out of bounds/],['table.remove({1},-1)',/out of bounds/],['table.remove({1},3)',/out of bounds/],['table.insert({},1.5,2)',/exact integer/],['table.concat({false})',/expects strings or numbers/],['table.concat({1,nil,3},",",1,3)',/index 2/],['table.concat({},false)',/Expected string/],['table.sort({1,"a"})',/Invalid table.sort comparison/],['table.sort({1,2},1)',/comparator function/],['table.sort(1)',/Cannot assign member/],['table.insert({},1,2,3)',/arguments/],['table.concat({string.rep("a",8192),"b"})',/String limit/],['local t={}; for i=1,256 do t[i]=i end; table.insert(t,9)',/Table size limit/],['while true do table.sort({1,2}) end',/instruction budget/],['table.sort({2,1},function(a,b) while true do end end)',/instruction budget/],['table.insert(t,3)',/persistent tables/,'local t={1,2}'],['table.remove(t)',/persistent tables/,'local t={1,2}'],['table.sort(t)',/persistent tables/,'local t={1,2}'],['table.insert(table,1)',/Cannot assign member/],['table.sort(table)',/Cannot assign member/]
];
for(const options of [{},{optimize:false},{native:false}]){
 const compile=(body,init)=>psLuaCompile([{name:'tabletest.lua',code:plugin(body,init)}],options);
 for(const [body,want,init] of cases){const r=compile(body,init).decode(m);assert.equal(r.error,undefined,body);assert.equal(r.values['iter.value'],want,body)}
 for(const [body,re,init] of failures)assert.match(compile(body,init).decode(m).error,re,body);
 assert.throws(()=>psLuaCompile([{name:'table.lua',module:true,code:'return {}'},{name:'test.lua',code:plugin('')}],options),/duplicate module/);
 const code=fs.readFileSync(new URL('../examples/plugins/field-table.lua',import.meta.url),'utf8'),p=psLuaCompile([{name:'example.lua',code}],options);const r=p.decode(m);assert.equal(r.error,undefined);assert.deepEqual({...r.values},{'tablefields.first':'ABCD','tablefields.second':'1234','tablefields.third':'WXYZ','tablefields.removed':'ABCD','tablefields.summary':'WXYZ, 1234',protocol:'TABLEFIELDS'});
 const pcap=fs.readFileSync(new URL('../examples/plugins/field-table.pcap',import.meta.url));let pos=24,n=0;while(pos<pcap.length){const size=pcap.readUInt32LE(pos+8);assert.equal(pcap.readUInt16BE(pos+16+36),32005);const r=p.decode({...m,bytes:new Uint8Array(pcap.subarray(pos+16+42,pos+16+size))});assert.equal(r.error,undefined);assert.equal(Object.keys(r.values).filter(k=>k.startsWith('tablefields.')).length,size>=54?5:0);n++;pos+=16+size}assert.equal(n,3);
}
console.log(`PASS table library: ${cases.length} semantic cases, ${failures.length+1} failure/limit cases, load-time fields and PCAP fixture in 3 compiler modes`);
