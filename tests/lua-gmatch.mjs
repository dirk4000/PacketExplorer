import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const plugin=body=>`local p=Proto('gmtest','Generic iterator test')
local f=ProtoField.string('gmtest.value','Result')
function p.dissector(buf,pinfo,tree)
${body}
end
DissectorTable.get('udp.port'):add(32006,p)`;
const cases=[
 [String.raw`local out=""; for value in ("a \tb ".."\t") :gmatch("(. -) \t") do out=out..value end; tree:add(f,out)`, 'ab'],
 [String.raw`local payload=buf():string(); local out=""; for value in (payload.."\t"):gmatch("(.-)\t") do out=out.."["..value.."]" end; tree:add(f,out)`, '[a][][b]'],
 [String.raw`local out=""; for value in ("a \tb ".."\t") :gmatch("(.-) \t") do out=out..value end; tree:add(f,out)`, 'ab'],
 ['local out=""; for k,v in string.gmatch("one=1 two=2", "(%w+)=(%w+)") do out=out..k..v end; tree:add(f,out)','one1two2'],
 ['local out=""; for v in ("ab cd"):gmatch("%a+") do out=out..v..";" end; tree:add(f,out)','ab;cd;'],
 ['local out=""; for v in string.gmatch("abc", "") do out=out.."x" end; tree:add(f,out)','xxxx'],
 ['local out=""; for v in ("ab"):gmatch("a*") do out=out.."["..v.."]" end; tree:add(f,out)','[a][]'],
 ['local out=""; for v in ("a^b^c"):gmatch("^%a") do out=out..v end; tree:add(f,out)','^b^c'],
 ['local out=""; for v in ("abc"):gmatch(".", -2) do out=out..v end; tree:add(f,out)','bc'],
 ['local out=""; for v in ("abc"):gmatch("%d") do out=out..v end; tree:add(f,out)',''],
 ['local out=""; for pos in ("abc"):gmatch("()%a") do out=out..pos end; tree:add(f,out)','123'],
 ['local out=""; for v in ("abc"):gmatch(".") do out=out..v; break end; tree:add(f,out)','a'],
 ['local function first() for v in ("abc"):gmatch(".") do return v end end; tree:add(f,first())','a'],
 ['local iter=("a1b2"):gmatch("(%a)(%d)"); local a,b=iter(); local c,d=iter(); tree:add(f,a..b..c..d..tostring(iter()))','a1b2nil'],
 ['local out=""; for a,b,c in ("a1"):gmatch("(%a)(%d)") do out=a..b..tostring(c) end; tree:add(f,out)','a1nil'],
 ['local a,b=("a12"):match("(%a)(%d+)"); tree:add(f,a..b..("ABC"):lower())','a12abc'],
 ['local out=""; local function it(s,i) if i<s then return i+1,i+2 end end; for i,v in it,3,0 do out=out..i..v end; tree:add(f,out)','122334'],
 ['local out=""; for k,v,z in ipairs({"a","b"}) do out=out..k..v..tostring(z) end; tree:add(f,out)','1anil2bnil'],
 ['local out=""; for v in ("abc"):gmatch(".", 4) do out=out..v end; tree:add(f,out)',''],
 ['local out=""; for v in ("abc"):gmatch(".", 0) do out=out..v end; tree:add(f,out)','abc'],
 ['local out=""; for v in ("abc"):gmatch(".") do for w in ("12"):gmatch(".") do out=out..v..w end end; tree:add(f,out)','a1a2b1b2c1c2'],
];
const m={id:1,proto:'udp',sp:50000,dp:32006,bytes:new TextEncoder().encode('a\t\tb')};
for(const opts of [{},{optimize:false},{native:false}]){const compile=body=>psLuaCompile([{name:'gmatch.lua',code:plugin(body)}],opts);for(const [body,w] of cases){const ir=compile(body);for(let n=0;n<2;n++){const r=ir.decode(m);assert.equal(r.error,undefined,body);assert.equal(r.values['gmtest.value'],w,body)}}for(const [body,re] of [['for v in string.gmatch("abc","[") do end',/Malformed/],['local function it() return 1 end; for v in it do end',/budget/],['for v in 1 do end',/Expected iterator/]])assert.match(compile(body).decode(m).error,re,body)}
console.log(`PASS gmatch: ${cases.length} semantic + 3 failure cases in 3 modes, repeated packet decode`);
