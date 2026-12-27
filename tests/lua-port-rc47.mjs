import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const source=fs.readFileSync(new URL('../examples/integration/syslog-text.lua',import.meta.url),'utf8');
const generated=psLuaToJs(source);assert.equal(generated.complete,true);
assert.doesNotMatch(generated.code,/psLuaPatternParser|psLuaPatternMatcher|psPortStrings|luaPattern\(/);
assert.match(generated.code,/\.replaceAll\("\\t", "    "\)/);
assert.match(generated.code,/\.matchAll\(/);assert.match(generated.code,/\.slice\(0, 120\)/);
assert.doesNotMatch(generated.code.split('decode(tvb, emit, meta, tree) {')[1].split('// Original Lua')[0],/function |new RegExp/);
const plugin=body=>`local p=Proto('strport','String port')
local f=ProtoField.string('strport.value','Value')
p.fields={f}
function p.dissector(buf,pinfo,tree)
local s=buf():raw()
${body}
end
DissectorTable.get('udp.port'):add(9999,p)`;
const samples=[
 ['tree:add(f,s:gsub("a","$&"))',false],
 ['local x,n=s:gsub("a","$&"); tree:add(f,x..":"..n)',false],
 ['tree:add(f,s:gsub("%%","%%"))',false],
 ['tree:add(f,s:gsub("[\\r\\n]"," "))',false],
 ['tree:add(f,s:gsub("^%s+",""):gsub("%s+$",""))',false],
 ['tree:add(f,s:sub(-50,-2))',false],
 ['tree:add(f,s:sub(0,0))',false],
 ['tree:add(f,s:sub(-2))',false],
 ['tree:add(f,s:gsub("(%a)(%d)","%2%1"))',true],
 ['tree:add(f,s:gsub("","-"))',true],
 ['tree:add(f,s:gsub("a","x",2))',true],
 ['tree:add(f,s:match("%b()") or "")',true],
 ['tree:add(f,s:match("(%a+)%s+%1") or "")',true],
 ['tree:add(f,s:match("%f[%a]%a+") or "")',true],
 ['tree:add(f,tostring(string.find(s,"a",2,true) or 0))',true],
 ['local out=""; for k,v in s:gmatch("([%w_]+)=([^;\\r\\n]*)") do out=out..k..":"..v.."|" end; tree:add(f,out)',false],
 ['local out=""; for k in s:gmatch("%w+") do out=out..k.."|" end; tree:add(f,out)',false],
 ['local out=""; for k in s:gmatch("^a") do out=out..k.."|" end; tree:add(f,out)',false],
 ['local out=""; for k,v in s:gmatch("()(%d)") do out=out..k..":"..v.."|" end; tree:add(f,out)',true],
 ['local out=""; for k in s:gmatch("a*") do out=out..k.."|" end; tree:add(f,out)',true],
 ['local out=""; for k in s:gmatch("%w+",2) do out=out..k.."|" end; tree:add(f,out)',true],
];
let state=12345;const rnd=()=>{state=(Math.imul(state,1664525)+1013904223)>>>0;return state;};
const data=['','a','a a','a1 b2','a b a b','(a(b)c)','^a ^a','a=;_=b\r\nfoo=foo','\t a= x; b=y \r\n','\x00\x80\xff\xa0','hello\n','a \n','aaazbbb','foo=bar;__;2=\n', ' A=a\nB= b\t', '%$'];for(let i=0;i<100;i++){let s='';const chars='abcXYZ012_=; \r\n\t%$\x00\xff';for(let j=0;j<40;j++)s+=chars[rnd()%chars.length];data.push(s);}
let comparisons=0;
function run(body,expectFallback,dynamic=false,inputs=data){const code=plugin(body),r=psLuaToJs(code);assert.equal(r.complete,true,JSON.stringify(r.issues));assert.equal(r.code.includes('function psLuaPatternParser('),dynamic);assert.equal(r.code.includes('function psPortStrings('),expectFallback,body);if(expectFallback&&!dynamic&&!body.includes('true)'))assert.match(r.code,/const lua_pattern_\d+ = \{tokens:/);const ir=psLuaCompile([{name:'t.lua',code}],{packetBudget:262144}),p=psJsProject([{name:'t.js',code:r.code}]);assert.equal(p.issues.size,0,JSON.stringify([...p.issues]));for(const s of inputs){const bytes=Buffer.from(s,'latin1'),l=ir.decode({id:1,proto:'udp',sp:42000,dp:9999,bytes}),vals={};psJsRoute(p,'udp',42000,9999).run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),{id:1,sp:42000,dp:9999},'packet',(k,v)=>vals[k]=v);assert.equal(l.error,undefined,body+' '+JSON.stringify(s));assert.equal(vals['js.strport.value'],l.values['strport.value'],body+' '+JSON.stringify(s));comparisons++;}}
for(const [body,fallback] of samples)run(body,fallback);
run('tree:add(f, ("a1b2"):gsub(s,"x"))',true,true,['%d','a','[ab]','']);
console.log('PASS',comparisons,'differential string cases, native code shape, static prepared matcher and dynamic fallback');
