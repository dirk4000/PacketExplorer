import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const code=`local p=Proto("globals","Implicit globals")
local f=ProtoField.uint8("globals.result","Result")
initial=10
local function helper()
  scratch=scratch+1
  return scratch
end
function p.dissector(buf,pinfo,tree)
  if scratch~=nil then error("leaked previous packet") end
  if buf:len()<2 then return 0 end
  scratch=buf(0,1):uint()
  other,third=2,3
  if other==2 then nested=4 end
  for i=1,2 do loopvalue=i end
  local x=helper()
  initial=initial+1
  if buf(1,1):uint()==255 then return buf(100,1):uint() end
  tree:add(f, nil, x+other+third+nested+loopvalue+initial)
end
DissectorTable.get("udp.port"):add(32080,p)`.replace('if scratch~=nil then error("leaked previous packet") end','if scratch~=nil then return 0 end');
const packet=(b=[7,0],dp=32080)=>({id:1,proto:'udp',sp:17,dp,bytes:Uint8Array.from(b)});
const other=code.replaceAll('globals','otherglobals').replace('32080','32081');
for(const options of [{},{optimize:false},{native:false}]){
 const ir=psLuaCompile([{name:'legacy.lua',code},{name:'other.lua',code:other}],options);
 assert(ir.warnings.some(w=>w.name==='scratch'&&w.file==='legacy.lua'&&w.line===5));
 assert(ir.warnings.some(w=>w.name==='nested'));assert(ir.warnings.some(w=>w.name==='loopvalue'));
 assert(!ir.warnings.some(w=>['i','x','buf','tree','p','f'].includes(w.name)));
 for(let i=0;i<5;i++){
  const result=ir.decode(packet());assert.equal(result.error,undefined,result.error);assert.equal(result.values['globals.result'],30);
  const detail=ir.decode({...packet(),detail:true});assert.equal(detail.values['globals.result'],30);assert.equal(detail.details[0].value,30);
  assert.match(ir.decode(packet([7,255])).error,/Tvb bounds/);
  assert.equal(ir.decode(packet([7,0],32081)).values['otherglobals.result'],30);
  assert.equal(ir.decode(packet([7,0])).values['globals.result'],30);
 }
}
const stat=psLuaImplicitGlobals(psLuaParse('local x=0\nfunction foo(a)\nlocal y=1\nx=x+y\nz=a\nend\nif true then local z=2; z=z+1; q=1 end','scope.lua'),'scope.lua');
assert.deepEqual([...stat.names].sort(),['foo','q','z']);
assert.throws(()=>psLuaCompile([{name:'bad.lua',code:code.replace('other,third=2,3','other,third=2,3; os.execute("bad")')}]),/Unknown or unsupported identifier: os/);
assert.throws(()=>psLuaCompile([{name:'bad.lua',code:code.replace('other,third=2,3','other,third=2,3; Proto=1')}]),/Built-in assignment unsupported/);
const trace=psLuaDebugRun([{name:'legacy.lua',code}],packet());assert(trace.points.some(p=>p.vars.some(v=>v.name==='scratch'&&v.scope==='Packet global')));
console.log('PASS implicit global warnings with source lines; helper/block/multiple assignment visibility; per-packet reset, scalar initial values, exception cleanup, file isolation, debug Watch, protected APIs');
