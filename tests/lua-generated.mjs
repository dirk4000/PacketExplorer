import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const code=`local p=Proto("generateddemo", "Generated demo")
local f=ProtoField.uint16("generateddemo.derived", "Derived", base.DEC)
local g=ProtoField.uint8("generateddemo.raw", "Raw", base.DEC)
local h=ProtoField.bool("generateddemo.ok", "OK")
p.fields={f,g,h}
function p.dissector(buf,pinfo,tree)
  local n = buf(0,1):uint()
  local r=tree:add(p,buf())
  r:add(f, nil, n*2):set_generated():append_text(" (calculated)")
  r:add(g,buf(0,1)):set_generated(true):set_generated(false)
  r:add(h,nil,false):set_generated(nil)
end
DissectorTable.get("udp.port"):add(32007,p)`;
let checks=0;
for(const options of [{},{optimize:false},{native:false}]){
  const p=psLuaCompile([{name:'generated.lua',code}],options);
  for(const [sp,dp] of [[32007,40000],[40000,32007]]){
    const msg={id:1,proto:'udp',sp,dp,bytes:new Uint8Array([21])};
    const r=p.decode(msg),d=p.decode({...msg,detail:true});
    assert.equal(r.error,undefined);assert.equal(d.error,undefined);
    assert.equal(r.details,undefined);assert.deepEqual({...r.values},{'generateddemo.derived':42,'generateddemo.raw':21,'generateddemo.ok':false});
    assert.deepEqual(r.values,d.values);assert.deepEqual(d.details.slice(1).map(x=>[x.generated,x.off,x.len,x.text]),[[true,-1,0,'Derived (calculated)'],[false,0,1,'Raw'],[true,-1,0,'OK']]);checks++;
  }
  const invalid=psLuaCompile([{name:'generated.lua',code:code.replace('set_generated():','set_generated(123):')}],options);
  assert.match(invalid.decode({id:1,proto:'udp',sp:32007,dp:40000,bytes:new Uint8Array([21])}).error,/set_generated expects optional boolean/);checks++;
}
console.log(`PASS ${checks} generated TreeItem checks (three compiler modes)`);
