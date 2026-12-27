import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const source=name=>`local p=Proto('buffername','Buffer name')
local f=ProtoField.uint16('buffername.value','Value')
local raw=ProtoField.string('buffername.raw','Raw')
p.fields={f,raw}
local function read16(other, offset)
    return other(offset, 2):uint()
end
function p.dissector(${name}, pinfo, tr)
    if ${name}:len() < 4 then return end
    local branch=tr:add(p,${name}())
    local value=read16(${name},0)
    branch:add(f, ${name}(0,2), value)
    branch:add(raw, ${name}(2,2))
    pinfo.cols.info=${name}:captured_len() .. ':' .. ${name}(2,2):raw()
end
DissectorTable.get('udp.port'):add(32149,p)
`;
let cases=0;
for(const name of ['tvb','buf','buffer','data','packet_view','v','view','class','let','yield','eval','arguments','emit','meta','tree','Number','String','Math','undefined','readText','checkTextRange','checkedOffset','l1','l11','lua_value_1','psPortFormat']){
 const fallback=['class','let','yield','eval','arguments','emit','meta','tree','Number','String','Math','undefined','readText','checkTextRange','checkedOffset','l1','l11','lua_value_1','psPortFormat'].includes(name);
 const bound=fallback?'view':name, code=source(name), migration=psLuaToJs(code,name+'.lua');
 assert.equal(migration.complete,true,name+': '+JSON.stringify(migration.issues));
 const body=migration.code.split('// Original Lua source')[0];
 assert.ok(body.includes('decode('+bound+', emit, meta, tree) {'),name);
 for(const part of [bound+'.byteLength',bound+'.getUint16(', 'readText('+bound+', ', 'checkTextRange('+bound+', '])assert.ok(body.includes(part),name+': '+part);
 if(bound!=='v')assert.doesNotMatch(body,/\bv\.(?:get[A-Z]\w*|byteLength|byteOffset|buffer)\b/,name);
 const plugin={name:name+'.lua',code},ir=psLuaCompile([plugin]),entry={name:name+'.js',code:migration.code},js=psJsProject([entry]);
 assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
 for(const detail of [false,true])for(const offset of [0,5]){
  const storage=new Uint8Array(12);storage.set([0x12,0x34,65,255],offset);const bytes=storage.subarray(offset,offset+4);
  const meta={id:1,proto:'udp',sp:32149,dp:40000,bytes,detail},expected=ir.decode(meta);assert.equal(expected.error,undefined);
  const actual={};const nodes=psJsRoute(js,'udp',32149,40000).run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),meta,'packet',(k,v)=>{if(!k.endsWith('.status'))actual[k==='js._columns.info'?'info':k.slice(3)]=v},detail);
  assert.deepEqual(actual,{...expected.values},name);
  assert.equal(actual['buffername.value'],0x1234);
  assert.equal(actual['buffername.raw'],'Aÿ');
  assert.equal(actual.info,'4:Aÿ');
  if(detail)assert.ok(nodes.some(n=>n.key==='js.buffername.raw'&&n.off===2&&n.len===2));
  else assert.equal(nodes,undefined);
  cases++;
 }
}
// The callback in a framed protocol is the PDU decoder, not the outer dissector.
const chunked=fs.readFileSync(new URL('../examples/integration/chunked-telemetry.lua',import.meta.url),'utf8');
const renamed=chunked.replace(/local function decode_pdu\(tvb, pinfo, tree\)[\s\S]*?(?=function p\.dissector)/,s=>s.replace(/\btvb\b/g,'pdu_buffer'));
const result=psLuaToJs(renamed,'framed.lua');assert.equal(result.complete,true,JSON.stringify(result.issues));assert.match(result.code,/decode\(pdu_buffer, emit, meta, tree\)/);assert.match(result.code,/pdu_buffer\.getUint16\(/);
assert.equal(psJsProject([{name:'framed.js',code:result.code}]).issues.size,0);
console.log('PASS '+cases+' execution comparisons for named and conflicting DataView parameters (bulk/detail, nonzero offsets), PDU callback binding');
