import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const src=(body,transport='udp',extra='')=>`local p=Proto('scope54','Scope test')
local f=ProtoField.uint16('scope54.value','Value')
local length=ProtoField.uint16('scope54.length','Length')
local label=ProtoField.string('scope54.label','Label')
p.fields={f,length,label}
${extra}
function p.dissector(tvb,pinfo,tree)
${body}
end
DissectorTable.get('${transport}.port'):add(32454,p)`;
const body=`if tvb:len()<8 then return 0 end
local packetLength=tvb:len()
local root=tree:add(p,tvb())
local header=tvb(0,2)
local headerValue=header:uint()
root:add(f,header,headerValue)
local remaining=tvb(2):tvb()
local alias=remaining
local chunk=alias(0,2)
local chunkTree=root:add(alias(0,4),"Chunk")
chunkTree:add(f,chunk)
chunkTree:add(length,nil,remaining:len())
local tvb=remaining(2,2):tvb() -- new binding, initializer uses previous bindings
local value=tvb(0,2):uint()
chunkTree:add(f,tvb(),value)
if packetLength>=8 then
    local tvb=alias(4):tvb()
    chunkTree:add(f,tvb(0,2))
end
root:add(label,alias(0,2):raw())
return packetLength`;
const helpers=`local function decode_part(other,subtree)
 local r=other(0,2)
 subtree:add(f,r)
 return r:uint()
end`;
const tests=[
 ['range+shadowing',body,'udp',''],
 ['classic TCP return',body,'tcp',''],
 ['same TVB local',`if tvb:len()<4 then return 0 end
  local tvb=tvb(2,2):tvb()
  local node=tree:add(p,tvb())
  node:add(f,tvb(0,2))
  return 4`,'tcp',''],
 ['helper alias argument',`if tvb:len()<4 then return 0 end
  local root=tree:add(p,tvb())
  local payload=tvb(2):tvb()
  local n=decode_part(payload,root)
  root:add(length,nil,n)
  return tvb:len()`,'udp',helpers],
 ['local tree alias',`if tvb:len()<2 then return 0 end
  local root=tree:add(p,tvb())
  local branch=root
  local sample=tvb(0,2)
  branch:add(f,sample)
  return tvb:len()`,'tcp',''],
 ['range as argument',`if tvb:len()<4 then return 0 end
  local root=tree:add(p,tvb())
  local n=decode_part(tvb(2):tvb(),root)
  root:add(length,nil,n)
  return tvb:len()`,'udp',helpers],
 ['actual nested shadow',`if tvb:len()<6 then return 0 end
  local value=tvb(0,2):uint()
  local tree=tree:add(p,tvb())
  if value>0 then
    local value=value+1
    tree:add(f,nil,value)
  end
  tree:add(length,nil,value)
  return tvb:len()`,'tcp',''],
 ['reassigned formal',`if tvb:len()<6 then return 0 end
  local original=tvb:len()
  tvb=tvb(2):tvb()
  local node=tree:add(p,tvb())
  node:add(f,tvb:range(0,2))
  node:add(length,nil,#tvb)
  return original`,'tcp',''],
 ['reassigned helper formal',`if tvb:len()<6 then return 0 end
  local node=tree:add(p,tvb())
  local n=read_part(tvb,node)
  node:add(length,nil,tvb:len())
  return tvb:len()`,'udp',`local function read_part(tvb,tree)
  tvb=tvb(2,2):tvb()
  tree=tree:add(tvb(),"Range")
  tree:add(f,tvb(0,2))
  return tvb:len()
end`],
 ['range-only subtree',`if tvb:len()<4 then return 0 end
  local node=tree:add(p)
  local r=tvb:range(0,2)
  local item=node:add(r)
  item:add(f,r)
  return tvb:len()`,'udp',''],
 ['top-level closure and redeclaration',`if tvb:len()<2 then return 0 end
  tree:add(f,nil,read_old())
  tree:add(length,nil,constant)
  return tvb:len()`,'udp',`local constant=5
 local function read_old() return constant end
 constant=7
 local constant=99`],
 ['packet-local closure and redeclaration',`if tvb:len()<2 then return 0 end
  local value=tvb(0,2):uint()
  local function read_old() return value end
  value=value+1
  local value=100
  tree:add(f,nil,read_old())
  tree:add(length,nil,value)
  return tvb:len()`,'udp',''],
 ['static closure across redeclaration',`if tvb:len()<2 then return 0 end
  tree:add(f,nil,derived)
  return tvb:len()`,'udp',`local k=2
 local function read_old() return k end
 k=3
 local k=99
 local derived=read_old()`],
 ['explicit same-name alias and JS keyword',`if tvb:len()<4 then return 0 end
  local tvb=tvb
  local class=tvb(0,2)
  local view=tvb(2):tvb()
  tree:add(f,class)
  tree:add(length,view(0,2))
  return tvb:len()`,'udp',''],
 ['chained TreeItem additions',`if tvb:len()<4 then return 0 end
  tree:add(p,tvb()):add(f,tvb(0,2)):set_generated()
  local item=tree:add(p,tvb()):add(f,tvb(2,2))
  item:set_text("Second value")
  return tvb:len()`,'tcp',''],
 ['return nil and reject after emit',`if tvb:len()<2 then return 0 end
  tree:add(f,tvb(0,2))
  if tvb(0,2):uint()==0 then return 0 end
  return`,'udp','']
];
let n=0;
for(const [name,body,transport,extra] of tests){
 const code=src(body,transport,extra),r=psLuaToJs(code,name+'.lua');
 assert.equal(r.complete,true,name+': '+JSON.stringify(r.issues));
 const gen=r.code.split('// Original Lua source')[0];
 assert.match(gen,/decode\(tvb, emit, meta, tree\)/);
 assert.match(gen,/return false; \/\/ Lua return 0/);
 if(transport==='tcp'){assert.ok(r.warnings.some(w=>w.message.includes('TCP segment mode preserved')));assert.doesNotMatch(gen,/framing:|desegment: true/)}
 const ir=psLuaCompile([{name:name+'.lua',code}]),js=psJsProject([{name:name+'.js',code:r.code}]);
 assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
 const route=psJsRoute(js,transport,32454,43210);
 for(const len of [0,1,2,4,6,8,12])for(const offset of [0,5])for(const fill of [0,7])for(const detail of [false,true]){
  const store=new Uint8Array(offset+len+3);for(let i=0;i<len;i++)store[offset+i]=fill?fill+i:0;
  const bytes=store.subarray(offset,offset+len),m={id:1,proto:transport,sp:32454,dp:43210,bytes,detail,stage:'packet'};
  const a=ir.decode(m);assert.equal(a.error,undefined,name+': '+a.error);
  const fields={};const nodes=route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,detail);
  const status=fields['js.scope54.status'];assert.notEqual(status,'error',name+': '+fields['js.scope54.error']);
  // Classic IR indexes the last occurrence, JS preserves repetitions. Compare the last value here.
  const norm=Object.fromEntries(Object.entries(fields).filter(([k])=>!k.endsWith('.status')).map(([k,v])=>[k.slice(3),Array.isArray(v)?v.at(-1):v]));
  assert.deepEqual(norm,{...a.values},name+' len '+len+' offset '+offset);
  if(detail&&status!=='rejected'){
   const simplify=(items,isJS)=>items.map(x=>[x.text,x.depth,x.off,x.len,x.key?(isJS?x.key.slice(3):x.key):null,x.value]);
   assert.deepEqual(simplify(nodes??[],true),simplify(a.details??[],false),name+' detail '+len);
  }
  n++;
 }
}
const migration=psLuaToJs(src(body));
assert.match(migration.code,/let header = psPortSlice\(tvb, 0, 2\)/);
assert.match(migration.code,/let lua_tvb_\d+ =/);
assert.match(migration.code,/let chunkTree =/);
const broken=psLuaToJs(src(`local root=tree:add(p,tvb())
local header=tvb:unknown_method()
local branch=tree:add(header,"bad")
branch:add(f,header)
root:add(f,tvb(0,2))
local value=other_unsupported()
return 0`));
assert.equal(broken.complete,false);
assert.equal(broken.issues.length,2, JSON.stringify(broken.issues));
assert.match(broken.issues[0].message,/unknown_method/);
assert.match(broken.code,/Depends on unresolved Lua binding header/);
assert.match(broken.code,/Depends on unresolved Lua binding branch/);
assert.doesNotMatch(broken.code,/Unsupported call to shadowed name tvb/);
// A separate realistic TCP capture, with valid, short, and foreign payloads.
const demo=new URL('../examples/classic-scope/',import.meta.url),demoSource=fs.readFileSync(new URL('classic-scope.lua',demo),'utf8'),converted=psLuaToJs(demoSource,'classic-scope.lua');
assert.equal(converted.complete,true,JSON.stringify(converted.issues));assert.equal(converted.code,fs.readFileSync(new URL('classic-scope.js',demo),'utf8'));
const demoIR=psLuaCompile([{name:'classic-scope.lua',code:demoSource}]),demoJS=psJsProject([{name:'classic-scope.js',code:converted.code}]),capture=fs.readFileSync(new URL('classic-scope.pcap',demo));
assert.equal(demoJS.issues.size,0);let frame=0;
for(let pos=24;pos<capture.length;){const cap=capture.readUInt32LE(pos+8),raw=Uint8Array.from(capture.subarray(pos+16,pos+16+cap));pos+=16+cap;frame++;
 const pkt=decode(raw.buffer,{off:0,cap,len:cap,link:1,ts:1700000000+frame/1000});const bytes=raw.subarray(pkt.payload,pkt.payloadEnd);
 if(!bytes.length)continue;
 const fields={},m={id:frame,proto:'tcp',sp:pkt.sp,dp:pkt.dp,bytes,detail:true,stage:'packet'};
 const ir=demoIR.decode(m),tree=psJsRoute(demoJS,'tcp',pkt.sp,pkt.dp).run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>fields[k]=v,true);
 if(frame<6){assert.deepEqual({...ir.values},{});assert.equal(fields['js.classic_scope.status'],'rejected');assert.equal(tree,undefined);}
 else{assert.equal(frame,6);assert.deepEqual({...ir.values},{'classic_scope.magic':42257,'classic_scope.first':34,'classic_scope.last':51,'classic_scope.captured':7,'classic_scope.current':99});assert.deepEqual(Object.fromEntries(Object.entries(fields).filter(([k])=>!k.endsWith('.status')).map(([k,v])=>[k.slice(3),v])),{...ir.values});assert.equal(tree.find(x=>x.key==='js.classic_scope.last').off,4)}
}
assert.equal(frame,6);
console.log('PASS',n,'Lua/JS differential comparisons, Tvb aliases, relative ranges, local tree aliases, legitimate shadowing, classic returns, clear diagnostics');
