import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const source=fs.readFileSync(new URL('../examples/plugins/compat-buffers.lua',import.meta.url),'utf8');const m={id:1,proto:'udp',sp:50000,dp:17777,bytes:new Uint8Array([1,0x34,0x12])};
let tests=0;
for(const options of [{},{optimize:false},{native:false}]){
 const compile=code=>psLuaCompile([{name:'buffer.lua',code}],options), p=compile(source);
 for(const ports of [{sp:50000,dp:17777},{sp:17777,dp:50000}]){const r=p.decode({...m,...ports});assert.equal(r.error,undefined);assert.deepEqual({...r.values},{'bufferdemo.state':1,'bufferdemo.state.label':'Ready','bufferdemo.counter':4660,'bufferdemo.bytes':'3412','bufferdemo.text':'34:12','bufferchild.first':52,protocol:'BUFFERDEMO'});const d=p.decode({...m,...ports,detail:true});assert.equal(d.error,undefined);assert.deepEqual(d.values,r.values);assert.equal(d.details.find(x=>x.key==='bufferchild.first').off,1);tests++}
 const body=(code,fields='')=>`local p=Proto('b','B')\nlocal f=ProtoField.string('b.result','Result')\n${fields}\nfunction p.dissector(buf,pinfo,tree)\n${code}\nend\nDissectorTable.get('udp.port'):add(17777,p)`;
 const check=(code,expected)=>{const r=compile(body(code)).decode(m);assert.equal(r.error,undefined);assert.equal(r.values['b.result'],expected);tests++};
 check(`local a,b,c=1,2,3\na,b,c=b,c,a\ntree:add(f,tostring(a)..tostring(b)..tostring(c))`,'231');
 check(`local function v() return 7,8 end\nlocal a,b=1,2\na,b=v()\ntree:add(f,tostring(a)..tostring(b))`,'78');
 check(`local function v() return 7,8 end\nlocal a,b=(v())\ntree:add(f,tostring(a)..tostring(b))`,'7nil');
 check(`local i=1\nlocal t={10,20}\ni,t[i]=2,99\ntree:add(f,tostring(t[1])..':'..tostring(t[2]))`,'99:20');
 check(`local function v() return 7,8 end\nlocal function w(a,b) return a..':'..b end\ntree:add(f,w(v()))`,'7:8');
 check(`local b=ByteArray.new('aa bb cc')\nlocal c=ByteArray('aa:bb:cc',':')\nif b==c then tree:add(f,tostring(b)..':'..b:subset(1,2):tohex(true,'-')) end`,'AABBCC:bb-cc');
 check(`local a=ByteArray.new('ABC',true)\ntree:add(f,a:raw(1,-1)..':'..tostring(a:get_index(0))..':'..tostring(#a))`,'BC:65:3');
 check(`local b=buf(1,2):bytes()\ntree:add(f,tostring(b:le_uint())..':'..tostring(b.length)..':'..tostring(buf(1):offset()))`,'4660:2:1');
 check(`local a=ByteArray.new('20010db8000000000000000000000001')\ntree:add(f,ByteArray.tvb(a,'ip')():ipv6())`,'2001:db8::1');
 const d=compile(body(`local b=ByteArray.new('abcd')\ntree:add(b:tvb('synthetic')(),'Synthetic')`)).decode({...m,detail:true});assert.equal(d.error,undefined);assert.equal(d.details[0].off,-1);tests++;
 const err=compile(body(`local b=buf():bytes()\nb:set_index(0,1)`)).decode(m);assert.match(err.error,/Unsupported method set_index/);tests++;
 assert.match(compile(body(`local b=buf():bytes()\nb:get_index(3)`)).decode(m).error,/ByteArray bounds/);tests++;
 assert.throws(()=>compile(body('',`local z=ProtoField.new('Bad','b.bad',ftypes.PCRE)`)),/Unsupported ProtoField type/);tests++;
 assert.throws(()=>compile(body('',`local z=Dissector.get('http')`)),/unsupported Lua dissector/);tests++;
 const realPattern=compile(`set_plugin_info({version="1.0",author="test"})
 local p=Proto.new("newp","New")
 local f=p.fields
 f.payload=ProtoField.bytes("newp.payload","Payload",base.COLON,"Description")
 function p.dissector(buf,pinfo,tree)
   tree:add(f.payload,buf(0,1))
   Dissector.get("data"):call(buf(1):tvb(),pinfo,tree)
 end
 DissectorTable.get("udp.port"):add(17777,p)`);
 const real=realPattern.decode({...m,detail:true});assert.equal(real.error,undefined);assert.equal(real.values["newp.payload"],"01");assert.equal(real.details[1].off,1);assert.equal(real.details[1].text,"Data (2 bytes)");assert.equal(realPattern.pluginInfo['buffer.lua'].version,'1.0');tests++;
 const ipv6=compile(body(`tree:add(g,buf())`,`local g=ProtoField.new('IPv6','b.ip',ftypes.IPv6)`));assert.equal(ipv6.decode({...m,bytes:Uint8Array.from([0x20,1,13,184,...Array(11).fill(0),1])}).values['b.ip'],'2001:db8::1');tests++;
}
console.log(`PASS ${tests} buffer, multi-assignment/return, field constructor and nested dissector checks`);
