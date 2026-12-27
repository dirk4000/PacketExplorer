import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/address-fields.lua',import.meta.url),'utf8');
const entries=[{name:'address-fields.lua',code}],bytes=Uint8Array.from(Buffer.from('c0a8000120010db80000000000000000000000010200000000010100a8c0','hex'));
const meta={id:1,proto:'udp',sp:12345,dp:32091,bytes,stage:'packet',src:'192.168.0.1',dst:'192.168.0.2',dlSrc:'02:00:00:00:00:01',dlDst:'02:00:00:00:00:02',nativeFields:{'ip.src':'192.168.0.1'}};
const expected={'addressdemo.ip':'192.168.0.1','addressdemo.ip6':'2001:db8::1','addressdemo.mac':'02:00:00:00:00:01','addressdemo.source':'192.168.0.1','addressdemo.link':'02:00:00:00:00:01','addressdemo.same':true};
for(const options of [{},{optimize:false},{native:false}]){
 const ir=psLuaCompile(entries,options);
 for(const detail of [false,true]){const r=ir.decode({...meta,detail});assert.equal(r.error,undefined);assert.deepEqual({...r.values},expected);if(detail)assert(r.details.some(d=>d.key==='addressdemo.ip6'&&d.off===4&&d.len===16&&d.value==='2001:db8::1'))}
 assert.equal(ir.decode({...meta,dlSrc:undefined}).values['addressdemo.same'],false);
 assert.equal(ir.decode({...meta,bytes:bytes.slice(0,29)}).error,undefined);
}
const trace=psLuaDebugRun(entries,meta);assert(trace.points.some(p=>p.vars.some(v=>v.name==='ip6'&&v.type==='Address'&&v.value==='2001:db8::1')));
for(const bad of ['Address.ip("192.168.0.999")','Address.ipv6("2001:::1")','Address.ipv6("1:2:3:4:5:6:7:8::")','Address.ether("02:00:00:00:00")','Address.ip("host.example")'])assert.throws(()=>psLuaCompile([{name:'bad.lua',code:'local bad='+bad+'\n'+code}]),/Invalid/);
assert(!psLuaToJs(code,'address-fields.lua').complete);
console.log('PASS Address IPv4/IPv6/MAC, comparisons, embedded IPv4 and compression, pinfo and FieldInfo, little endian, generated and byte ranges, validation, debug watch, no incomplete migration');
const ir=psLuaCompile(entries),pcap=fs.readFileSync(new URL('../examples/plugins/address-fields.pcap',import.meta.url));
let frames=0;for(let off=24;off<pcap.length;){const n=pcap.readUInt32LE(off+8),raw=pcap.subarray(off+16,off+16+n);const packet=decode(raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.length),{off:0,cap:n,len:n,link:1,ts:1700000000,frame:++frames},false);const r=ir.decode({...meta,src:packet.src,dst:packet.dst,dlSrc:packet.f['eth.src'],dlDst:packet.f['eth.dst'],nativeFields:psLuaFieldInputs(ir.extractors,packet),bytes:raw.subarray(42)});assert.equal(r.error,undefined);if(frames===1)assert.deepEqual({...r.values},expected);else assert.deepEqual({...r.values},{});off+=16+n}assert.equal(frames,2);
assert(compileFilter('addressdemo.ip == 192.168.0.1',new Set(Object.keys(ir.fields)))(expected));
console.log('PASS actual PCAP network + Ethernet context, truncated frame, display filter');
const explicit=psLuaCompile([{name:'extra.lua',code:code.replace('tree:add(g,tvb(4,16))','tree:add(g,"2001:0DB8:0:0:0:0:0:1")')}]).decode({...meta,detail:true});
assert.equal(explicit.values['addressdemo.ip6'],'2001:db8::1');assert(explicit.details.some(d=>d.key==='addressdemo.ip6'&&d.value==='2001:db8::1'&&d.off===-1));
const wrong=psLuaCompile([{name:'extra.lua',code:code.replace('tree:add(g,tvb(4,16))','tree:add(g,ip)')}]).decode(meta);assert.match(wrong.error,/Address field type mismatch/);
const readonly=psLuaCompile([{name:'extra.lua',code:code.replace('local ip6=tvb(4,16):ipv6()','local ip6=tvb(4,16):ipv6()\n ip6.type=2')}]).decode(meta);assert.match(readonly.error,/Cannot assign member/);
console.log('PASS canonical explicit string detail, mismatched type and read-only Address properties');
