import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/time-fields.lua',import.meta.url),'utf8');
const entries=[{name:'time-fields.lua',code}],ir=psLuaCompile(entries);
const bytes=new Uint8Array(20),v=new DataView(bytes.buffer);v.setUint32(0,1700000000);v.setUint32(4,123456789);v.setUint32(8,1700000000,true);v.setUint32(12,123456788,true);v.setUint32(16,42);
const meta={id:1,proto:'udp',sp:12345,dp:32090,bytes,stage:'packet'};
const expected={'timedemo.epoch':'1700000000.123456789','timedemo.delta':'-0.000000001','timedemo.le':'1700000000.123456788','timedemo.generated':'-0.000000001','timedemo.seconds':'42.000000000'};
for(const detail of [false,true]){const r=ir.decode({...meta,detail});assert.equal(r.error,undefined);assert.deepEqual({...r.values},expected);if(detail){assert(r.details.some(x=>x.key==='timedemo.epoch'&&x.off===0&&x.len===8&&x.value===expected['timedemo.epoch']));assert(r.details.some(x=>x.key==='timedemo.generated'&&x.off===-1&&x.generated));}}
const trace=psLuaDebugRun(entries,meta);assert(trace.points.some(p=>p.vars.some(v=>v.name==='diff'&&v.type==='NSTime'&&v.value==='-0.000000001')));
const invalid=bytes.slice();new DataView(invalid.buffer).setUint32(4,1e9);assert.match(ir.decode({...meta,bytes:invalid}).error,/nanoseconds out of range/);assert.deepEqual({...ir.decode({...meta,bytes:bytes.slice(0,19)}).values},{});
assert(!psLuaToJs(code,'time-fields.lua').complete);
console.log('PASS NSTime exact epoch, negative 1ns delta, constructor, mutation/carry, comparison, unary minus, tonumber, 4/8-byte ranges, endian, error, generated value, debug watch, migration fails closed');
const known=new Set(Object.keys(ir.fields));
assert(compileFilter('timedemo.epoch == "1700000000.123456789"',known)(expected));
assert(!compileFilter('timedemo.epoch == "1700000000.123456788"',known)(expected),'filter must distinguish one nanosecond');
const capture=fs.readFileSync(new URL('../examples/plugins/time-fields.pcap',import.meta.url));
let frames=0;for(let off=24;off<capture.length;){const n=capture.readUInt32LE(off+8),raw=capture.subarray(off+16,off+16+n);const packet=decode(raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.length),{off:0,cap:n,len:n,link:1,ts:1700000000,frame:++frames},false);assert.equal(packet.f['udp.dstport'],32090);const r=ir.decode({...meta,bytes:raw.subarray(42)});if(frames===1)assert.deepEqual({...r.values},expected);if(frames===2)assert.deepEqual({...r.values},{});if(frames===3)assert.match(r.error,/nanoseconds out of range/);off+=16+n}assert.equal(frames,3);
console.log('PASS PCAP native UDP decoder and three timestamp fixtures, exact string filter equality');
