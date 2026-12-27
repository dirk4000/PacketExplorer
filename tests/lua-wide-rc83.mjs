import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/wide-integers.lua',import.meta.url),'utf8');
const entries=[{name:'wide-integers.lua',code}],bytes=Uint8Array.from(Buffer.from('00200000000000010000000000000080','hex'));
const meta={id:1,proto:'udp',sp:12345,dp:32092,bytes,stage:'packet'};
const expected={'wideint.unsigned':'9007199254740993','wideint.signed':'-9223372036854775808','wideint.next':'9007199254740994','wideint.quotient':'6148914691236517205','wideint.remainder':'1','wideint.division':'-2','wideint.mask':'9007199254740992','wideint.high':'2097152','wideint.sign':'-8','wideint.check':true};
for(const options of [{},{optimize:false},{native:false}]){
 const ir=psLuaCompile(entries,options);
 for(const detail of [false,true]){const r=ir.decode({...meta,detail});assert.equal(r.error,undefined);assert.deepEqual({...r.values},expected);if(detail)assert(r.details.some(d=>d.key==='wideint.unsigned'&&d.off===0&&d.len===8&&d.value===expected['wideint.unsigned']))}
 assert.deepEqual({...ir.decode({...meta,bytes:bytes.slice(0,15)}).values},{});
}
const trace=psLuaDebugRun(entries,meta);assert(trace.points.some(p=>p.vars.some(v=>v.name==='a'&&v.type==='UInt64'&&v.value==='9007199254740993')));
for(const bad of ['UInt64("18446744073709551616")','Int64("9223372036854775808")','UInt64.fromhex("12345678901234567")'])assert.throws(()=>psLuaCompile([{name:'bad.lua',code:'local bad='+bad+'\n'+code}]),/out of range|Invalid/);
const ir=psLuaCompile(entries);for(const q of ['wideint.unsigned == "9007199254740993"','wideint.unsigned != "9007199254740992"'])assert(compileFilter(q,new Set(Object.keys(ir.fields)))(expected));
assert(!psLuaToJs(code,'wide-integers.lua').complete);
console.log('PASS 64-bit constructors, signed/unsigned arithmetic, wrap, shifts, rotations, endian, binary round-trip, exact fields and filter, watch and conversion guard');
const {arithmeticCode,vectors}=await import('./wide-vectors-rc83.mjs');
const vec=psLuaCompile([{name:'vectors.lua',code:arithmeticCode}]);for(const x of vectors()){const r=vec.decode({...meta,dp:32093,bytes:new Uint8Array(x.bytes)});assert.equal(r.error,undefined);assert.deepEqual({...r.values},x.expected)}
const div0=vec.decode({...meta,dp:32093,bytes:new Uint8Array(16)});assert.match(div0.error,/division by zero/);
console.log('PASS 290 deterministic signed/unsigned arithmetic vectors and division-by-zero');
const capture=fs.readFileSync(new URL('../examples/plugins/wide-integers.pcap',import.meta.url));
let frames=0;for(let off=24;off<capture.length;){const n=capture.readUInt32LE(off+8),raw=capture.subarray(off+16,off+16+n);const packet=decode(raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.length),{off:0,cap:n,len:n,link:1,ts:1700000000,frame:++frames},false);assert.equal(packet.f['udp.dstport'],32092);const r=ir.decode({...meta,bytes:raw.subarray(42)});assert.equal(r.error,undefined);if(frames===1)assert.deepEqual({...r.values},expected);else assert.deepEqual({...r.values},{});off+=16+n}assert.equal(frames,2);
console.log('PASS actual PCAP, native UDP decoder and truncated wide payload');
