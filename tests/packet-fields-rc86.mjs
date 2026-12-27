import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/packet-fields.lua',import.meta.url),'utf8');
const entries=[{name:'packet-fields.lua',code}],bytes=Uint8Array.from(Buffer.from('2b06010401823781000300112233445566770003aabbcc020012344f4b006a756e6b000064653a61643a62653a6566','hex'));
const m={id:1,proto:'udp',sp:12345,dp:32094,bytes,stage:'packet'};
const expected={'packetfields.oid':'1.3.6.1.4.1.311','packetfields.raw':'2b060104018237','packetfields.relative':'128.3','packetfields.relative_raw':'810003','packetfields.eui':'00:11:22:33:44:55:66:77','packetfields.eui_le':'77:66:55:44:33:22:11:00','packetfields.data':'aabbcc','packetfields.data_le':'1234','packetfields.value':'aabbcc','packetfields.text':'OK','packetfields.textnext':30,'packetfields.hex':'deadbeef','packetfields.next':47};
const spans={'packetfields.oid':[0,7],'packetfields.relative':[7,3],'packetfields.eui':[10,8],'packetfields.eui_le':[10,8],'packetfields.data':[18,5],'packetfields.data_le':[23,4],'packetfields.text':[27,3],'packetfields.hex':[36,11]};
for(const opts of [{},{optimize:false},{native:false}]){
 const ir=psLuaCompile(entries,opts);
 for(const detail of [false,true]){const result=ir.decode({...m,detail});assert.equal(result.error,undefined,result.error);assert.deepEqual({...result.values},expected);if(detail)for(const [key,[off,len]] of Object.entries(spans)){const d=result.details.find(d=>d.key===key);assert.deepEqual([d.off,d.len],[off,len],key);assert.equal(d.value,expected[key],key)}}
 assert.match(ir.decode({...m,bytes:bytes.slice(0,21)}).error,/truncated payload/);
 const malformed=bytes.slice();malformed[0]=0x80;assert.match(ir.decode({...m,bytes:malformed}).error,/Malformed OID/);
 const badHex=bytes.slice();badHex[46]=122;const bad=ir.decode({...m,bytes:badHex,detail:true});assert.equal(bad.error,undefined);assert.equal(bad.values['packetfields.hex'],undefined);assert(!('packetfields.next' in bad.values));assert(bad.details.some(d=>d.text.includes('invalid hexadecimal bytes')));
 assert(compileFilter('packetfields.oid == "1.3.6.1.4.1.311"',new Set(Object.keys(ir.fields)))(expected));
}
const nativeCode=`local p=Proto('nativefields','Native fields')
local f=ProtoField.uint_bytes('nativefields.bytes','Bytes')
local g=ProtoField.oid('nativefields.oid','OID')
local e=ProtoField.eui64('nativefields.eui','EUI64')
function p.dissector(buf,pinfo,tree)
 tree:add(f,buf(18,2))
 tree:add(g,buf(0,7))
 tree:add_le(e,buf(10,8))
end
DissectorTable.get('udp.port'):add(32094,p)`;
const nativeEntries=[{name:'native.lua',code:nativeCode}];
const ne=psLuaCompile(nativeEntries),ge=psLuaCompile(nativeEntries,{optimize:false});
assert.equal(ne.nativeInfo[0].engine,'Native fixed layout');assert.deepEqual(ne.decode(m),ge.decode(m));assert.equal(ne.decode(m).values['nativefields.bytes'],'aabbcc');assert.equal(ne.decode({...m,detail:true}).details.find(d=>d.key==='nativefields.bytes').len,5);
const subCode=`local p=Proto('sub','Sub')
local f=ProtoField.uint_bytes('sub.data','Bytes')
local n=ProtoField.uint16('sub.next','Next')
function p.dissector(buf,pinfo,tree)
 local child=buf(18,5):tvb()
 local t,v,o=tree:add_packet_field(f,child(0,2),ENC_BIG_ENDIAN)
 tree:add(n,o)
end
DissectorTable.get('udp.port'):add(32094,p)`;
const sub=psLuaCompile([{name:'sub.lua',code:subCode}]);assert.deepEqual({...sub.decode({...m,detail:true}).values},{'sub.data':'aabbcc','sub.next':5});assert.equal(sub.decode({...m,detail:true}).details[0].off,18);
const trunc=psLuaCompile([{name:'truncated-sub.lua',code:subCode.replace('buf(18,5)','buf(18,4)')}]);assert.match(trunc.decode(m).error,/truncated payload/);
assert(!psLuaToJs(code,'packet-fields.lua').complete);
const capture=fs.readFileSync(new URL('../examples/plugins/packet-fields.pcap',import.meta.url));let frames=0;const project=psLuaCompile(entries);
for(let off=24;off<capture.length;){const n=capture.readUInt32LE(off+8),raw=capture.subarray(off+16,off+16+n);const packet=decode(raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.length),{off:0,cap:n,len:n,link:1,ts:1700000000,frame:++frames},false);assert.equal(packet.f['udp.dstport'],32094);const r=project.decode({...m,bytes:raw.subarray(42)});if(frames===1)assert.deepEqual({...r.values},expected);if(frames===2||frames===3)assert(r.error);if(frames===4)assert.equal(r.values['packetfields.hex'],undefined);off+=16+n}assert.equal(frames,4);
console.log('PASS OID, relative OID, EUI64, length-prefix, ByteArray returns, hex encoding, stringz offset, exact range, native parity, parent bounds, real PCAP and conversion guard');
const edgeCode=`local p=Proto('edge','Edge cases')
local oid=ProtoField.oid('edge.oid','OID')
local rel=ProtoField.rel_oid('edge.rel','Relative OID')
local b=ProtoField.uint_bytes('edge.bytes','Payload')
local n=ProtoField.uint16('edge.offset','Offset')
function p.dissector(buf,pinfo,tree)
 local t,v,o=tree:add_packet_field(oid,buf(1,buf:len()-1),ENC_BIG_ENDIAN)
 tree:add(n,o)
end
DissectorTable.get('udp.port'):add(32094,p)`;
const ep=psLuaCompile([{name:'edges.lua',code:edgeCode}]);
const arc=v=>{let a=[Number(v&127n)];v>>=7n;while(v){a.unshift(Number(v&127n)|128);v>>=7n}return a};
const valid=[0n,39n,40n,79n,80n,128n,9007199254740991n];
for(const x of valid){const a=Uint8Array.of(0,...arc(x),...arc(4294967296n));const r=ep.decode({...m,bytes:a});const root=x<40n?0n:x<80n?1n:2n;assert.equal(r.values['edge.oid'],[root,x-root*40n,4294967296n].join('.'));assert.equal(r.values['edge.offset'],a.length)}
for(const a of [[0],[0,0x80],[0,0x81],[0,...arc(9007199254740992n)]])assert(ep.decode({...m,bytes:Uint8Array.from(a)}).error);
const emptyCode=edgeCode.replace('local t,v,o=tree:add_packet_field(oid,buf(1,buf:len()-1),ENC_BIG_ENDIAN)','local t,v,o=tree:add_packet_field(b,buf(0,1),ENC_BIG_ENDIAN)');
const empty=psLuaCompile([{name:'empty.lua',code:emptyCode}]);assert.deepEqual({...empty.decode({...m,bytes:Uint8Array.of(0),detail:true}).values},{'edge.bytes':'','edge.offset':1});
const rangeCode=subCode.replace('tree:add(n,o)','tree:add(n,child(2,1):offset())');
assert.equal(psLuaCompile([{name:'offset.lua',code:rangeCode}]).decode(m).values['sub.next'],2);
const trace=psLuaDebugRun(entries,m);assert(trace.points.some(p=>p.vars.some(v=>v.name==='oid'&&v.type==='ByteArray')));
console.log('PASS first OID arc boundaries, large safe-integer arcs, invalid/overflow/truncated arcs, empty length prefix, nested Tvb offset, debugger ByteArray');
