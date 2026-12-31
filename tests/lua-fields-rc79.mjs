import { grabProductText, productLine, readProductHtml } from "./helpers/product-html.mjs";
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=readProductHtml();
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/field-extract.lua',import.meta.url),'utf8'),entries=[{name:'field-extract.lua',code}];
const ir=psLuaCompile(entries);assert.deepEqual(ir.extractors,['udp.dstport','ip.src','ip.addr','tcp.dstport']);
const meta={id:12,proto:'udp',sp:1500,dp:32000,bytes:new Uint8Array([0x12,0x34]),stage:'packet'};
const nativeFields=psLuaFieldInputs(ir.extractors,{f:{'udp.dstport':32000,'ip.src':'192.168.0.1','ip.addr':['192.168.0.1','192.168.0.2'],'not.requested':7,'opcua.password':'SECRET'}});
assert.deepEqual({...nativeFields},{'udp.dstport':32000,'ip.src':'192.168.0.1','ip.addr':['192.168.0.1','192.168.0.2']});
const expected={'fielddemo.frame':12,'fielddemo.port':32000,'fielddemo.source':'192.168.0.1','fielddemo.endpoints':'192.168.0.1 -> 192.168.0.2','fielddemo.no_tcp':true};
for(const detail of [false,true]){
 const result=ir.decode({...meta,nativeFields,detail});assert.equal(result.error,undefined);assert.deepEqual({...result.values},expected);if(detail)assert(result.details.filter(x=>x.key).every(x=>x.off===-1&&x.len===0&&x.generated));
}
assert.deepEqual({...ir.decode(meta).values},{'fielddemo.frame':12,'fielddemo.no_tcp':true});
assert.deepEqual({...ir.decode({...meta,nativeFields,stage:'datagram'}).values},{'fielddemo.frame':12,'fielddemo.no_tcp':true});
assert.equal(psLuaFieldInputs([],{}),undefined);assert(psLuaExtractableName('frame.time_epoch'));assert(psLuaExtractableName('tcp.stream'));assert(psLuaExtractableName('trdp.comid'));assert.equal(psLuaFieldInputs(['trdp.comid'],{proto:'UDP',f:{trdp:true,'trdp.comid':123}})['trdp.comid'],undefined);assert.equal(psLuaFieldInputs(['trdp.comid'],{proto:'TRDP',f:{trdp:true,'trdp.comid':123}})['trdp.comid'],123);assert(!psLuaExtractableName('tcp.time_delta'));
assert.throws(()=>psLuaCompile([{name:'bad.lua',code:code.replace('udp.dstport','tcp.payload')}]),/supported literal field name/);
assert.throws(()=>psLuaCompile([{name:'bad.lua',code:code.replace('local udp_dst = Field.new("udp.dstport")','local udp_dst = Field.new("udp.dstport")()')}]),/packet callback/);
const trace=psLuaDebugRun(entries,{...meta,nativeFields});assert.deepEqual({...trace.result.values},{...expected,fielddemo:true});assert(trace.points.some(p=>p.vars.some(v=>v.name==='f'&&v.type==='FieldInfo')));
const refCode=`local p=Proto("framedemo","Frame")
local f=ProtoField.framenum("framedemo.ref","Frame",base.NONE,frametype.RESPONSE,0)
local g=ProtoField.new("Link","framedemo.link",ftypes.FRAMENUM,frametype.ACK,base.NONE)
p.fields={f,g}
function p.dissector(tvb,pinfo,tree)
 tree:add(f,tvb(0,4))
 tree:add(g,tvb(4,4))
end
DissectorTable.get("udp.port"):add(32000,p)`;
const r=psLuaCompile([{name:'frame.lua',code:refCode}]);const bytes=new Uint8Array([0,0,0,42,0,0,1,1]);
assert.deepEqual({...r.decode({...meta,bytes}).values},{'framedemo.ref':42,'framedemo.link':257});
assert.match(r.decode({...meta,bytes:bytes.slice(0,3)}).error,/bounds/);
const ported=psLuaToJs(refCode,'frame.lua');assert(ported.complete,JSON.stringify(ported.issues));assert.equal(psJsProject([{name:'frame.js',code:ported.code}]).issues.size,0);
assert(!psLuaToJs(code,'field-extract.lua').complete,'Field extractor migration must fail closed');
const pcap=fs.readFileSync(new URL('../examples/plugins/telemetry.pcap',import.meta.url));let n=pcap.readUInt32LE(32);const raw=pcap.buffer.slice(pcap.byteOffset+40,pcap.byteOffset+40+n);const frame=decode(raw,{off:0,cap:n,len:n,link:1,ts:123,frame:1},false);const fields=psLuaFieldInputs(ir.extractors,frame);assert.equal(fields['udp.dstport'],32000);
console.log('PASS Field/FieldInfo callable and properties, native header snapshot, repeated/missing fields, real PCAP native decoder, no stale data, no imaginary offsets, trace, framed-stage exclusion, framenum constructors, JS migration/rejection');

const guid=`local p=Proto("guiddemo","GUID")
local f=ProtoField.guid("guiddemo.be","Big endian")
local g=ProtoField.new("Little endian","guiddemo.le",ftypes.GUID)
p.fields={f,g}
function p.dissector(tvb,pinfo,tree)
 tree:add(f,tvb(0,16))
 tree:add_le(g,tvb(0,16))
end
DissectorTable.get("udp.port"):add(32000,p)`;
const gr=psLuaCompile([{name:'guid.lua',code:guid}]);const guidBytes=Uint8Array.from(Buffer.from('00112233445566778899aabbccddeeff','hex'));const gd=gr.decode({...meta,bytes:guidBytes,detail:true});assert.deepEqual({...gd.values},{'guiddemo.be':'00112233-4455-6677-8899-aabbccddeeff','guiddemo.le':'33221100-5544-7766-8899-aabbccddeeff'});assert(gd.details.every(x=>x.off===0&&x.len===16));assert.match(gr.decode({...meta,bytes:guidBytes.slice(0,15)}).error,/bounds/);
console.log('PASS GUID network/little endian, exact highlighted width, truncated rejection');
// Production indexer data path using an actual capture packet and normal IR.
const uiMod=html.split('<script type="module">')[1].split('</script>')[0],idx=uiMod.indexOf('async function indexLua(');
const packet={...frame,id:1,file:0,off:0,ts:123};
const context={luaIR:ir,worker:null,packets:[packet],captures:[{}],virtualDirty:false,luaFields:new Map(Object.entries(ir.fields)),luaPorts:ir.ports,luaCompileIssues:new Map(),TRDP_LUA_COMPAT:new Set(),fieldHas,fieldSet,psLuaFieldInputs,performance,invalidatePluginDebug(){},rawBytes:async(_,off,len)=>new Uint8Array(raw,off,len),irDecodeBatch:async list=>list.map(m=>ir.decode(m)),fmt:String,$:()=>({}),showLuaDiagnostics:s=>assert(!s,s),selected:null};
vm.runInNewContext(uiMod.slice(idx,uiMod.indexOf('\n',idx)),context);
await context.indexLua();assert.equal(packet.f['fielddemo.port'],32000);assert.equal(packet.f['fielddemo.source'],packet.f['ip.src']);assert.equal(packet.f['fielddemo.frame'],1);
console.log('PASS production Lua indexer with decoded telemetry PCAP: native field inputs and indexed output');
