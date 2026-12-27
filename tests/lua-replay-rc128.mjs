import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const lua=`local p=Proto('replaylua','Replay Lua')
local f=ProtoField.uint8('replaylua.value','Value')
p.fields={f}
function p.dissector(t,pinfo,tree)
 if t:len()==0 then return 0 end
 if t(0,1):uint()==255 then return t(20,1):uint() end
 scratch=t(0,1):uint()
 tree:add(f,t(0,1),scratch)
 pinfo.cols.info='frame '..pinfo.number
 pinfo:add_packet_comment('review')
 return t:len()
end
DissectorTable.get('udp.port'):add(32080,p)`;
const entries=[{name:'replay.lua',code:lua}],ir=psLuaReplayConfigure(psLuaCompile(entries),true),cache=ir.replay;
const m={id:41,proto:'udp',sp:40000,dp:32080,src:'10.0.0.1',dst:'10.0.0.2',dlSrc:'00:11:22:33:44:55',dlDst:'00:11:22:33:44:66',ts:42,stage:'datagram',reconstructed:true,protocolPresence:true,detail:true,bytes:Uint8Array.of(7)};
const replayDecode=(meta=m,live=true,instrumented=false)=>cache.decode(ir,meta,live,instrumented);const first=replayDecode(),expected=ir.decode(m);assert.deepEqual(first,expected);assert.equal(cache.stats().entries,1);assert.equal(first.values['replaylua.value'],7);assert(first.details.length);
first.values['replaylua.value']=99;first.details[0].value=99;assert.deepEqual(replayDecode(),expected);assert.equal(cache.stats().hits,1);
for(const [k,v] of Object.entries({id:42,sp:40001,src:'10.0.0.9',dst:'10.0.0.9',dlSrc:'00:11:22:33:44:77',dlDst:'00:11:22:33:44:88',ts:43,detail:false,protocolPresence:false,bytes:Uint8Array.of(8)})){const before=cache.stats().decodes;const meta={...m,[k]:v};assert.deepEqual(replayDecode(meta),ir.decode(meta));assert.equal(cache.stats().decodes,before+1,k)}
const count=cache.stats().entries,hits=cache.stats().hits;for(const meta of [{...m,probe:true},{...m,stage:'packet'},{...m,reconstructed:false},{...m,nativeFields:{}},{...m,unknown:true}])replayDecode(meta);replayDecode(m,false);replayDecode(m,true,true);assert.equal(cache.stats().entries,count);assert.equal(cache.stats().hits,hits);
for(let i=0;i<2;i++){assert(replayDecode({...m,bytes:Uint8Array.of(255)}).error);assert.equal(Object.keys(replayDecode({...m,bytes:new Uint8Array()}).values).length,0)}assert.equal(cache.stats().entries,count);
cache.clear();cache.hash=()=>1;assert.equal(replayDecode().values['replaylua.value'],7);assert.equal(replayDecode({...m,bytes:Uint8Array.of(9)}).values['replaylua.value'],9);assert.equal(replayDecode().values['replaylua.value'],7);assert.equal(cache.stats().hits,0);
const unmarked=psLuaReplayConfigure(psLuaCompile([{name:'plain.lua',code:lua}]),false);assert.equal(unmarked.replay,undefined);
const opposite={name:'plain.lua',code:lua.replaceAll('replaylua','plainlua').replace('32080','32081')};const two=psLuaReplayConfigure(psLuaCompile([...entries,opposite]),true);assert.equal(two.replay.route({...m,dp:32081,sp:32080}).file,opposite.name);
const nativeFile=fs.readFileSync(new URL('../examples/reassembly/media-tcp-events.lua',import.meta.url),'utf8'),nativeEntry={name:'native.lua',code:nativeFile},native=psLuaReplayConfigure(psLuaCompile([nativeEntry]),true);assert.equal(native.replay,undefined);
const cs=[new PsTcpReplayCache(),new PsIPReplayCache(),new PsUaServiceReplayCache(),new PsTransactionReplay(),new PsJsReplayCache(),cache];psReplayBudgetApply(cs,10);assert.equal(cs.reduce((n,c)=>n+c.limit,0),10*1048576);assert.equal(cache.stats().entries,0);assert.equal(cs[3].stats().limitBytes,cs[3].limit);
// Actual declared-length TCP decoder and capture, complete PDU bytes read from stream.
const tcpEntry={name:'chunked-telemetry.lua',code:fs.readFileSync(new URL('../examples/integration/chunked-telemetry.lua',import.meta.url),'utf8')},tcp=psLuaReplayConfigure(psLuaCompile([tcpEntry]),true);assert(tcp.replay);
const file=fs.readFileSync(new URL('../examples/integration/chunked-telemetry.pcap',import.meta.url)),buf=file.buffer.slice(file.byteOffset,file.byteOffset+file.byteLength),ps=[...parseCapture(buf)].map((x,i)=>({...x,...decode(buf,x),file:0,id:i+1}));
const network=transportIndex(true);for(const p of ps)network.add(p);let pdus=0;
for(const flow of network.flows.values())for(const dir of [0,1]){const source=flow.packets.find(p=>streamDirection(flow,p)===dir);if(!source)continue;const framing=tcp.framing(source.sp,source.dp);if(!framing)continue;const stream=await streamParts(flow,[{buf}],dir,true);for(const r of reassembledPDUs(stream,framing,source.sp,source.dp).out){const meta={id:r.ids.at(-1),proto:'tcp',sp:source.sp,dp:source.dp,src:source.src,dst:source.dst,ts:source.ts,stage:'pdu',bytes:r.data,reconstructed:true,protocolPresence:true};const actual=tcp.decode(meta);assert(!actual.error,actual.error);assert.deepEqual(tcp.replay.decode(tcp,meta,true),actual);assert.deepEqual(tcp.replay.decode(tcp,meta,true),actual);pdus++}}
assert.equal(pdus,5);assert.equal(tcp.replay.stats().hits,5);console.log('PASS RC128 actual Lua IR TCP fixture, five exact PDU replays; byte and metadata invalidation, details and comments, mutation isolation, hash collision, budget, no probe / disabled replay');
// Production diagnostics: warn on explicit cross-engine overlap, separate
// rejected packets from exceptions, and keep successful mixed completion frames.
const jsProject=psJsProject([{name:'status.js',code:"register({id:'status',transport:'udp',ports:[32080],fields:['n'],decode(v,emit){emit('n',1)}})"}]);
const status=['rejected','error',['rejected','decoded'],'no_fields','awaiting_message'],packets=status.map((v,i)=>({id:i+1,sp:1,dp:32080,f:{udp:true,'js.status.status':v,...(i===1?{'js.status.error':'broken'}:{})}}));
const ctx=vm.createContext({$:id=>({value:'ir',textContent:'active'}),decodeAsRules:[{enabled:true,transport:'udp',port:32080,protocol:'Data'}],luaIR:null,worker:null,jsProject,plugins:[{kind:'js',name:'status.js',enabled:true}],luaFields:new Map(),luaCompileIssues:new Map(),luaActiveFiles:new Set(),wasmoonActiveFiles:new Set(),wasmoonDependencies:[],packets,view:packets,fieldHas});
for(const [a,b] of [['function registeredDecoderRoutes(){','function renderDecoderRegistry(){'],['function buildPluginDebug(){','function refreshPluginDebug(){']])vm.runInContext(html.slice(html.indexOf(a),html.indexOf(b)),ctx);
const report=ctx.buildPluginDebug(),r=report.plugins[0];assert.equal(r.matching,5);assert.equal(r.errors,1);assert.equal(r.rejected,1);assert.equal(r.decoded,1);assert.equal(r.noFields,1);assert.equal(r.notIndexed,1);assert.equal(r.firstErrors[0].frame,2);assert.equal(report.routeOverlaps.length,1);assert.equal(report.routeOverlaps[0].route,'udp:32080');console.log('PASS RC128 diagnostic outcome separation and cross-engine route overlap warning');
