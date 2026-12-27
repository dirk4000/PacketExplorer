import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
// Regression: the newly added sixth replay partition must remain bounded under
// scan pressure and not publish stale asynchronous Wasmoon results after reset.
const code=`local p=Proto('soaklua','Lua soak')
local f=ProtoField.uint8('soaklua.value','Value');p.fields={f}
function p.dissector(buf,pinfo,tree)
 tree:add(f,buf(0,1));pinfo.cols.info='frame '..pinfo.number
 return buf:len()
end
DissectorTable.get('udp.port'):add(32080,p)`;
const ir=psLuaReplayConfigure(psLuaCompile([{name:'soak.lua',code}]),true),cache=ir.replay;
const caches=[new PsTcpReplayCache(),new PsIPReplayCache(),new PsUaServiceReplayCache(),new PsTransactionReplay(),new PsJsReplayCache(),cache];
psReplayBudgetApply(caches,10);assert.equal(caches.reduce((n,c)=>n+c.limit,0),10*1048576);cache.maxEntries=64;
const count=256,passes=50,metas=Array.from({length:count},(_,i)=>({id:i+1,proto:'udp',sp:40000,dp:32080,src:'10.0.0.1',dst:'10.0.0.2',ts:42+i/1000,stage:'datagram',reconstructed:true,protocolPresence:true,bytes:Uint8Array.of(i)}));
const expected=metas.map(m=>ir.decode(m));for(let n=0;n<=passes;n++){psReplayScanBegin(cache);for(const [i,m] of metas.entries()){assert.deepEqual(cache.decode(ir,m,true),expected[i]);assert(cache.bytes<=cache.limit);assert(cache.entries.size<=64)}psReplayScanEnd(cache,true)}
assert.equal(cache.stats().hits,passes*64);assert.equal(cache.stats().decodes,count+passes*(count-64));assert.equal(cache.stats().evictions,0);assert(cache.stats().scanSkipped>0);
const before=cache.stats().entries;psReplayScanBegin(cache);cache.decode(ir,metas[0],true);psReplayScanEnd(cache,false);assert.equal(cache.stats().entries,before);
// budget reset and newly selected cache size preserve the total limit exactly.
psReplayBudgetApply(caches,20);assert.equal(cache.stats().entries,0);assert.equal(caches.reduce((n,c)=>n+c.limit,0),20*1048576);assert.equal(caches[3].work.limitBytes,caches[3].limit);
// Async race: a result from a terminated/reconfigured Wasmoon pass cannot
// repopulate the cache after a clear. It can still complete for its caller.
const wasm=psWasmoonReplayConfigure({udp:[32080]},true);let resolve;
const pending=wasm.decodeAsync(()=>new Promise(r=>resolve=r),metas[0],true);wasm.clear();resolve(expected[0]);assert.deepEqual(await pending,expected[0]);assert.equal(wasm.stats().entries,0);
let calls=0;const actual=()=>{calls++;return Promise.resolve(expected[0])};await wasm.decodeAsync(actual,metas[0],true);await wasm.decodeAsync(actual,metas[0],true);assert.equal(calls,1);assert.equal(wasm.stats().hits,1);
psReleaseResourceCaches([...caches,wasm],[]);assert(caches.every(c=>c.stats().estimatedBytes===0));assert.equal(wasm.stats().estimatedBytes,0);
console.log('PASS RC129 Lua replay soak: '+(passes+1)+' x '+count+' actual IR messages, '+passes*64+' warm hits, stable output, six-way budget and stale async result guard');
