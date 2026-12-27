import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/legacy-bytes.lua',import.meta.url),'utf8');
const ir=psLuaCompile([{name:'legacy-bytes.lua',code}]),migration=psLuaToJs(code,'legacy-bytes.lua');assert.equal(migration.complete,true,JSON.stringify(migration.issues));
const js=psJsProject([{name:'legacy-bytes.js',code:migration.code}]);assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
const route=psJsRoute(js,'udp',40000,32457);
for(const bytes of [Uint8Array.of(0,0xab,0xff),Uint8Array.of(0x10,0x20,0x30,0x40),Uint8Array.of(99,0,0xab,0xff,99).subarray(1,4)]){
 const m={id:1,proto:'udp',sp:40000,dp:32457,bytes,detail:true},r=ir.decode(m);assert.equal(r.error,undefined);
 const out={},items=route.run(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),m,'packet',(k,v)=>out[k]=v,true);
 assert.equal(out['js.legacybytes.status'],'decoded',JSON.stringify(out));
 for(const [name,off,len] of [['payload',1,2],['raw',0,3],['explicit',1,2]]){const key='legacybytes.'+name,expected=Buffer.from(bytes.subarray(off,off+len)).toString('hex');assert.equal(r.values[key],expected);assert.equal(out['js.'+key],expected);for(const [tree,k] of [[r.details,key],[items,'js.'+key]]){const x=tree.find(t=>t.key===k);assert(x,k);assert.equal(x.off,off);assert.equal(x.len,len)}}
}
console.log('PASS legacy ProtoField.bytes and ProtoField.new(ftypes.BYTES), base.COLON/DASH, implicit and explicit ByteArray, IR/JS identical value and byte ranges');
