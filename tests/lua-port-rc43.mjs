import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['luaIR','luaPort','jsDissectorCore']) vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const read=n=>fs.readFileSync(new URL('../examples/plugins/'+n,import.meta.url),'utf8');
const lib={name:'lib.binary.lua',code:read('lib.binary.lua'),module:true};
let count=0;
for(const [name,code,mods] of [['telemetry.lua',read('telemetry.lua'),[]],['telemetry-modular.lua',read('telemetry-modular.lua'),[lib]],['module-value.lua',read('telemetry-modular.lua').replace('t:add(f.seq,buf(2,2))','t:add(f.seq,nil,binary.seq(buf))'),[lib]]]){
 const result=psLuaToJs(code,name,mods);assert.equal(result.complete,true,JSON.stringify(result.issues));if(mods.length)assert.match(result.code,/Original Lua module: lib.binary.lua/);
 const ir=psLuaCompile([{name,code},...mods]);const js=psJsProject([{name:name+'.js',code:result.code}]);assert.equal(js.issues.size,0);assert.equal(js.active.size,1);assert.equal(js.routes.udp.size,1);assert.equal(js.routes.tcp.size,1);assert.equal(js.routes.tcp.get(32000).workerSafe,false);assert.equal(js.routes.udp.get(32000).workerSafe,true);
 for(const proto of ['tcp','udp'])for(const [sp,dp] of [[32000,50000],[50000,32000]])for(let i=0;i<256;i++){
  const bytes=new Uint8Array(i%5===0?3:8);for(let n=0;n<bytes.length;n++)bytes[n]=(i+n*7)%256;if(bytes.length===8){new DataView(bytes.buffer).setFloat32(4,i*.25,true)}
  const m={id:1,proto,sp,dp,bytes};const expected=ir.decode(m);assert.equal(expected.error,undefined);const fields={};psJsRoute(js,proto,sp,dp).run(new DataView(bytes.buffer),m,'packet',(k,v)=>{if(!k.endsWith('.status'))fields[k==='js._columns.info'?'info':k==='js._columns.protocol'?'protocol':k.slice(3)]=v});assert.deepEqual(fields,{...expected.values});count++;
 }
 if(name!=='module-value.lua')fs.writeFileSync(new URL('../examples/js/ported-'+name.replace('.lua','.js'),import.meta.url),result.code);
}
const bad=psLuaToJs(read('telemetry-modular.lua'),'telemetry-modular.lua',[]);assert.equal(bad.complete,false);assert.match(bad.code,/Missing Lua module lib.binary/);
const cyc={...lib,code:'local b = require("lib.binary")\nreturn b'};assert.equal(psLuaToJs(read('telemetry-modular.lua'),'telemetry-modular.lua',[cyc]).complete,false);
console.log('PASS '+count+' modular, standalone, and module-derived field comparisons (TCP/UDP, both directions, short packets), missing/cyclic modules rejected');
