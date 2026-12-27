import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const fixture=path=>fs.readFileSync(new URL(path,import.meta.url),'utf8');
const fixed=fixture('fixtures/engine-bench.lua');
const loop=fixed.replace(' if buf:len()<12 then return end',' if buf:len()<44 then return end\n local sum=0\n for i=12,42,2 do sum=sum+buf(i,2):int() end').replace('tree:add(f.counter,buf(8,4))','tree:add(f.counter,nil,sum)');
const enums=fixture('../examples/plugins/enum-mapping.lua');
const dict=`local p=Proto('mapping','Dictionary')
local names={[0]='Idle',[1]='Running'}
local f=ProtoField.string('mapping.label','Label')
p.fields={f}
function p.dissector(buf,pinfo,tree)
 if buf:len()<1 then return end
 local n=buf(0,1):uint()
 tree:add(f,nil,names[n] or 'Unknown')
end
DissectorTable.get('udp.port'):add(32080,p)`;
const globals=fixed.replaceAll('local p=', 'p=').replaceAll('local f=', 'f=').replace("DissectorTable.get('udp.port'):add(32074,p)","routes=DissectorTable.get('udp.port'); routes:add(32074,p)");
let checks=0;
for(const [name,code,port] of [['fixed',fixed,32074],['loop',loop,32074],['enum',enums,32008],['dictionary',dict,32080],['globals',globals,32074]]){
 const r=psLuaToJs(code,name+'.lua');assert.equal(r.complete,true,JSON.stringify(r.issues));assert.match(r.code,/Original Lua source/);assert.match(r.code,/register\(/);assert.ok(!r.code.includes('psLuaCompile'));
 const lua=psLuaCompile([{name:name+'.lua',code}],{packetBudget:32768});const js=psJsProject([{name:name+'.js',code:r.code}]);assert.equal(js.issues.size,0);
 for(let i=0;i<256;i++){const bytes=new Uint8Array(64);for(let n=0;n<bytes.length;n++)bytes[n]=(i+n*7)%256;const v=new DataView(bytes.buffer);for(const [sp,dp] of [[port,44444],[44444,port]]){const m={id:1,proto:'udp',sp,dp,bytes};const expected=lua.decode(m);assert.equal(expected.error,undefined);const result={};psJsRoute(js,'udp',sp,dp).run(v,m,'packet',(k,x)=>{if(!k.endsWith('.status'))result[k.slice(3)]=x});assert.deepEqual(result,{...expected.values},name+' '+i);checks++}}
 if(name==='fixed'||name==='loop'||name==='enum'||name==='dictionary'){fs.writeFileSync(new URL('../examples/js/ported-'+name+'.js',import.meta.url),r.code);}
}
for(const [code,fragment] of [ [fixed.replace('tree:add(f.sequence,buf(0,4))','for value in mystery() do\n   break\n end'),'for value in mystery() do'],[fixture('../examples/plugins/compat-gmatch.lua').replace('(.-)', '('),'Unfinished Lua capture'],[fixed.replace('tree:add(f.sequence,buf(0,4))','tree:add(f.sequence,buf(0,4)):unsupported_method()'),'unsupported_method'],[fixed+'\n@','source could not be parsed'],[fixed.replace('tree:add(f.sequence,buf(0,4))','local f=1; tree:add(f.sequence,buf(0,4))'),'Expected registered ProtoField']]){
 const r=psLuaToJs(code);assert.equal(r.complete,false);assert.ok(r.code.includes(fragment),fragment);assert.match(r.code,/throw new Error\("Incomplete Lua migration:/);const js=psJsProject([{name:'draft.js',code:r.code}]);assert.equal(js.active.size,0);assert.match(js.issues.get('draft.js'),/Incomplete Lua migration/);checks++;
}
const tcp=psLuaToJs(fixed.replace("'udp.port'","'tcp.port'"));assert.equal(tcp.complete,true);assert.ok(tcp.warnings.some(w=>w.message.includes('TCP segment mode preserved')));assert.doesNotMatch(tcp.code.split('// Original Lua source')[0],/framing:|desegment: true/);
console.log('PASS '+checks+' Lua-to-JS field comparison and incomplete-draft checks');
