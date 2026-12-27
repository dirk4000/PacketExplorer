import fs from 'node:fs'; import vm from 'node:vm'; import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['luaIR','luaPort','jsDissectorCore']) vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const source=fs.readFileSync(new URL('../examples/integration/chunked-telemetry.lua',import.meta.url),'utf8');
const compile=code=>psLuaCompile([{name:'chunked-telemetry.lua',code}],{packetBudget:32768});
const port=code=>psLuaToJs(code,'chunked-telemetry.lua');
const r=port(source);assert.equal(r.complete,true,JSON.stringify(r.issues));assert.equal(r.code,fs.readFileSync(new URL('../examples/integration/chunked-telemetry.js',import.meta.url),'utf8'));
const ir=compile(source);assert.deepEqual(ir.framing(42000,32142),{type:'length',offset:0,bits:16,endian:'be',add:2,luaId:'ctelemetry'});assert.deepEqual(ir.framing(32142,42000),ir.framing(42000,32142));assert.equal(ir.framing(40000,40001),null);
const proj=psJsProject([{name:'chunked.js',code:r.code}]);assert.equal(proj.issues.size,0);
const fixed=source.replace('return tvb(offset, 2):uint() + 2','return 10');assert.equal(port(fixed).complete,true);assert.equal(compile(fixed).framing(32142,1).size,10);
const le=source.replace('return tvb(offset, 2):uint() + 2','return tvb(offset + 2, 2):le_uint() + 4').replace('tree,2,pdu_length','tree,4,pdu_length');assert.equal(port(le).complete,true);assert.equal(compile(le).framing(1,32142).endian,'le');assert.equal(compile(le).framing(1,32142).offset,2);
for(const bad of [source.replace('tree,2,pdu_length','tree,8,pdu_length'),source.replace('decode_pdu)\nend','decode_pdu,false)\nend'),source.replace('tvb(offset, 2):uint()','tvb(0, 2):uint()'),source.replace('tvb(offset, 2):uint() + 2','tvb(offset, 2):uint() * 2')]){assert.equal(port(bad).complete,false);assert.throws(()=>compile(bad),/dissect_tcp_pdus/)}
assert.deepEqual(ir.decode({id:1,proto:'tcp',sp:42000,dp:32142,bytes:new Uint8Array([0]),stage:'packet'}).values,{});
console.log('PASS canonical TCP framing, fixed/LE variants, bidirectional routes, incomplete segment guard, four unsupported framing patterns rejected');
