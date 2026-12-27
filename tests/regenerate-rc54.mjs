import fs from 'node:fs';import vm from 'node:vm';import path from 'node:path';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['luaIR','luaPort'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const root=new URL('../examples/',import.meta.url);
for(const rel of ['integration/chunked-telemetry','reassembly/media-tcp','reassembly/media-udp','reassembly/variants/media-tcp-framing','classic-scope/classic-scope','readable-loop/readable-loop']){
 const code=fs.readFileSync(new URL(rel+'.lua',root),'utf8'),result=psLuaToJs(code,path.basename(rel)+'.lua');assert.equal(result.complete,true,JSON.stringify(result.issues));fs.writeFileSync(new URL(rel+'.js',root),result.code);
}
