import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const code=fs.readFileSync(new URL('../examples/plugins/compat-simple.lua',import.meta.url),'utf8');
const msg={id:1,proto:'udp',sp:50000,dp:17777,bytes:new Uint8Array([1,0x34,0x12])};
let count=0;
for(const options of [{},{optimize:false},{native:false}]){
 const p=psLuaCompile([{name:'compat-simple.lua',code}],options);
 for(const ports of [{sp:50000,dp:17777},{sp:17777,dp:50000}]){
 const r=p.decode({...msg,...ports});assert.equal(r.error,undefined);assert.equal(r.details,undefined);assert.deepEqual({...r.values},{'compatdemo.state':1,'compatdemo.state.label':'Ready','compatdemo.counter':4660,protocol:'COMPAT',info:'Decoded: 4660'});
 const d=p.decode({...msg,...ports,detail:true});assert.deepEqual(d.values,r.values);assert.deepEqual(d.details.map(x=>[x.text,x.depth,x.off,x.len]),[['Compatibility payload',0,0,3],['State (Ready)',1,0,1],['LE Counter = 4660',1,1,2],['Payload ends at 3',1,0,3]]);count++;
 }
 assert.deepEqual({...p.decode({...msg,bytes:new Uint8Array(2)}).values},{});count++;
 // A second plugin can use the same global names independently.
 const other=code.replaceAll('compatdemo','otherdemo').replaceAll('17777','17778');const both=psLuaCompile([{name:'a.lua',code},{name:'b.lua',code:other}],options);assert.equal(both.decode(msg).values['compatdemo.state'],1);assert.equal(both.decode({...msg,dp:17778}).values['otherdemo.counter'],4660);count++;
 assert.throws(()=>psLuaCompile([{name:'bad.lua',code:'os.execute("x")'}],options),/unsupported identifier/);count++;
 const rebound=code.replace('if buf:len() < 3 then return end','compat_names = {}');assert.equal(psLuaCompile([{name:'rebound.lua',code:rebound}],options).decode(msg).error,undefined);count++;const unsafe=code.replace('if buf:len() < 3 then return end','compat_names[1] = "Changed"');assert.match(psLuaCompile([{name:'bad.lua',code:unsafe}],options).decode(msg).error,/static|persistent|read.only/i);count++;
 if(process.argv[2]){const source=fs.readFileSync(process.argv[2],'utf8'),wiki=psLuaCompile([{name:'wiki.lua',code:source}],options);const r=wiki.decode({...msg,dp:7777,bytes:new Uint8Array([1,2,3,4]),detail:true});assert.equal(r.error,undefined);assert.equal(r.values.protocol,'TRIVIAL');assert.deepEqual(r.details.map(x=>[x.depth,x.off,x.len]),[[0,0,4],[1,0,2],[1,2,2],[2,2,1],[2,3,1]]);assert.match(r.details[1].text,/258$/);assert.match(r.details[3].text,/3$/);assert.match(r.details[4].text,/4$/);count++}
}
console.log(`PASS ${count} compatibility checks${process.argv[2]?' including original Wireshark Wiki example':''}`);
