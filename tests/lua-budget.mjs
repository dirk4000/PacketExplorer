import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="luaIR">([\s\S]*?)<\/script>/)[1]);
const code=body=>`local p=Proto('budgetdemo','Budget demo')\nlocal f=ProtoField.uint32('budgetdemo.sum','Sum')\np.fields={f}\nfunction p.dissector(buf,pinfo,tree)\n${body}\nend\nDissectorTable.get('udp.port'):add(32007,p)`;
const m={id:1,proto:'udp',sp:32007,dp:40000,bytes:new Uint8Array([1])};
for(const opt of [{},{optimize:false},{native:false}]){
 const compile=(body,budget)=>psLuaCompile([{name:'budget.lua',code:code(body)}],{...opt,packetBudget:budget});
 const body='local sum=0; for i=1,5000 do sum=sum+1 end; tree:add(f,nil,sum)';
 assert.match(compile(body,4096).decode(m).error,/4096 steps; packet phase/);
 const ir=compile(body,32768);assert.equal(ir.packetBudget,32768);assert.equal(ir.decode(m).values['budgetdemo.sum'],5000);assert.equal(ir.decode(m).values['budgetdemo.sum'],5000);
 for(const budget of [32768,131072,262144])assert.match(compile('while true do end',budget).decode(m).error,new RegExp(`${budget} steps; packet phase`));
 assert.throws(()=>compile(body,Infinity),/Invalid Lua IR packet budget/);assert.throws(()=>compile(body,0),/Invalid Lua IR packet budget/);
}
console.log('PASS IR selectable budget: legitimate long loops, per-call reset, infinite loops bounded, invalid values rejected (three modes)');
