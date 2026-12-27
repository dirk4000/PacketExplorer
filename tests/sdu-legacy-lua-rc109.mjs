import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const h=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');for(const id of ['core','luaIR','jsDissectorCore'])vm.runInThisContext(h.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const code=fs.readFileSync(new URL('../examples/plugins/sdu-demo.lua',import.meta.url),'utf8');
const unmarked=code.replaceAll('SDU: ','Group: ').replaceAll('sdulua','classic').replaceAll('32108','32110');
const ir=psLuaCompile([{name:'sdu.lua',code},{name:'classic.lua',code:unmarked}]),reg=compileRegistry(defaultConfig(),new Map(Object.entries(ir.fields)));
const qry=reg.compileView('sdulua.id == 1 && sdulua.value == 1 && sdulua.parent == 7');
for(const [i,bytes] of [Uint8Array.of(7,1,99,2,1),Uint8Array.of(7,1,1,2,99)].entries()){
 const m={id:i+1,proto:'udp',dp:32108,sp:22222,bytes,stage:'packet'};
 const result=ir.decode({...m,detail:true});assert(!result.error,result.error);
 assert.deepEqual(result.values['sdulua.id'],[1,2]);assert.equal(result.values['sdulua.parent'],7);
 assert.deepEqual(result.values['sdulua.value'],[bytes[2],bytes[4]]);
 assert.deepEqual(ir.decode({...m,detail:false}).values,result.values);
 assert(qry(result.values),'legacy must match both physical packets');
 const store=newPacketStores(),f=store.fields.row(0,{...result.values,[PS_SDU_LUA]:psEncodeSdus(result.details)}),p={id:1,f};
 assert.equal(qry(f),true);assert.equal(psPacketScopedMatch(p,[],qry.plan),i===1);
 const classic=ir.decode({...m,dp:32110,detail:true});assert.equal(classic.values['classic.id'],2);assert.equal(classic.values['classic.value'],bytes[4]);assert.deepEqual(ir.decode({...m,dp:32110}).values,classic.values);
}
// A literal module that constructs SDUs also opts in its importing protocol.
const helper={name:'groups.lua',module:true,code:'local function group(t,b) return t:add(b,"SDU: Item") end\nreturn {group=group}'};
const imported={name:'main.lua',code:'local groups=require("groups")\n'+code.replace('local parent=root:add(tvb(0,5),"SDU: Container")','local parent=groups.group(root,tvb(0,5))').replace('"SDU: Item "..i','"Group "..i')};
const mod=psLuaCompile([helper,imported]),r=mod.decode({id:1,proto:'udp',dp:32108,sp:22222,bytes:Uint8Array.of(7,1,99,2,1)});assert(!r.error,r.error);assert.deepEqual(r.values['sdulua.id'],[1,2]);
// Worker-imported JavaScript data retains all occurrences as before.
const js={name:'demo.js',code:fs.readFileSync(new URL('../examples/js/sdu-demo.js',import.meta.url),'utf8')},project=psJsProject([js]),plan=psJsWorkerPlan(project,[js]),buf=Uint8Array.of(7,1,99,2,1),worker=psJsWorkerDecoder(plan,buf.buffer),store=newPacketStores();
worker.decode(store.fields,0,{frame:1,ts:0},22222,32107,'10.0.0.1','10.0.0.2',0,buf.length);
const p={id:1,f:store.fields.ref(0)},q=compileRegistry(defaultConfig(),project.catalog).compileView('js.sdujs.id == 1 && js.sdujs.value == 1 && js.sdujs.parent == 7');assert(q(p.f));assert(!psPacketScopedMatch(p,[],q.plan));console.log('PASS RC109 Lua SDU repeated fields, legacy and scoped semantics, non-SDU compatibility, module opt-in, JS worker parity');
