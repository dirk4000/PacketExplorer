import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','jsDissectorCore','luaIR'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const project=psJsProject([{name:'sdu.js',code:`register({id:'sdujs',transport:'udp',ports:[32107],sdus:true,workerSafe:true,fields:['id','value','parent'],decode(v,e,m,t){const o=t.addSDU('Container',0,v.byteLength);o.add(2,7,0,1);for(let i=0;i<2;i++){const c=o.addSDU('Item '+i,1+2*i,2);c.add(0,v.getUint8(1+2*i),1+2*i,1);c.add(1,v.getUint8(2+2*i),2+2*i,1)}return true}})`}]);
assert.equal(project.issues.size,0,JSON.stringify([...project.issues]));
const workerEntry={name:'sdu.js',code:fs.readFileSync(new URL('../examples/js/sdu-demo.js',import.meta.url),'utf8')};
const workerProject=psJsProject([workerEntry]),workerPlan=psJsWorkerPlan(workerProject,[workerEntry]);const input=Uint8Array.of(7,1,99,2,1),worker=psJsWorkerDecoder(workerPlan,input.buffer),store=newPacketStores();
worker.decode(store.fields,0,{frame:1,ts:0},22222,32107,'10.0.0.1','10.0.0.2',0,input.length);
assert.equal(psPacketSdus({f:store.fields.ref(0)}).length,2);
const route=project.active.get('sdujs');assert(route.sdus);
const a=Uint8Array.of(7,1,99,2,1),p={id:1,f:{udp:true}};
route.run(new DataView(a.buffer),p,'packet',(k,v)=>p.f[k]=v);
const scopes=psPacketSdus(p);assert.equal(scopes.length,2);assert.equal(scopes[0].fields['js.sdujs.parent'],7);assert.equal(scopes[0].path,'Container / Item 0');assert.deepEqual(scopes[1].ranges['js.sdujs.value'],[{off:4,len:1}]);
const reg=compileRegistry(defaultConfig(),project.catalog);
const check=(q,yes)=>assert.equal(psPacketScopedMatch(p,[],reg.compileView(q).plan),yes,q);
check('js.sdujs.id == 1 && js.sdujs.value == 1',false);
check('js.sdujs.id == 1 && js.sdujs.value == 99 && js.sdujs.parent == 7',true);
check('js.sdujs.id == 1 && not (js.sdujs.value == 1)',true);
assert.equal(reg.compileView('js.sdujs.id == 1 && js.sdujs.value == 1')(p.f),true);
assert.deepEqual(psPhysicalSduId(psSduRecordId(12,1)),[12,1]);
const lua=`local p=Proto("sdulua","SDU test")
local f_id=ProtoField.uint8("sdulua.id","ID",base.DEC)
local f_value=ProtoField.uint8("sdulua.value","Value",base.DEC)
local f_parent=ProtoField.uint8("sdulua.parent","Parent",base.DEC)
p.fields={f_id,f_value,f_parent}
function p.dissector(tvb,pinfo,tree)
 local root=tree:add(p,tvb())
 local parent=root:add(tvb(0,5),"SDU: Container")
 parent:add(f_parent,tvb(0,1))
 for i=0,1 do
  local off=1+i*2
  local child=parent:add(tvb(off,2),"SDU: Item "..i)
  child:add(f_id,tvb(off,1))
  child:add(f_value,tvb(off+1,1))
 end
end
DissectorTable.get("udp.port"):add(32108,p)`;
const ir=psLuaCompile([{name:'sdu.lua',code:lua}]);const result=ir.decode({id:1,proto:'udp',dp:32108,sp:22222,bytes:a,detail:true,stage:'packet'});
assert(!result.error,result.error);const l={id:1,f:{...result.values,[PS_SDU_LUA]:psEncodeSdus(result.details)}};
const ls=psPacketSdus(l);assert.equal(ls.length,2,JSON.stringify(result.details));assert.equal(ls[0].fields['sdulua.parent'],7);
const lr=compileRegistry(defaultConfig(),new Map(Object.entries(ir.fields)));
for(const [q,yes] of [['sdulua.id == 1 && sdulua.value == 1',false],['sdulua.id == 1 && sdulua.value == 99 && sdulua.parent == 7',true]])assert.equal(psPacketScopedMatch(l,[],lr.compileView(q).plan),yes,q);
const row={id:1,frame:1,kind:'TCP PDU',fields:p.f,sduData:scopes};const pp={id:1,f:{'reassembly.message':1}};
assert.equal(psPacketScopedMatch(pp,[row],reg.compileView('pdu.js.sdujs.id == 1 && pdu.js.sdujs.value == 1').plan),false);
assert.equal(psPacketScopedMatch(pp,[row],reg.compileView('pdu.js.sdujs.id == 1 && pdu.js.sdujs.value == 99').plan),true);
console.log('PASS RC107: nested JavaScript and Lua IR SDUs, inherited fields, byte ranges, logical scope, reconstructed PDU, flat compatibility');
