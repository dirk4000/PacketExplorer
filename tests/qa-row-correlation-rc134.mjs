/** Exhaustively enumerate two PDUs with two SDUs each, sharing one physical
 * completion frame. Oracle uses original scalar pairs, never application views. */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const reg=compileRegistry(defaultConfig(),new Map([['qa.node','Node'],['qa.value','Value']]));
const match=s=>s.node==='ABC'&&s.value===2,neg=s=>s.node==='ABC'&&s.value!==2;
const cases=[
 ['frame.virtual && qa.node == "ABC" && qa.value == 2',false,true,true,match],
 ['frame.type == "pdu" && qa.node == "ABC" && qa.value == 2',false,true,false,match],
 ['frame.type == "sdu" && qa.node == "ABC" && qa.value == 2',false,false,true,match],
 ['not frame.virtual && qa.node == "ABC" && qa.value == 2',true,false,false,match],
 ['frame.virtual && qa.node == "ABC" && not (qa.value == 2)',false,true,true,neg],
 ['frame.type == "sdu" && (qa.node == "ABC" || qa.value == 2)',false,false,true,s=>s.node==='ABC'||s.value===2]
];
let checks=0,crossSiblingNegatives=0;
for(let mask=0;mask<256;mask++){
 const pairs=Array.from({length:4},(_,i)=>({node:mask&(1<<(i*2))?'ABC':'DEF',value:mask&(2<<(i*2))?2:99}));
 const groups=[pairs.slice(0,2),pairs.slice(2)],fields=ss=>({'qa.node':ss.map(s=>s.node),'qa.value':ss.map(s=>s.value)});
 const rows=groups.map((ss,i)=>({kind:'TCP PDU',protocol:'QA',id:i+1,frame:1,frames:[1],fields:fields(ss),sduData:[psPackSdus(ss.map((s,j)=>({kind:'plugin',path:'Entry '+j,fields:{'qa.node':s.node,'qa.value':s.value},owned:['qa.node','qa.value'],namespaces:['qa'],ranges:{}})))]}));
 const p={id:1,file:0,f:{...fields(pairs),'reassembly.message':[1,2],tcp:true}};
 if(pairs.some(s=>s.node==='ABC')&&pairs.some(s=>s.value===2)&&!pairs.some(match))crossSiblingNegatives++;
 for(const [q,physical,pdu,sdu,predicate] of cases){
  const plan=reg.compileView(q).plan,plans=psTypedRowPlans(plan),keys=psSduPlanFields(plan);
  for(const pduVisible of [false,true])for(const sduVisible of [false,true]){
   const want=[];
   if(physical&&pairs.some(predicate))want.push(1);
   for(let i=0;i<groups.length;i++){
    const ss=groups[i],id='msg_'+(i+1);
    if(pdu&&pduVisible&&ss.some(predicate))want.push(id);
    if(sdu&&sduVisible)for(let j=0;j<ss.length;j++)if(predicate(ss[j]))want.push(id+'_sdu_'+j);
   }
   assert.deepEqual(psTypedRows(p,rows,rows,plans,()=>false,true,keys,{pdu:pduVisible,sdu:sduVisible}),want,'mask '+mask+' '+q+' '+pduVisible+'/'+sduVisible);checks++;
  }
 }
}
assert.equal(checks,6144);assert(crossSiblingNegatives>0);
console.log('PASS QA sibling correlation',JSON.stringify({inputCombinations:256,checks,crossSiblingNegatives}));
