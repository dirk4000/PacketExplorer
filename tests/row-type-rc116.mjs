import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const pcap=fs.readFileSync(new URL('./fixtures/rc105/opcua-sdus.pcap',import.meta.url));
const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength);
const packets=[...parseCapture(buf)].map((m,i)=>({...m,...decode(buf,m),id:i+1,file:0}));
const payload=Buffer.concat(packets.map(p=>Buffer.from(buf,p.off+p.payload,p.payloadEnd-p.payload)));
const chunks=[];for(let off=0;off<payload.length;){const n=payload.readUInt32LE(off+4);chunks.push({data:payload.subarray(off,off+n),ids:[off]});off+=n}
const decoded=uaPlainMessages(chunks).out;
assert.equal(decoded.length,4);
const messages=decoded.map((r,i)=>({kind:'OPC UA Message',id:i+1,frame:i===0?2:i===1?3:4,appData:r.data,fields:r.fields,frames:[i===0?2:i===1?3:4]}));
assert.deepEqual(messages.map(r=>uaSduScopes(r).length),[3,2,1,1]);
const reg=compileRegistry(defaultConfig(),new Map());
const q='opcua.node_id contains "ABC" && (opcua.value contains "01" || opcua.value contains "02" || opcua.value contains "03")';
const test=(query)=>{const fn=reg.compileView(query);assert(uaPlanScoped(fn.plan));return messages.map(r=>uaSduScopes(r).map(s=>uaSduMatches(fn.plan,r,packets[r.frame-1],s)))};
assert.deepEqual(test(q),[[false,false,false],[true,false],[false],[false]]);
assert.deepEqual(test('opcua.node_id contains "ABC" && opcua.value.bytes contains 0x3032'),[[false,false,false],[true,false],[false],[false]]);
assert.deepEqual(test('opcua.node_id contains "ABC" && not (opcua.value contains "99")'),[[false,false,false],[true,false],[false],[false]]);
assert.deepEqual(test('tcp.dstport == 4840 && '+q),[[false,false,false],[true,false],[false],[false]]);
for(const p of packets){p.f['reassembly.message']=messages.filter(r=>r.frame===p.id).map(r=>r.id)}
assert.deepEqual(packets.filter(p=>uaPacketScopedMatch(p,messages,reg.compileView(q).plan)).map(p=>p.id),[3]);
assert.equal(reg.compileView(q)(messages[0].fields),true,'legacy frame alias behavior deliberately differs');
const scopes=uaSduScopes(messages[0]);assert.equal(scopes[0].fields['opcua.node_id'],'ns=2;s=ABC');assert.equal(scopes[0].fields['opcua.value'],'99');
assert.equal(uaSduView(messages[0],packets[1],scopes[0])['opcua.parameters.nodes_to_write[1].node_id'],undefined);
assert.equal(uaSduView(messages[0],packets[1],scopes[0])['reassembled.opcua.node_id'],'ns=2;s=ABC');
assert.equal(psSduIndex('msg_12_sdu_0'),0);assert.equal(psMessageId('msg_12_sdu_0'),12);assert.equal(psSduIndex('msg_12'),null);

const byFrame=psMessageRowsByFrame(messages,true);
function rowFilter(query,registry=reg,visibility={pdu:true,sdu:true}){
 const plan=registry.compileView(query).plan;
 assert(psRowTypedPlan(plan),query);
 const plans=psTypedRowPlans(plan),keys=psSduPlanFields(plan);
 return packets.flatMap(p=>psTypedRows(p,byFrame.get(p.id),messages,plans,()=>false,uaPlanScoped(plan),keys,visibility))
}
const virtual=messages.flatMap(r=>['msg_'+r.id,...psMessageSdus(r).map((_,i)=>'msg_'+r.id+'_sdu_'+i)]);
assert.deepEqual(rowFilter('frame.virtual == true'),virtual);
assert.deepEqual(rowFilter('frame.virtual'),virtual);
assert.deepEqual(rowFilter('not frame.virtual'),[1,2,3,4]);
assert.deepEqual(rowFilter('frame.virtual == false'),[1,2,3,4]);
assert.deepEqual(rowFilter('frame.type == "pdu"'),['msg_1','msg_2','msg_3','msg_4']);
assert.deepEqual(rowFilter('frame.type == "sdu"'),virtual.filter(x=>x.includes('_sdu_')));
assert.deepEqual(rowFilter('frame.type == "sdu" && '+q),['msg_2_sdu_0']);
assert.deepEqual(rowFilter('frame.type == "pdu" && '+q),['msg_2']);
assert.deepEqual(rowFilter('frame.type == "physical" && '+q),[3]);
assert.deepEqual(rowFilter('frame.type == "sdu" && opcua.node_id contains "ABC" && opcua.value.bytes contains 0x3032'),['msg_2_sdu_0']);
assert.deepEqual(rowFilter('frame.type == "pdu" || frame.type == "physical"'),[1,2,'msg_1',3,'msg_2',4,'msg_3','msg_4']);
assert.deepEqual(rowFilter('frame.virtual && frame.type == "physical"'),[]);
// RC117: row predicate must never override configured visibility.
const sduOnly=psRowVisibility({messageRows:false,sduRows:true}),pduOnly=psRowVisibility({messageRows:true,sduRows:false}),none=psRowVisibility({messageRows:false,sduRows:false});
assert.deepEqual(rowFilter('frame.virtual',reg,sduOnly),virtual.filter(x=>x.includes('_sdu_')));
assert.deepEqual(rowFilter('frame.virtual && '+q,reg,sduOnly),['msg_2_sdu_0']);
assert.deepEqual(rowFilter('frame.virtual && opcua.node_id contains "ABC"',reg,sduOnly),messages.flatMap(r=>psMessageSdus(r).flatMap((scope,i)=>String(scope.fields['opcua.node_id']).includes('ABC')?['msg_'+r.id+'_sdu_'+i]:[])));
assert.deepEqual(rowFilter('frame.type == "pdu"',reg,sduOnly),[]);
assert.deepEqual(rowFilter('frame.type == "sdu"',reg,pduOnly),[]);
assert.deepEqual(rowFilter('frame.virtual',reg,none),[]);
assert.deepEqual(rowFilter('not frame.virtual',reg,none),[1,2,3,4]);
assert.deepEqual(rowFilter('frame.virtual',reg,pduOnly),['msg_1','msg_2','msg_3','msg_4']);
console.log('PASS RC117 visibility gates: no implicit PDU/SDU rows, scoped node IDs, settings combinations');
const conf=defaultConfig();conf.filters.push({id:'pseudo',expr:'frame.virtual',description:''});
const namedReg=compileRegistry(conf,new Map());
assert.deepEqual(rowFilter('filter.id.pseudo',namedReg),virtual);
assert.deepEqual(rowFilter('filter.id.pseudo == true',namedReg),virtual);
assert.equal(psRegistryField(packets[0].f,'frame.type',reg.known),'physical');
assert.equal(psRegistryField(packets[0].f,'frame.virtual',reg.known),false);
assert.equal(psRegistryField(psMessageFieldView(messages[0],packets[1]),'frame.type',reg.known),'pdu');
assert.equal(psRegistryField(psSduFieldView(messages[0],packets[1],scopes[0]),'frame.type',reg.known),'sdu');
const pluginScope={kind:'plugin',fields:{'my.id':7},owned:['my.id'],namespaces:['my']};
const pluginPacket={id:5,f:{}};
assert.equal(psRegistryField(psSduFieldView(null,pluginPacket,pluginScope),'frame.virtual',reg.known),true);
assert.equal(psRegistryField(psSduFieldView(null,pluginPacket,pluginScope),'frame.type',reg.known),'sdu');
console.log('PASS RC116 typed PDU/SDU/physical rows, mixed boolean, named filters, raw byte correlation, column values');
// Exercise production renderPage without W2UI, including a sparse physical-only row map.
const module=html.split('<script type="module">')[1].split('</script>')[0];
const renderer=module.slice(module.indexOf('function renderPage('),module.indexOf('async function applyFilter('));
const p2=packets[1],p3=packets[2],elements={};
const grid={name:'test',records:[],sortData:[],selectNone(){},refresh(){}};
const fake=vm.createContext({document:{getElementById:()=>null},$:id=>elements[id]??=( {querySelector:()=>null}),grid,
 packetDisplayView:()=>[p2,p3],frameContext:null,config:{navigation:{enabled:false},sduRows:false,messageRows:false},
 unifiedRows:messages,psMessageRowsByFrame,page:0,colorRules:[],activeFilter:'frame.virtual',profile:()=>({base:''}),filterFn:null,
 view:[p2,p3],packets,fmt:String,currentEmpty:()=>{},applyFilter:{typedRows:new Map([[2,['msg_1_sdu_0']],[3,['msg_2']]]),typedCount:2}});
vm.runInContext(renderer+'\nrenderPage()',fake);
assert.deepEqual(Array.from(grid.records,r=>r.recid),['msg_1_sdu_0','msg_2']);
assert.match(elements.count.textContent,/2 matching rows/);
fake.applyFilter.typedRows=new Map([[2,['msg_1_sdu_0']]]);fake.applyFilter.typedCount=2;
vm.runInContext('renderPage()',fake);
assert.deepEqual(Array.from(grid.records,r=>r.recid),['msg_1_sdu_0',3]);
fake.applyFilter.typedRows=null;fake.activeFilter='';
vm.runInContext('renderPage()',fake);
assert.deepEqual(Array.from(grid.records,r=>r.recid),[2,3]);
// physical plugin SDUs appear without their parent and read their own scoped values
const scopeA={...pluginScope,path:'A',ranges:{},range:{off:0,len:1}};
const scopeB={...scopeA,path:'B',fields:{'my.id':9}};
pluginPacket.f[PS_SDU_JS]=psPackSdus([scopeA,scopeB]);
const pr=compileRegistry(defaultConfig(),new Map([['my.id','ID']]));
const pp=pr.compileView('frame.type == "sdu" && my.id == 9').plan;
assert.deepEqual(psTypedRows(pluginPacket,[],[],psTypedRowPlans(pp),()=>false,true,psSduPlanFields(pp),{pdu:false,sdu:true}),['sdu_5_1']);
console.log('PASS RC116 production row rendering, counter, sparse physical-only mapping, legacy restoration and plugin SDU');
// RC119: actual PCAP yields four wire TCP PDUs AND four complete service PDUs.
// The browser report showed both tiers; never borrow service fields from the backing frame.
const network=transportIndex(true);
const realPackets=[...parseCapture(buf)].map((m,i)=>({...m,...decode(buf,m),id:i+1,file:0}));
for(const p of realPackets)network.add(p);
const flow=[...network.flows.values()][0],stream=await streamParts(flow,[{buf}],0,true);
const wire=uaReassembledPDUs(stream,50001,4840).out,services=uaPlainMessages(wire).out;
assert.equal(wire.length,4);assert.equal(services.length,4);
const wireRows=wire.map((r,i)=>({kind:'TCP PDU',protocol:'OPC UA',id:i+1,frame:r.ids.at(-1),frames:r.ids,fields:r.fields}));
const serviceRows=services.map((r,i)=>({kind:'OPC UA Message',protocol:'OPC UA',id:i+5,frame:r.ids.at(-1),frames:r.ids,fields:r.fields,appData:r.data}));
const allRows=[...wireRows,...serviceRows],rowMap=psMessageRowsByFrame(allRows,true);
for(const p of realPackets){
 p.f['reassembly.message']=allRows.filter(r=>r.frames.includes(p.id)).map(r=>r.id);
 // Same completion frame contains aggregated service aliases (as in publishMessage).
 for(const r of serviceRows.filter(r=>r.frame===p.id))for(const k of ['opcua.node_id','opcua.value']){
  p.f[k]=[...([].concat(p.f[k]??[])),...([].concat(r.fields[k]??[]))];p.f['reassembled.'+k]=p.f[k]
 }
}
assert.equal(realPackets[2].f['opcua.node_id'].includes('ns=2;s=ABC'),true);
for(const r of wireRows){
 const p=realPackets[r.frame-1],view=psMessageFieldView(r,p);
 assert.equal(psRegistryField(view,'opcua.node_id',reg.known),undefined);
 assert.equal(psRegistryField(view,'opcua.value',reg.known),undefined);
 assert.equal(psRegistryField(view,'opcua.chunk_type',reg.known),r.fields['opcua.chunk_type']);
 assert.equal(uaSduMatches(reg.compileView('opcua.value.bytes contains 0x3032').plan,r,p,null,()=>true),false,'parent raw bitmap must not leak');
}
function realFilter(query,visibility={pdu:true,sdu:true}){
 const plan=reg.compileView(query).plan,plans=psTypedRowPlans(plan),keys=psSduPlanFields(plan);
 return realPackets.flatMap(p=>psTypedRows(p,rowMap.get(p.id),allRows,plans,()=>true,uaPlanScoped(plan),keys,visibility))
}
assert.equal(realFilter('frame.virtual').length,15);
assert.deepEqual(realFilter('frame.type == "pdu"').sort(),allRows.map(r=>'msg_'+r.id).sort());
assert.deepEqual(realFilter(q+' && frame.virtual'),['msg_6','msg_6_sdu_0']);
assert.deepEqual(realFilter(q+' && frame.virtual',{pdu:false,sdu:true}),['msg_6_sdu_0']);
assert.deepEqual(realFilter('frame.type == "pdu" && opcua.value.bytes contains 0x3032'),['msg_6']);
assert.deepEqual(realFilter('frame.type == "pdu" && opcua.node_id contains "ABC" && opcua.value contains "02"'),['msg_6']);
console.log('PASS RC119 actual PCAP 8 PDU + 7 SDU rows; wire chunk service aliases and raw bytes isolated');
// Production legacy renderer must not add wire rows for an OPC UA raw-Variant predicate either.
Object.assign(fake,{packetDisplayView:()=>[realPackets[2]],view:[realPackets[2]],packets:realPackets,unifiedRows:allRows,
 config:{navigation:{enabled:false},sduRows:true,messageRows:true,sduScope:true},activeFilter:'opcua.value.bytes contains 0x3032',
 filterFn:reg.compileView('opcua.value.bytes contains 0x3032'),psPacketSdus,psMessageSdus,uaPlanScoped,psSduRecordId,psMessageRecordId,psMessageVisible,
 sduRowMatches:(r,p,scope,fn)=>uaSduMatches(fn.plan,r,p,scope,()=>true),page:0});
vm.runInContext('renderPage()',fake);
assert.deepEqual(Array.from(grid.records,r=>r.recid),[3,'msg_6','msg_6_sdu_0']);
console.log('PASS RC119 legacy rendering also excludes wire PDU raw-Variant false positives');
