import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const core=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8').match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const ctx=vm.createContext({TextDecoder,TextEncoder,Uint8Array,DataView,ArrayBuffer,console,assert,Buffer});
vm.runInContext(core+`
const cat=(...a)=>Buffer.concat(a.flat());const u8=x=>Buffer.from([x]);const u16=x=>{const b=Buffer.alloc(2);b.writeUInt16LE(x);return b};const u32=x=>{const b=Buffer.alloc(4);b.writeUInt32LE(x>>>0);return b};const dbl=x=>{const b=Buffer.alloc(8);b.writeDoubleLE(x);return b};const dt=Buffer.alloc(8);const str=x=>x==null?u32(-1):cat(u32(Buffer.byteLength(x)),Buffer.from(x));const node=(ns,id)=>typeof id==='string'?cat(u8(3),u16(ns),str(id)):cat(u8(1),u8(ns),u16(id));const arr=(...a)=>cat(u32(a.length),a);const ext=cat(u8(0),u8(0),u8(0));const req=cat(node(0,0),dt,u32(42),u32(0),str(null),u32(1000),ext);const res=cat(dt,u32(42),u32(0),u8(0),arr(),ext);const svc=(id,head,...a)=>cat(node(0,id),head,a);const read=svc(631,req,dbl(0),u32(3),arr(cat(node(2,'Temperature'),u32(13),str(null),u16(0),str(null))));const write=svc(673,req,arr(cat(node(2,'Temperature'),u32(13),str(null),u8(1),u8(11),dbl(42.5))));const readres=svc(634,res,arr(cat(u8(3),u8(11),dbl(42.5),u32(0x80340000)),cat(u8(1),u8(0x86),arr(u32(1),u32(2)))),arr());const wrres=svc(676,res,arr(u32(0),u32(0x803b0000)),arr());
const browse=svc(527,req,node(0,0),dt,u32(0),u32(0),arr(cat(node(2,100),u32(0),node(0,35),u8(1),u32(0),u32(63))));const brres=svc(530,res,arr(cat(u32(0),str(null),arr(cat(node(0,35),u8(1),node(2,'Temperature'),u16(2),str('Temperature'),u8(2),str('Temperature'),u32(2),node(0,63))))),arr());
const gets=svc(428,req,str('opc.tcp://server:4840'),arr(),arr());const app=cat(str('urn:server'),str('urn:product'),u8(2),str('Server'),u32(0),str(null),str(null),arr(str('opc.tcp://server:4840')));const endpoint=cat(str('opc.tcp://server:4840'),app,str(null),u32(1),str(UA_NONE),arr(),str('profile'),u8(0));const getres=svc(431,res,arr(endpoint));
const cre=svc(461,req,app,str(null),str('opc.tcp://server:4840'),str('session'),str(null),str(null),dbl(60000),u32(0));const cres=svc(464,res,node(1,111),node(1,222),dbl(60000),str(null),str(null),arr(endpoint),arr(),str(null),str(null),u32(0));const anon=cat(node(0,321),u8(1),str('anon')); // extension length encodes full policy string structure below
const anonbody=str('anon');const act=svc(467,req,str(null),str(null),arr(),arr(str('de-DE')),node(0,321),u8(1),u32(anonbody.length),anonbody,str(null),str(null));const actres=svc(470,res,str(null),arr(u32(0)),arr());
const sub=svc(787,req,dbl(100),u32(100),u32(10),u32(0),u8(1),u8(0));const subres=svc(790,res,u32(7),dbl(100),u32(100),u32(10));const mon=svc(751,req,u32(7),u32(3),arr(cat(node(2,'Temperature'),u32(13),str(null),u16(0),str(null),u32(2),u32(99),dbl(50),ext,u32(10),u8(1))));const monres=svc(754,res,arr(cat(u32(0),u32(123),dbl(50),u32(10),ext)),arr());const pub=svc(826,req,arr(cat(u32(7),u32(2))));const change=cat(arr(cat(u32(99),u8(1),u8(11),dbl(55.25))),arr());const pubres=svc(829,res,u32(7),arr(u32(3)),u8(0),u32(3),dt,arr(cat(node(0,811),u8(1),u32(change.length),change)),arr(),arr());
const changeNested=cat(arr(cat(u32(99),u8(1),u8(11),dbl(99)),cat(u32(100),u8(1),u8(11),dbl(1))),arr());const pubNested=svc(829,res,u32(7),arr(u32(3)),u8(0),u32(3),dt,arr(cat(node(0,811),u8(1),u32(changeNested.length),changeNested)),arr(),arr());
const nestedRow={kind:'OPC UA Message',appData:pubNested,fields:uaDecodeService(pubNested).fields,frame:1,id:1};const nestedScopes=uaSduScopes(nestedRow);assert.equal(nestedScopes.length,2);const nestedReg=compileRegistry(defaultConfig(),new Map());const nestedPacket={id:1,f:{'reassembly.message':1}};
assert.equal(psPacketScopedMatch(nestedPacket,[nestedRow],nestedReg.compileView('opcua.client_handle == 99 && opcua.value == 1').plan),false);
assert.equal(psPacketScopedMatch(nestedPacket,[nestedRow],nestedReg.compileView('opcua.client_handle == 99 && opcua.value == 99 && opcua.subscription_id == 7').plan),true);console.log('PASS RC107 nested PublishResponse monitored items'); 
const opn=svc(446,req,u32(0),u32(0),u32(1),str(null),u32(60000));const opnres=svc(449,res,u32(0),u32(1),u32(2),dt,u32(60000),str(null));
for(const b of [read,write,readres,wrres,browse,brres,gets,getres,cre,cres,act,actres,sub,subres,mon,monres,pub,pubres,opn,opnres]){const x=uaDecodeService(b);assert.equal(x.fields['opcua.decode_status'],'Complete',x.name+': '+x.fields['opcua.decode_status']); for(let i=0;i<b.length;i++){const y=uaDecodeService(b.subarray(0,i));assert.notEqual(y.fields['opcua.decode_status'],'Complete',x.name+' truncated '+i)}}
assert.equal(uaDecodeService(write).fields['opcua.value'],42.5);assert.equal(uaDecodeService(read).fields['opcua.node_id'],'ns=2;s=Temperature');assert.equal(uaDecodeService(readres).decoded.parameters.results[0].status_code.name,'BadNodeIdUnknown');assert.equal(uaDecodeService(pubres).fields['opcua.value'],55.25);assert.equal(uaDecodeService(act).decoded.parameters.user_identity_token.body.policy_id,'anon');assert.equal(uaDecodeService(brres).decoded.parameters.results[0].references[0].browse_name.name,'Temperature');
const rf=uaDecodeService(readres).fields;assert.equal(rf['opcua.parameters.results[0].value.value'],42.5);assert.equal(rf['opcua.parameters.results[0].status_code'],0x80340000);assert.equal(rf['opcua.parameters.results[1].value.value[0]'],1);assert.equal(rf['opcua.parameters.results[1].value.value[1]'],2);assert.equal(rf['opcua.parameters.results.value.value'],undefined);const wf=uaDecodeService(wrres).fields;assert.equal(wf['opcua.parameters.results[0]'],0);assert.equal(wf['opcua.parameters.results[1]'],0x803b0000);const write2=svc(673,req,arr(cat(node(2,'Temperature'),u32(13),str(null),u8(1),u8(11),dbl(42.5)),cat(node(2,'Pressure'),u32(13),str(null),u8(1),u8(11),dbl(17.25))));const w2=uaDecodeService(write2).fields;assert.equal(w2['opcua.parameters.nodes_to_write[0].node_id'],'ns=2;s=Temperature');assert.equal(w2['opcua.parameters.nodes_to_write[1].node_id'],'ns=2;s=Pressure');assert.equal(w2['opcua.parameters.nodes_to_write[1].data_value.value.value'],17.25);const known=new Map(Object.entries(BASE_FIELDS));assert.equal(compileFilter('opcua.parameters.nodes_to_write[1].data_value.value.value == 17.25',known)(w2),true);assert.equal(compileFilter('opcua.parameters.nodes_to_write[0].data_value.value.value == 17.25',known)(w2),false);console.log('PASS indexed UA array-of-structures, nested Variant arrays, StatusCode and exact indexed filters');
function chunk(type,flag,ch,seq,rid,body,policy=UA_NONE){const h=type==='OPN'?cat(str(policy),str(null),str(null)):u32(2);const rest=cat(u32(ch),h,u32(seq),u32(rid),body);return {data:cat(Buffer.from(type+flag),u32(rest.length+8),rest),ids:[seq]}}
const chunks=[chunk('OPN','F',0,1,1,opn),chunk('MSG','C',1,2,2,write.subarray(0,20)),chunk('MSG','F',1,3,2,write.subarray(20))];let x=uaPlainMessages(chunks,4194304,false);assert.equal(x.out.length,2);assert.equal(x.out[1].fields['opcua.value'],42.5);assert.equal(x.out[1].fields['opcua.message.chunks'],2);assert.equal(uaPlainMessages(chunks.slice(1),4194304,false).out.length,0);assert.equal(uaPlainMessages([chunk('OPN','F',0,1,1,opn,'urn:encrypted'),...chunks.slice(1)],4194304,true).out.length,0);console.log('PASS 20 complete service bodies, all prefix truncations, values, statuses, notification, chunks, security policy');

const complete=chunk('MSG','F',1,5,3,write);
assert.equal(uaPlainMessages([complete],4194304,false,undefined,true).out.length,1);
assert.equal(uaPlainMessages([chunk('MSG','F',1,5,3,cat(write,u8(0)))],4194304,false,undefined,true).out.length,0);
const incomplete=cat(Buffer.from('MSGF'),u32(complete.data.length+100),complete.data);
assert.equal(uaReassembledPDUs({parts:[{data:incomplete,id:1}]},12345,4840).out.length,0);
assert.equal(uaReassembledPDUs({parts:[{data:Buffer.alloc(500,0x55),id:1}]},12345,4840).out.length,0);
console.log('PASS unknown policy structural candidate, trailing-byte rejection, incomplete chunk and random bytes');

function exactRange(body,key,expected){const x=uaServiceDetailItems(body).find(i=>i.key===key);assert(x,key);assert.deepEqual(Buffer.from(body.subarray(x.off,x.off+x.len)),Buffer.from(expected),key);return x}
const readNode='opcua.parameters.nodes_to_read[0].';
exactRange(read,readNode+'node_id',node(2,'Temperature'));
exactRange(read,readNode+'attribute_id',u32(13));
exactRange(read,'opcua.header.request_handle',u32(42));
exactRange(read,'opcua.parameters.max_age',dbl(0));
const writeNode='opcua.parameters.nodes_to_write[1].';
exactRange(write2,writeNode+'node_id',node(2,'Pressure'));
exactRange(write2,writeNode+'data_value.value.type',u8(11));
exactRange(write2,writeNode+'data_value.value.value',dbl(17.25));
exactRange(write2,'opcua.parameters.nodes_to_write[0].data_value.value.value',dbl(42.5));
exactRange(readres,'opcua.parameters.results[0].status_code',u32(0x80340000));
exactRange(readres,'opcua.parameters.results[0].status_code_name',u32(0x80340000));
exactRange(readres,'opcua.parameters.results[1].value.value[0]',u32(1));
exactRange(readres,'opcua.parameters.results[1].value.value[1]',u32(2));
assert(!uaServiceDetailItems(readres).some(i=>i.key==='opcua.parameters.results[1].status_code'),'implicit Good has no bytes');
exactRange(wrres,'opcua.parameters.results[1]',u32(0x803b0000));
exactRange(pubres,'opcua.parameters.notification_message.notification_data[0].body.monitored_items[0].data_value.value.value',dbl(55.25));
assert(!uaServiceDetailItems(write2).some(i=>i.key==='opcua.value'),'ambiguous aggregated values not falsely highlighted');
for(const b of [read,write2,readres,pubres])for(let n=0;n<b.length;n++)for(const r of uaServiceDetailItems(b.subarray(0,n)))if(r.key)assert(r.off>=0&&r.len>0&&r.off+r.len<=n);
const frame=cat(Buffer.alloc(54),complete.data),row={appData:write,frames:[8],fields:{'opcua.message_type':'MSG','opcua.message.chunks':1},uaRequest:3},p={id:8,off:0,payload:54,payloadEnd:frame.length};
const raw=frame.buffer.slice(frame.byteOffset,frame.byteOffset+frame.length);
assert.equal(uaOriginalBodyOffset(row,p,raw),78);
assert.equal(uaOriginalBodyOffset({...row,frames:[7,8]},p,raw),-1);
assert.equal(uaOriginalBodyOffset({...row,uaRequest:999},p,raw),-1);
console.log('PASS exact Read/Write header, attribute, NodeId, Variant, response status/array, nested ExtensionObject offsets; truncation and original-frame mapping');
`,ctx);
