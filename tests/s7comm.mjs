import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const buf=Uint8Array.from(fs.readFileSync(new URL('./fixtures/s7comm.pcap',import.meta.url))).buffer,meta=[...parseCapture(buf)],packets=meta.map((m,i)=>({...m,...decode(buf,m,true),id:i+1,file:0}));
const payload=p=>new Uint8Array(buf,p.off+p.payload,p.payloadEnd-p.payload);
assert.equal(packets[0].f['cotp.dst_tsap'],'0102');assert.equal(packets[1].f['cotp.type'],208);assert.equal(packets[2].f['s7comm.pdu_length'],480);
// The final aggregate is visible exactly once, never a partial running list.
for(const p of [packets[7],packets[6]]){const g=p.groups.find(g=>g.name==='S7comm');if(!g)continue;for(const k of ['db','area','address','byte_address','bit_address','return_code']){const alias='s7comm.'+k,items=g.fields.filter(f=>f.key===alias);assert.ok(items.length<=1,alias);if(items.length)assert.deepEqual(items[0].v,p.f[alias]);}}
const g8=packets[7].groups.find(g=>g.name==='S7comm'),codes8=g8.fields.filter(f=>/s7comm\.data_items\[\d+\]\.return_code$/.test(f.key));assert.deepEqual(codes8.map(f=>[f.v,f.len]),[[255,1],[255,1]]);assert.notEqual(codes8[0].off,codes8[1].off);assert.deepEqual(g8.fields.filter(f=>f.key==='s7comm.return_code').map(f=>f.v),[[255,255]]);
const read=packets[7].f;assert.equal(read['s7comm.data_items[0].uint16'],0x1234);assert.equal(read['s7comm.data_items[1].uint8'],1);
// Frozen raw frame 9 contains WriteVar (ref 3) and ReadVar (ref 4), not one merged message.
const coalesced=packets[8],fs9=coalesced.f,base=coalesced.payload;
assert.deepEqual(fs9['s7comm.pdu_ref'],[3,4]);assert.deepEqual(fs9['s7comm.function'],[5,4]);
assert.deepEqual(fs9['s7comm.param_len'],[14,26]);assert.deepEqual(fs9['s7comm.data_len'],[6,0]);
const groups9=coalesced.groups.filter(g=>g.name==='S7comm');
assert.equal(groups9.length,2);
assert.deepEqual(groups9.map(g=>g.fields.find(f=>f.key==='s7comm.pdu_ref')).map(f=>[f.v,f.off,f.len]),[[3,base+11,2],[4,base+48,2]]);
assert.deepEqual(groups9.map(g=>g.fields.find(f=>f.key==='s7comm.function_name').v),['Write Var','Read Var']);
const known9=new Set(Object.keys(BASE_FIELDS));
for(const ref of [3,4])assert(compileFilter('s7comm.pdu_ref == '+ref,known9)(fs9));
for(const cap of [37,38,43,79]){const data=payload(coalesced).subarray(0,cap),f={};nativeS7(data,new DataView(data.buffer,data.byteOffset,data.length),(k,v)=>f[k]=v,()=>{});assert.equal(f['s7comm.pdu_ref'],3,'partial second TPKT');}
const flow=transportIndex();packets.forEach(p=>flow.add(p));const messages=[];let frag;
for(const s of flow.flows.values())for(let dir=0;dir<2;dir++){
 const p=s.packets.find(p=>streamDirection(s,p)===dir);if(!p)continue;
 const stream=await streamParts(s,[{buf}],dir,true);const result=reassembledPDUs(stream,'S7COMM',p.sp,p.dp);assert.equal(result.notes.length,0);
 const extra=s7CotpMessages(result.out);assert.equal(extra.notes.length,0);
 for(const r of [...result.out,...extra.out]){
  if(r.fields['s7comm.pdu_ref']===2&&r.fields['s7comm.role']==='request'){assert.deepEqual(r.ids,[5,6,7]);assert.deepEqual(r.fields['s7comm.db'],[100,0]);assert.equal(r.fields['s7comm.items[1].bit_address'],3)}
  if(r.fields['cotp.reassembled']){frag=r;assert.deepEqual(r.ids,[11,12]);assert.equal(r.fields['s7comm.pdu_ref'],4)}
  const frame=Math.max(...r.ids);messages.push({fields:r.fields,dir,file:0,flow:'tcp:'+s.id,frame,frames:r.ids,ts:packets[frame-1].ts,offset:r.offset,sp:p.sp,dp:p.dp})
 }
}
assert.ok(frag);assert.deepEqual(['rosctr','pdu_ref','param_len','data_len'].map(k=>frag.fields['s7comm.'+k]),[3,4,2,11]);assert.equal(frag.fields['s7comm.data_items[0].uint16'],0x1234);
const pair=messages.filter(m=>m.frame===9&&m.fields.s7comm);
assert.deepEqual(pair.map(m=>m.fields['s7comm.pdu_ref']),[3,4]);
for(const [i,m] of pair.entries()){
 const row={...m,protocol:'S7COMM',kind:'TCP PDU',fields:m.fields};
 const own=compileFilter('s7comm.pdu_ref == '+(3+i),known9),other=compileFilter('s7comm.pdu_ref == '+(4-i),known9);
 assert(psMessageVisible(row,coalesced,own));assert(!psMessageVisible(row,coalesced,other));
}
const tx=transactionMatch(messages.sort((a,b)=>a.ts-b.ts||a.frame-b.frame||(a.offset??0)-(b.offset??0)),[],new Map([[0,packets.at(-1).ts]]),1000);
assert.deepEqual(tx.map(x=>x.status),['Matched','Matched','Matched','Matched','Matched','Timeout','Orphan']);assert.equal(tx[1].response.frame,8);assert.equal(tx[3].response.frame,12);assert.equal(tx[4].response.fields['s7comm.error_class'],129);
const known=new Set(Object.keys(BASE_FIELDS));for(const q of ['s7comm','s7comm.function == 4','s7comm.data_items[0].uint16 == 4660'])assert.ok(compileFilter(q,known)(frag.fields),q);
assert.ok(compileFilter('s7comm.db == 100',known)(messages.find(m=>m.fields['s7comm.pdu_ref']===2&&m.fields['s7comm.role']==='request').fields));
assert.ok(compileFilter('s7comm',known)({'pdu.s7comm':true}));assert.ok(compileFilter('reassembled.s7comm',known)({'reassembled.s7comm':true}));
const {result}=decodeColumnBatch(buf,meta),dest=newPacketStores();appendColumnBlocks(dest.fields,importColumns(result.fields),0,meta.length);
for(let i=0;i<meta.length;i++)assert.deepEqual({...dest.fields.snapshot(dest.fields.ref(i))},{...decode(buf,meta[i]).f});
for(const p of packets){for(let cap=0;cap<p.cap;cap++)assert.doesNotThrow(()=>decode(buf,{...p,cap},true));for(const g of p.groups)for(const e of g.fields)if(e.off>=0)assert.ok(e.off+e.len<=p.cap);}
const first=payload(packets[2]);setDecodeAs([{transport:'tcp',port:1102,protocol:'S7COMM',enabled:true}]);assert.equal(pduProtocol(1102,1234),'S7COMM');const fields={};assert.equal(nativeApplication(first,new DataView(first.buffer,first.byteOffset,first.length),1234,1102,'TCP',(k,v)=>fields[k]=v,()=>{})[0],'S7COMM');assert.equal(fields['s7comm.pdu_length'],480);setDecodeAs([{transport:'tcp',port:102,protocol:'Data',enabled:true}]);assert.equal(pduProtocol(102,1234),'');assert.equal(decode(buf,meta[2]).f.s7comm,undefined);setDecodeAs([]);
for(const b of [Uint8Array.of(3,0,0,6,2,240),Uint8Array.of(4,0,0,7,2,240,128)])assert.equal(pduSize(b,0,'S7COMM'),-1);
for(let i=0;i<first.length;i++)assert.doesNotThrow(()=>nativeS7(first.subarray(0,i),new DataView(first.buffer,first.byteOffset,i),()=>{},()=>{}));
const cut=payload(packets[10]);const partial=reassembledPDUs({parts:[{data:cut,id:11},{gap:5},{data:payload(packets[11]),id:12}]},'S7COMM',102,40000);assert.equal(s7CotpMessages(partial.out).out.length,0);assert.ok(partial.notes.length);
let seed=123456;const random=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed};
for(let i=0;i<2000;i++){const source=payload(packets[2+i%13]),a=source.slice();for(let j=0;j<3&&a.length;j++)a[random()%a.length]=random()>>>24;assert.doesNotThrow(()=>nativeS7(a,new DataView(a.buffer,a.byteOffset,a.length),()=>{},()=>{}))}
console.log('PASS 2,000 deterministic mutated S7/COTP inputs without decoder exceptions');
console.log('PASS S7 TPKT/COTP, split TCP, coalesced PDUs, COTP TSDU, indexed addresses/values, transactions, error/timeout/orphan, filters, Decode As, column parity and truncations');
