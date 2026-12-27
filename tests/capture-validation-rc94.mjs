import fs from 'node:fs';import assert from 'node:assert/strict';import {inspectCapture,compareReference,wireOracle,adjudicateReference} from '../tools/validate-capture.mjs';
const folder=new URL('./fixtures/',import.meta.url),names=fs.readdirSync(folder).filter(n=>/\.pcap(?:ng)?$/i.test(n)).sort();
let frames=0,checked=0,prefixes=0,selectedFrames=0;const covered={};
for(const name of names){
 const raw=fs.readFileSync(new URL(name,folder));const result=inspectCapture(raw);
 assert.equal(result.wire.issueCount,0,name+JSON.stringify(result.wire.issues));
 frames+=result.frames.length;checked+=result.wire.checked;
 for(const [k,n] of Object.entries(result.wire.countByField))covered[k]=(covered[k]||0)+n;
 if(!['opcua-services.pcap','opcua-midstream.pcap','s7comm.pcap','continuous-trdp.pcap','industrial.pcap','communication-analysis.pcap','industrial-timing.pcap','industrial-analysis.pcap','industrial-rc67.pcap','standard-headers.pcapng'].includes(name))continue;
 const b=Uint8Array.from(raw).buffer;
 for(const m of parseCapture(b)){
  selectedFrames++;
  for(let cap=0;cap<=m.cap;cap++){
   prefixes++;
   const p=decode(b,{...m,cap},true);
   for(const g of p.groups)for(const e of g.fields)if(e.off>=0)assert(e.len>=0&&e.off+e.len<=cap,`${name} cap ${cap} ${e.key}`);
  }
 }
}
assert.equal(names.length,22);assert.equal(frames,467);assert.equal(checked,2836);assert.equal(selectedFrames,185);assert.equal(prefixes,13661);
for(const k of ['trdp.comid','trdp.dataset_length','opcua.message_size','opcua.secure_channel_id','s7comm.pdu_ref','tcp.seq_raw'])assert(covered[k]>0,k);
// Independently construct full physical Ethernet/IPv4/TCP frames with exact UACP sizes.
const head=Uint8Array.from(fs.readFileSync(new URL('opcua-services.pcap',folder))).slice(40,94);
const frame=(type,flag,declared,actual=declared)=>{
 const a=new Uint8Array(head.length+actual);a.set(head);const d=new DataView(a.buffer);d.setUint16(16,a.length-14);
 if(actual>=4)a.set(Buffer.from(type+flag),54);if(actual>=8)d.setUint32(58,declared,true);
 return a;
};
const minimum={HEL:32,ACK:28,ERR:16,RHE:16,OPN:24,MSG:16,CLO:16};
let malformed=0;
for(const [type,min] of Object.entries(minimum)){
 for(let size=8;size<min;size++){
  const a=frame(type,'F',size),p=decode(a.buffer,{off:0,cap:a.length,len:a.length,link:1,ts:0},true);
  assert(!p.f.opcua,`physically impossible ${type} size ${size}`);
  assert.equal(uaReassembledPDUs({parts:[{data:a.subarray(54),id:1}]},50001,4840).out.length,0);malformed++;
 }
 const a=frame(type,'F',min),p=decode(a.buffer,{off:0,cap:a.length,len:a.length,link:1,ts:0},true);
 assert.equal(p.f['opcua.message_type'],type);assert.equal(p.f['opcua.message_size'],min);
 const exp=wireOracle(a,1);assert.equal(exp['opcua.message_size'].off,58);
 assert.equal(uaReassembledPDUs({parts:[{data:a.subarray(54),id:1}]},50001,4840).out.length,1);
 const split=frame(type,'F',min,min-1),q=decode(split.buffer,{off:0,cap:split.length,len:split.length,link:1,ts:0},true);
 assert(!q.f.opcua);
 const invalid=frame(type,'X',min),r=decode(invalid.buffer,{off:0,cap:invalid.length,len:invalid.length,link:1,ts:0},true);
 assert(!r.f.opcua);
}
// Explicit synthetic reference rows exercise numeric/hex normalization, both missing sides,
// repeated fields, mismatches and exact frame alignment. They are NOT tshark results.
const map=[['foo','foo'],['bar','bar','text']];
const diff=compareReference([{foo:16,bar:'HEL'},{foo:7},{bar:'MSG'},{foo:8,bar:'ACK'}],['1\t0x10\tHEL','2\t8\t','3\t12\t','4\t8,9\tACK'],map);
assert.deepEqual(diff.totals,{matched:3,mismatch:1,referenceOnly:1,packetExplorerOnly:1,ambiguous:1,invalid:0,frames:4,frameCountMismatch:0});
assert.equal(compareReference([{foo:1},{foo:2}],['1\t1','1\t1'],[['foo','foo']]).totals.frameCountMismatch,2);
assert.equal(inspectCapture(fs.readFileSync(new URL('s7comm.pcap',folder)),{maxFrames:1}).wire.limited,true);
console.log(JSON.stringify({fixtures:names.length,frames,independentWireChecks:checked,selectedFrames,fullAndTruncatedDecodes:prefixes,invalidOpcuaHeaders:malformed,covered},null,2));
console.log('PASS independent wire values and exact spans, all selected capture prefixes, invalid OPC UA header consistency, reference comparison normalization and honest coverage');

assert.deepEqual(diff.issues.find(x=>x.kind==='mismatch'),{frame:2,field:'foo',kind:'mismatch',actual:7,reference:'8'});

const startup=compareReference([{foo:1}],['register','using lua version\t5,4','1\t1'],[['foo','foo']]);
assert.equal(startup.totals.frameCountMismatch,0);
assert.equal(startup.totals.matched,1);
assert.equal(startup.startupDiagnostics.length,2);
assert.equal(compareReference([{foo:1}],['unexpected','1\t1'],[['foo','foo']]).totals.frameCountMismatch,1);
assert.equal(compareReference([{foo:1}],['1\t1','register'],[['foo','foo']]).totals.frameCountMismatch,1);

// The two reference occurrences in frame 9 must be compared in order, not silently discarded.
const s7map=[['s7comm.pdu_ref','s7comm.header.pduref']];
const s7=[{'s7comm.pdu_ref':[3,4]}];
assert.equal(compareReference(s7,['1\t3,4'],s7map).totals.matched,1);
for(const row of ['1\t4,3','1\t3,3','1\t3','1\t3,4,5'])assert.equal(compareReference(s7,[row],s7map).totals.mismatch,1,row);
assert.equal(compareReference(s7,['1\t3,broken'],s7map).totals.invalid,1);

const join=(...parts)=>Uint8Array.from(parts.flatMap(x=>[...x]));
function physical(kind,port,parts,key,expected){
 const a=join(...parts),f={},groups=[];let g;
 const r=nativeApplication(a,new DataView(a.buffer),40000,port,'TCP',(k,v,o=-1,l=0)=>{f[k]=v;if(o>=0)g.push({k,v,o,l})},()=>{g=[];groups.push(g)});
 assert(r,kind);assert.deepEqual(f[key],expected,kind);
 const occurrences=groups.flat().filter(x=>x.k===key);assert.equal(occurrences.length,parts.length,kind);
 assert(occurrences[1].o>=parts[0].length,kind);assert(occurrences.every(x=>x.o+x.l<=a.length));
 const truncated=a.subarray(0,a.length-1),partial={};nativeApplication(truncated,new DataView(truncated.buffer,truncated.byteOffset,truncated.length),40000,port,'TCP',(k,v)=>partial[k]=v,()=>{});
 assert.equal(partial[key],expected[0],kind+' truncated tail');
 const stream=reassembledPDUs({parts:[{data:a,id:1}]},kind,40000,port);
 if(kind!=='OPC UA'){assert.equal(stream.out.length,2,kind);assert.deepEqual(stream.out.map(x=>x.fields[key]),expected,kind)}
}
// Modbus transaction IDs and MQTT control packets exercise independent framing adapters.
physical('MODBUS',502,[[0,1,0,0,0,6,1,3,0,0,0,1],[0,2,0,0,0,6,1,3,0,1,0,1]],'mbtcp.trans_id',[1,2]);
physical('MQTT',1883,[[0xc0,0],[0xd0,0]],'mqtt.type',[12,13]);
const dns=id=>[0,12,0,id,1,0,0,0,0,0,0,0,0,0];
physical('DNS',53,[dns(1),dns(2)],'dns.id',[1,2]);
const some=id=>[0,id,0,1,0,0,0,8,0,1,0,2,1,1,0,0];
physical('SOME/IP',30500,[some(1),some(2)],'someip.service_id',[1,2]);
const message=(ch)=>{const a=new Uint8Array(16);a.set(Buffer.from('MSGF'));new DataView(a.buffer).setUint32(4,16,true);new DataView(a.buffer).setUint32(8,ch,true);return a};
physical('OPC UA',4840,[message(1),message(2)],'opcua.secure_channel_id',[1,2]);
const v5=compareReference([{'trdp.version':256}],['1\t0100'],[['trdp.version','trdp.protocolversion','trdp-bytes']]);assert.equal(v5.totals.matched,1);
assert.equal(compareReference([{'trdp.version':256}],['1\t0000'],[['trdp.version','trdp.protocolversion','trdp-bytes']]).totals.mismatch,1);
const old=compareReference([{'trdp.version':256}],['1\t0x0000'],[['trdp.version','trdp.ver']]);old.version='TShark (Wireshark) 4.6.3 (test)';old.trdpReferenceField='trdp.ver';
const oracle=[{'trdp.version':[{v:256,len:2,off:46,hex:'0100'}]}];
assert.equal(adjudicateReference(old,'any',oracle).unresolved.mismatch,0);
const linux464=adjudicateReference({...old,version:'TShark (Wireshark) 4.6.4.'},'any',oracle);
assert.equal(linux464.unresolved.mismatch,0);
assert.equal(linux464.adjudications[0].reason,'WIRESHARK_4_6_4_TRDP_ZERO_VALUE');
assert.equal(adjudicateReference({...old,version:'TShark (Wireshark) 4.6.40.'},'any',oracle).unresolved.mismatch,1);
assert.equal(adjudicateReference({...old,version:'TShark (Wireshark) 5.0.0'},'any',oracle).unresolved.mismatch,1);
assert.equal(adjudicateReference({...old,trdpReferenceField:'trdp.protocolversion'},'any',oracle).unresolved.mismatch,1);
assert.equal(adjudicateReference(old,'any',[{'trdp.version':[{v:257,len:2,off:46,hex:'0101'}]}]).unresolved.mismatch,1);
console.log('PASS generic TCP PDU instances and narrow independent reference adjudication');

const {frames:uaFrames,evidence:uaWire}=inspectCapture(fs.readFileSync(new URL('opcua-midstream.pcap',folder)),{includeEvidence:true});
const uaKeys=['opcua.message_type','opcua.chunk_type','opcua.message_size','opcua.secure_channel_id'];
const uaMap=uaKeys.map((k,i)=>[k,k,i<2?'text':undefined]);
const uaReport=compareReference(uaFrames,['1\t\t\t\t','2\t\t\t\t','3\t\t\t\t','4\t\t\t\t'],uaMap);
uaReport.version=old.version;const shaUA='c2c89c95be92c852b0079e8a9e682c7753a64eab8f7dd9cd0b224f6ec60851de';
assert.equal(uaReport.totals.packetExplorerOnly,8);
assert.equal(adjudicateReference(uaReport,shaUA,uaWire).unresolved.packetExplorerOnly,0);
assert.equal(adjudicateReference(uaReport,'unknown',uaWire).unresolved.packetExplorerOnly,8);
const wrongUA=structuredClone(uaReport);wrongUA.issues[0].actual='HEL';assert.equal(adjudicateReference(wrongUA,shaUA,uaWire).unresolved.packetExplorerOnly,1);

const {frames:s7Frames,evidence:s7Wire}=inspectCapture(fs.readFileSync(new URL('s7comm.pcap',folder)),{includeEvidence:true});
const s7Fields=['rosctr','pdu_ref','param_len','data_len'].map(x=>'s7comm.'+x);
const known12={version:old.version,totals:{matched:0,mismatch:0,referenceOnly:4,packetExplorerOnly:0,ambiguous:0,invalid:0,frames:16,frameCountMismatch:0},issues:s7Fields.map((field,i)=>({frame:12,field,kind:'referenceOnly',actual:null,reference:['3','4','2','11'][i]}))};
const shaS7='ccbac56d26487dfde19960a5f1668da50241150fb2fbeb132d8ea5954e07b4a3';
assert.equal(adjudicateReference(known12,shaS7,s7Wire).unresolved.referenceOnly,0);
assert.equal(adjudicateReference(known12,'other',s7Wire).unresolved.referenceOnly,4);
const incorrect=structuredClone(known12);incorrect.issues[0].reference='1';assert.equal(adjudicateReference(incorrect,shaS7,s7Wire).unresolved.referenceOnly,4);
