/** Exact expected IDs for native DNS and a split TCP DNS message, including production publication. */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8'),core=html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const grab=(a,b)=>{const i=html.indexOf(a),j=html.indexOf(b,i+1);assert(i>=0&&j>i,a);return html.slice(i,j)};
vm.runInThisContext(core);
const raw=fs.readFileSync(new URL('fixtures/basic-network.pcap',import.meta.url)),buf=raw.buffer.slice(raw.byteOffset,raw.byteOffset+raw.byteLength);
const meta=[...parseCapture(buf)],packets=meta.map((m,i)=>({...m,...decode(buf,m),id:i+1,file:0}));
const data=packets.slice(12,14).map(p=>({data:new Uint8Array(buf,p.off+p.payload,p.payloadEnd-p.payload),id:p.id}));
const decoded=reassembledPDUs({parts:data},'DNS',53,40000).out;
assert.equal(decoded.length,1);assert.deepEqual(decoded[0].ids,[13,14]);
const unifiedRows=[],unifiedKeys=new Set();
new Function('packets','unifiedRows','unifiedKeys','row',grab('function unifiedSet(','function resetUnified(')+grab('function publishMessage(','function wasmoonFraming(')+'publishMessage(row)')(packets,unifiedRows,unifiedKeys,{kind:'TCP PDU',protocol:'DNS',frame:14,frames:[13,14],length:decoded[0].length,segments:2,fields:decoded[0].fields});
const reg=compileRegistry(defaultConfig(),new Map()),q='dns.answers[1].address == "192.168.1.11"';
assert.deepEqual(packets.filter(p=>reg.compileView(q)(p.f)).map(p=>p.id),[2,14,15]);
assert.deepEqual(packets.filter(p=>reg.compileView('pdu.'+q)(p.f)).map(p=>p.id),[14]);
const plan=reg.compileView(q+' and frame.virtual').plan,byFrame=psMessageRowsByFrame(unifiedRows,true);
assert.deepEqual(packets.flatMap(p=>psTypedRows(p,byFrame.get(p.id),unifiedRows,psTypedRowPlans(plan),()=>false,false,null,{pdu:true,sdu:true})),['msg_1']);
assert.equal(packets[12].f['pdu.dns.answers[1].address'],undefined);
console.log('PASS RC137 DNS exact physical/completion IDs and virtual message ID');
