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
console.log('PASS RC105: same-SDU alias/byte/NOT/transport filters, segmented input, sibling messages, legacy comparison, scoped fields and distinct row IDs');
