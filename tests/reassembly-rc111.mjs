import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const pcap=fs.readFileSync(new URL('fixtures/reassembly-rc111.pcap',import.meta.url));
const expected=JSON.parse(fs.readFileSync(new URL('fixtures/reassembly-rc111.json',import.meta.url)));
const buf=pcap.buffer.slice(pcap.byteOffset,pcap.byteOffset+pcap.byteLength),files=[{buf}],packets=[],stores=newPacketStores(),idx=transportIndex();
for(let at=24;at<pcap.length;){
 const n=pcap.readUInt32LE(at+8),m={id:packets.length+1,file:0,off:at+16,cap:n,len:n,link:1,ts:1700000000+packets.length/1000};
 const p=packRow(stores,m,decode(buf,m),m.id,0);packets.push(p);idx.add(p);at+=16+n;
}
assert.equal(packets.length,expected.frames);
const fixed={type:'fixed',size:8};
const getStream=port=>{const s=[...idx.flows.values()].find(s=>s.kind==='tcp'&&s.packets.some(p=>p.sp===port));assert.ok(s);return streamParts(s,files,streamDirection(s,s.packets.find(p=>p.sp===port)),true)};
const s=await getStream(40000),e=expected.tcp;
assert.equal(s.conflict,false);assert.equal(s.gaps,0);assert.equal(s.overlap,12);assert.equal(s.bytes,24);
const rows=reassembledPDUs(s,fixed,40000,32080).out;
assert.equal(rows.length,3);assert.equal(Buffer.concat(rows.map(r=>r.data)).toString('hex'),e.hex);
assert.deepEqual(rows.map(r=>r.sourceSpans),[
 [{id:e.first,off:0,len:7,payloadOff:0},{id:e.partial,off:7,len:1,payloadOff:2}],
 [{id:e.partial,off:0,len:7,payloadOff:3},{id:e.late,off:7,len:1,payloadOff:3}],
 [{id:e.late,off:0,len:8,payloadOff:4}]
]);
for(const r of rows)for(const x of r.sourceSpans){
 const p=packets[x.id-1];assert.deepEqual(r.data.subarray(x.off,x.off+x.len),new Uint8Array(buf,p.off+p.payload+x.payloadOff,x.len));
}
const probe=v=>v.byteLength<8?{consumed:v.byteLength,offset:0,len:8-v.byteLength}:{consumed:8,offset:0,len:0};
for(const kind of [{desegment:true,probe},{desegment:true,asyncProbe:true,probe:async v=>probe(v)}]){
 const r=await reassembledPDUsAsync(s,kind,40000,32080);
 assert.deepEqual(r.notes,[]);assert.deepEqual(r.out.map(x=>x.sourceSpans),rows.map(x=>x.sourceSpans));
 assert.equal(Buffer.concat(r.out.map(x=>x.data)).toString('hex'),e.hex);
}
const gap=await getStream(40001);assert.equal(gap.gaps,1);
const incomplete=reassembledPDUs(gap,fixed,40001,32080);
assert.equal(incomplete.out.length,1);assert.deepEqual(incomplete.out[0].ids,[e.gapfirst]);assert.match(incomplete.notes.join(' '),/TCP gap/);
const conflict=await getStream(40002);assert.equal(conflict.conflict,true);
for(const kind of [fixed,'OPC UA',{asyncProbe:true,desegment:true,probe(){throw Error('must never decode conflict')}}]){
 const r=await reassembledPDUsAsync(conflict,kind,40002,32080);assert.equal(r.out.length,0);assert.match(r.notes.join(' '),/Conflicting TCP overlap/);
}
assert.match(html,/map\(d=>streamParts\(s,captures,d,true\)\)/,'normal Follow TCP Stream must also use strict overlap checking');
const groups=await analyzeIPFragments(packets,files);
assert.equal(groups.length,expected.ip.length);
for(const c of expected.ip){
 const g=groups.find(g=>g.version===c.version&&g.ipid===c.ident);assert.ok(g);
 assert.equal(g.status,c.status,JSON.stringify(c));assert.deepEqual(g.parts.map(x=>x.id),c.frames);
 if(c.status!=='Invalid'){assert.equal(g.missing,c.missing);assert.equal(g.overlap,c.overlap)}
 if(c.status==='Complete'){
  const r=await fragmentPayload(g,files);assert.equal(Buffer.from(r.data).toString('hex'),c.hex);
  const rec=await reconstructIP(g,files,r.data);assert.equal(rec.decoded.f['udp.dstport'],32081);
 }else assert.equal(g.decoded,undefined);
}
assert.equal(ipFragmentMeta(packets[expected.atomic-1]),null);assert.equal(packets[expected.atomic-1].f['udp.dstport'],32081);
console.log('PASS actual PCAP: TCP seq wrap, out-of-order, duplicate + partial retransmission, 3 PDUs, byte-exact source spans, gap/conflict rejection; IPv4/IPv6 complete, incomplete, overlap, conflict, invalid, IPv6 atomic');
