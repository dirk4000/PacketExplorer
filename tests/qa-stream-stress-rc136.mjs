/** Actual receive buffer, immutable snapshots, resumed metadata and sampled decode
 * over a growing deterministic PCAP. Accelerated workload, not wall-clock soak. */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {createHash} from 'node:crypto';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');for(const id of ['core','luaIR'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const batches=Number(process.argv[2]??120),per=1000;assert(Number.isInteger(batches)&&batches>=1&&batches<=1000);
const started=performance.now(),hdr=Buffer.alloc(24);hdr.writeUInt32LE(0xa1b2c3d4);hdr.writeUInt16LE(2,4);hdr.writeUInt16LE(4,6);hdr.writeUInt32LE(65535,16);hdr.writeUInt32LE(1,20);
function record(i){const f=Buffer.alloc(54);Buffer.from('0200000000020200000000010800','hex').copy(f);f[14]=0x45;f.writeUInt16BE(40,16);f.writeUInt16BE(i&65535,18);f[22]=64;f[23]=17;Buffer.from([10,1,1,1,10,1,1,2]).copy(f,26);f.writeUInt16BE(32001,34);f.writeUInt16BE(i%2?32002:32003,36);f.writeUInt16BE(20,38);f.writeUInt32LE(i,42);f.writeUInt32LE(i^0x31415926,46);f.writeUInt32LE(i^0x27182818,50);const h=Buffer.alloc(16);h.writeUInt32LE(1700000000+Math.floor(i/1000));h.writeUInt32LE(i%1000*1000,4);h.writeUInt32LE(f.length,8);h.writeUInt32LE(f.length,12);return Buffer.concat([h,f])}
const rx=new CaptureStreamBuffer(batches*per*70+24+1000,32768,batches*per+1),digest=createHash('sha256');rx.append(hdr);digest.update(hdr);let reader=null,resume={offset:0},at=0,peakRetained=0,peakReader=0,sampled=0,parts=0;
for(let batch=0;batch<batches;batch++){
 const bytes=Buffer.concat(Array.from({length:per},(_,j)=>record(batch*per+j)));digest.update(bytes);
 for(let i=0;i<bytes.length;){const n=Math.min(bytes.length-i,127+(i%2003));rx.append(bytes.subarray(i,i+n));i+=n;parts++}
 assert.equal(rx.records,(batch+1)*per);assert.equal(rx.complete,24+rx.records*70);
 const file=rx.file('stress');if(!reader)reader=new CaptureReader(file,8192,2);else reader.replaceFile(file);
 for await(const ms of fileMetadata(reader,resume))for(const m of ms){
  assert.equal(m.off,24+at*70+16);assert.equal(m.cap,54);assert.equal(m.len,54);assert.equal(m.tsSec,1700000000+Math.floor(at/1000));assert.equal(m.tsFrac,at%1000*1000);
  if(at%37===0){const {buf,packet}=await packetBuffer({reader},m),d=decode(buf,packet,true);assert.equal(d.f['udp.dstport'],at%2?32002:32003);assert.equal(new DataView(buf).getUint32(42,true),at);sampled++}
  at++;
 }
 assert.equal(at,rx.records);assert.equal(resume.offset,file.size);rx.releaseCommitted(file,file.size);const r=rx.stats();peakRetained=Math.max(peakRetained,r.allocatedReceiveBytes);assert(r.allocatedReceiveBytes<=65536);assert.equal(r.uncommittedBytes,0);const rd=reader.stats();peakReader=Math.max(peakReader,rd.cacheBytes);assert(rd.cacheBytes<=16384);
}
const final=rx.file('stress'),actual=createHash('sha256').update(new Uint8Array(await final.arrayBuffer())).digest('hex');assert.equal(actual,digest.digest('hex'));assert.equal(at,batches*per);assert(rx.stats().releasedBytes>0);
// The next complete record triggers the record cap only after reaching the configured limit.
rx.append(record(at));assert.equal(rx.records,at+1);assert.throws(()=>rx.append(record(at+1)),/Packet limit/);assert.equal(rx.records,at+1);
console.log('PASS RC136 stream stress',JSON.stringify({batches,frames:at,sampled,parts,bytes:final.size,peakRetained,peakReader,byteExact:true,elapsedMs:Math.round(performance.now()-started)}));
