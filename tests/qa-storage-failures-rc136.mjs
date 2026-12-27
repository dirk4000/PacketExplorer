/** Persistent-index faults and import/export losslessness. Real production routines,
 * deterministic in-memory OPFS API double, not browser/actual disk behavior. */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {createHash} from 'node:crypto';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const toAB=b=>Uint8Array.from(b).buffer,read=async it=>{const out=[];for await(const batch of it)out.push(...batch);return out};
const buffers=new Map();let fault='',aborts=0,removals=0;const missing=()=>new DOMException('missing','NotFoundError');
const dir={async getFileHandle(k,{create=false}={}){if(!create&&!buffers.has(k))throw missing();return {
 async getFile(){if(!buffers.has(k))throw missing();return new Blob([buffers.get(k)])},
 async createWritable(){let data=Buffer.alloc(0),pos=0,calls=0;return {
  async write(v){calls++;if(fault==='write'&&calls===2)throw Error('injected quota');if(v?.type==='write'){pos=v.position;v=v.data}
   const b=typeof v==='string'?Buffer.from(v):Buffer.from(v instanceof ArrayBuffer?new Uint8Array(v):v);
   if(pos+b.length>data.length){const next=Buffer.alloc(pos+b.length);data.copy(next);data=next}b.copy(data,pos);pos+=b.length},
  async close(){if(fault==='close')throw Error('injected close');buffers.set(k,data)},
  async abort(){aborts++}
 }} }},async removeEntry(k){removals++;if(!buffers.delete(k))throw missing()}};
Object.defineProperty(globalThis.navigator,'storage',{configurable:true,value:{async getDirectory(){if(fault==='storage')throw Error('injected permission');return {async getDirectoryHandle(){return dir}}}}});
const file=fs.readFileSync(new URL('./fixtures/standard-headers.pcapng',import.meta.url)),source=new Blob([file]),buf=toAB(file),expected=[...parseCapture(buf)];
const stats=()=>({fingerprintMs:0,cacheHits:0,cacheMisses:0,cacheIndexBytes:0,cacheWarning:''});
const capture=()=>({source,reader:new CaptureReader(source,31,2)}),get=async (c,s,useCache=true)=>read(captureMetadata(c,useCache,s,()=>{}));
let scenarios=0;
const c=capture(),first=stats();assert.deepEqual(await get(c,first),expected);assert.equal(first.cacheMisses,1);assert.equal(first.cacheHits,0);const key=c.annotationKey;assert(buffers.has(key+'.idx'));assert(buffers.has(key+'.ifnames.json'));scenarios++;
const hit=stats();assert.deepEqual(await get(capture(),hit),expected);assert.equal(hit.cacheHits,1);assert.equal(hit.cacheMisses,0);scenarios++;
// Missing/truncated interface names and invalid index header must rebuild.
for(const [suffix,bytes] of [['.ifnames.json',Buffer.from('{')],['.idx',Buffer.alloc(12)],['.idx',Buffer.alloc(buffers.get(key+'.idx').length)]]){
 buffers.set(key+suffix,bytes);const s=stats();assert.deepEqual(await get(capture(),s),expected);assert.equal(s.cacheMisses,1);assert.equal(s.cacheHits,0);scenarios++;
}
// Good header, corrupt stored row must fail rather than silently produce a wrong index.
const original=Buffer.from(buffers.get(key+'.idx'));const bad=Buffer.from(original);bad.writeDoubleLE(-1,24);buffers.set(key+'.idx',bad);
await assert.rejects(get(capture(),stats()),/Corrupt index removed/);assert(!buffers.has(key+'.idx'));assert.deepEqual(await get(capture(),stats()),expected);scenarios++;
// Cancel generator after first batch while building new index, then retry.
buffers.clear();const beforeAbort=aborts;const gen=captureMetadata(capture(),true,stats(),()=>{});assert(!(await gen.next()).done);await gen.return();assert.equal(buffers.size,0);assert(aborts>beforeAbort);scenarios++;
for(const f of ['storage','write','close']){buffers.clear();fault=f;const s=stats();assert.deepEqual(await get(capture(),s),expected);assert.match(s.cacheWarning,/injected/);assert(!buffers.has(key+'.idx'));fault='';scenarios++;}
const disabled=stats();assert.deepEqual(await get(capture(),disabled,false),expected);assert.equal(disabled.cacheHits+disabled.cacheMisses,0);scenarios++;
// Independent ordered chunk digest, >8 MiB + short tail, and same-length mutation.
const bytes=Buffer.alloc(8*1024*1024+31,0x71);bytes[bytes.length-1]=33;
const independent=b=>{let state=Buffer.alloc(32);for(let pos=0;pos<b.length;pos+=8*1024*1024)state=createHash('sha256').update(state).update(createHash('sha256').update(b.subarray(pos,pos+8*1024*1024)).digest()).digest();return state.toString('hex')};
const progress=[];assert.equal(await captureFingerprint(new Blob([bytes]),x=>progress.push(x)),independent(bytes));assert.deepEqual(progress,[8*1024*1024,bytes.length]);const altered=Buffer.from(bytes);altered[0]^=1;assert.equal(await captureFingerprint(new Blob([altered])),independent(altered));assert.notEqual(independent(bytes),independent(altered));scenarios++;
// Real reader range and append boundaries, including a short underlying read.
const reader=new CaptureReader(new Blob([bytes.subarray(0,123)]),32,2);
await assert.rejects(reader.exact(-1,1),/Invalid file range/);await assert.rejects(reader.exact(0,124),/Invalid file range/);await assert.rejects(reader.data(120,4),/truncated/);assert.equal((await reader.data(123,0)).byteLength,0);
assert.throws(()=>reader.replaceFile(new Blob([bytes.subarray(0,100)])),/Invalid capture append/);
const shortReader=new CaptureReader({size:100,slice(){return new Blob([Uint8Array.of(7)])}},32,2);await assert.rejects(shortReader.exact(0,12),/entire file/);scenarios++;
// Export failures: missing writer, writer rejection, cancellation after first flush,
// oversized UTF-8 comment, unrepresentable untimed annotation/truncated bytes.
const m=expected[0],p={...m,file:0,f:{'frame.comment':'Ä railway'}},files=[{source,buf,reader:new CaptureReader(source)}];
const blob=await exportPcapng([p],files).arrayBuffer(),round=[...parseCapture(blob)];assert.equal(round.length,1);assert.equal(round[0].nativeComment,'Ä railway');assert.deepEqual(new Uint8Array(blob,round[0].off,round[0].cap),new Uint8Array(buf,p.off,p.cap));
await assert.rejects(writePcapng([p],files),/writer/);
await assert.rejects(writePcapng([p],files,{blockSize:32,write:async()=>{throw Error('injected disk failure')}}),/injected disk failure/);
let writes=0;await assert.rejects(writePcapng([p,p],files,{blockSize:16,cancelled:()=>writes>0,write:async()=>{writes++}}),{name:'AbortError'});assert.equal(writes,1);
assert.throws(()=>exportPcapng([{...p,f:{'frame.comment':'ä'.repeat(32768)}}],files),/option limit/);
assert.throws(()=>exportPcapng([{...p,ts:null}],files),/cannot store comments/);
assert.throws(()=>exportPcapng([{...p,ts:null,len:p.cap+1,f:{}}],files),/without timestamp/);
const untimed=await exportPcapng([{...p,ts:null,len:p.cap,f:{}}],files).arrayBuffer();assert.equal([...parseCapture(untimed)][0].ts,null);scenarios+=7;
console.log('PASS RC136 storage failures',JSON.stringify({scenarios,aborts,removals,multiChunkFingerprint:true}));
