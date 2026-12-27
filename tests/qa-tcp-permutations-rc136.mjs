/** Independent known bytes under arbitrary segment arrival order, sequence wrap,
 * retransmissions, gaps, conflict and direction isolation. */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const data=Uint8Array.from({length:64},(_,i)=>(i*31+17)&255),a='10.1.1.1:50001';
function* perms(xs){if(!xs.length){yield [];return}for(let i=0;i<xs.length;i++)for(const p of perms(xs.filter((_,k)=>k!==i)))yield [xs[i],...p]}
const make=(base,start,len,id,flags=24,reverse=false,b=data.slice(start,start+len))=>({id,file:0,src:reverse?'10.1.1.2':'10.1.1.1',dst:reverse?'10.1.1.1':'10.1.1.2',sp:reverse?4840:50001,dp:reverse?50001:4840,payload:0,payloadEnd:b.length,f:{'tcp.seq':(base+start-(flags&2?1:0))>>>0,'tcp.flags':flags},readPayload:async()=>b});
const reconstruct=async (packets,strict=true,kind='tcp',dir=0)=>streamParts({kind,a,packets},[],dir,strict);
const bytes=r=>Buffer.concat(r.parts.filter(p=>p.data).map(p=>Buffer.from(p.data)));
let permutations=0,checks=0;
for(const base of [100,0xffffffe0,0xfffffff8,0x80000000])for(const order of perms([0,1,2,3])){
 const syn=make(base,0,0,1,2),ss=order.map((i,j)=>make(base,i*16,16,j+2)),reverse=make(base,0,5,8,24,true),retrans=make(base,8,24,7),r=await reconstruct([syn,...ss,retrans,reverse]);
 assert.deepEqual(bytes(r),Buffer.from(data));assert.equal(r.gaps,0);assert.equal(r.bytes,64);assert.equal(r.overlap,24);assert.equal(r.conflict,false);assert.deepEqual(bytes(await reconstruct([syn,...ss,retrans,reverse],true,'tcp',1)),Buffer.from(data.slice(0,5)));permutations++;checks+=6;
 const bad=data.slice(8,32);bad[5]^=0xff;const conflicting=make(base,8,24,7,24,false,bad);
 assert((await reconstruct([syn,...ss,conflicting])).conflict);assert(!(await reconstruct([syn,...ss,conflicting],false)).conflict);checks+=2;
 const gap=await reconstruct([syn,...ss.filter(p=>p.f['tcp.seq']!==((base+16)>>>0))]);assert.equal(gap.gaps,16);assert.equal(gap.bytes,48);assert(gap.parts.some(p=>p.gap===16&&p.offset===16));assert.deepEqual(bytes(gap),Buffer.concat([data.slice(0,16),data.slice(32)]));checks+=4;
}
const udp=await reconstruct([make(100,0,5,1),make(100,5,7,2),make(100,12,4,3,24,true)],true,'udp');assert.equal(udp.datagrams,2);assert.deepEqual(bytes(udp),Buffer.from(data.slice(0,12)));assert.deepEqual(udp.parts.map(p=>p.offset),[0,5]);checks+=3;
console.log('PASS RC136 TCP permutations',JSON.stringify({permutations,checks}));
