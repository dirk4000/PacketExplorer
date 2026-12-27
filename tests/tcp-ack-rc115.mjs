/** A/B raw TCP reconstruction, including pure ACKs.
 * optional argument: exact previous-build index.html (benchmark, not acceptance)
 */
import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(process.argv[2]??new URL('../index.html',import.meta.url),'utf8');
vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const n=100000,data=Uint8Array.from({length:16},(_,i)=>i),packet=(id,seq,flags,len=0)=>({id,file:0,off:0,payload:0,payloadEnd:len,src:'10.0.0.1',sp:40000,f:{'tcp.seq':seq,'tcp.flags':flags}});
const ps=[packet(1,99,2),...Array.from({length:n},(_,i)=>packet(i+2,100,16)),packet(n+2,100,24,16)];
const times=[],counts=[];
for(let i=0;i<5;i++){let reads=0;const reader={async packet(off,len){reads++;return data.slice(off,off+len).buffer}};
 const start=performance.now(),stream=await streamParts({kind:'tcp',a:'10.0.0.1:40000',packets:ps},[{reader}],0,true);times.push(performance.now()-start);counts.push(reads);
 assert.equal(stream.gaps,0);assert.equal(stream.conflict,false);assert.equal(stream.bytes,16);assert.deepEqual(stream.parts[0].data,data)}
if(!process.argv[2])assert(counts.every(x=>x===1));
console.log(JSON.stringify({ackCount:n,reads:counts,ms:times,medianMs:times.slice().sort((a,b)=>a-b)[2]}));
