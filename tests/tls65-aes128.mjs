import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {createHmac,createCipheriv,webcrypto} from 'node:crypto';
vm.runInThisContext(fs.readFileSync(new URL('../index.html',import.meta.url),'utf8').match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
// Independent Node crypto producer, deterministic synthetic keys, no production secrets.
const hmac=(k,x)=>createHmac('sha256',k).update(x).digest(),cat=(...xs)=>Buffer.concat(xs.map(x=>Buffer.from(x)));
const encrypt=(key,iv,aad,data)=>{const c=createCipheriv('aes-128-gcm',key,iv);c.setAAD(aad);return cat(c.update(data),c.final(),c.getAuthTag())};
const header=(type,n)=>Buffer.from([type,3,3,n>>>8,n&255]);
const secret=Buffer.alloc(32,0x33),app=Buffer.alloc(32,0x44),random='a1'.repeat(32);
function enc13(keySecret,seq,type,data){const label=(s,n)=>{const l=Buffer.from('tls13 '+s);return hmac(keySecret,cat([0,n,l.length],l,[0,1])).subarray(0,n)},key=label('key',16),iv=label('iv',12);iv[11]^=seq;const plain=cat(data,[type]),h=header(23,plain.length+16);return cat(h,encrypt(key,iv,h,plain))}
const finished=cat([20,0,0,32],Buffer.alloc(32,0x55)),d=Buffer.from('aes128 test');
const map=new Map([['CLIENT_HANDSHAKE_TRAFFIC_SECRET:'+random,secret],['CLIENT_TRAFFIC_SECRET_0:'+random,app]]);
const r13=await tls13DecryptDirection([{ids:[1],data:enc13(secret,0,22,finished)},{ids:[2],data:enc13(app,0,23,d)}],map,random,0x1301,'CLIENT',1024,webcrypto.subtle);assert.deepEqual(r13.notes,[]);assert.equal(Buffer.from(r13.out.at(-1).data).toString(),'aes128 test');
const master=Buffer.alloc(48,0x66),server='b2'.repeat(32),seed=cat(Buffer.from('key expansion'),Buffer.from(server,'hex'),Buffer.from(random,'hex'));let a=seed,block=Buffer.alloc(0);while(block.length<40){a=hmac(master,a);block=cat(block,hmac(master,cat(a,seed)))}const key=block.subarray(0,16),fixed=block.subarray(32,36);
function enc12(seq,type,data){const explicit=Buffer.alloc(8);explicit.writeBigUInt64BE(BigInt(seq));const aad=cat(explicit,[type,3,3,data.length>>>8,data.length&255]),h=header(type,data.length+24);return cat(h,explicit,encrypt(key,cat(fixed,explicit),aad,data))}
const ks=await tls12Keys(master,random,server,0xc02f,webcrypto.subtle),r12=await tls12DecryptDirection([{ids:[1],data:Buffer.from([20,3,3,0,1,1])},{ids:[2],data:enc12(0,22,cat([20,0,0,12],Buffer.alloc(12)))},{ids:[3],data:enc12(1,23,d)}],ks.CLIENT,1024,webcrypto.subtle);assert.deepEqual(r12.notes,[]);assert.equal(Buffer.from(r12.out.at(-1).data).toString(),'aes128 test');
let seed32=123;for(let i=0;i<2000;i++){seed32=(Math.imul(seed32,1664525)+1013904223)>>>0;const len=4+(seed32%256),x=new Uint8Array(len);for(let j=0;j<len;j++){seed32=(Math.imul(seed32,1664525)+1013904223)>>>0;x[j]=seed32>>>24}x[0]=[1,2,8,11][i%4];x[1]=0;x[2]=0;x[3]=len-4;assert.doesNotThrow(()=>tlsHandshakeDecode(x,()=>{},()=>{},i%2===0))}
console.log('PASS independent AES-128-GCM TLS 1.2/1.3 producer and 2,000 malformed handshake inputs');
