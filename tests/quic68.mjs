import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';import {webcrypto} from 'node:crypto';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const hex=x=>Uint8Array.from(Buffer.from(x,'hex')),str=x=>Buffer.from(x).toString('hex');
const sec=await quicInitialSecret(hex('8394c8f03e515708'),'CLIENT');assert.equal(str(sec),'c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea');
assert.equal(str(await quicExpand(sec,'quic key',16)),'1f369613dd76d5467730efcbe3b1a22d');assert.equal(str(await quicExpand(sec,'quic iv',12)),'fa044b2f42a3fd3b46fb255c');assert.equal(str(await quicExpand(sec,'quic hp',16)),'9f50449e04a0e810283a1e9933adedd2');
assert.equal(quicPN(0,8,255),256);assert.equal(quicPN(255,8,256),255);
assert.equal(QPACK_STATIC.length,99);assert.deepEqual(qpackDecode(hex('0000510b2f696e6465782e68746d6c')).map(x=>[x.name,x.value]),[[':path','/index.html']]);assert.throws(()=>qpackDecode(hex('020080')),/Dynamic/);assert.deepEqual(qpackDecode(hex('0000508cf1e3c2e5f23a6ba0ab90f4ff')).map(x=>[x.name,x.value]),[[':authority','www.example.com']]);
const buf=Uint8Array.from(fs.readFileSync(new URL('./fixtures/quic68.pcap',import.meta.url))).buffer,meta=[...parseCapture(buf)],packets=meta.map((m,i)=>({...m,...decode(buf,m,true),id:i+1,file:0})),datagrams=packets.map(p=>({id:p.id,dir:p.sp===443?1:0,data:new Uint8Array(buf,p.off+p.payload,p.payloadEnd-p.payload)}));assert.equal(meta.length,10);assert.equal(packets[0].f['quic.dcid'],'8394c8f03e515708');assert.equal(packets[0].proto,'QUIC');assert.equal(packets[4].proto,'UDP');
const k=tlsKeyLogParse(fs.readFileSync(new URL('./fixtures/quic68-test.keys',import.meta.url),'utf8')).keys;
const initial=await quicAnalyze(datagrams);assert.equal(initial.rows.filter(x=>x.kind==='QUIC TLS Handshake').length,2);assert.equal(initial.rows.filter(x=>x.fields.http3).length,0);
const all=await quicAnalyze(datagrams,k);
const bodies=all.rows.filter(r=>r.kind==='HTTP/3 Body').map(r=>Buffer.from(r.data).toString()).sort();
assert.deepEqual(bodies,['BETA','HELLOWORLD','UPLOAD']);assert.equal(all.rows.filter(r=>r.fields['http3.header_block']).length,4);assert.equal(all.rows.filter(r=>r.fields['http3.qpack_error']).length,1);assert.equal(all.rows.filter(r=>r.fields['http3.frame_name']==='SETTINGS').length,2);assert.ok(all.notes.includes('1-RTT packet protection could not be verified'));assert.ok(!all.rows.some(r=>r.ids.includes(10)));
const get=all.rows.find(r=>r.fields['http3.headers.path']==='/alpha');assert.equal(get.fields['http3.headers.method'],'GET');assert.deepEqual(get.ids,[5,6]);assert.deepEqual(all.rows.find(r=>r.kind==='HTTP/3 Body'&&Buffer.from(r.data).toString()==='HELLOWORLD').ids,[7,8]);
const bad=new Map([...k].map(([name,value])=>[name,value.map(b=>b^1)]));assert.equal((await quicAnalyze(datagrams,bad)).rows.filter(r=>r.fields.http3).length,0);
assert.ok(quicAssemble([{offset:0,data:hex('abcd'),id:1},{offset:1,data:hex('ff'),id:2}]).error);assert.equal(quicAssemble([{offset:1,data:hex('ab'),id:1,fin:true}]).data.length,0);
const {result}=decodeColumnBatch(buf,meta),dest=newPacketStores();appendColumnBlocks(dest.fields,importColumns(result.fields),0,meta.length);for(let i=0;i<meta.length;i++)assert.deepEqual({...dest.fields.snapshot(dest.fields.ref(i))},{...packets[i].f});
let seed=123456;const random=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed};for(let i=0;i<2000;i++){const a=new Uint8Array(random()%150);for(let j=0;j<a.length;j++)a[j]=random()>>>24;quicLong(a);quicFrames(a);try{qpackDecode(a)}catch{}h3Rows({data:a,ranges:[],complete:true},0,'CLIENT')}
console.log('PASS RFC 9001 initial key vectors, independently encrypted synthetic QUIC v1 fixture, coalesced packets, CRYPTO/STREAM reassembly, QPACK static/literal/Huffman, HTTP/3 bodies, wrong keys and tampering, malformed inputs and bulk parity');
// RFC 9001 Appendix A.3 complete protected server Initial.
const rfcPacket=hex('cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee');
const rfcCtx=await quicKeys(await quicInitialSecret(hex('8394c8f03e515708'),'SERVER')),rfcOpen=await quicOpen(rfcPacket,quicLong(rfcPacket),rfcCtx);
assert.equal(rfcOpen.pn,1);assert.equal(str(rfcOpen.data),'02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304');
assert.deepEqual(quicFrames(rfcOpen.data).frames.map(f=>f.name),['ACK','CRYPTO']);
// Independent AES-256-GCM short packet producer using Node crypto, not browser code.
const {createHmac,createCipheriv}=await import('node:crypto'),sec256=Buffer.alloc(48,0xa5),expand256=(label,n)=>{const labelBytes=Buffer.from('tls13 '+label);return createHmac('sha384',sec256).update(Buffer.concat([Buffer.from([0,n,labelBytes.length]),labelBytes,Buffer.from([0,1])])).digest().subarray(0,n)};
const pn=258,header=Buffer.from('4111223344556677880102','hex'),plain=Buffer.from('01000000000000000000000000000000','hex'),iv=Buffer.from(expand256('quic iv',12));iv[10]^=1;iv[11]^=2;
const aes=createCipheriv('aes-256-gcm',expand256('quic key',32),iv);aes.setAAD(header);const ciphertext=Buffer.concat([aes.update(plain),aes.final(),aes.getAuthTag()]),wire=Buffer.concat([header,ciphertext]),hp=createCipheriv('aes-256-ecb',expand256('quic hp',32),null);hp.setAutoPadding(false);const mask=hp.update(wire.subarray(13,29));wire[0]^=mask[0]&31;wire[9]^=mask[1];wire[10]^=mask[2];
const opened=await quicOpen(wire,{at:0,pnOff:9,end:wire.length},await quicKeys(sec256,0x1302),257);assert.equal(opened.pn,pn);assert.deepEqual(Buffer.from(opened.data),plain);
console.log('PASS RFC 9001 complete server Initial packet and independent AES-256-GCM 1-RTT packet');
