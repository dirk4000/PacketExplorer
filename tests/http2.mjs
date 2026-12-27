import fs from 'node:fs';import vm from 'node:vm';import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');vm.runInThisContext(html.match(/<script id="core">([\s\S]*?)<\/script>/)[1]);
const blocks=JSON.parse(fs.readFileSync(new URL('./fixtures/http2-headers.json',import.meta.url)));
for(const dir of ['client','server']){const dec=new HpackDecoder();for(const b of blocks.filter(x=>x.dir===dir)){const h=dec.decode(Buffer.from(b.hex,'hex'));assert.deepEqual(h.map(x=>[x.name,x.value]),b.headers);assert.ok(h.every(x=>x.off>=0&&x.len>0&&x.off+x.len<=b.hex.length/2))}assert.ok(dec.entries.length>0)}
// RFC 7541 Appendix C independently published example vectors.
const rfc=new HpackDecoder();assert.equal(hpackHuffman(Buffer.from('f1e3c2e5f23a6ba0ab90f4ff','hex')),'www.example.com');assert.deepEqual(rfc.decode(Buffer.from('828684418cf1e3c2e5f23a6ba0ab90f4ff','hex')).map(x=>[x.name,x.value]),[[':method','GET'],[':scheme','http'],[':path','/'],[':authority','www.example.com']]);
assert.throws(()=>hpackHuffman(Uint8Array.of(255,255,255,255)),/EOS|padding/);assert.throws(()=>hpackHuffman(Uint8Array.of(255)),/padding/);
const invalid=new HpackDecoder();assert.throws(()=>invalid.decode(Uint8Array.of(128)),/Invalid HPACK index/);assert.throws(()=>invalid.decode(Uint8Array.of(130)),/context unavailable/);
const resize=new HpackDecoder();resize.decode(Uint8Array.of(0x20));assert.equal(resize.limit,0);assert.throws(()=>resize.decode(Uint8Array.of(0x82,0x20)),/Misplaced/);
const buf=Uint8Array.from(fs.readFileSync(new URL('./fixtures/http2.pcap',import.meta.url))).buffer,meta=[...parseCapture(buf)],packets=meta.map((m,i)=>({...m,...decode(buf,m,true),id:i+1,file:0})),flow=transportIndex();packets.forEach(p=>flow.add(p));
const clear=[...flow.flows.values()].find(s=>s.packets.some(p=>p.dp===8080));const dirs=[];
for(let dir=0;dir<2;dir++)dirs.push({dir,...httpStreamBytes(await streamParts(clear,[{buf}],dir,true))});
const parsed=h2Duplex(dirs);assert.ok(parsed);assert.deepEqual(parsed.notes,[]);const rows=parsed.dirs.flatMap(d=>d.messages);assert.ok(parsed.dirs.every(d=>!d.notes.length&&!d.frameNotes.length));const heads=rows.filter(r=>r.kind==='HTTP/2 Headers');assert.equal(heads.length,7);
assert.equal(heads.find(r=>r.fields['http2.headers.path']==='/alpha').fields['http2.header_block.fragments'],2);assert.equal(heads.find(r=>r.fields['http2.headers.status']===200).fields['http2.header_block.fragments'],2);
const bodies=rows.filter(r=>r.kind==='HTTP/2 Body');assert.deepEqual(bodies.map(r=>[r.fields['http2.streamid'],r.fields['http2.role'],Buffer.from(r.data).toString()]),[[3,'request','upload'],[3,'response','BETA'],[1,'response','HELLOWORLD']]);
assert.ok(rows.some(r=>r.fields['http2.error_name']==='CANCEL'));assert.ok(rows.some(r=>r.fields['http2.type_name']==='PING'));assert.ok(rows.some(r=>r.fields['http2.type_name']==='GOAWAY'));
const response=heads.find(r=>r.fields['http2.headers.status']===201);assert.equal(response.fields['http2.streamid'],3);assert.equal(transactionEvents({fields:response.fields},[],1000)[0].protocol,'HTTP/2');assert.equal(transactionEvents({fields:heads.find(r=>r.fields['http2.headers.status']===103).fields},[],1000).length,0);
const k=new Set(Object.keys(BASE_FIELDS));assert.ok(compileFilter('http2.headers.path == "/alpha"',k)(heads.find(r=>r.fields['http2.headers.path']==='/alpha').fields));assert.ok(compileFilter('http2',k)({'reassembled.http2':true}));assert.ok(compileFilter('http2.headers[0].name == ":method"',k)(heads[0].fields));
// Truncated frame, invalid padding, interleaved CONTINUATION, reserved extensions.
const f=(t,flags,sid,data=[])=>Uint8Array.from([0,0,data.length,t,flags,0,0,0,sid,...data]);
const frame=f(0,8,1,[20,1]);assert.ok(h2FrameFields(frame).fields['http2.malformed']);assert.equal(h2FrameFields(frame.subarray(0,5)),null);
const client= h2Join([H2_PREFACE,f(4,0,0),f(1,0,1,[0x82]),f(6,0,0,[1,2,3,4,5,6,7,8]),f(9,4,1,[0x84]),f(1,5,3,[0x82])]);
const broken=h2Duplex([{dir:0,data:client},{dir:1,data:f(4,0,0)}]);assert.match(broken.dirs[0].notes.join(' '),/Interleaved/);assert.ok(broken.dirs[0].messages.find(r=>r.kind==='HTTP/2 Headers').fields['http2.malformed']);
assert.equal(h2Duplex([{dir:0,data:Uint8Array.of(1,2)},{dir:1,data:f(4,0,0)}]),null);
let seed=123456;for(let i=0;i<2000;i++){seed=(Math.imul(seed,1664525)+1013904223)>>>0;const len=seed%128,arr=new Uint8Array(9+len);for(let j=3;j<arr.length;j++){seed=(Math.imul(seed,1664525)+1013904223)>>>0;arr[j]=seed>>>24}arr[2]=len;assert.doesNotThrow(()=>h2FrameFields(arr));try{new HpackDecoder().decode(arr.subarray(9))}catch(e){assert.ok(e instanceof Error)}}
console.log('PASS independent nghttp2 HPACK blocks, RFC Huffman vectors, dynamic table and errors, multiplexed frames/CONTINUATION/padded DATA/bodies, transaction roles, 2,000 malformed inputs');
