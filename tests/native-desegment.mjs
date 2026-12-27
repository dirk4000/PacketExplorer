import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const file=new URL('../examples/reassembly/media-tcp.lua',import.meta.url);
const example=fs.readFileSync(file,'utf8');
function migrate(src,name,port){
 const result=psLuaToJs(src,name);assert.equal(result.complete,true,JSON.stringify(result.issues));
 const js=psJsProject([{name:name.replace(/\.lua$/,'.js'),code:result.code}]),ir=psLuaCompile([{name,code:src}]);
 assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));
 assert.equal(js.active.size,1);const route=[...js.active.values()][0],native=ir.framing(port,40000);
 assert.ok(native.desegment);assert.ok(route.framing.desegment);assert.equal(route.workerSafe,false);
 return {result,route,ir,native};
}
const nativeMedia=migrate(example,'media-tcp.lua',32151);
assert.equal(nativeMedia.result.code,fs.readFileSync(new URL('media-tcp.js',file),'utf8'));
assert.match(nativeMedia.result.code,/desegment: true/);assert.match(nativeMedia.result.code,/meta\.desegmentLen = 0x0fffffff/);
const golden=JSON.parse(fs.readFileSync(new URL('../examples/reassembly/expected.json',import.meta.url))).tcp;
const b0=Buffer.from(golden[0].hex,'hex'),b1=Buffer.from(golden[1].hex,'hex'),both=Buffer.concat([b0,b1]);let comparisons=0;
function probe(kind,a,m={id:1,sp:32151,dp:40000,src:'a',dst:'b',ts:42}){return kind.probe(new DataView(a.buffer,a.byteOffset,a.byteLength),m)}
for(let n=1;n<=both.length;n++){
 const a=both.subarray(0,n),x=probe(nativeMedia.native,a),y=probe(nativeMedia.route.framing,a);
 for(const key of ['len','offset','consumed'])assert.equal(y[key],x[key],n+': '+key);
 assert.deepEqual(y.roots.map(r=>[r.off,r.len]),x.roots.map(r=>[r.off,r.len]),'root partition '+n);
 comparisons++;
}
assert.deepEqual(probe(nativeMedia.native,both).roots.map(x=>[x.off,x.len]),[[0,148],[148,140]]);
for(const data of [b0,b1]){
 const m={id:42,proto:'tcp',sp:32151,dp:40000,stage:'pdu',bytes:new Uint8Array(data),detail:true};
 const expected=nativeMedia.ir.decode(m),actual={};
 assert.equal(expected.error,undefined);
 const nodes=nativeMedia.route.run(new DataView(data.buffer,data.byteOffset,data.byteLength),m,'pdu',(k,v)=>{if(!k.endsWith('.status'))actual[k==='js._columns.protocol'?'protocol':k==='js._columns.info'?'info':k.slice(3)]=v},true);
 assert.deepEqual(actual,{...expected.values});
 const norm=(n,js)=>[n.key?(js?n.key.slice(3):n.key):null,n.text,n.off,n.len,n.depth,n.value??null,!!n.generated];
 assert.deepEqual(nodes.map(n=>norm(n,true)),expected.details.map(n=>norm(n,false)));
}
const frame=m=>({id:m,sp:32151,dp:40000,src:'a',dst:'b',ts:42});
for(const kind of [nativeMedia.native,nativeMedia.route.framing]){
 const a=reassembledPDUs({parts:[{id:1,data:both.subarray(0,3)},{id:2,data:both.subarray(3,40)},{id:3,data:both.subarray(40)}]},kind,32151,40000,frame);
 assert.deepEqual(a.out.map(r=>r.length),[148,140]);assert.deepEqual(a.out.map(r=>r.ids),[[1,2,3],[3]]);
 assert.deepEqual(a.out.map(r=>Buffer.from(r.data).toString('hex')),golden.map(x=>x.hex));assert.deepEqual(a.notes,[]);
}
// Native length-prefixed wire protocol, using an exact additional-byte request after the header,
// unknown header length sentinel, and a nonzero offset when a preceding message has completed.
const lengthLua=`local p=Proto('native_len','Native length')
local f=ProtoField.uint8('native_len.value','Value')
p.fields={f}
function p.dissector(packet,pinfo,tree)
  local offset=0
  while offset<packet:reported_len() do
    local remaining=packet:reported_length_remaining(offset)
    if remaining<2 then
      if pinfo.can_desegment>0 then
        pinfo.desegment_offset=offset
        pinfo.desegment_len=DESEGMENT_ONE_MORE_SEGMENT
        return
      end
      return 0
    end
    local length=packet(offset,2):uint()
    if length<1 then return 0 end
    local total=2+length
    if remaining<total then
      pinfo.desegment_offset=offset
      pinfo.desegment_len=total-remaining
      return packet:len()
    end
    local root=tree:add(p,packet(offset,total))
    for k=0,length-1 do
      root:add(f,packet(offset+2+k,1))
    end
    offset=offset+total
  end
  pinfo.cols.protocol="NATIVE"
  return packet:len()
end
DissectorTable.get('tcp.port'):add(32002,p)`;
const c=migrate(lengthLua,'length.lua',32002),meta=id=>({id,sp:32002,dp:40000,src:'a',dst:'b',ts:42});
const messages=[Uint8Array.of(0,3,1,2,3),Uint8Array.of(0,2,4,5),Uint8Array.of(0,1,6)];
const stream=Uint8Array.from(messages.flatMap(a=>[...a]));
for(const kind of [c.native,c.route.framing]){
 const probes=[];const k={...kind,probe:(view,m)=>{const r=kind.probe(view,m);probes.push([view.byteLength,r.len,r.offset]);return r}};
 const parts=[{id:1,data:stream.subarray(0,1)},{id:2,data:stream.subarray(1,3)},{id:3,data:stream.subarray(3,7)},{id:4,data:stream.subarray(7)}];
 const r=reassembledPDUs({parts},k,32002,40000,meta);
 assert.deepEqual(r.out.map(x=>[...x.data]),messages.map(a=>[...a]));assert.deepEqual(r.out.map(x=>x.ids),[[1,2,3],[3,4],[4]]);
 assert.deepEqual(probes,[[1,0x0fffffff,0],[3,2,0],[5,0,0],[2,2,0],[4,0,0],[3,0,0]]);
 const parts2=[{id:1,data:stream.subarray(0,7)},{id:2,data:stream.subarray(7)}];
 const r2=reassembledPDUs({parts:parts2},kind,32002,40000,meta);
 assert.deepEqual(r2.out.map(x=>[...x.data]),messages.map(a=>[...a]));
 const offsetReq=probe(kind,stream.subarray(0,7),meta(1));assert.equal(offsetReq.offset,5);assert.equal(offsetReq.len,2);
 const incomplete=reassembledPDUs({parts:[{id:1,data:stream.subarray(0,7)}]},kind,32002,40000,meta);
 assert.equal(incomplete.out.length,1);assert.match(incomplete.notes[0],/Incomplete message/);
 const gap=reassembledPDUs({parts:[{id:1,data:stream.subarray(0,1)},{gap:2},{id:3,data:stream.subarray(3)}]},kind,32002,40000,meta);
 assert.equal(gap.out.length,0);assert.match(gap.notes.join(' '),/TCP gap/);
}
const unpartitioned={type:'js',desegment:true,jsId:'x',probe:v=>({len:0,offset:0,consumed:v.byteLength,roots:[{off:0,len:1},{off:2,len:v.byteLength-2}]})};
assert.equal(reassembledPDUs({parts:[{id:1,data:stream}]},unpartitioned,1,2).out.length,1);
const badRequest={type:'js',desegment:true,jsId:'x',probe:v=>({len:3,offset:0,consumed:0})};
assert.match(reassembledPDUs({parts:[{id:1,data:stream}]},badRequest,1,2).notes[0],/return 0/);
const fin={type:'js',desegment:true,jsId:'x',probe:v=>({len:0x0ffffffe,offset:0,consumed:v.byteLength})};
assert.match(reassembledPDUs({parts:[{id:1,data:stream}]},fin,1,2).notes[0],/UNTIL_FIN/);
console.log('PASS native Wireshark TCP Lua-to-JS, '+comparisons+' prefix/request/root comparisons, positive missing-byte counts, one-more-segment, nonzero offsets, actual message boundaries, gap and incomplete handling, unsupported FIN request');
