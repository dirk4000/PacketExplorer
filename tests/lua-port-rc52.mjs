import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
const html=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const id of ['core','luaIR','luaPort','jsDissectorCore'])vm.runInThisContext(html.match(new RegExp('<script id="'+id+'">([\\s\\S]*?)</script>'))[1]);
const dir=new URL('../examples/reassembly/',import.meta.url);
const expected=JSON.parse(fs.readFileSync(new URL('expected.json',dir)));
let framingComparisons=0,decodeComparisons=0,fragmentComparisons=0;
const migrate=(source,name)=>{const code=psLuaToJs(source,name);assert.equal(code.complete,true,JSON.stringify(code.issues));assert.deepEqual(code.issues,[]);const js=psJsProject([{name:name.replace(/\.lua$/,'.js'),code:code.code}]);assert.equal(js.issues.size,0,JSON.stringify([...js.issues]));const ir=psLuaCompile([{name,code:source}]);return {js,ir,code:code.code}};
function compareFraming(a,b,bytes){const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);assert.equal(a.sizeFn(view),b.sizeFn(view),'prefix '+bytes.length);framingComparisons++}
const normalized=(k)=>k==='js._columns.info'?'info':k==='js._columns.protocol'?'protocol':k.slice(3);
function compareDecode(js,ir,typ,port,a,detail,rejected=false){
 const view=new DataView(a.buffer,a.byteOffset,a.byteLength),stage=typ==='udp'?'message':'pdu',p={id:1,proto:typ,sp:port,dp:40000,stage,src:'10.0.0.1',dst:'10.0.0.2',ts:42,bytes:a,detail},fields={};
 const lua=ir.decode(p);assert.equal(lua.error,undefined);
 const nodes=js.run(view,p,stage,(k,v)=>fields[k]=v,detail);
 const status=fields[js.prefix+'.status'];delete fields[js.prefix+'.status'];
 assert.equal(status,rejected?'rejected':'decoded');
 assert.deepEqual(Object.fromEntries(Object.entries(fields).map(([k,v])=>[normalized(k),v])),{...lua.values});
 if(detail&&!rejected){
  const fix=(n,isJs)=>({key:n.key?(isJs?normalized(n.key):n.key):null,text:n.text??'',off:n.off,len:n.len,depth:n.depth,value:n.value??null,generated:!!n.generated});
  assert.deepEqual(nodes.map(n=>fix(n,true)),lua.details.map(n=>fix(n,false)));
 }else if(detail&&rejected){assert.deepEqual(lua.details,[]);assert.equal(nodes,undefined)}
 decodeComparisons++;
}
for(const [typ,port] of [['udp',32150],['tcp',32151]]){
 const name='media-'+typ+'.lua',sourceFile=typ==='tcp'?'variants/media-tcp-framing.lua':name,original=fs.readFileSync(new URL(sourceFile,dir),'utf8');
 // Exercise unchanged source and independently renamed framing/decoder/fragment TVB parameters.
 const renamed=original.replace(/local function message_length\(tvb\)[\s\S]*?(?=function p\.dissector)/,s=>s.replace(/\btvb\b/g,'prefixBuffer')).replace(/function p\.packetscope_fragment\(tvb,pinfo\)[\s\S]*?(?=DissectorTable)/,s=>s.replace(/\btvb\b/g,'fragmentBuffer'));
 for(const src of [original,renamed]){
  const {js,ir,code}=migrate(src,name),route=js.active.get('media_'+typ),frame=typ==='udp'?ir.udpFragment(port,40000).framing:ir.framing(port,40000);
  assert.equal(route.workerSafe,false);assert.equal(typeof route.framing.sizeFn,'function');
  assert.match(code,/function lua_framing_\d+\((?:tvb|prefixBuffer)\)/);
  assert.match(code,/if \(lua_framing_\d+\(tvb\) !== tvb\.byteLength\)/);
  if(src===original)assert.equal(code,fs.readFileSync(new URL(sourceFile.replace(/\.lua$/,'.js'),dir),'utf8'),'checked-in JS must be byte-exact converter output');
  for(const x of expected[typ]){
   const bytes=Buffer.from(x.hex,'hex'),storage=new Uint8Array(bytes.length+12);storage.set(bytes,5);const a=storage.subarray(5,5+bytes.length);
   for(let n=0;n<=a.length;n++)compareFraming(route.framing,frame,a.subarray(0,n));
   for(const detail of [false,true])compareDecode(route,ir,typ,port,a,detail);
   const broken=a.slice();broken[8]=0; // valid chunk framing but malformed BMP body
   for(const detail of [false,true])compareDecode(route,ir,typ,port,broken,detail,true);
   const truncated=a.subarray(0,a.length-1);compareDecode(route,ir,typ,port,truncated,true,true);
   const invalid=a.slice();invalid[0]=0;compareFraming(route.framing,frame,invalid);
   const long=a.slice();long[4]=255;compareFraming(route.framing,frame,long);
   const combined=new Uint8Array(a.length*2);combined.set(a);combined.set(a,a.length);compareFraming(route.framing,frame,combined);
  }
  if(typ==='udp'){
   const fn=ir.udpFragment(port,40000).fragment;
   for(let n=0;n<20;n++){
    const storage=new Uint8Array(32),a=storage.subarray(3,3+n),v=new DataView(a.buffer,a.byteOffset,a.byteLength);if(n>=8){v.setUint32(0,0xdeadbeef);v.setUint32(4,111)}
    const meta={frame:1,srcPort:port,dstPort:40000,src:'10.0.0.1',dst:'10.0.0.2',timestamp:42,stage:'fragment'};
    assert.deepEqual(route.fragment(v,meta),fn(v,meta));fragmentComparisons++;
   }
  }
 }
}
// A different plugin verifies general callback emission (inline named properties,
// source-specific TVB names, dynamic fragment ID from pinfo, numeric helpers with early returns).
const custom=`local p=Proto("dynamic","Dynamic")
local f=ProtoField.int32("dynamic.value","Value")
p.fields={f}
local function lookup(b)
    local result=0
    for i=0,b:len()-1 do
        if b(i,1):uint()==9 then return i end
        result=result+1
    end
    return result
end
function p.packetscope_framing(prefix)
    if prefix:len()<1 then return 1 end
    if prefix(0,1):uint()==255 then return -1 end
    return prefix(0,1):uint()+1
end
function p.packetscope_fragment(payload,info)
    if payload:len()<2 then return nil end
    return {id=info.number..":"..info.src,offset=payload(0,1):uint(),dataOffset=1}
end
function p.dissector(packet,info,tree)
    local val=lookup(packet)
    local x=math.max(-7%3,7%-3)
    tree:add(f, val+x)
    return packet:len()
end
DissectorTable.get("udp.port"):add(32001,p)`;
const c=migrate(custom,'different.lua'),route=c.js.active.get('dynamic'),irRoute=c.ir.udpFragment(32001,40000),m={frame:77,srcPort:32001,dstPort:40000,src:'a',dst:'b',timestamp:42,stage:'fragment'};
for(const bytes of [Uint8Array.of(),Uint8Array.of(255),Uint8Array.of(3,9,8,7),Uint8Array.of(3,1,2,3)]){
 compareFraming(route.framing,irRoute.framing,bytes);
 const view=new DataView(bytes.buffer);assert.deepEqual(route.fragment(view,m),irRoute.fragment(view,m));fragmentComparisons++;
 if(bytes.length===4)compareDecode(route,c.ir,'udp',32001,bytes,true);
}
// Reject unsupported descriptor/registration shapes instead of activating broken code.
for(const src of [custom.replace('dataOffset=1','dataOffset="invalid"'),custom.replace('offset=payload(0,1):uint(),',''),custom.replace('udp.port','tcp.port'),custom.replace('return prefix(0,1):uint()+1','return "bad"'),custom.replace('p.packetscope_framing(prefix)','p.packetscope_framing(prefix,info)')]){
 const r=psLuaToJs(src,'bad.lua');assert.equal(r.complete,false);assert.ok(r.issues.length);assert.equal(psJsProject([{name:'bad.js',code:r.code}]).active.size,0);
}
console.log('PASS 0 conversion issues, exact emitted examples, '+framingComparisons+' framing returns, '+fragmentComparisons+' fragment descriptors, '+decodeComparisons+' full field/tree/rejection comparisons, renamed DataViews, general helper returns, math and unsupported registration guards');
